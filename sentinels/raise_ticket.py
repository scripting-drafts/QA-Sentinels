"""Viability gate: decide which drafts deserve to be raised, and stage them.

A draft is a guess. A raiseable ticket is a claim someone will defend in a
vendor tracker, so it has to survive four questions before it is staged:

  1. reproducible — the current evidence still produces this issue key
  2. attributable — a specific owner, not "local"
  3. substantiated  — enough occurrences, or at least one real crash
  4. fresh          — the evidence is inside the age window

Only tickets passing all four get a directory. Everything else is listed with
the reason it failed, because a silent rejection is indistinguishable from a bug.

Layout (one directory per ticket, never a flat pile):

    raise/<vendor>-<slug>-<key8>/
        ticket.md            the redacted draft, ready to post
        HOWTO.md             what to do with it, and what not to omit
        evidence/logs.json   the exact observations behind it (redacted)
        evidence/trace.md    signature → events → stops → correlation → draft,
                             plus raw occurrence context from the same sources
        evidence/manifest.json  hashes, provenance, scores
        evidence/*.jsonl     append-only audit records

Naming convention: ``logs.json`` is the active evidence snapshot; ``*.jsonl``
is append-only history. Legacy ``rows.json`` is migrated automatically.

A ticket is keyed by signature, not by vendor or cluster kind, so vendor
reclassification and event/correlation views update one directory. If an
operator moves a ticket to another bucket, the lifecycle records a sticky
manual event and the coded workflow neither moves it back nor stages a
duplicate from its draft.
"""
from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

from . import boot, classify, config, correlate, db, occurrence, report, tickets, trace, util
from .util import iso, sha256_text, utcnow

# Failures of the environment, not of the component. A vendor cannot fix DNS,
# a read-only mount or a wrong file permission owned by the local operator.
ENVIRONMENTAL = re.compile(
    r"(?i)failed to fetch|https?://|temporary failure (?:in name resolution|resolving)|"
    r"network is unreachable|no route to host|connection (?:refused|timed out)|"
    r"could not resolve|name or service not known|"
    r"permission denied|operation not permitted|no space left|"
    r"read-only file system|needs-root|coverage-limited|dns"
)

# When two clusters share a signature, a correlation carries the silent-stop
# context; a crash has a stack; a plain event is the weakest form.
KIND_RANK = {"correlation": 0, "crash": 1, "event": 2}

# Ticket evidence naming convention:
#   logs.json   snapshot of the observations behind the ticket
#   *.jsonl     append-only audit records (history, standby, rejected, dedupe)
#   *.md        human-readable reports and instructions
EVIDENCE_LOGS = "logs.json"
EVIDENCE_LOGS_LEGACY = "rows.json"
LIFECYCLE = "lifecycle.jsonl"
LIFECYCLE_HEADING = "## Issue's Lifecycle"


# ---------------------------------------------------------------- assessment
def _slug(value: str, limit: int = 60) -> str:
    return re.sub(r"[^a-z0-9]+", "-", (value or "").lower()).strip("-")[:limit] or "ticket"


def assess(conn, draft: dict, issue: dict | None, days: int = 30,
           min_count: int | None = None) -> dict:
    """Return the viability verdict and every reason behind it."""
    min_count = config.RAISE_MIN_COUNT if min_count is None else min_count
    checks: list[dict] = []

    def check(name: str, ok: bool, detail: str) -> None:
        checks.append({"check": name, "ok": ok, "detail": detail})

    check("reproducible", issue is not None,
          "issue key still produced by current evidence" if issue
          else "no current evidence reproduces this draft")
    vendor = (issue or {}).get("vendor") or draft.get("vendor") or "local"
    check("attributed", vendor not in ("local", ""),
          f"owner is {vendor}")
    count = int((issue or {}).get("count") or 0)
    rows = (issue or {}).get("rows") or []
    crashes = sum(1 for r in rows if r.get("sig"))
    critical = str((issue or {}).get("severity") or "").lower() == "critical"
    check("substantiated", count >= min_count or crashes >= 1 or critical,
          f"{count} occurrence(s), {crashes} crash row(s), severity "
          f"{(issue or {}).get('severity') or 'unknown'}; "
          f"need >= {min_count}, 1 crash or critical")

    last = (issue or {}).get("last") or draft.get("ts") or ""
    fresh = False
    age_days = None
    try:
        age_days = (utcnow() - util.parse_iso(last)).days
        fresh = age_days <= config.RAISE_MAX_AGE_DAYS
    except Exception:  # noqa: BLE001 - an unparseable date must not crash a gate
        pass
    check("fresh", fresh, f"last evidence {age_days} day(s) old; limit {config.RAISE_MAX_AGE_DAYS}")

    signature = (issue or {}).get("signature") or ""
    rows = (issue or {}).get("rows") or []
    kind = str((issue or {}).get("kind") or "event")
    severity = str((issue or {}).get("severity") or "")
    if not severity:
        severity = ("critical"
                    if any(str(r.get("severity")) == "critical" for r in rows)
                    else "warning")
    benign = bool(signature) and not classify.ticketworthy(
        signature, kind, severity, count)
    expected = classify.expected_on_release(signature)
    environmental = bool(ENVIRONMENTAL.search(signature)) or any(
        ENVIRONMENTAL.search(str(r.get("message") or "")) for r in rows
    )
    signal = (
        kind in ("correlation", "finding")
        or any(str(r.get("sig") or "") for r in rows)
        or any(str(r.get("severity") or "") == "critical" for r in rows)
        or count >= 10  # a high-volume error cluster is still a component signal
    )
    actionable = not benign and not environmental and signal
    reason = (
        f"expected on Ubuntu {expected}" if expected else
        "benign per classifier" if benign else
        "environmental/network/permission failure" if environmental else
        "no critical, crash or correlation signal"
    )
    check("actionable", actionable, reason if not actionable else "component-level signal present")

    # A crash in a held, outdated package is not a vendor bug yet: the fix may
    # already exist in the candidate, and only a local unpin can prove it.
    hold = (issue or {}).get("held") or {}
    outdated = hold.get("outdated") or []
    if outdated:
        shown = "; ".join(
            f"{h.get('package')} {h.get('installed')} -> {h.get('candidate')}"
            for h in outdated[:3]
        )
        hold_detail = f"held-outdated package(s): {shown}"
    elif hold.get("mass_hold"):
        hold_detail = (
            f"system-wide hold: {hold.get('held_total')} packages pinned, "
            f"{hold.get('held_installed')} installed (not attributed to this crash)"
        )
    else:
        hold_detail = "no held, outdated package matches this crash"
    # A mass hold only explains an unowned crash. For a crash whose executable
    # has a known owner, only that owner family's outdated held packages matter.
    hold_explained = bool(outdated) or (
        bool(hold.get("mass_hold")) and not hold.get("owner")
    )
    check("build-current", not hold_explained, hold_detail)

    viable = all(c["ok"] for c in checks)
    score = sum(1 for c in checks if c["ok"])
    return {
        "viable": viable,
        "score": score,
        "max_score": len(checks),
        "vendor": vendor,
        "hold_explained": hold_explained,
        "checks": checks,
        "reasons": [c["detail"] for c in checks if not c["ok"]],
    }


def _ticket_identity(draft: dict, issue: dict | None) -> tuple[str, str]:
    """The human-facing identity of a ticket: owner and signature.

    Event and correlation clusters can describe the exact same signature. They
    are two views of one ticket, not two tickets, so the directory name must
    not depend on the cluster kind or issue key.
    """
    vendor = (issue or {}).get("vendor") or draft.get("vendor") or "local"
    signature = util.redact(
        (issue or {}).get("signature") or draft.get("title") or "ticket"
    )
    return vendor, signature


def _identity(signature: str) -> str:
    """Stable ticket identity: the signature, independent of vendor routing.

    Vendor classification changes over time (for example systemd -> netplan for
    the same unit message). The fault is still one ticket, so vendor must not
    split it into two directories.
    """
    return sha256_text(signature)[:8]


def _ticket_stem(draft: dict, issue: dict | None) -> str:
    """Component + error, so the directory name says what the issue is."""
    if issue:
        component = classify.component_for_issue(issue)
        summary = classify.title_summary(issue)
    else:
        title = re.sub(r"^\[QA\]\s*", "", str(draft.get("title") or "ticket"))
        component, _, summary = title.partition(": ")
        if not summary:
            component, summary = "ticket", title
    return f"{_slug(component, 28)}-{_slug(summary, 56)}"


def _dir_name(draft: dict, issue: dict | None) -> str:
    vendor, signature = _ticket_identity(draft, issue)
    return f"{vendor}-{_ticket_stem(draft, issue)}-{_identity(signature)}"


def _align_vendor_name(directory, vendor: str):
    """Keep the vendor prefix truthful when a ticket is re-routed.

    The directory name is an audit identity, but its leading vendor is read by
    operators. A stale ``mozilla-`` prefix on a GNOME ticket sends the wrong
    message, so only the prefix changes; the signature hash still identifies
    the ticket. An existing destination wins: names are never merged.
    """
    name = directory.name
    for known in sorted(classify.VENDOR_META, key=len, reverse=True):
        prefix = f"{known}-"
        if not name.startswith(prefix):
            continue
        if known == vendor:
            return directory
        candidate = directory.parent / f"{vendor}-{name[len(prefix):]}"
        if candidate.exists():
            return directory
        # Backfill the first classification before the rename, so the
        # lifecycle reads classified → renamed instead of the reverse.
        _ensure_classified_from_manifest(
            directory, str(_read_manifest(directory).get("bucket") or ""))
        try:
            directory.rename(candidate)
        except OSError:
            return directory
        _append_lifecycle(candidate, {
            "ts": iso(),
            "event": "renamed",
            "from": directory.name,
            "to": candidate.name,
            "reason": f"owner re-routed to {vendor}",
        })
        return candidate
    return directory


def _align_ticket_name(directory, draft: dict, issue: dict | None):
    """Rename a staged directory to component + error when evidence allows.

    The old name was the raw signature (often a full boot banner). The new stem
    is the same component/error pair the ticket heading uses, so an operator can
    identify the issue from the folder list. The signature hash is unchanged.
    """
    if issue is None:
        return directory
    desired = _dir_name(draft, issue)
    if directory.name == desired:
        return directory
    candidate = directory.parent / desired
    if candidate.exists():
        return directory
    old = directory.name
    _ensure_classified_from_manifest(
        directory, str(_read_manifest(directory).get("bucket") or ""))
    try:
        directory.rename(candidate)
    except OSError:
        return directory
    _append_lifecycle(candidate, {
        "ts": iso(),
        "event": "renamed",
        "from": old,
        "to": candidate.name,
        "reason": "component + error filename",
    })
    _sync_ticket_lifecycle(candidate)
    return candidate


def _refresh_staged_names(conn) -> None:
    """One idempotent pass: precise names/headings for existing tickets."""
    marker = "staged_names_v1"
    if db.meta_get(conn, marker):
        return
    roots = [
        config.RAISE_DIR, config.STANDBY_DIR, config.REJECT_DIR,
        config.RAISE_DIR.parent / "raised", config.RAISE_DIR.parent / "solved",
    ]
    for root in roots:
        try:
            entries = [path for path in root.iterdir() if path.is_dir()]
        except OSError:
            continue
        for directory in entries:
            manifest = _read_manifest(directory)
            if not manifest:
                continue
            if _looks_generated(directory.name):
                issue = {
                    "vendor": manifest.get("vendor") or "local",
                    "signature": manifest.get("signature") or "",
                    "display": manifest.get("display") or "",
                    "kind": manifest.get("kind") or "event",
                    "rows": [],
                }
                if issue["display"]:
                    desired = _dir_name({"title": manifest.get("title") or ""}, issue)
                    candidate = directory.parent / desired
                    if candidate != directory and not candidate.exists():
                        old = directory.name
                        try:
                            directory.rename(candidate)
                        except OSError:
                            pass
                        else:
                            _append_lifecycle(candidate, {
                                "ts": iso(), "event": "renamed", "from": old,
                                "to": candidate.name,
                                "reason": "component + error filename",
                            })
                            directory = candidate
            _refresh_heading(directory, None)
    db.meta_set(conn, marker, iso())


def _looks_generated(name: str) -> bool:
    """True for the old generated ``vendor-...-<hash>`` directory shape."""
    return bool(re.search(r"-[0-9a-f]{8}$", str(name or "")))


def _title_from_manifest(directory) -> str:
    manifest = _read_manifest(directory)
    if not manifest:
        return ""
    issue = {
        "vendor": manifest.get("vendor") or "local",
        "signature": manifest.get("signature") or "",
        "display": manifest.get("display") or manifest.get("signature") or "",
        "kind": manifest.get("kind") or "event",
        "rows": [],
    }
    return classify.ticket_title(issue) if issue["display"] else ""


def _refresh_heading(directory, issue: dict | None) -> bool:
    """Update only the H1 when a ticket body is otherwise up to date."""
    path = directory / "ticket.md"
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    lines = text.splitlines()
    if not lines or not lines[0].startswith("# "):
        return False
    title = _title(issue) if issue is not None else _title_from_manifest(directory)
    if not title or lines[0].startswith(f"# {title}"):
        return False
    lines[0] = f"# {title}"
    _write(path, _redact_ticket_text("\n".join(lines) + "\n"))
    manifest_path = directory / "evidence" / "manifest.json"
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        data["title"] = title
        _write(manifest_path,
               json.dumps(data, indent=2, sort_keys=True, default=str) + "\n")
    except (OSError, json.JSONDecodeError):
        pass
    return True


def _display(issue: dict | None, draft: dict | None = None) -> str:
    """Human-readable label; signatures stay masked for identity only."""
    return util.redact(
        (issue or {}).get("display")
        or (issue or {}).get("signature")
        or (draft or {}).get("title")
        or "ticket"
    )


def _title(issue: dict | None, draft: dict | None = None) -> str:
    """Component + error heading used by tickets, indexes and pop-ups."""
    if issue:
        return classify.ticket_title(issue)
    return util.redact(str((draft or {}).get("title") or "ticket"))


def _stop_ids(conn, issue: dict, rows: list[dict]) -> list[str]:
    """Boot ids that are genuine silent stops for this issue.

    Event tickets recur across clean boots too. Listing those as stops would
    manufacture a correlation the evidence does not contain, so only unclean,
    non-maintenance boots survive.
    """
    candidate_boots = {
        row["boot_id"] for row in rows if row.get("boot_id")
    }
    if issue.get("kind") == "correlation":
        candidate_boots |= {
            c["boot_id"] for c in correlate.rows_for_signature(
                conn, issue["signature"])
        }
    stop_ids = []
    for boot_id in sorted(candidate_boots):
        rec = conn.execute(
            "SELECT ended_clean, maintenance FROM boots WHERE boot_id=?",
            (boot_id,),
        ).fetchone()
        if not rec:
            continue
        if rec["ended_clean"] != 0 or rec["maintenance"]:
            continue
        stop_ids.append(boot_id)
    return stop_ids


def _read_manifest(directory) -> dict:
    path = directory / "evidence" / "manifest.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


# ---------------------------------------------------------------- redaction
def _redact_rows(rows: list[dict]) -> list[dict]:
    clean = []
    for row in rows:
        item = {}
        for key, value in row.items():
            item[key] = util.redact(value) if isinstance(value, str) else value
        clean.append(item)
    return clean


# ---------------------------------------------------------------- staging
def _write(path, text: str) -> str:
    """Write only on change. Re-running triage must not churn evidence files."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.exists():
        try:
            if path.read_text(encoding="utf-8", errors="replace") == text:
                return sha256_text(text)
        except OSError:
            pass
    util.write_text_atomic(path, text)
    return sha256_text(text)


def _pstore_issue(issue: dict) -> bool:
    return str(issue.get("signature") or "").startswith("hardware.apei.pstore")


def _pstore_detail_digest(issue: dict) -> str:
    """Hash the finding details, including a backfilled panic trace.

    The re-observation count changes on every hardware run; the detail text is
    the stable part that says whether a new trace or archive is present.
    """
    details = [str(row.get("detail") or "") for row in issue.get("rows") or []]
    return sha256_text(json.dumps(details, ensure_ascii=False, separators=(",", ":")))


def _already_staged(directory, issue: dict, bucket: str = "raise") -> bool:
    """True when this exact issue is already fully staged.

    Re-staging an unchanged ticket every hour only churns mtimes. New
    occurrences or a different issue still refresh the existing directory.
    """
    if not directory.is_dir():
        return False
    manifest = _read_manifest(directory)
    if manifest.get("issue_key") != issue.get("key"):
        return False
    # A re-routed ticket must be rewritten even when the signature is stable.
    if manifest.get("vendor") != issue.get("vendor"):
        return False
    if manifest.get("display") != _display(issue):
        return False
    if manifest.get("title") is not None and manifest.get("title") != _title(issue):
        return False
    if manifest.get("bucket") != bucket:
        return False
    if manifest.get("occurrences") != issue.get("count"):
        return False
    if manifest.get("last") != issue.get("last"):
        return False
    if (_pstore_issue(issue)
            and manifest.get("pstore_detail_sha256") != _pstore_detail_digest(issue)):
        return False
    required = ("ticket.md", "HOWTO.md", "evidence/manifest.json",
                f"evidence/{EVIDENCE_LOGS}", "evidence/trace.md")
    if not all((directory / rel).exists() for rel in required):
        return False
    try:
        ticket = (directory / "ticket.md").read_text(
            encoding="utf-8", errors="replace")
        trace = (directory / "evidence" / "trace.md").read_text(
            encoding="utf-8", errors="replace")
    except OSError:
        return False
    # One-time refresh of tickets staged before raw occurrence context existed.
    return "### Occurrence context" in ticket and "## Occurrence context" in trace


def _staged_summary(directory, issue: dict, verdict: dict,
                    bucket: str = "raise") -> dict:
    manifest = _read_manifest(directory)
    return {
        "directory": str(directory),
        "issue_key": issue["key"],
        "vendor": issue["vendor"],
        "signature": _title(issue),
        "bucket": bucket,
        "files": sorted((manifest.get("evidence_files") or {}).keys()),
        "manifest_sha256": (manifest.get("evidence_files") or {}).get(
            "evidence/manifest.json", ""
        ),
        "verdict": verdict,
    }


def _bucket_label(bucket) -> str:
    value = str(bucket or "")
    if not value or value.endswith("/"):
        return value
    return f"{value}/"


def _lifecycle_log(directory) -> object:
    return directory / "evidence" / LIFECYCLE


def _read_lifecycle(directory) -> list[dict]:
    path = _lifecycle_log(directory)
    entries: list[dict] = []
    if not path.exists():
        return entries
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return entries
    for line in lines:
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(entry, dict):
            entries.append(entry)
    return entries


def _append_lifecycle(directory, entry: dict) -> bool:
    """Append one lifecycle step unless it repeats the previous one."""
    path = _lifecycle_log(directory)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    prior = _read_lifecycle(directory)
    if prior:
        last = prior[-1]
        if all(last.get(key) == entry.get(key)
               for key in ("event", "from", "to", "reason")):
            return False
    util.append_jsonl(path, entry)
    return True


def _ensure_classified(directory, bucket: str, *, kind: str = "",
                       vendor: str = "", since: str = "",
                       reason: str = "", score: str = "") -> None:
    """Record the first classification once; later steps build on it."""
    if any(entry.get("event") == "classified"
           for entry in _read_lifecycle(directory)):
        return
    _append_lifecycle(directory, {
        "ts": iso(),
        "event": "classified",
        "from": "",
        "to": bucket,
        "kind": kind,
        "vendor": vendor,
        "since": since,
        "reason": reason or "first classification",
        "score": score,
    })


def _ensure_classified_from_manifest(directory, bucket: str) -> None:
    """Backfill the first classification for tickets staged before lifecycle."""
    manifest = _read_manifest(directory)
    viability = manifest.get("viability") or {}
    score = ""
    if viability.get("score") is not None and viability.get("max_score"):
        score = f"{viability.get('score')}/{viability.get('max_score')}"
    _ensure_classified(
        directory, bucket,
        kind=str(manifest.get("kind") or ""),
        vendor=str(manifest.get("vendor") or ""),
        since=str(manifest.get("first") or manifest.get("generated") or ""),
        reason="first classification recovered from the existing manifest",
        score=score,
    )


def _actual_bucket(bucket: str) -> str:
    """Normalise the legacy archive names to their lifecycle names."""
    return bucket[7:] if bucket.startswith("legacy-") else bucket


def _manual_bucket(directory, bucket: str) -> str:
    """Return the actual bucket when the user moved the ticket outside the code.

    The lifecycle log is the coded workflow's last known position. Any
    difference is a manual move and becomes sticky: the code must not move the
    ticket back or stage a duplicate from its draft.
    """
    actual = _actual_bucket(bucket)
    entries = _read_lifecycle(directory)
    recorded = ""
    # ``renamed`` events store the new directory name, not a bucket. Only
    # entries that actually name a bucket may decide the last coded position.
    last = next(
        (entry for entry in reversed(entries)
         if entry.get("event") in ("classified", "moved", "manual",
                                   "reclassified")),
        None,
    )
    if last is not None:
        recorded = str(last.get("to") or "")
    else:
        recorded = str(_read_manifest(directory).get("bucket") or "")
        if recorded and recorded != actual:
            _ensure_classified_from_manifest(directory, recorded)
            last = None
    if not recorded:
        return ""
    if last is not None and last.get("event") == "manual" and recorded == actual:
        return actual
    if recorded == actual:
        return ""
    _append_lifecycle(directory, {
        "ts": iso(),
        "event": "manual",
        "from": recorded,
        "to": actual,
        "reason": "bucket changed outside the coded workflow",
    })
    return actual


def _lifecycle_cell(value) -> str:
    return str(value or "").replace("|", "\\|").replace("\n", " ").strip()


def _lifecycle_section(directory) -> list[str]:
    entries = _read_lifecycle(directory)
    lines = [LIFECYCLE_HEADING, ""]
    if not entries:
        lines += ["No lifecycle steps recorded yet.", ""]
        return lines
    first = next((entry for entry in entries
                  if entry.get("event") == "classified"), None)
    if first:
        detail = []
        if first.get("since"):
            detail.append(f"first observed {first['since']}")
        if first.get("kind"):
            detail.append(str(first["kind"]))
        if first.get("vendor"):
            detail.append(str(first["vendor"]))
        if detail:
            lines += [f"_First classified: {' · '.join(detail)}._", ""]
    lines += [
        "| Time (UTC) | Event | From | To | Reason |",
        "| --- | --- | --- | --- | --- |",
    ]
    for entry in entries:
        lines.append("| {} | {} | {} | {} | {} |".format(
            _lifecycle_cell(entry.get("ts")),
            _lifecycle_cell(entry.get("event")),
            _lifecycle_cell(_bucket_label(entry.get("from")) or "-"),
            _lifecycle_cell(_bucket_label(entry.get("to")) or "-"),
            _lifecycle_cell(entry.get("reason")),
        ))
    lines.append("")
    return lines


def _ticket_with_lifecycle(text: str, directory) -> str:
    """Replace the lifecycle section at the end of a ticket document."""
    marker = f"\n{LIFECYCLE_HEADING}"
    if marker in text:
        text = text.split(marker, 1)[0]
    elif text.lstrip().startswith(LIFECYCLE_HEADING):
        text = ""
    base = text.rstrip()
    section = "\n".join(_lifecycle_section(directory)).rstrip()
    return f"{base}\n\n{section}\n" if base else f"{section}\n"


def _redact_ticket_text(text: str) -> str:
    """Redact a ticket while keeping the reporter's consented identity."""
    identity, consent = util.identity_for_ticket()
    keep = tuple(identity.values()) if consent else ()
    return util.redact(text, preserve=keep)


def _sync_ticket_lifecycle(directory) -> None:
    ticket = directory / "ticket.md"
    base = ""
    if ticket.exists():
        try:
            base = ticket.read_text(encoding="utf-8", errors="replace")
        except OSError:
            base = ""
    # keep the draft body, refresh only the lifecycle tail
    marker = f"\n{LIFECYCLE_HEADING}"
    if marker in base:
        base = base.split(marker, 1)[0]
    elif base.lstrip().startswith(LIFECYCLE_HEADING):
        base = ""
    text = _ticket_with_lifecycle(base, directory)
    digest = _write(ticket, _redact_ticket_text(text))
    manifest_path = directory / "evidence" / "manifest.json"
    if not manifest_path.exists():
        return
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return
    files = data.get("evidence_files")
    if isinstance(files, dict) and files.get("ticket.md") != digest:
        files["ticket.md"] = digest
        _write(
            manifest_path,
            json.dumps(data, indent=2, sort_keys=True, default=str) + "\n",
        )


def _trace_lines(conn, issue: dict) -> list[str]:
    """Trace a cluster, falling back to the raw display for masked keys.

    ``classify.signature`` masks numbers (``... increased from N to N``), so
    the stored signature does not literally occur in the journal. When the
    masked query finds nothing, the latest raw message still resolves the
    events and findings behind the ticket.
    """
    traced = trace.render(conn, issue["signature"], limit=200)
    shown = _display(issue)
    if traced and not traced[0].startswith("nothing recorded"):
        if shown and shown != issue["signature"]:
            return [line.replace(issue["signature"], shown) for line in traced]
        return traced

    candidates = [shown]
    for row in issue.get("rows") or []:
        text = occurrence._clean_detail(
            row.get("detail") or row.get("message") or "")
        if text:
            candidates.append(text)
    for candidate in candidates:
        if not candidate or candidate == issue["signature"]:
            continue
        traced = trace.render(conn, candidate, limit=200)
        if traced and not traced[0].startswith("nothing recorded"):
            return traced
    return traced or [f"nothing recorded for {issue['signature']!r}"]


def stage(conn, draft: dict, issue: dict, verdict: dict, bundle: dict | None,
          root=None, bucket: str = "raise", name: str | None = None) -> dict:
    """Create the per-ticket directory with its own evidence.

    The layout is identical in raise/, rejected/ and standby/, so a ticket
    can move between buckets without losing evidence or history.
    """
    directory = (root or config.RAISE_DIR) / (name or _dir_name(draft, issue))
    # never rm/rewrite: a staged ticket is a record, not a cache entry
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        directory.chmod(0o700)
    except OSError:
        pass
    (directory / "evidence").mkdir(parents=True, exist_ok=True, mode=0o700)

    hashes: dict[str, str] = {}

    ticket_text = ""
    if draft.get("path"):
        try:
            with open(draft["path"], encoding="utf-8", errors="replace") as fh:
                ticket_text = _redact_ticket_text(fh.read())
        except OSError:
            ticket_text = ""
    _ensure_classified(
        directory, bucket,
        kind=str(issue.get("kind") or ""),
        vendor=str(issue.get("vendor") or ""),
        since=str(draft.get("ts") or issue.get("first") or ""),
        reason="draft classified for " + str(issue.get("vendor") or "an unknown vendor"),
        score=f"{verdict.get('score')}/{verdict.get('max_score')}",
    )
    raw_context = occurrence.ticket_context(issue, bundle, conn)
    ticket_text = occurrence.embed_context(ticket_text, raw_context)
    hashes["ticket.md"] = _write(
        directory / "ticket.md",
        _ticket_with_lifecycle(ticket_text, directory),
    )

    rows = _redact_rows(issue.get("rows") or [])
    hashes[f"evidence/{EVIDENCE_LOGS}"] = _write(
        directory / "evidence" / EVIDENCE_LOGS,
        json.dumps(rows, indent=2, sort_keys=True, default=str) + "\n",
    )

    traced = _trace_lines(conn, issue)
    trace_text = "\n".join(traced)
    if raw_context:
        trace_text = (trace_text.rstrip()
                      + "\n\n## Occurrence context\n\n"
                      + "\n".join(raw_context))
    trace_text = util.redact(trace_text)
    hashes["evidence/trace.md"] = _write(
        directory / "evidence" / "trace.md", trace_text + "\n")

    stop_ids = _stop_ids(conn, issue, rows)
    stop_lines = ["# Silent stops linked to this ticket", ""]
    for boot_id in stop_ids:
        rec = conn.execute("SELECT * FROM boots WHERE boot_id=?", (boot_id,)).fetchone()
        if rec:
            rows_b = dict(rec)
            stop_lines += [
                f"## `{boot_id[:8]}` — {boot.verdict(rows_b)}",
                "",
                f"- Last entry: {rows_b['last_ts']}",
                f"- Last message: `{(rows_b['last_message'] or '')[:300]}`",
                f"- Crash capture: pstore {rows_b['pstore']}, "
                f"kexec_crash_loaded {rows_b['kexec_loaded']}, vmcores {rows_b['vmcores']}",
                "",
            ]
    stale_stops = directory / "evidence" / "stops.md"
    if stop_ids:
        hashes["evidence/stops.md"] = _write(
            stale_stops, util.redact("\n".join(stop_lines)) + "\n")
    elif stale_stops.exists():
        stale_stops.unlink()

    if bucket == "rejected":
        hashes["REJECTED.md"] = _write(
            directory / "REJECTED.md", _rejection_note(issue, verdict)
        )
        _record_rejected(directory, verdict)

    manifest = {
        "issue_key": issue["key"],
        "vendor": issue["vendor"],
        "signature": util.redact(issue["signature"]),
        "display": _display(issue),
        "title": _title(issue),
        "kind": issue.get("kind"),
        "bucket": bucket,
        "occurrences": issue.get("count"),
        "first": issue.get("first"),
        "last": issue.get("last"),
        "viability": verdict,
        "generated": _first_seen(directory),
        "last_checked": iso(),
        "bundle": {
            "path": util.redact((bundle or {}).get("path") or ""),
            "sha256": (bundle or {}).get("sha256"),
            "prev_sha256": (bundle or {}).get("prev_sha256"),
        },
        "evidence_files": hashes,
    }
    if _pstore_issue(issue):
        manifest["pstore_detail_sha256"] = _pstore_detail_digest(issue)
    hashes["evidence/manifest.json"] = _write(
        directory / "evidence" / "manifest.json",
        json.dumps(manifest, indent=2, sort_keys=True, default=str) + "\n",
    )

    _write(directory / "HOWTO.md", _howto(issue, verdict, bucket))
    _record_history(directory, issue, verdict, hashes)

    return {
        "directory": str(directory),
        "issue_key": issue["key"],
        "vendor": issue["vendor"],
        "signature": _title(issue),
        "bucket": bucket,
        "files": sorted(hashes),
        "manifest_sha256": hashes["evidence/manifest.json"],
        "verdict": verdict,
    }


def _first_seen(directory) -> str:
    """Keep the original staging time when a ticket is re-triaged."""
    manifest = directory / "evidence" / "manifest.json"
    if manifest.exists():
        try:
            return json.loads(manifest.read_text(encoding="utf-8")).get("generated") or iso()
        except (OSError, json.JSONDecodeError):
            pass
    return iso()


def _record_history(directory, issue: dict, verdict: dict, hashes: dict) -> None:
    """Append one line per *material* change; repeated identical runs stay quiet."""
    path = directory / "evidence" / "history.jsonl"
    state = sha256_text(json.dumps({
        "occurrences": issue.get("count"),
        "last": issue.get("last"),
        "checks": verdict["checks"],
        "files": hashes,
    }, sort_keys=True, default=str))[:16]
    previous = ""
    if path.exists():
        try:
            lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            if lines:
                previous = json.loads(lines[-1]).get("state", "")
        except (OSError, json.JSONDecodeError):
            pass
    if state == previous:
        return
    util.append_jsonl(path, {
        "ts": iso(),
        "state": state,
        "viable": verdict["viable"],
        "score": verdict["score"],
        "occurrences": issue.get("count"),
        "last_evidence": issue.get("last"),
        "reasons": verdict["reasons"],
    })


def _stamp() -> str:
    return utcnow().strftime("%Y%m%dT%H%M%SZ")


def _prior_logs_name(evidence, suffix: str | None = None):
    """Return a unique ``prior-logs-*.json`` path."""
    base = f"prior-logs-{suffix or _stamp()}"
    path = evidence / f"{base}.json"
    counter = 1
    while path.exists():
        path = evidence / f"{base}-{counter}.json"
        counter += 1
    return path


def _normalize_evidence_names(directory) -> None:
    """Apply the ticket evidence naming convention to one staged directory.

    ``logs.json`` is the active snapshot. Legacy ``rows.json`` is promoted to
    that name; if both exist, the newer file wins and the older one is kept as
    ``prior-logs-*.json``. Earlier ``prior-rows-*`` archives are renamed too.
    """
    evidence = directory / "evidence"
    active = evidence / EVIDENCE_LOGS
    legacy = evidence / EVIDENCE_LOGS_LEGACY
    try:
        if legacy.exists() and active.exists():
            if legacy.stat().st_mtime >= active.stat().st_mtime:
                active.rename(_prior_logs_name(evidence))
                legacy.rename(active)
            else:
                legacy.rename(_prior_logs_name(evidence))
        elif legacy.exists():
            legacy.rename(active)
        for old in evidence.glob("prior-rows-*.json"):
            suffix = old.name[len("prior-rows-"):]
            if suffix.endswith(".json"):
                suffix = suffix[:-5]
            old.rename(_prior_logs_name(evidence, suffix))
    except OSError:
        return

    howto = directory / "HOWTO.md"
    if howto.exists():
        try:
            text = howto.read_text(encoding="utf-8", errors="replace")
            if "evidence/rows.json" in text:
                _write(howto, text.replace("evidence/rows.json",
                                            f"evidence/{EVIDENCE_LOGS}"))
        except OSError:
            pass

    manifest_path = evidence / "manifest.json"
    if not manifest_path.exists():
        return
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return
    files = data.get("evidence_files")
    if not isinstance(files, dict):
        return
    changed = False
    for key in list(files):
        if key.endswith(EVIDENCE_LOGS_LEGACY):
            del files[key]
            changed = True
    if active.exists():
        try:
            digest = sha256_text(active.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            digest = ""
        key = f"evidence/{EVIDENCE_LOGS}"
        if digest and files.get(key) != digest:
            files[key] = digest
            changed = True
    if changed:
        data["evidence_files"] = files
        _write(
            manifest_path,
            json.dumps(data, indent=2, sort_keys=True, default=str) + "\n",
        )


def _merge_into(source, destination, label: str) -> None:
    """Never delete a staged directory; park the older copy inside the newer."""
    target = destination / "evidence" / f"prior-{label}-{_stamp()}-{source.name}"
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    shutil.move(str(source), str(target))


def _record_event(directory, record: str, event: str, reason: str) -> None:
    path = directory / "evidence" / record
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    util.append_jsonl(path, {"ts": iso(), "event": event, "reason": reason})


def _record_rejected(directory, verdict: dict) -> None:
    """One rejection entry per rejection episode, not one per five-minute run."""
    path = directory / "evidence" / "rejected.jsonl"
    if path.exists():
        try:
            lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            if lines and json.loads(lines[-1]).get("event") == "rejected":
                return
        except (OSError, json.JSONDecodeError):
            pass
    _record_event(directory, "rejected.jsonl", "rejected",
                  "; ".join(verdict.get("reasons") or [])[:500])


def _bucket_roots() -> dict:
    return {
        "raise": config.RAISE_DIR,
        "standby": config.STANDBY_DIR,
        "rejected": config.REJECT_DIR,
    }


def _legacy_bucket_roots() -> dict:
    """Older/manual archives that still contain real ticket directories."""
    base = config.RAISE_DIR.parent
    roots = {
        "legacy-raised": base / "raised",
        "legacy-fixed": base / "fixed",
        "legacy-solved": base / "solved",
    }
    known = {"raise", "standby", "rejected", "drafts",
             "raised", "fixed", "solved"}
    try:
        for child in base.iterdir():
            if child.is_dir() and child.name not in known:
                roots[f"legacy-{child.name}"] = child
    except OSError:
        pass
    return roots


def _existing_by_identity() -> dict[str, list[dict]]:
    """Every staged directory, grouped by its signature identity."""
    grouped: dict[str, list[dict]] = {}
    roots = dict(_bucket_roots())
    roots.update(_legacy_bucket_roots())
    for bucket, root in roots.items():
        if not root.exists():
            continue
        for path in sorted(root.iterdir()):
            if not path.is_dir():
                continue
            _normalize_evidence_names(path)
            manifest = _read_manifest(path)
            vendor = str(manifest.get("vendor") or "")
            signature = str(manifest.get("signature") or "")
            if not vendor or not signature:
                continue
            manual = _manual_bucket(path, bucket)
            grouped.setdefault(_identity(signature), []).append({
                "bucket": bucket,
                "actual_bucket": _actual_bucket(bucket),
                "manual": bool(manual),
                "legacy": bucket.startswith("legacy-"),
                "path": path,
                "manifest": manifest,
                "kind": str(manifest.get("kind") or ""),
                "generated": str(manifest.get("generated") or ""),
            })
    return grouped


def _dedupe_existing(grouped: dict[str, list[dict]],
                     desired: dict[str, str] | None = None
                     ) -> tuple[dict[str, dict], list[dict]]:
    """Keep one directory per signature in the bucket viability requires.

    When the same signature appears in several buckets or views, the survivor
    is the copy already in the bucket the current viability verdict asks for.
    Ties fall back to kind rank and then to the newest manifest. Nothing is
    deleted: losing directories move under the winner's evidence/ as prior
    copies.
    """
    desired = desired or {}
    winners: dict[str, dict] = {}
    merged: list[dict] = []
    for ident, items in grouped.items():
        active = [
            item for item in items
            if not item["legacy"] or item.get("manual")
        ]
        if not active:
            # Keep legacy archives intact when no live bucket owns the ticket.
            continue
        target = desired.get(ident, "standby")
        winner = max(
            active,
            key=lambda item: (
                item.get("manual", False),
                item["bucket"] == target,
                -KIND_RANK.get(item["kind"], 3),
                item["generated"],
            ),
        )
        for item in items:
            if item is winner:
                continue
            _merge_into(item["path"], winner["path"], item["bucket"])
            reason = f"duplicate {item['bucket']}/{item['path'].name}"
            _record_event(
                winner["path"], "dedupe.jsonl", "merged", reason,
            )
            _ensure_classified_from_manifest(winner["path"], winner["bucket"])
            _append_lifecycle(winner["path"], {
                "ts": iso(),
                "event": "merged",
                "from": f"{item['bucket']}/{item['path'].name}",
                "to": winner["bucket"],
                "reason": reason,
            })
            _sync_ticket_lifecycle(winner["path"])
            merged.append({
                "ticket": item["path"].name,
                "kept": winner["path"].name,
                "bucket": item["bucket"],
            })
        winners[ident] = winner
    return winners, merged


def reconcile(conn, desired: dict[str, str],
              assessments: dict[str, dict]) -> dict:
    """Move ticket directories to the bucket their verdict asks for.

    raise/     viable now, ready for a human to post
    rejected/  explained by local package state (held/outdated build)
    standby/   was viable, is not now; kept only as an audit trail

    Nothing is deleted: if the destination already exists, the older copy is
    parked inside its evidence/ directory instead of overwriting it.
    """
    roots = _bucket_roots()
    for root in roots.values():
        root.mkdir(parents=True, exist_ok=True)

    present: dict[str, str] = {}
    for bucket, root in roots.items():
        for path in sorted(root.iterdir()):
            if path.is_dir() and path.name not in present:
                present[path.name] = bucket

    reactivated, stood_down, rejected_moves, manual = [], [], [], []
    for name, source in sorted(present.items()):
        directory = roots[source] / name
        if _manual_bucket(directory, source):
            manual.append(name)
            continue
        # A rejection stands until the issue reproduces again: a rejected
        # ticket must not drift to standby just because evidence aged out.
        target = desired.get(name, "rejected" if source == "rejected" else "standby")
        info = assessments.get(name) or {}
        if (source == "rejected" and target == "standby"
                and not info.get("reproduced", False)):
            target = "rejected"
        if target == source:
            # Backfill tickets staged before lifecycle tracking existed.
            directory = roots[source] / name
            _ensure_classified_from_manifest(directory, source)
            _sync_ticket_lifecycle(directory)
            continue
        src = roots[source] / name
        destination = roots[target] / name
        if destination.exists():
            _merge_into(src, destination, source)
        else:
            shutil.move(str(src), str(destination))

        verdict_reasons = "; ".join(
            (info.get("verdict", {}).get("reasons") or [])
        )
        if target == "raise":
            if source == "standby":
                reason = "further reproduction passes the viability checks"
            elif source == "rejected":
                reason = "cleared; a new reproduction passes the viability checks"
            else:
                reason = verdict_reasons or "viability checks passed"
        elif target == "rejected":
            reason = verdict_reasons or "held or outdated build explains the issue"
        else:
            reason = verdict_reasons or "no current draft reproduces this ticket"
            if source == "rejected":
                reason = ("new reproduction of the previously rejected issue; "
                          + reason)
        reason = reason[:500]

        _ensure_classified_from_manifest(destination, source)
        _append_lifecycle(destination, {
            "ts": iso(),
            "event": "moved",
            "from": source,
            "to": target,
            "reason": reason,
        })
        _sync_ticket_lifecycle(destination)

        if target == "raise":
            _record_event(destination, "standby.jsonl", "reactivated",
                          "viability checks passed again")
            if source == "rejected":
                _record_event(destination, "rejected.jsonl", "cleared", reason)
            reactivated.append(name)
        elif target == "rejected":
            _record_event(destination, "rejected.jsonl", "rejected", reason)
            rejected_moves.append(name)
        else:
            _record_event(destination, "standby.jsonl", "standby", reason)
            stood_down.append({"ticket": name, "reason": reason[:300]})

    return {"reactivated": reactivated, "stood_down": stood_down,
            "rejected": rejected_moves, "manual": manual}


def _write_bucket_index(root, record: str, title: str, empty: str) -> None:
    entries = []
    for path in sorted(root.iterdir()):
        if not path.is_dir():
            continue
        last = {}
        log = path / "evidence" / record
        if log.exists():
            try:
                lines = [ln for ln in log.read_text(encoding="utf-8").splitlines() if ln.strip()]
                if lines:
                    last = json.loads(lines[-1])
            except (OSError, json.JSONDecodeError):
                last = {}
        manifest = path / "evidence" / "manifest.json"
        vendor, signature = "", ""
        if manifest.exists():
            try:
                data = json.loads(manifest.read_text(encoding="utf-8"))
                vendor = data.get("vendor", "")
                signature = (data.get("title") or data.get("display")
                             or data.get("signature", ""))
            except (OSError, json.JSONDecodeError):
                pass
        entries.append({
            "name": path.name, "vendor": vendor, "signature": signature,
            "since": last.get("ts", ""), "reason": last.get("reason", ""),
        })
    lines = [f"# {title}", "",
             f"Generated {iso()} — kept for traceability; nothing here is deleted.", ""]
    if entries:
        lines += ["| ticket | vendor | reason | since |", "|---|---|---|---|"]
        for entry in entries:
            lines.append(
                f"| [{entry['name']}]({entry['name']}/ticket.md) | {entry['vendor']} | "
                f"{entry['reason'][:140]} | {entry['since']} |"
            )
    else:
        lines.append(empty)
    _write(root / "INDEX.md", "\n".join(lines) + "\n")


def _howto(issue: dict, verdict: dict, bucket: str = "raise") -> str:
    if bucket == "rejected":
        return f"""# Why this report is in rejected/

Vendor: **{issue['vendor']}** — {issue['kind']} cluster `{issue['key']}`

The crash is explained by local package state, not by a defect the vendor can
act on. See `REJECTED.md` for the exact reason.

1. Release the hold and upgrade the named package(s).
2. Re-run `./bin/qa raise`; if the crash stops reproducing on the candidate,
   the directory stays here as an audit record.
3. If it still reproduces on the current candidate, the ticket moves back to
   `tickets/raise/` automatically.

Viability: {verdict['score']}/{verdict['max_score']} checks passed.
"""
    return f"""# How to raise this ticket

Vendor: **{issue['vendor']}** — {issue['kind']} cluster `{issue['key']}`

1. Read `ticket.md`. It is already redacted; do not add host or identity data.
2. Read `ticket.md`; its Occurrence context embeds the raw surrounding lines.
   Check `evidence/logs.json` and `evidence/trace.md` still describe what you saw.
3. Attach the evidence bundle named in `evidence/manifest.json` (verify its SHA-256).
4. Post through the vendor channel in `ticket.md`. Submission is manual by design.
5. Keep `evidence/manifest.json`: it is what makes this ticket auditable later.

Moving this directory to another bucket is a manual override. The raise gate
will leave it there and will not recreate it from the draft.

Viability: {verdict['score']}/{verdict['max_score']} checks passed.
"""


def _rejection_note(issue: dict, verdict: dict) -> str:
    reasons = "\n".join(
        f"- {reason}" for reason in (verdict.get("reasons") or ["no reason recorded"])
    )
    return f"""# Rejected — the local build explains this crash

Vendor: **{issue['vendor']}** — {issue['kind']} cluster `{issue['key']}`

A vendor cannot fix a pinned, outdated build. The draft is kept as evidence of
what was running, not as a report to post.

## Why

{reasons}

## What clears it

Upgrade the named package(s) to the candidate (release the hold first), then
re-run `./bin/qa raise`. The ticket returns to `tickets/raise/` only if the
crash still reproduces on the current build.
"""


# ---------------------------------------------------------------- run
def _notify_raised(conn, raised: list[dict]) -> None:
    """One clickable pop-up per staged ticket, opening its ticket.md.

    A digest is not actionable: its only click target is INDEX.md. Keying each
    row by the stable ticket directory means a click always lands on that
    ticket, and re-running the gate does not pop the same ticket again.
    """
    from . import notify

    keys = set()
    for item in raised:
        directory = Path(item["directory"])
        key = f"raise|{directory.name}"
        keys.add(key)
        score = item["verdict"]["score"]
        total = item["verdict"]["max_score"]
        notify.enqueue(
            conn, "raise", key,
            f"Ticket staged: {item['vendor']}",
            f"{item['signature']}\n{score}/{total} checks",
            detail=str(directory),
            path=str(directory / "ticket.md"),
        )
    notify.keep_pending(conn, "raise", keys)


def run(conn, days: int | None = None, min_count: int | None = None,
        notify_ready: bool = True) -> dict:
    days = config.RAISE_LOOKBACK_DAYS if days is None else days
    config.RAISE_DIR.mkdir(parents=True, exist_ok=True)
    config.REJECT_DIR.mkdir(parents=True, exist_ok=True)
    _refresh_staged_names(conn)
    issues = {i["key"]: i for i in tickets.collect_issues(conn, days)}
    drafts = [dict(r) for r in conn.execute("SELECT * FROM ticket_drafts ORDER BY vendor, ts")]
    bundle_row = conn.execute("SELECT * FROM bundles ORDER BY id DESC LIMIT 1").fetchone()
    bundle = dict(bundle_row) if bundle_row else None

    raised, rejected, rejected_staged = [], [], []
    manual_skipped: list[dict] = []
    assessments: dict[str, dict] = {}
    desired: dict[str, str] = {}
    desired_by_ident: dict[str, str] = {}
    deduplicated: list[dict] = []

    # One ticket per vendor+signature. A correlation and a plain event for the
    # same signature are two views of one fault; staging both creates the
    # duplicate directories the raise queue must not contain.
    groups: dict[str, dict] = {}
    for draft in drafts:
        issue = issues.get(draft["issue_key"])
        verdict = assess(conn, draft, issue, days=days, min_count=min_count)
        vendor, signature = _ticket_identity(draft, issue)
        ident = _identity(signature)
        candidate = {
            "draft": draft,
            "issue": issue,
            "verdict": verdict,
            "vendor": vendor,
            "signature": signature,
            "display": _display(issue, draft),
            "rank": (
                0 if verdict["viable"] else 1,
                KIND_RANK.get((issue or {}).get("kind") or "", 3),
                -int((issue or {}).get("count") or 0),
                draft["issue_key"],
            ),
        }
        current = groups.get(ident)
        if current is None:
            groups[ident] = candidate
            continue
        winner = candidate if candidate["rank"] < current["rank"] else current
        loser = current if winner is candidate else candidate
        winner["deduped"] = current.get("deduped", 0) + 1
        groups[ident] = winner
        deduplicated.append({
            "key": loser["draft"]["issue_key"],
            "kept": winner["draft"]["issue_key"],
            "vendor": winner["vendor"],
            "signature": winner["display"],
            "kind": (loser["issue"] or {}).get("kind") or "",
        })

    # Collapse duplicates that are already on disk before deciding what to
    # stage. The surviving directory name is reused instead of minting a new
    # one from a different issue key.
    existing, merged_existing = _dedupe_existing(
        _existing_by_identity(), desired_by_ident
    )

    for ident, group in groups.items():
        draft, issue, verdict = group["draft"], group["issue"], group["verdict"]
        chosen = existing.get(ident)
        path = chosen["path"] if chosen else None
        if path is not None and not chosen.get("manual") and issue:
            path = _align_vendor_name(path, str(issue.get("vendor") or ""))
            path = _align_ticket_name(path, draft, issue)
            _refresh_heading(path, issue)
            chosen["path"] = path
        name = path.name if path is not None else _dir_name(draft, issue)
        group["name"] = name
        if chosen and chosen.get("manual"):
            group["manual"] = True
            bucket = chosen.get("actual_bucket") or chosen["bucket"]
            refreshed = False
            if issue and _looks_generated(chosen["path"].name):
                chosen["path"] = _align_vendor_name(
                    chosen["path"], str(issue.get("vendor") or ""))
                chosen["path"] = _align_ticket_name(
                    chosen["path"], draft, issue)
                name = chosen["path"].name
            _refresh_heading(chosen["path"], issue)
            # A manual hold chooses the bucket, not the evidence. Refresh a
            # ticket held in raise when new occurrences arrive, so a pstore
            # panic trace is attached without clearing the operator's hold.
            if bucket == "raise" and issue and verdict["viable"]:
                directory = chosen["path"]
                if not _already_staged(directory, issue, bucket="raise"):
                    stage(conn, draft, issue, verdict, bundle,
                          root=config.RAISE_DIR, bucket="raise",
                          name=directory.name)
                    refreshed = True
            manual_skipped.append({
                "ticket": name,
                "bucket": bucket,
                "vendor": group["vendor"],
                "signature": group["display"],
                "directory": str(chosen["path"]),
                "refreshed": refreshed,
                "score": f"{verdict['score']}/{verdict['max_score']}",
            })
            continue
        if verdict["viable"] and issue:
            desired[name] = "raise"
        elif issue and verdict.get("hold_explained"):
            # the local build explains it: keep the report, but never raise it
            desired[name] = "rejected"
        else:
            desired[name] = "standby"
        desired_by_ident[ident] = desired[name]
        assessments[name] = {
            "draft": draft,
            "verdict": verdict,
            "reproduced": issue is not None,
        }
        if not (verdict["viable"] and issue):
            rejected.append({
                "key": draft["issue_key"],
                "vendor": draft["vendor"],
                "title": draft["title"],
                "reasons": verdict["reasons"],
            })

    # re-bucket what moved *before* staging, so a directory that changed bucket
    # is updated in place instead of duplicated
    moves = reconcile(conn, desired, assessments)

    written = 0
    for ident, group in sorted(groups.items()):
        issue = group["issue"]
        if not issue:
            continue
        draft, verdict, name = group["draft"], group["verdict"], group["name"]
        if group.get("manual"):
            continue
        if verdict["viable"]:
            directory = config.RAISE_DIR / name
            if _already_staged(directory, issue):
                raised.append(_staged_summary(directory, issue, verdict))
            else:
                raised.append(stage(conn, draft, issue, verdict, bundle, name=name))
                written += 1
        elif verdict.get("hold_explained"):
            directory = config.REJECT_DIR / name
            if _already_staged(directory, issue, bucket="rejected"):
                rejected_staged.append(
                    _staged_summary(directory, issue, verdict, "rejected")
                )
            else:
                rejected_staged.append(stage(
                    conn, draft, issue, verdict, bundle,
                    root=config.REJECT_DIR, bucket="rejected", name=name,
                ))
                written += 1

    config.RAISE_DIR.mkdir(parents=True, exist_ok=True)
    manual_raise = [item for item in manual_skipped if item.get("bucket") == "raise"]
    summary = (f"Generated {iso()} — {len(raised)} viable, {len(rejected)} rejected, "
               f"{len(deduplicated)} duplicate(s) skipped")
    if manual_raise:
        holds = len(manual_raise)
        summary += f", {holds} manual hold" + ("s" if holds != 1 else "")
    index = ["# Tickets staged for raising", "", summary + ".", ""]
    by_vendor: dict[str, list[dict]] = {}
    for item in raised:
        by_vendor.setdefault(item["vendor"], []).append(item)
    for vendor in sorted(by_vendor):
        index += [f"## {vendor}", ""]
        for item in by_vendor[vendor]:
            rel = item["directory"].split("/")[-1]
            index.append(
                f"- [`{rel}`]({rel}/ticket.md) — {item['signature']} "
                f"({item['verdict']['score']}/{item['verdict']['max_score']} checks)"
            )
        index.append("")
    held = manual_raise
    if held:
        index += ["## Held in raise (manual)", ""]
        for item in held:
            rel = item["directory"].rsplit("/", 1)[-1]
            note = ("refreshed with current evidence" if item.get("refreshed")
                    else "up to date; awaiting new evidence")
            index.append(
                f"- [`{rel}`]({rel}/ticket.md) — {item['signature']} "
                f"({item['score']} checks; {note})"
            )
        index.append("")
    if deduplicated:
        index += ["## Deduplicated", ""]
        for item in deduplicated:
            index.append(
                f"- {item['vendor']}: {item['signature']} — "
                f"kept `{item['kept']}`, skipped `{item['key']}`"
            )
        index.append("")
    if merged_existing:
        index += ["## Merged existing duplicates", ""]
        for item in merged_existing:
            index.append(
                f"- `{item['ticket']}` ({item['bucket']}) → `{item['kept']}`"
            )
        index.append("")
    if rejected:
        index += ["## Rejected (not raised)", ""]
        for item in rejected:
            index.append(
                f"- {item['vendor']}: {item['title']} — "
                f"{'; '.join(item['reasons']) or 'no issue'}"
            )
        index.append("")
    _write(config.RAISE_DIR / "INDEX.md", "\n".join(index))
    _write_bucket_index(config.STANDBY_DIR, "standby.jsonl", "Tickets in standby",
                        "No tickets in standby.")
    _write_bucket_index(config.REJECT_DIR, "rejected.jsonl", "Rejected reports",
                        "No rejected reports.")

    if raised or rejected_staged:
        report.append_journal(
            conn,
            f"Raise gate: {len(raised)} viable, {len(rejected)} rejected, "
            f"{len(rejected_staged)} filed under rejected/",
            "\n".join(f"- {r['vendor']}: {r['signature']}" for r in raised[:10]) + "\n",
            "raise",
        )
    if notify_ready:
        _notify_raised(conn, raised)

    return {
        "drafts": len(drafts),
        "viable": len(raised),
        "rejected": len(rejected),
        "staged": [r["directory"] for r in raised],
        "written": written,
        "deduplicated": deduplicated,
        "merged_existing": merged_existing,
        "rejected_staged": [r["directory"] for r in rejected_staged],
        "rejected_keys": [r["key"] for r in rejected],
        "stood_down": moves["stood_down"],
        "reactivated": moves["reactivated"],
        "rejected_moves": moves["rejected"],
        "manual": manual_skipped,
    }
