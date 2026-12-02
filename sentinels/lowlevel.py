"""Low-level triage queue for kernel, hardware, boot and service findings.

Fault-core cases are about CPU affinity.  This queue answers a different
question for layer-1 findings: is the condition a real fault, an expected
boot-time probe, a benign environment warning, or does it still need evidence?

The queue is deliberately separate from the vendor tickets.  A finding may be
recorded and retained while its case says ``expected``; the raise gate will not
turn that case into a vendor report.
"""
from __future__ import annotations

import json
import re
from datetime import timedelta

from . import classify, config, db
from .util import iso, redact, sha256_text, utcnow

VERDICTS = ("actionable", "needs-evidence", "benign", "expected")
STATUSES = ("open", "investigating", "confirmed", "dismissed", "resolved")
VERDICT_ORDER = {"actionable": 0, "needs-evidence": 1, "benign": 2, "expected": 3}
SCOPE_PREFIXES = (
    "boot.", "crash.", "faultcore.", "gpu.", "hardware.", "io.", "journal.",
    "kernel.", "lsm.", "memory.", "systemd.", "thermal.",
)

ACTIONABLE_RULES = {
    "crash.faultcore", "hardware.apei.pstore", "kernel.oops", "memory.oom",
}
ACTIONABLE_PATTERNS = [
    r"EXT4-fs error", r"\bXFS\b.*\bcorrupt\b", r"\bI/O error\b",
    r"\bnvme\d*:.*(?:timeout|reset)\b", r"journal.*corrupt",
    r"SQLite error: database disk image is malformed",
    r"Failed at step EXEC spawning", r"nv_drm.*\*ERROR\*",
    r"Flip event timeout", r"\bMCE:\s*\[(?:Hardware Error|Hardware error)\]",
    r"\bmachine check\b", r"\bEDAC\b.*\b(?:error|corrected|uncorrected|overflow)\b",
    r"Kernel panic|\bOops:|\bBUG: unable|general protection fault|"
    r"soft lockup|hard lockup|hung task", r"pstore.*panic",
]
EXPECTED_PATTERNS = [
    r"^MCE: In-kernel MCE decoding enabled", r"^EDAC MC: Ver:",
    r"^(?:Starting|Finished|Stopped) ras-mc-ctl\.service",
    r"^ras-mc-ctl: Error: No dimm labels", r"^simple-framebuffer\b.*drm panic",
    r"^r8169\b.*\bXID\s+\d+", r"^Errors from xkbcomp are not fatal",
    r"qa-pstore-export\.service|qa-shutdown-capture\.service",
    r"^faultlab-crashd\.service: (?:Collecting\.|Failed to load configuration)",
    r"Failed to grab accelerator for keybinding settings",
    r"Couldn't connect to accessibility bus", r"prime-offload",
    r"livepatch check failed", r"xf86EnableIO: failed to enable I/O ports",
    r"\(EE\) open /dev/fb0: Permission denied",
    r"\(EE\) \[drm\] Failed to open DRM device",
    r"systemd-logind: failed to take device /dev/dri",
    r"pam_unix\(sudo:auth\)",
    r"Kernel command line:|^Command line: BOOT_IMAGE",
    r"crashkernel reserved:|pstore: Using crash dump compression",
    r"kdump-tools\.service: Kernel crash dump capture service",
    r"asus_wmi: failed to register LPS0",
    r"module verification failed: signature",
    r"ERROR! Running on an unsupported system",
    r"Disabling \(error\) showing of status",
    r"Failed to open '/etc/machine-id'",
    r"Failed to determine whether '/run/systemd/transient'",
]
BENIGN_PATTERNS = [
    r"client bug: (?:event processing lagging|timer )",
    r"smartmontools.*10mail", r"pipewire-session-manager",
    r"snap\.snapd-desktop-integration.*exit-code",
    r"tracker-miner-fs-3.*exit-code", r"gnome-user-share-webdav",
    r"\[system\] (?:Activation via systemd failed|Rejected send message)",
    r"Could not release device .*/dev/input", r"Error looking up permission",
    r"Failed to get percentage from UPower",
    r"libbpf: prog .* failed to attach to cgroup",
    r"app-gnome-.*(?:failed to start|failed \(.*\))",
    r"^Failed to start app-gnome-", r"^app-gnome-.*failed",
    r"\bKHO: Failed to reserve",
    r"\bGio\.DBusError:.*ServiceUnknown",
    r"^(?:Starting|Finished|Stopped) .*\.service\b",
    r'apparmor="DENIED".*dbus_method_call',
    r"Error setting property 'ConnectionStatus'",
    r"Error: GDBus\.Error:.*AccessDenied",
    r"^gdm\.service(?:\s+failed|: Failed with result)",
    r"^Gdm: Failed to list cached users", r"^Gdm: GLib:",
    r"Source ID \d+ was not found", r"^ubuntu-insights",
    r"^wireplumber\b|spa\.bluez5\b",
]
LAG_RE = re.compile(r"lagging behind by\s+(\d+)\s*ms", re.IGNORECASE)


def in_scope(rule: str) -> bool:
    value = str(rule or "")
    return value.startswith(SCOPE_PREFIXES) and not value.startswith("security.")


def _matches(patterns: list[str], text: str) -> bool:
    return any(re.search(pattern, text, re.IGNORECASE) for pattern in patterns)


def verdict_for(rule: str, detail: str, phase: str = "",
                severity: str = "") -> str:
    """Classify one finding or event for the low-level queue."""
    text = str(detail or "")
    if _matches(ACTIONABLE_PATTERNS, text):
        return "actionable"
    if _matches(EXPECTED_PATTERNS, text):
        return "expected"
    if _matches(BENIGN_PATTERNS, text):
        lag = LAG_RE.search(text)
        if lag and int(lag.group(1)) >= 1000:
            return "needs-evidence"
        return "benign"
    if str(rule) in ACTIONABLE_RULES or str(rule) == "boot.unclean":
        return "actionable" if str(rule) != "boot.unclean" else "needs-evidence"
    return "needs-evidence"


def _issue_verdict(issue: dict) -> str:
    rows = issue.get("rows") or []
    if not rows:
        return "needs-evidence"
    verdicts = []
    for row in rows:
        rule = str(row.get("rule") or "")
        detail = str(row.get("detail") or row.get("message") or "")
        phase = str(row.get("phase") or "")
        verdicts.append(verdict_for(rule, detail, phase,
                                    str(row.get("severity") or "")))
    return max(verdicts, key=lambda item: -VERDICT_ORDER.get(item, 9))


def ticketable(issue: dict) -> bool:
    """Vendor tickets are only for actionable or unresolved low-level cases."""
    return _issue_verdict(issue) in ("actionable", "needs-evidence")


def _case_key(kind: str, rule: str, signature: str) -> str:
    return sha256_text(f"{kind}|{rule}|{signature}")[:24]


def _phase(row) -> str:
    try:
        value = row["phase"]
    except (KeyError, IndexError, TypeError):
        value = ""
    return str(value or "")


def _boots(row) -> int:
    try:
        return int(row["boots"] or 0)
    except (KeyError, IndexError, TypeError, ValueError):
        return 0


def _boot_detail(row) -> str:
    scans = {}
    try:
        scans = json.loads(row["scans"] or "{}")
    except (json.JSONDecodeError, TypeError):
        pass
    parts = []
    for key in ("startup", "shutdown"):
        item = scans.get(key) or {}
        if item.get("count"):
            parts.append(f"{item.get('label') or key}={item['count']}")
    if row["pstore"]:
        parts.append(f"pstore={row['pstore']}")
    return (
        f"boot {str(row['boot_id'])[:8]} ended without systemd-shutdown; "
        f"last message: {str(row['last_message'] or 'none')[:240]}; "
        f"{', '.join(parts) or 'no failure signatures'}"
    )


def refresh(conn, days: int = 30, persist_files: bool = True) -> dict:
    """Rebuild low-level finding and boot cases, preserving operator status."""
    since = (utcnow() - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    groups: dict[tuple[str, str], dict] = {}
    for row in conn.execute(
        "SELECT * FROM findings WHERE status IN ('open','investigating')"
        " AND ts>=? ORDER BY id", (since,),
    ):
        rule = str(row["rule"] or "")
        if not in_scope(rule) or rule == "boot.unclean":
            # Unclean boots are represented once, as a per-boot case below.
            continue
        detail = str(row["detail"] or "")
        signature = classify.group_signature(detail)
        key = (rule, signature)
        item = groups.setdefault(key, {
            "kind": "finding",
            "rule": rule,
            "signature": signature,
            "detail": detail,
            "severity": str(row["severity"] or ""),
            "phase": _phase(row),
            "occurrences": 0,
            "boots": 0,
            "first_ts": str(row["ts"] or ""),
            "last_ts": str(row["last_ts"] or row["ts"] or ""),
        })
        item["occurrences"] += int(row["count"] or 1)
        item["boots"] = max(item["boots"], _boots(row))
        item["phase"] = item["phase"] or _phase(row)
        item["first_ts"] = min(item["first_ts"], str(row["ts"] or ""))
        item["last_ts"] = max(item["last_ts"], str(row["last_ts"] or row["ts"] or ""))

    boot_rows = [dict(row) for row in conn.execute(
        "SELECT * FROM boots WHERE ended_clean=0 AND COALESCE(maintenance,0)=0"
        " AND COALESCE(captured_ts,last_ts)>=? ORDER BY last_ts DESC", (since,)
    )]
    for row in boot_rows:
        rule = "boot.unclean"
        signature = f"boot {str(row['boot_id'])[:8]}"
        groups[(rule, signature)] = {
            "kind": "boot",
            "rule": rule,
            "signature": signature,
            "detail": _boot_detail(row),
            "severity": "critical",
            "phase": "boot",
            "occurrences": 1,
            "boots": 1,
            "first_ts": str(row["last_ts"] or ""),
            "last_ts": str(row["last_ts"] or ""),
        }

    now = iso()
    new = touched = 0
    for (rule, signature), item in groups.items():
        key = _case_key(item["kind"], rule, signature)
        verdict = verdict_for(rule, item["detail"], item["phase"],
                              item["severity"])
        existing = conn.execute(
            "SELECT id,status,verdict FROM lowlevel_cases WHERE case_key=?", (key,)
        ).fetchone()
        if existing:
            status = existing["status"]
            stored_verdict = existing["verdict"]
            # Do not overwrite a human decision once it has been confirmed or
            # dismissed; automated refreshes only maintain open cases.
            if status in ("confirmed", "dismissed"):
                verdict = stored_verdict
            conn.execute(
                "UPDATE lowlevel_cases SET updated=?,severity=?,verdict=?,"
                "detail=?,occurrences=?,boots=?,phase=?,first_ts=?,last_ts=?"
                " WHERE id=?",
                (now, item["severity"], verdict, item["detail"],
                 item["occurrences"], item["boots"], item["phase"],
                 item["first_ts"], item["last_ts"], existing["id"]),
            )
            touched += 1
        else:
            conn.execute(
                "INSERT INTO lowlevel_cases"
                "(case_key,created,updated,kind,rule,severity,verdict,status,"
                " signature,detail,occurrences,boots,phase,first_ts,last_ts)"
                " VALUES(?,?,?,?,?,?,?,'open',?,?,?,?,?,?,?)",
                (key, now, now, item["kind"], rule, item["severity"], verdict,
                 signature, item["detail"], item["occurrences"], item["boots"],
                 item["phase"], item["first_ts"], item["last_ts"]),
            )
            new += 1

    # The earlier queue kept boot.unclean as a finding-kind case; the boot
    # dossier now owns one case per boot. Remove the duplicate representation.
    conn.execute("DELETE FROM lowlevel_cases WHERE rule='boot.unclean' AND kind='finding'")
    if groups:
        keys = [
            _case_key(item["kind"], rule, signature)
            for (rule, signature), item in groups.items()
        ]
        placeholders = ",".join("?" for _ in keys)
        conn.execute(
            "UPDATE lowlevel_cases SET status='resolved', updated=?"
            " WHERE status IN ('open','investigating')"
            f" AND case_key NOT IN ({placeholders})",
            (now, *keys),
        )
    if persist_files:
        _write_dossier(conn)
    db.meta_set(conn, "last_lowlevel_run", now)
    return {"new": new, "touched": touched, "total": _count(conn),
            "path": str(config.LOWLEVEL_DIR)}


def _count(conn) -> int:
    return conn.execute("SELECT COUNT(*) FROM lowlevel_cases").fetchone()[0]


def cases(conn, kind: str | None = None, status: str | None = None,
          limit: int = 200) -> list[dict]:
    sql = "SELECT * FROM lowlevel_cases"
    args: list = []
    clauses = []
    if kind:
        clauses.append("kind=?")
        args.append(kind)
    if status:
        clauses.append("status=?")
        args.append(status)
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY last_ts DESC LIMIT ?"
    args.append(limit)
    return [dict(row) for row in conn.execute(sql, args)]


def summary(conn, kind: str | None = None) -> dict:
    where = " WHERE kind=?" if kind else ""
    args = (kind,) if kind else ()
    rows = conn.execute(
        "SELECT status, verdict, COUNT(*) n FROM lowlevel_cases" + where +
        " GROUP BY status, verdict", args
    ).fetchall()
    by_status: dict[str, int] = {}
    by_verdict: dict[str, int] = {}
    for row in rows:
        by_status[row["status"]] = by_status.get(row["status"], 0) + row["n"]
        by_verdict[row["verdict"]] = by_verdict.get(row["verdict"], 0) + row["n"]
    total = sum(by_status.values()) if kind else _count(conn)
    return {"total": total, "by_status": by_status,
            "by_verdict": by_verdict}


def set_status(conn, case_id: int, status: str, note: str = "") -> dict | None:
    if status not in STATUSES:
        raise ValueError(f"unknown status: {status}")
    row = conn.execute("SELECT * FROM lowlevel_cases WHERE id=?",
                       (case_id,)).fetchone()
    if not row:
        return None
    detail = str(row["detail"] or "")
    if note:
        stamp = iso()
        detail = f"{detail}\n\n[{stamp}] {status}: {note}"
    conn.execute(
        "UPDATE lowlevel_cases SET status=?, detail=?, updated=? WHERE id=?",
        (status, detail, iso(), case_id),
    )
    return dict(conn.execute("SELECT * FROM lowlevel_cases WHERE id=?",
                             (case_id,)).fetchone())


def set_verdict(conn, case_id: int, verdict: str) -> dict | None:
    if verdict not in VERDICTS:
        raise ValueError(f"unknown verdict: {verdict}")
    if not conn.execute("SELECT 1 FROM lowlevel_cases WHERE id=?",
                        (case_id,)).fetchone():
        return None
    conn.execute("UPDATE lowlevel_cases SET verdict=?, updated=? WHERE id=?",
                 (verdict, iso(), case_id))
    return dict(conn.execute("SELECT * FROM lowlevel_cases WHERE id=?",
                             (case_id,)).fetchone())


def _write_dossier(conn) -> None:
    config.LOWLEVEL_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    config.BOOT_TRIAGE_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    rows = cases(conn, limit=10000)
    rows.sort(key=lambda row: (
        VERDICT_ORDER.get(row["verdict"], 9),
        row["kind"] != "boot",
        row["last_ts"] or "",
    ))
    for directory, title, selected in (
        (config.LOWLEVEL_DIR, "Low-level triage queue",
         [row for row in rows
          if row["kind"] != "boot" and row["rule"] != "boot.unclean"]),
        (config.BOOT_TRIAGE_DIR, "Boot-error triage queue",
         [row for row in rows if row["kind"] == "boot"]),
    ):
        index = [
            f"# {title}", "",
            "Layer-1 findings are grouped by stable signature; boot cases are",
            "one row per unclean boot. Nothing here is discarded.", "",
            "| case | verdict | status | rule | occurrence | signature |",
            "|---|---|---|---|---|---|",
        ]
        for row in selected:
            index.append(
                f"| [{row['id']}](case-{row['id']:04d}.md) | {row['verdict']} | "
                f"{row['status']} | `{row['rule']}` | {row['occurrences']} | "
                f"{redact(row['signature'])[:80]} |"
            )
        if not selected:
            index.append("| — | — | — | _no cases recorded yet_ | — |")
        (directory / "index.md").write_text("\n".join(index) + "\n", encoding="utf-8")
        safe_rows = [
            {**row, "detail": redact(str(row.get("detail") or "")),
             "signature": redact(str(row.get("signature") or ""))}
            for row in selected
        ]
        (directory / "cases.json").write_text(
            json.dumps(safe_rows, indent=2, sort_keys=True,
                       default=str) + "\n", encoding="utf-8",
        )
        for row in selected:
            body = [
                f"# Low-level triage case {row['id']}: {row['signature']}",
                "",
                f"- Verdict: **{row['verdict']}**",
                f"- Status: **{row['status']}**",
                f"- Kind: {row['kind']}",
                f"- Rule: `{row['rule']}`",
                f"- Severity: {row['severity']}",
                f"- Occurrences: {row['occurrences']} across {row['boots']} boot(s)",
                f"- Phase: {row['phase'] or 'runtime'}",
                f"- First seen: `{row['first_ts']}`; last seen: `{row['last_ts']}`",
                "",
                "## What was observed",
                "",
                "```",
                redact((row["detail"] or "(no detail captured)")[:6000]),
                "```",
                "",
                "## Why this verdict",
                "",
                {
                    "actionable": "The evidence names a concrete failure or data-integrity condition.",
                    "needs-evidence": "The condition is unresolved; it needs a boot comparison, "
                                      "a reproducer or more context before it is a vendor bug.",
                    "benign": "The message is an environment or desktop warning; keep it in the "
                              "local record but do not send it to a vendor.",
                    "expected": "The message is a boot banner, self-service lifecycle line or "
                                "probe notice that repeats on every boot.",
                }.get(row["verdict"], ""),
                "",
                "## Investigation checklist",
                "",
                "- [ ] Compare the signal on the current boot and the previous boot.",
                "- [ ] Check `var/shutdown/` and `triage/boots/` for the same window.",
                "- [ ] Keep the raw event and evidence bundle; never delete the source row.",
                "- [ ] Set `confirmed` only when the evidence names a cause.",
                "",
            ]
            (directory / f"case-{row['id']:04d}.md").write_text(
                "\n".join(body) + "\n", encoding="utf-8",
            )
            conn.execute("UPDATE lowlevel_cases SET path=? WHERE id=?",
                         (str(directory / f"case-{row['id']:04d}.md"), row["id"]))
