"""Layer 1: real-time bug detection and evidence escalation.

Cheap rules run on every tick over new crashes, new journal events and the
latest kernel/memory/CPU sample. Findings are deduplicated and stored so the
deep layer (layer 2) can be triggered deliberately, not blindly.
"""
from __future__ import annotations

import re
from datetime import timedelta

from . import boot, classify, compat, config, deep, faultcore, db, holds, lowlevel, triage
from .util import iso, parse_iso, sha256_text, utcnow

# journal rules, highest severity first
EVENT_RULES = [
    # Bare "ras" also matches unit files such as ras-mc-ctl.service; the RAS
    # pattern therefore requires a corrected/uncorrected/overflow condition.
    ("kernel.hardware", "critical",
     re.compile(r"(?i)(?:\b(?:mce|machine check|hardware error|edac)\b|"
                r"\bRAS\b[^\n]*\b(?:error|corrected|uncorrected|overflow)\b)")),
    ("kernel.oops", "critical",
     re.compile(r"(?i)kernel panic|\boops\b|BUG:|general protection fault|"
                r"soft lockup|hard lockup|hung task|watchdog: BUG")),
    ("memory.oom", "critical", re.compile(r"(?i)out of memory|oom-kill")),
    ("gpu.xid", "critical", re.compile(r"(?i)\bXid\b|GPU has fallen off the bus")),
    ("nvrm.error", "error",
     re.compile(r"(?i)NVRM: .*(?:error|fatal|assert|video memory|out of memory)")),
    # Service start and unmount failures are ordinary error-priority journal
    # messages.  They are the shutdown listener's main payload, but the same
    # rule also tracks a start failure that happens during normal boot.
    ("systemd.service_start", "error",
     re.compile(r"(?i)\bFailed to start\b")),
    ("systemd.unmount", "error",
     re.compile(r"(?i)\bFailed (?:unmounting|to unmount)\b")),
    ("systemd.unit_stop", "error",
     re.compile(r"(?i)\bFailed to stop\b")),
    ("systemd.shutdown", "error",
     re.compile(r"(?i)\bFailed to (?:finalize|kill|send|wait|enqueue|isolate|switch)\b")),
    # Non-critical kernel conditions that are useful context but not faults.
    ("kernel.kho", "warning",
     re.compile(r"(?i)KHO: Failed to reserve (?:lowmem scratch buffer|"
                r"scratch area, disabling kexec handover)")),
    ("kernel.bluetooth", "warning",
     re.compile(r"(?i)Bluetooth: hci0: (?:FW download error|sending frame failed|"
                r"Reading supported features failed|"
                r"Failed to read MSFT supported features)")),
    ("gpu.drm.timeout", "warning",
     re.compile(r"(?i)Flip event timeout|nv_drm.*\*ERROR\*")),
]

# Warnings are normally not turned into findings. These explicit watch rules
# are the exception: they describe a known non-critical state the operator
# should still see.
WATCH_RULES = [
    ("kernel.nohz", "warning",
     re.compile(r"(?i)NOHZ tick-stop error")),
]


SELF_NOISE = re.compile(
    r"(?i)qa-sentinels|quality assurance sentinels|quality-assurance-sentinels|"
    r"sudo:auth|auth could not identify password|"
    r"a password is required\s*;|COMMAND=/usr/bin/true"
)

# Recurring service and mount failures are one issue, not one finding per
# five-minute journal bucket.  Group them by stable signature.
GROUPED_EVENT_RULES = {
    "systemd.service_start", "systemd.unmount", "systemd.unit_stop",
    "systemd.shutdown", "kernel.nohz", "kernel.kho", "kernel.bluetooth",
    "gpu.drm.timeout", "kernel.hardware", "kernel.oops", "gpu.xid",
    "nvrm.error", "journal.critical", "memory.oom",
}

# Persistent conditions should produce one finding, not one per journal line.
GROUP_SIGNATURES = {
    "kernel.nohz": "NOHZ tick-stop error",
    "kernel.kho": "KHO disabled",
    "kernel.bluetooth": "Bluetooth hci0 firmware",
    "gpu.drm.timeout": "NVIDIA DRM flip timeout",
}


def _case_id(conn, subject: str, signature: str | None = None) -> int | None:
    for case in triage.cases(conn, limit=200):
        if subject and subject == case["process"]:
            return case["id"]
        if signature and signature[:60] and signature[:60] in (case["signature"] or ""):
            return case["id"]
    return None


def _upsert(conn, finding: dict) -> dict | None:
    cols = {row[1] for row in conn.execute("PRAGMA table_info(findings)")}
    has_boots = "boots" in cols
    has_phase = "phase" in cols
    existing = conn.execute(
        "SELECT * FROM findings WHERE fingerprint=?", (finding["fingerprint"],)
    ).fetchone()
    if existing:
        status = "open" if existing["status"] == "resolved" else existing["status"]
        fields = ["last_ts=?", "count=count+1", "detail=?",
                  "case_id=COALESCE(?, case_id)"]
        args: list = [finding["last_ts"], finding["detail"], finding.get("case_id")]
        if has_boots:
            fields.append("boots=MAX(boots,?)")
            args.append(int(finding.get("boots") or 0))
        if has_phase:
            fields.append("phase=COALESCE(NULLIF(phase,''),?)")
            args.append(finding.get("phase"))
        fields.append("status=?")
        args.extend([status, existing["id"]])
        conn.execute(
            "UPDATE findings SET " + ", ".join(fields) + " WHERE id=?", args
        )
        return None
    names = ["fingerprint", "ts", "last_ts", "rule", "severity", "subject",
             "detail", "count"]
    values: list = [finding["fingerprint"], finding["ts"], finding["last_ts"],
                    finding["rule"], finding["severity"], finding["subject"],
                    finding["detail"], 1]
    if has_boots:
        names.append("boots")
        values.append(int(finding.get("boots") or 0))
    if has_phase:
        names.append("phase")
        values.append(finding.get("phase"))
    names += ["status", "case_id"]
    values += ["open", finding.get("case_id")]
    placeholders = ",".join("?" for _ in names)
    cur = conn.execute(
        f"INSERT INTO findings({','.join(names)}) VALUES({placeholders})", values
    )
    created = dict(finding)
    created["id"] = cur.lastrowid
    return created


def upsert(conn, finding: dict) -> dict | None:
    """Public wrapper used by security and other layer-1 rule sets."""
    return _upsert(conn, finding)


def runtime_findings(conn) -> list[dict]:
    """Surface a stale eBPF build as a non-critical finding."""
    ok, detail = deep.ebpf_state()
    if ok or detail == "missing":
        conn.execute(
            "UPDATE findings SET status='resolved'"
            " WHERE rule='deep.ebpf.stale' AND status='open'"
        )
        return []
    created = _upsert(conn, {
        "fingerprint": "runtime|ebpf|stale",
        "ts": iso(),
        "last_ts": iso(),
        "rule": "deep.ebpf.stale",
        "severity": "warning",
        "subject": "eBPF tracer",
        "detail": (
            f"eBPF tracer is not usable: {detail}; "
            "rebuild it with root/ebpf/build.sh"
        ),
        "case_id": None,
    })
    return [created] if created else []


def _crash_findings(conn, since: str) -> list[dict]:
    out = []
    for row in conn.execute(
        "SELECT * FROM crashes WHERE ts>=? ORDER BY ts DESC", (since,)
    ):
        row = dict(row)
        subject = row["comm"] or row["exe"] or "unknown"
        if row["faultcore_involved"] == 1:
            rule, severity = "crash.faultcore", "critical"
        elif row["faultcore_involved"] is None and triage._browserish(row):
            rule, severity = "crash.affinity_unknown", "warning"
        else:
            continue
        hold = holds.relevant(row["exe"])
        held_note = ""
        if hold["outdated"]:
            held_note = "; held-outdated " + ", ".join(
                f"{h['package']} {h['installed']}->{h['candidate']}"
                for h in hold["outdated"][:3]
            )
        elif hold["mass_hold"]:
            held_note = f"; global hold ({hold['held_total']} packages pinned)"
        out.append(
            {
                "held": hold,
                "fingerprint": "crash|" + (row["fingerprint"] or sha256_text(str(row))[:32]),
                "ts": row["ts"],
                "last_ts": row["ts"],
                "rule": rule,
                "severity": severity,
                "subject": subject,
                "detail": f"{row['sig']} component={row.get('component') or subject} "
                          f"affinity={row['cpus_allowed'] or 'unknown'} "
                          f"fault_core={row['faultcore_involved']}{held_note}",
                "case_id": _case_id(conn, subject),
            }
        )
    return out


def _event_findings(conn, since: str) -> list[dict]:
    out = []
    grouped: dict[tuple[str, str], dict] = {}
    boot_starts: dict[str, str] = {}
    try:
        boot_starts = {
            str(row["boot_id"]): str(row["start_ts"] or "")
            for row in conn.execute("SELECT boot_id, start_ts FROM boots")
        }
    except Exception:  # noqa: BLE001 - an older database has no start_ts yet
        boot_starts = {}

    def phase_for(row) -> str:
        start = boot_starts.get(str(row["boot_id"] or ""))
        if not start or not row["ts"]:
            return "runtime"
        try:
            settled = parse_iso(start) + timedelta(seconds=config.CORRELATE_SETTLE_S)
            return "boot" if parse_iso(row["ts"]) <= settled else "runtime"
        except (TypeError, ValueError):
            return "runtime"

    for row in conn.execute(
        "SELECT * FROM events WHERE ts>=? AND severity IN"
        " ('critical','error','warning') ORDER BY ts DESC LIMIT 5000",
        (since,),
    ):
        msg = row["message"] or ""
        if classify.tracepoint_control(msg):
            continue
        if classify.classify(msg) == "noise":
            continue
        if SELF_NOISE.search(msg):
            continue
        if compat.ignore_sysv_failure(msg):
            continue
        matched = False
        rules = (WATCH_RULES if row["severity"] == "warning"
                 else WATCH_RULES + EVENT_RULES)
        for rule, severity, pattern in rules:
            if pattern.search(msg):
                matched = True
                break
        if not matched:
            if row["severity"] != "critical":
                continue
            rule, severity = "journal.critical", "warning"
        unit = (row["unit"] or "").split(".")[0]
        if rule.startswith("kernel."):
            subject = "kernel"
        elif rule == "gpu.drm.timeout":
            subject = "nvidia-drm"
        else:
            subject = unit or "kernel"
        phase = phase_for(row)
        if rule in GROUPED_EVENT_RULES:
            signature = GROUP_SIGNATURES.get(rule) or classify.group_signature(msg)
            key = (rule, signature)
            item = grouped.get(key)
            if item is None:
                grouped[key] = {
                    "fingerprint": f"event|{rule}|{sha256_text(signature)[:32]}",
                    "ts": row["ts"],
                    "last_ts": row["last_ts"] or row["ts"],
                    "rule": rule,
                    "severity": severity,
                    "subject": subject,
                    "detail": msg,
                    "count": int(row["count"] or 1),
                    "boots": {str(row["boot_id"])} if row["boot_id"] else set(),
                    "phases": {phase},
                    "case_id": _case_id(conn, unit, msg),
                }
            else:
                item["ts"] = min(item["ts"], row["ts"])
                item["last_ts"] = max(
                    item["last_ts"], row["last_ts"] or row["ts"]
                )
                item["count"] += int(row["count"] or 1)
                item["detail"] = msg
                item["subject"] = unit or item["subject"]
                item["phases"].add(phase)
                if row["boot_id"]:
                    item["boots"].add(str(row["boot_id"]))
            continue
        out.append(
            {
                "fingerprint": f"event|{rule}|{row['fingerprint']}",
                "ts": row["ts"],
                "last_ts": row["last_ts"] or row["ts"],
                "rule": rule,
                "severity": severity,
                "subject": subject,
                "detail": msg,
                "boots": 1,
                "phase": phase,
                "case_id": _case_id(conn, unit, msg),
            }
        )
    for item in grouped.values():
        boots = len({boot for boot in item["boots"] if boot})
        phases = item.pop("phases")
        item.pop("boots")
        item["boots"] = boots
        item["phase"] = (
            "boot" if phases == {"boot"}
            else "mixed" if "boot" in phases
            else "runtime"
        )
        item["detail"] = (
            f"{item['detail']} ({item['count']} occurrence(s) across "
            f"{boots or 1} boot(s))"
        )
        item.pop("count", None)
        out.append(item)
    return out


def _sample_findings(conn) -> list[dict]:
    row = conn.execute("SELECT ts, payload FROM samples ORDER BY ts DESC LIMIT 1").fetchone()
    if not row:
        return []
    import json

    data = json.loads(row["payload"])
    ts = row["ts"]
    bucket = ts[:15]  # 10-minute buckets
    mem = data.get("mem", {})
    total = mem.get("MemTotal") or 0
    avail = mem.get("MemAvailable")
    out = []

    def add(rule, severity, subject, detail, fingerprint_rule=None):
        fingerprint_rule = fingerprint_rule or rule
        out.append(
            {
                "fingerprint": f"sample|{fingerprint_rule}|{bucket}",
                "ts": ts,
                "last_ts": ts,
                "rule": rule,
                "severity": severity,
                "subject": subject,
                "detail": detail,
                "case_id": None,
            }
        )

    if total and avail is not None:
        pct = 100.0 * avail / total
        if pct < config.MEM_AVAILABLE_ALERT_PCT:
            add("memory.low", "critical", "memory",
                f"MemAvailable {pct:.1f}% ({avail} kB of {total} kB)")

    mem_psi = data.get("psi", {}).get("memory", {}).get("full", {}).get("avg300")
    if mem_psi is not None and mem_psi >= config.PSI_MEMORY_FULL_ALERT:
        add("memory.pressure", "warning", "memory", f"PSI memory full avg300={mem_psi}")

    io_psi = data.get("psi", {}).get("io", {}).get("some", {}).get("avg300")
    if io_psi is not None and io_psi >= config.IO_PRESSURE_ALERT:
        add("io.pressure", "warning", "io", f"PSI io some avg300={io_psi}")

    hottest = None
    for t in data.get("thermal", []):
        c = t.get("millideg_c", 0) / 1000.0
        if hottest is None or c > hottest[1]:
            hottest = (t.get("type"), c)
    if hottest and hottest[1] >= config.TEMP_ALERT_C:
        add("thermal.high", "warning", str(hottest[0]),
            f"thermal zone {hottest[0]} at {hottest[1]:.1f} C")
    return out


def resolve_sysv_findings(conn) -> int:
    """Close open LSB failures when the SysV generator is deprecated."""
    if compat.sysv_available():
        return 0
    resolved = 0
    for row in conn.execute(
        "SELECT id, detail FROM findings WHERE status='open' "
        "AND rule IN ('systemd.service_start', 'shutdown.service_start')"
    ):
        if compat.ignore_sysv_failure(row["detail"] or ""):
            conn.execute(
                "UPDATE findings SET status='resolved' WHERE id=?",
                (row["id"],),
            )
            resolved += 1
    return resolved


def resolve_reclassified_findings(conn) -> int:
    """Close findings that the current rules no longer support.

    A noise rule can arrive after a finding was created, especially when the
    journal level changes to debug. Re-check the stored detail against the
    rule that produced it; the original event row and detail are preserved.
    """
    predicates = {
        rule: pattern for rule, _severity, pattern in EVENT_RULES + WATCH_RULES
    }
    resolved = 0
    for row in conn.execute(
        "SELECT id, rule, detail FROM findings WHERE status IN ('open','investigating')"
    ):
        detail = row["detail"] or ""
        stale = classify.classify(detail) == "noise"
        pattern = predicates.get(row["rule"])
        if pattern is not None and not stale:
            stale = pattern.search(detail) is None
        if stale:
            conn.execute(
                "UPDATE findings SET status='resolved' WHERE id=?", (row["id"],)
            )
            resolved += 1
    return resolved


def merge_duplicate_findings(conn) -> int:
    """Collapse old per-boot/per-sample rows into one stable low-level case.

    Rules such as kernel.hardware and gpu.xid used to fingerprint every event
    row. Six boot messages could therefore become dozens of findings. Keep the
    earliest row, sum the observations, and resolve the duplicates with a
    pointer instead of deleting their history.
    """
    cols = {row[1] for row in conn.execute("PRAGMA table_info(findings)")}
    boots_expr = "boots" if "boots" in cols else "0 AS boots"
    rows = [dict(row) for row in conn.execute(
        f"SELECT id,rule,severity,detail,count,ts,last_ts,{boots_expr},status"
        " FROM findings WHERE status IN ('open','investigating')"
        " AND rule NOT LIKE 'security.%' AND rule NOT LIKE 'crash.%'"
        " AND rule NOT LIKE 'boot.%' AND rule NOT LIKE 'faultcore.%'"
        " ORDER BY id"
    )]
    groups: dict[tuple[str, str], list[dict]] = {}
    for row in rows:
        if not lowlevel.in_scope(str(row["rule"] or "")):
            continue
        key = (str(row["rule"]), classify.group_signature(str(row["detail"] or "")))
        groups.setdefault(key, []).append(row)
    merged = 0
    for members in groups.values():
        if len(members) < 2:
            continue
        keep = members[0]
        count = sum(int(item["count"] or 1) for item in members)
        boots = max([int(item["boots"] or 0) for item in members] + [0])
        last = max(str(item["last_ts"] or item["ts"] or "") for item in members)
        detail = str(max(members, key=lambda item: str(item["last_ts"] or item["ts"] or ""))["detail"] or "")
        superseded = [item["id"] for item in members[1:]]
        if "boots" in cols:
            conn.execute(
                "UPDATE findings SET count=?,last_ts=?,boots=?,detail=? WHERE id=?",
                (count, last, boots, detail, keep["id"]),
            )
        else:
            conn.execute(
                "UPDATE findings SET count=?,last_ts=?,detail=? WHERE id=?",
                (count, last, detail, keep["id"]),
            )
        for item in members[1:]:
            if "superseded_by" in cols:
                conn.execute(
                    "UPDATE findings SET status='resolved',superseded_by=?,"
                    " detail=detail||? WHERE id=?",
                    (keep["id"], f" [merged into finding {keep['id']}]", item["id"]),
                )
            else:
                conn.execute(
                    "UPDATE findings SET status='resolved',"
                    " detail=detail||? WHERE id=?",
                    (f" [merged into finding {keep['id']}]", item["id"]),
                )
            merged += 1
        db.meta_set(
            conn, f"merged_finding_{keep['id']}",
            f"{','.join(str(value) for value in superseded)}",
        )
    return merged


def scan(conn, hours: int = 24) -> list[dict]:
    """Run layer-1 rules; return only newly created findings."""
    last = db.meta_get(conn, "last_finding_scan")
    now = utcnow()
    since = (
        (parse_iso(last) - timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        if last
        else (now - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    # New rule sets must see the events that predate their deployment.  The
    # one-time backfill also updates existing findings instead of duplicating
    # them, because every rule fingerprints by its own evidence.  Bump the
    # marker whenever a rule set adds new watch patterns.
    backfill_key = "event_rules_backfill_v2"
    backfill = not db.meta_get(conn, backfill_key)
    if backfill:
        window = (now - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
        since = min(since, window)
    candidates = (
        _crash_findings(conn, since)
        + _event_findings(conn, since)
        + _sample_findings(conn)
        + faultcore.findings(conn)
        + boot.findings(conn, since)
    )
    new = []
    for finding in candidates:
        created = _upsert(conn, finding)
        if created:
            new.append(created)
    resolve_sysv_findings(conn)
    resolve_reclassified_findings(conn)
    faultcore.resolve_disabled(conn)
    if not db.meta_get(conn, "finding_merge_v1"):
        merge_duplicate_findings(conn)
        db.meta_set(conn, "finding_merge_v1", iso(now))
    try:
        lowlevel.refresh(conn)
    except Exception as exc:  # noqa: BLE001 - triage must not stop the cycle
        db.record_run(conn, "cycle/lowlevel", False, str(exc)[:300])
    db.meta_set(conn, "last_finding_scan", iso(now))
    if backfill:
        db.meta_set(conn, backfill_key, iso(now))
    return new


def queue_escalations(conn, findings: list[dict], cooldown_s: int | None = None) -> list[str]:
    """Queue layer-2 deep runs for critical findings, respecting a cooldown."""
    from . import deep

    cooldown = config.DEEP_REQUEST_COOLDOWN_S if cooldown_s is None else cooldown_s
    queued = []
    for finding in findings:
        if finding["severity"] != "critical" or not config.DEEP_AUTO:
            continue
        # layer 2 traces a live process; a boot that already ended cannot be traced
        if finding["rule"].startswith("boot."):
            continue
        key = "deep_req|" + finding["fingerprint"]
        last_req = db.meta_get(conn, key)
        age = (utcnow() - parse_iso(last_req)).total_seconds() if last_req else 1e9
        if age < cooldown:
            continue
        # a crash in a held, outdated module may already be fixed upstream
        hold = finding.get("held") or {}
        queued.append(
            deep.enqueue(
                conn, case_id=finding.get("case_id"), finding_id=finding["id"],
                reason=f"auto:{finding['rule']}", comm=finding["subject"],
                held_packages=hold.get("relevant"), hold_summary=hold or None,
            )
        )
        db.meta_set(conn, key, iso())
    return queued


def list_findings(conn, limit: int = 100, status: str | None = None) -> list[dict]:
    sql = "SELECT * FROM findings"
    args: list = []
    if status:
        sql += " WHERE status=?"
        args.append(status)
    sql += " ORDER BY ts DESC LIMIT ?"
    args.append(limit)
    return [dict(r) for r in conn.execute(sql, args)]


def set_status(conn, finding_id: int, status: str) -> bool:
    if status not in ("open", "investigating", "resolved", "dismissed"):
        raise ValueError("bad finding status")
    cur = conn.execute(
        "UPDATE findings SET status=? WHERE id=?", (status, finding_id)
    )
    return cur.rowcount > 0
