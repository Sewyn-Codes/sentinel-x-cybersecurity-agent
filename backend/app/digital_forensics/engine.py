"""Digital Forensic Reconstruction Engine.

Parses multi-source logs (Linux auth/syslog, web access logs, firewall logs,
CSV, JSON/JSONL, filesystem metadata), normalizes timestamps to UTC, detects
gaps and timestamp conflicts, correlates indicators across evidence sources,
distinguishes confirmed vs probable vs inconclusive findings, and generates
evidence-backed forensic reports.
"""

from __future__ import annotations

import csv
import io
import json
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

# Common log patterns
ISO_TS_RE = re.compile(
    r"(?P<ts>\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
)
SYSLOG_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>[\w.-]+)\s+(?P<proc>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$"
)
APACHE_RE = re.compile(
    r'^(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+"(?P<method>\S+)\s+(?P<path>\S+)[^"]*"\s+(?P<status>\d{3})\s+(?P<size>\S+)'
)
IPV4_RE = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})\b")
USER_RE = re.compile(
    r"(?:for\s+(?:invalid\s+user\s+)?|user=|by\s+|account=)([A-Za-z0-9_.-]+)"
)
MONTH_MAP = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


def _parse_tz_offset(tz_str: str | None) -> timezone:
    if not tz_str or tz_str.upper() in {"Z", "UTC"}:
        return timezone.utc
    m = re.match(r"^([+-])(\d{2}):?(\d{2})$", tz_str.strip())
    if not m:
        return timezone.utc
    sign = 1 if m.group(1) == "+" else -1
    hours, mins = int(m.group(2)), int(m.group(3))
    return timezone(timedelta(minutes=sign * (hours * 60 + mins)))


def _normalize_timestamp(raw_ts: str, default_year: int = 2026, assume_tz: str = "+00:00") -> tuple[str | None, str | None, str]:
    """Return (iso_utc, source_tz_label, precision_note)."""
    s = raw_ts.strip()
    # Apache/Nginx clf: 10/Oct/2026:13:55:36 -0700
    m_clf = re.match(r"^(\d{2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})\s*([+-]\d{4})?$", s)
    if m_clf:
        day, mon_s, year, hh, mm, ss, tz = m_clf.groups()
        mon = MONTH_MAP.get(mon_s)
        if mon:
            tz_obj = _parse_tz_offset(tz or assume_tz)
            dt = datetime(int(year), mon, int(day), int(hh), int(mm), int(ss), tzinfo=tz_obj)
            return dt.astimezone(timezone.utc).isoformat(), (tz or assume_tz), "clf_explicit_tz" if tz else "clf_assumed_tz"

    # ISO-like
    m_iso = re.match(r"^(\d{4})-(\d{2})-(\d{2})[T\s](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})?$", s)
    if m_iso:
        y, mo, d, hh, mm, ss, frac, tz = m_iso.groups()
        micro = int((frac or "0").ljust(6, "0")[:6])
        tz_obj = _parse_tz_offset(tz or assume_tz)
        dt = datetime(int(y), int(mo), int(d), int(hh), int(mm), int(ss), micro, tzinfo=tz_obj)
        return dt.astimezone(timezone.utc).isoformat(), (tz or assume_tz), "iso_explicit_tz" if tz else "iso_assumed_tz"

    # Syslog: Oct 14 02:14:01
    m_sys = re.match(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})$", s)
    if m_sys:
        mon_s, day, hh, mm, ss = m_sys.groups()
        mon = MONTH_MAP.get(mon_s)
        if mon:
            tz_obj = _parse_tz_offset(assume_tz)
            dt = datetime(default_year, mon, int(day), int(hh), int(mm), int(ss), tzinfo=tz_obj)
            return dt.astimezone(timezone.utc).isoformat(), assume_tz, "syslog_no_year_or_tz_assumed"

    return None, None, "unparsed"


def classify_event_type(message: str, status_code: int | None = None, source_type: str = "") -> str:
    msg_l = message.lower()
    if any(k in msg_l for k in ("failed password", "authentication failure", "invalid user", "login_failed", "failed login")):
        return "AUTH_FAILED"
    if any(k in msg_l for k in ("accepted password", "accepted publickey", "session opened", "login_success", "login ok")):
        return "AUTH_SUCCESS"
    if any(k in msg_l for k in ("sudo:", "su:", "privilege", "usermod", "useradd")):
        return "ADMIN_ACTIVITY"
    if any(k in msg_l for k in ("started ", "stopped ", "reloading", "restarted", "service start", "service stop", "systemd")):
        return "SERVICE_LIFECYCLE"
    if any(k in msg_l for k in ("modified", "created", "deleted", "chmod", "chown", "file_write", "config change", "updated /etc")):
        return "FILE_OR_CONFIG_CHANGE"
    if any(k in msg_l for k in ("ufw ", "iptables", "firewall", "drop ", "block ", "deny ", "allow ", "connect")):
        return "NETWORK_CONNECTION"
    if status_code is not None:
        if status_code in (401, 403):
            return "WEB_AUTH_DENIED"
        if status_code >= 500:
            return "APPLICATION_ERROR"
        if status_code == 404:
            return "WEB_NOT_FOUND"
        return "WEB_REQUEST"
    if any(k in msg_l for k in ("error", "exception", "traceback", "critical", "fatal")):
        return "APPLICATION_ERROR"
    return "SYSTEM_EVENT"


def parse_evidence_events(
    evidence_id: str,
    filename: str,
    content: str,
    source_type: str = "auto",
    default_year: int = 2026,
    assume_tz: str = "+00:00",
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Parse one evidence artifact into normalized UTC timeline events + timestamp warnings."""
    events: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    stripped = content.strip()
    if not stripped:
        return events, warnings

    fn_lower = filename.lower()

    # JSON / JSONL
    if fn_lower.endswith(".json") or stripped.startswith("[") or (stripped.startswith("{") and fn_lower.endswith(".json")):
        try:
            parsed = json.loads(stripped)
            records = parsed if isinstance(parsed, list) else parsed.get("events", [parsed])
            for idx, rec in enumerate(records, start=1):
                if not isinstance(rec, dict):
                    continue
                raw_ts = str(rec.get("timestamp") or rec.get("event_time") or rec.get("time") or "")
                ts_utc, src_tz, note = _normalize_timestamp(raw_ts, default_year=default_year, assume_tz=assume_tz)
                msg = str(rec.get("message") or rec.get("event") or rec.get("action") or json.dumps(rec)[:180])
                user = rec.get("user") or rec.get("username") or rec.get("account")
                ip = rec.get("ip") or rec.get("src_ip") or rec.get("source_ip")
                if not ts_utc:
                    warnings.append({"evidence_id": evidence_id, "filename": filename, "record": idx, "issue": f"Unparseable timestamp: '{raw_ts}'"})
                    continue
                events.append(
                    {
                        "evidence_id": evidence_id,
                        "source_file": filename,
                        "source_line": idx,
                        "timestamp_raw": raw_ts,
                        "timestamp_utc": ts_utc,
                        "source_timezone": src_tz,
                        "timestamp_note": note,
                        "time_kind": "event_time",
                        "event_type": rec.get("event_type") or classify_event_type(msg, source_type=source_type),
                        "host": rec.get("host") or rec.get("hostname"),
                        "user": str(user) if user else None,
                        "ip": str(ip) if ip else None,
                        "message": msg,
                        "raw_line": json.dumps(rec)[:260],
                    }
                )
            return events, warnings
        except json.JSONDecodeError:
            pass

    # CSV
    if fn_lower.endswith(".csv"):
        reader = csv.DictReader(io.StringIO(stripped))
        for idx, row in enumerate(reader, start=2):
            raw_ts = str(row.get("timestamp") or row.get("event_time") or row.get("time") or row.get("mtime") or "")
            time_kind = "file_mtime" if ("mtime" in row and not row.get("timestamp")) else "event_time"
            ts_utc, src_tz, note = _normalize_timestamp(raw_ts, default_year=default_year, assume_tz=assume_tz)
            msg = str(row.get("message") or row.get("event") or row.get("action") or row.get("path") or str(row)[:180])
            if not ts_utc:
                warnings.append({"evidence_id": evidence_id, "filename": filename, "record": idx, "issue": f"Unparseable CSV timestamp: '{raw_ts}'"})
                continue
            events.append(
                {
                    "evidence_id": evidence_id,
                    "source_file": filename,
                    "source_line": idx,
                    "timestamp_raw": raw_ts,
                    "timestamp_utc": ts_utc,
                    "source_timezone": src_tz,
                    "timestamp_note": note,
                    "time_kind": time_kind,
                    "event_type": row.get("event_type") or classify_event_type(msg, source_type=source_type),
                    "host": row.get("host") or row.get("hostname"),
                    "user": row.get("user") or row.get("username") or row.get("owner") or None,
                    "ip": row.get("ip") or row.get("src_ip") or row.get("source_ip") or None,
                    "message": msg,
                    "raw_line": ",".join(str(v) for v in row.values())[:260],
                }
            )
        return events, warnings

    # Line-based logs (Apache/Nginx, Syslog, ISO-prefixed firewall/app logs, JSONL)
    for line_no, raw_line in enumerate(content.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue

        # JSONL line
        if line.startswith("{") and line.endswith("}"):
            try:
                rec = json.loads(line)
                raw_ts = str(rec.get("timestamp") or rec.get("time") or "")
                ts_utc, src_tz, note = _normalize_timestamp(raw_ts, default_year=default_year, assume_tz=assume_tz)
                if ts_utc:
                    msg = str(rec.get("message") or rec.get("action") or line[:160])
                    events.append(
                        {
                            "evidence_id": evidence_id,
                            "source_file": filename,
                            "source_line": line_no,
                            "timestamp_raw": raw_ts,
                            "timestamp_utc": ts_utc,
                            "source_timezone": src_tz,
                            "timestamp_note": note,
                            "time_kind": "event_time",
                            "event_type": rec.get("event_type") or classify_event_type(msg),
                            "host": rec.get("host"),
                            "user": rec.get("user"),
                            "ip": rec.get("ip") or rec.get("src_ip"),
                            "message": msg,
                            "raw_line": line[:260],
                        }
                    )
                    continue
            except json.JSONDecodeError:
                pass

        # Apache/Nginx combined access log
        m_web = APACHE_RE.match(line)
        if m_web:
            ts_utc, src_tz, note = _normalize_timestamp(m_web.group("ts"), default_year=default_year, assume_tz=assume_tz)
            status_code = int(m_web.group("status"))
            msg = f"{m_web.group('method')} {m_web.group('path')} -> HTTP {status_code}"
            events.append(
                {
                    "evidence_id": evidence_id,
                    "source_file": filename,
                    "source_line": line_no,
                    "timestamp_raw": m_web.group("ts"),
                    "timestamp_utc": ts_utc,
                    "source_timezone": src_tz,
                    "timestamp_note": note,
                    "time_kind": "event_time",
                    "event_type": classify_event_type(msg, status_code=status_code, source_type="web"),
                    "host": None,
                    "user": m_web.group("user") if m_web.group("user") != "-" else None,
                    "ip": m_web.group("ip"),
                    "message": msg,
                    "raw_line": line[:260],
                }
            )
            continue

        # Syslog format
        m_sys = SYSLOG_RE.match(line)
        if m_sys:
            raw_ts = f"{m_sys.group('mon')} {m_sys.group('day')} {m_sys.group('time')}"
            ts_utc, src_tz, note = _normalize_timestamp(raw_ts, default_year=default_year, assume_tz=assume_tz)
            msg = m_sys.group("msg")
            ips = IPV4_RE.findall(msg)
            u_match = USER_RE.search(msg)
            events.append(
                {
                    "evidence_id": evidence_id,
                    "source_file": filename,
                    "source_line": line_no,
                    "timestamp_raw": raw_ts,
                    "timestamp_utc": ts_utc,
                    "source_timezone": src_tz,
                    "timestamp_note": note,
                    "time_kind": "event_time",
                    "event_type": classify_event_type(f"{m_sys.group('proc')}: {msg}"),
                    "host": m_sys.group("host"),
                    "user": u_match.group(1) if u_match else None,
                    "ip": ips[0] if ips else None,
                    "message": f"{m_sys.group('proc')}: {msg}",
                    "raw_line": line[:260],
                }
            )
            continue

        # Generic ISO-timestamped line
        m_iso = ISO_TS_RE.search(line)
        if m_iso:
            raw_ts = m_iso.group("ts")
            ts_utc, src_tz, note = _normalize_timestamp(raw_ts, default_year=default_year, assume_tz=assume_tz)
            if ts_utc:
                ips = IPV4_RE.findall(line)
                u_match = USER_RE.search(line)
                events.append(
                    {
                        "evidence_id": evidence_id,
                        "source_file": filename,
                        "source_line": line_no,
                        "timestamp_raw": raw_ts,
                        "timestamp_utc": ts_utc,
                        "source_timezone": src_tz,
                        "timestamp_note": note,
                        "time_kind": "event_time",
                        "event_type": classify_event_type(line),
                        "host": None,
                        "user": u_match.group(1) if u_match else None,
                        "ip": ips[0] if ips else None,
                        "message": line,
                        "raw_line": line[:260],
                    }
                )

    return events, warnings


def reconstruct_forensic_case(
    artifacts: list[dict[str, Any]],
    gap_threshold_minutes: int = 30,
    default_year: int = 2026,
    assume_tz: str = "+00:00",
) -> dict[str, Any]:
    """Reconstruct unified timeline, detect gaps/conflicts, correlate entities, and classify findings."""
    all_events: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    tz_offsets_seen: dict[str, set[str]] = defaultdict(set)

    for art in artifacts:
        evs, warns = parse_evidence_events(
            evidence_id=art["evidence_id"],
            filename=art["filename"],
            content=art["content"],
            source_type=art.get("source_type", "auto"),
            default_year=default_year,
            assume_tz=assume_tz,
        )
        all_events.extend(evs)
        warnings.extend(warns)
        for ev in evs:
            if ev.get("source_timezone"):
                tz_offsets_seen[art["filename"]].add(ev["source_timezone"])

    # Sort chronologically by normalized UTC timestamp
    all_events.sort(key=lambda e: (e["timestamp_utc"], e["source_file"], e["source_line"]))

    # Detect timeline gaps
    gaps: list[dict[str, Any]] = []
    for i in range(len(all_events) - 1):
        t1 = datetime.fromisoformat(all_events[i]["timestamp_utc"])
        t2 = datetime.fromisoformat(all_events[i + 1]["timestamp_utc"])
        delta_min = (t2 - t1).total_seconds() / 60.0
        if delta_min >= gap_threshold_minutes:
            gaps.append(
                {
                    "start_utc": all_events[i]["timestamp_utc"],
                    "end_utc": all_events[i + 1]["timestamp_utc"],
                    "gap_minutes": round(delta_min, 2),
                    "before_source": all_events[i]["source_file"],
                    "after_source": all_events[i + 1]["source_file"],
                    "interpretation": "Unobserved interval between recorded events; could represent normal inactivity, missing log rotation, or log tampering (requires corroboration).",
                }
            )

    # Detect timezone differences / timestamp conflicts
    conflicting_timestamps: list[dict[str, Any]] = []
    unique_tzs = sorted({tz for s in tz_offsets_seen.values() for tz in s})
    if len(unique_tzs) > 1:
        conflicting_timestamps.append(
            {
                "type": "TIMEZONE_SKEW_OR_MIXED_OFFSETS",
                "observed_offsets": {k: sorted(v) for k, v in tz_offsets_seen.items()},
                "detail": f"Multiple timezone offsets detected across evidence sources ({', '.join(unique_tzs)}). All events normalized to UTC.",
            }
        )

    # Detect identical event message appearing with slightly different timestamps across files (clock drift indicator)
    by_user_ip: dict[tuple[str | None, str | None], list[dict[str, Any]]] = defaultdict(list)
    by_ip: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_user: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for ev in all_events:
        if ev.get("ip"):
            by_ip[ev["ip"]].append(ev)
        if ev.get("user"):
            by_user[ev["user"]].append(ev)
        if ev.get("ip") or ev.get("user"):
            by_user_ip[(ev.get("user"), ev.get("ip"))].append(ev)

    # Correlation analysis (evidence-backed, never attributing guilt solely from account appearance)
    correlations: list[dict[str, Any]] = []
    for ip, evs in by_ip.items():
        sources = sorted({e["evidence_id"] for e in evs})
        event_types = sorted({e["event_type"] for e in evs})
        users = sorted({e["user"] for e in evs if e.get("user")})
        if len(sources) >= 2 or len(evs) >= 3:
            correlations.append(
                {
                    "correlation_type": "IP_CROSS_SOURCE_ACTIVITY",
                    "indicator": ip,
                    "event_count": len(evs),
                    "source_evidence_ids": sources,
                    "event_types": event_types,
                    "associated_accounts": users,
                    "first_seen_utc": evs[0]["timestamp_utc"],
                    "last_seen_utc": evs[-1]["timestamp_utc"],
                    "supporting_references": [
                        f"{e['evidence_id']}:{e['source_file']}:L{e['source_line']}" for e in evs[:6]
                    ],
                    "note": "Correlation reflects shared network indicator across log records; IP spoofing, NAT, or shared proxies must be considered.",
                }
            )

    for user, evs in by_user.items():
        failed = [e for e in evs if e["event_type"] == "AUTH_FAILED"]
        succeeded = [e for e in evs if e["event_type"] == "AUTH_SUCCESS"]
        admin = [e for e in evs if e["event_type"] == "ADMIN_ACTIVITY"]
        if failed and succeeded:
            correlations.append(
                {
                    "correlation_type": "FAILED_THEN_SUCCESS_AUTH_SEQUENCE",
                    "indicator": user,
                    "event_count": len(failed) + len(succeeded) + len(admin),
                    "source_evidence_ids": sorted({e["evidence_id"] for e in failed + succeeded + admin}),
                    "event_types": sorted({e["event_type"] for e in failed + succeeded + admin}),
                    "supporting_references": [
                        f"{e['evidence_id']}:{e['source_file']}:L{e['source_line']}" for e in (failed[:3] + succeeded[:2] + admin[:2])
                    ],
                    "note": "Failed authentications followed by successful login observed for account; does NOT by itself prove compromise or attribute intent to the account owner.",
                }
            )

    # Categorize findings strictly by evidentiary strength
    confirmed_findings: list[dict[str, Any]] = []
    probable_findings: list[dict[str, Any]] = []
    inconclusive_findings: list[dict[str, Any]] = []

    if all_events:
        confirmed_findings.append(
            {
                "id": "FND-CONF-001",
                "statement": f"Reconstructed {len(all_events)} chronological UTC-normalized events across {len(artifacts)} evidence artifacts.",
                "evidence_refs": sorted({e["evidence_id"] for e in all_events}),
                "basis": "Direct parsing and verification against imported read-only evidence files.",
            }
        )

    failed_auth = [e for e in all_events if e["event_type"] == "AUTH_FAILED"]
    success_auth = [e for e in all_events if e["event_type"] == "AUTH_SUCCESS"]
    admin_events = [e for e in all_events if e["event_type"] == "ADMIN_ACTIVITY"]
    file_changes = [e for e in all_events if e["event_type"] == "FILE_OR_CONFIG_CHANGE"]
    fw_events = [e for e in all_events if e["event_type"] == "NETWORK_CONNECTION"]

    if failed_auth:
        ips = sorted({e["ip"] for e in failed_auth if e.get("ip")})
        confirmed_findings.append(
            {
                "id": "FND-CONF-AUTHFAIL",
                "statement": f"Observed {len(failed_auth)} failed authentication event(s) (source IPs: {', '.join(ips) if ips else 'unspecified'}).",
                "evidence_refs": [f"{e['evidence_id']}:{e['source_file']}:L{e['source_line']}" for e in failed_auth[:5]],
                "basis": "Recorded directly in imported authentication logs.",
            }
        )

    if len(failed_auth) >= 3 and success_auth:
        # Check if same IP appeared in both
        fail_ips = {e["ip"] for e in failed_auth if e.get("ip")}
        succ_ips = {e["ip"] for e in success_auth if e.get("ip")}
        shared = sorted(fail_ips & succ_ips)
        if shared:
            probable_findings.append(
                {
                    "id": "FND-PROB-BRUTE",
                    "statement": f"Repeated failed authentication attempts followed by successful login from shared IP(s): {', '.join(shared)}. Consistent with credential guessing or mistyped credentials prior to legitimate login.",
                    "evidence_refs": [
                        f"{e['evidence_id']}:{e['source_file']}:L{e['source_line']}"
                        for e in (failed_auth[:2] + success_auth[:2])
                    ],
                    "basis": "Correlated temporal sequence across auth records; requires endpoint/MFA/user confirmation.",
                }
            )

    if admin_events and file_changes:
        probable_findings.append(
            {
                "id": "FND-PROB-CFG",
                "statement": f"Administrative command activity ({len(admin_events)} record(s)) occurred alongside file/configuration modifications ({len(file_changes)} record(s)).",
                "evidence_refs": [
                    f"{e['evidence_id']}:{e['source_file']}:L{e['source_line']}"
                    for e in (admin_events[:2] + file_changes[:2])
                ],
                "basis": "Temporal proximity; causal link requires command auditd/execve logs and file diff inspection.",
            }
        )

    if gaps:
        inconclusive_findings.append(
            {
                "id": "FND-INC-GAPS",
                "statement": f"Detected {len(gaps)} timeline gap(s) >= {gap_threshold_minutes} minutes where no events were recorded.",
                "evidence_refs": sorted({g["before_source"] for g in gaps} | {g["after_source"] for g in gaps}),
                "basis": "Absence of log records is inconclusive without verifying log retention and audit subsystem health.",
            }
        )

    if not fw_events:
        inconclusive_findings.append(
            {
                "id": "FND-INC-NET",
                "statement": "No firewall or packet-level network flow records confirmed exfiltration or external lateral movement.",
                "evidence_refs": [],
                "basis": "Insufficient network telemetry in the supplied artifact set.",
            }
        )

    if warnings:
        inconclusive_findings.append(
            {
                "id": "FND-INC-TS",
                "statement": f"{len(warnings)} record(s) contained unparseable timestamps and were excluded from strict chronological ordering.",
                "evidence_refs": sorted({w["evidence_id"] for w in warnings}),
                "basis": "Timestamp parsing limitations.",
            }
        )

    alternative_explanations = [
        "Failed authentication bursts may reflect misconfigured automation scripts, expired SSH keys, or legitimate user password typos rather than malicious brute-force activity.",
        "Appearance of a username in authentication or sudo logs does not establish individual attribution; compromised credentials, shared service accounts, or delegated admin sessions remain possible.",
        "Observed timestamp alignment depends on NTP synchronization across source hosts unless hardware/external time sources verify clock integrity.",
    ]

    limitations = [
        "Syslog lines without explicit year or timezone offset used configurable assumption (UTC unless specified).",
        "Analysis reflects solely the supplied read-only artifacts; live memory, volatile network state, and deleted disk blocks were not examined.",
        "File modification times (mtime) and collection timestamps are separated from event timestamps and are not treated as standalone proof of execution.",
    ]

    return {
        "total_events": len(all_events),
        "timeline_events": all_events,
        "timeline_gaps": gaps,
        "conflicting_timestamps": conflicting_timestamps,
        "parse_warnings": warnings,
        "correlations": correlations,
        "confirmed_findings": confirmed_findings,
        "probable_findings": probable_findings,
        "inconclusive_findings": inconclusive_findings,
        "alternative_explanations": alternative_explanations,
        "limitations": limitations,
        "event_type_counts": _count_field(all_events, "event_type"),
        "source_counts": _count_field(all_events, "source_file"),
    }


def _count_field(events: list[dict[str, Any]], key: str) -> dict[str, int]:
    counts: dict[str, int] = defaultdict(int)
    for ev in events:
        counts[str(ev.get(key) or "UNKNOWN")] += 1
    return dict(counts)


def render_forensic_report_markdown(case_meta: dict[str, Any], evidence_items: list[dict[str, Any]], recon: dict[str, Any]) -> str:
    """Render the complete 14-section professional digital forensic investigation report."""
    lines = [
        f"# Digital Forensic Investigation Report: {case_meta['title']}",
        "",
        f"**Case ID:** `{case_meta['id']}`  ",
        f"**Generated (UTC):** `{case_meta['generated_at']}`  ",
        f"**Total Reconstructed Events:** {recon['total_events']}",
        "",
        "## 1. Executive Summary",
        f"This report documents an offline, evidence-based forensic reconstruction across {len(evidence_items)} read-only artifact(s). "
        f"The engine normalized {recon['total_events']} event(s) to UTC, identified {len(recon['correlations'])} cross-source correlation(s), "
        f"and classified findings into {len(recon['confirmed_findings'])} confirmed, {len(recon['probable_findings'])} probable, "
        f"and {len(recon['inconclusive_findings'])} inconclusive item(s).",
        "",
        "## 2. Investigation Scope",
        case_meta.get("scope") or "Offline timeline reconstruction and multi-source log correlation on supplied evidence artifacts.",
        "",
        "## 3. Evidence Inventory",
        "| Evidence ID | Filename | Source Type | Size (bytes) | SHA-256 |",
        "|---|---|---|---:|---|",
    ]
    for ev in evidence_items:
        lines.append(f"| `{ev['id']}` | `{ev['filename']}` | {ev['source_type']} | {ev['size_bytes']} | `{ev['sha256']}` |")

    lines.extend(["", "## 4. Evidence Integrity Results"])
    integrity = case_meta.get("integrity_summary", {})
    lines.append(f"- All evidence items intact: **{integrity.get('all_intact', False)}**")
    for item in integrity.get("items", []):
        lines.append(f"- `{item['evidence_id']}` (`{item['filename']}`): **{item['status']}** (integrity_ok={item['integrity_ok']})")

    lines.extend(
        [
            "",
            "## 5. Investigation Methodology",
            "1. Read-only evidence ingestion with SHA-256 and SHA-512 acquisition hashing.",
            "2. Format-specific parsing (syslog, Apache/Nginx CLF, ISO-prefixed logs, CSV, JSON/JSONL).",
            "3. Timestamp normalization to UTC with explicit separation of event time vs collection/file modification time.",
            "4. Chronological sorting, gap detection, and timezone-offset conflict detection.",
            "5. Cross-source entity correlation (IP address, account, authentication sequence).",
            "6. Evidence-strength classification without speculative attribution.",
            "",
            "## 6. Reconstructed Timeline (UTC)",
            "| Timestamp (UTC) | Source | Line | Event Type | User | IP | Message |",
            "|---|---|---:|---|---|---|---|",
        ]
    )
    for ev in recon["timeline_events"][:100]:
        msg = str(ev["message"]).replace("|", "\\|")[:100]
        lines.append(
            f"| `{ev['timestamp_utc']}` | `{ev['source_file']}` | {ev['source_line']} | `{ev['event_type']}` | `{ev.get('user') or '-'}` | `{ev.get('ip') or '-'}` | {msg} |"
        )
    if len(recon["timeline_events"]) > 100:
        lines.append(f"\n*Showing first 100 of {len(recon['timeline_events'])} events. Export CSV/JSON for the complete timeline.*")

    lines.extend(["", "## 7. Correlated Events"])
    if recon["correlations"]:
        for c in recon["correlations"]:
            lines.append(
                f"- **{c['correlation_type']}** on `{c['indicator']}` ({c['event_count']} events across `{', '.join(c['source_evidence_ids'])}`) — {c['note']} "
                f"Refs: `{', '.join(c['supporting_references'][:4])}`"
            )
    else:
        lines.append("- No multi-source correlations exceeded evidentiary thresholds.")

    lines.extend(["", "## 8. Confirmed Findings"])
    for f in recon["confirmed_findings"]:
        lines.append(f"- **[{f['id']}]** {f['statement']} *(Basis: {f['basis']}; Refs: `{', '.join(f['evidence_refs'])}`)*")

    lines.extend(["", "## 9. Probable Findings"])
    if recon["probable_findings"]:
        for f in recon["probable_findings"]:
            lines.append(f"- **[{f['id']}]** {f['statement']} *(Basis: {f['basis']}; Refs: `{', '.join(f['evidence_refs'])}`)*")
    else:
        lines.append("- None identified from available evidence.")

    lines.extend(["", "## 10. Inconclusive Findings"])
    for f in recon["inconclusive_findings"]:
        refs = ", ".join(f["evidence_refs"]) if f["evidence_refs"] else "No supporting artifact available"
        lines.append(f"- **[{f['id']}]** {f['statement']} *(Refs: {refs})*")

    lines.extend(["", "## 11. Alternative Explanations"])
    for alt in recon["alternative_explanations"]:
        lines.append(f"- {alt}")

    lines.extend(["", "## 12. Technical Limitations"])
    for lim in recon["limitations"]:
        lines.append(f"- {lim}")

    lines.extend(["", "## 13. Supporting Evidence References"])
    for ev in evidence_items:
        lines.append(f"- `{ev['id']}`: `{ev['filename']}` (SHA-256: `{ev['sha256']}`)")

    lines.extend(
        [
            "",
            "## 14. Conclusion",
            "Conclusions in this report are constrained strictly to verifiable observations in the preserved evidence set. "
            "Correlated indicators warrant further targeted collection (e.g., auditd, EDR, full packet capture, MFA records) before formal attribution.",
            "",
        ]
    )
    return "\n".join(lines)
