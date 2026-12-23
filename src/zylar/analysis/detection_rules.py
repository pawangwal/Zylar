from __future__ import annotations

import datetime
import re
from collections import defaultdict
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from zylar.analysis.risk_scoring import parse_valid_port

RULES_VERSION: str = "2026.12.1"

_REJECT_STATUSES = frozenset(
    {"rejected", "blocked", "dropped", "refused", "failed", "reset", "denied", "closed"}
)
_AUTH_EVENT_TYPES = frozenset(
    {"authentication", "login", "ssh_login", "auth", "auth_failure", "rdp_login", "kerberos", "ldap"}
)
_AUTH_FAILURE_STATUSES = frozenset({"failed", "rejected", "failure", "denied"})
_FILE_ENCRYPTION_TYPES = frozenset(
    {"file_encryption", "file_modification", "file_encrypt", "ransomware"}
)
_RANSOMWARE_EXT_RE = re.compile(r"\.(?:locked|encrypted|crypt|enc)\b", re.IGNORECASE)
_BENIGN_CONTEXT_RE = re.compile(
    r"\b(?:tls|ssl|https|handshake|backup|archive|training|awareness|certificate|cipher)\b",
    re.IGNORECASE,
)


class RuleMatch(BaseModel):
    """Immutable representation of a deterministic detection rule match."""

    model_config = ConfigDict(frozen=True)

    rule_id: str
    rule_name: str
    confidence: float
    matched_event_ids: tuple[str, ...] = Field(default_factory=tuple)
    matched_event_keys: tuple[tuple[str, str], ...] = Field(default_factory=tuple)
    indicators: dict[str, Any] = Field(default_factory=dict)


class DetectionResult(BaseModel):
    """Immutable outcome of deterministic rule evaluation."""

    model_config = ConfigDict(frozen=True)

    is_attack: bool
    classification: str
    rule_matches: tuple[RuleMatch, ...] = Field(default_factory=tuple)
    statistical_outliers_count: int = 0
    rules_version: str = RULES_VERSION


def _parse_timestamp(ts_val: Any) -> datetime.datetime | None:
    """Safely parses timestamp into timezone-aware UTC datetime."""
    if ts_val is None:
        return None
    if isinstance(ts_val, datetime.datetime):
        if ts_val.tzinfo is None:
            return ts_val.replace(tzinfo=datetime.UTC)
        return ts_val.astimezone(datetime.UTC)
    if isinstance(ts_val, str):
        s = ts_val.strip()
        if not s:
            return None
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        try:
            dt = datetime.datetime.fromisoformat(s)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=datetime.UTC)
            return dt.astimezone(datetime.UTC)
        except Exception:
            return None
    return None


def _find_windowed_events(
    events: list[tuple[datetime.datetime | None, dict[str, Any]]],
    window_seconds: int,
    min_count: int,
) -> list[dict[str, Any]] | None:
    """Finds if there is any sliding window of duration <= window_seconds with >= min_count events.

    Events lacking a valid timestamp are excluded from sliding-window calculation because
    unverifiable time placement cannot satisfy temporal threshold constraints.
    """
    # Exclude events without verified timestamps
    timed_events = [(ts, e) for ts, e in events if ts is not None]
    if len(timed_events) < min_count:
        return None

    # Sort events chronologically
    sorted_timed = sorted(timed_events, key=lambda x: x[0])

    left = 0
    window_delta = datetime.timedelta(seconds=window_seconds)
    max_window_events: list[dict[str, Any]] = []

    for right in range(len(sorted_timed)):
        right_ts = sorted_timed[right][0]
        while right_ts - sorted_timed[left][0] > window_delta:
            left += 1

        current_window = [e for _, e in sorted_timed[left : right + 1]]
        if len(current_window) >= min_count and len(current_window) > len(max_window_events):
            max_window_events = current_window

    return max_window_events if len(max_window_events) >= min_count else None


def _find_windowed_port_scan(
    events: list[tuple[datetime.datetime | None, dict[str, Any]]],
    window_seconds: int,
    min_unique_ports: int,
) -> tuple[set[int], list[dict[str, Any]]] | None:
    """Finds if there is any sliding window with >= min_unique_ports distinct destination ports.

    Events lacking a valid timestamp are excluded from sliding-window calculation.
    """
    if not events:
        return None

    # Map only valid destination ports with valid timestamps
    ports_map: list[tuple[datetime.datetime, int, dict[str, Any]]] = []
    for ts, e in events:
        if ts is not None:
            p = parse_valid_port(e.get("destination_port"))
            if p is not None:
                ports_map.append((ts, p, e))

    if len(ports_map) < min_unique_ports:
        return None

    sorted_ports = sorted(ports_map, key=lambda x: x[0])
    left = 0
    window_delta = datetime.timedelta(seconds=window_seconds)

    max_unique_ports: set[int] = set()
    max_slice_events: list[dict[str, Any]] = []

    for right in range(len(sorted_ports)):
        right_ts = sorted_ports[right][0]
        while right_ts - sorted_ports[left][0] > window_delta:
            left += 1

        window_slice = sorted_ports[left : right + 1]
        unique_in_window = {p for _, p, _ in window_slice}
        if len(unique_in_window) >= min_unique_ports and len(unique_in_window) > len(max_unique_ports):
            max_unique_ports = unique_in_window
            max_slice_events = [e for _, _, e in window_slice]

    if len(max_unique_ports) >= min_unique_ports:
        return max_unique_ports, max_slice_events
    return None


def _find_windowed_password_spray(
    events: list[tuple[datetime.datetime | None, str, dict[str, Any]]],
    window_seconds: int,
    min_unique_users: int = 5,
) -> tuple[set[str], list[dict[str, Any]]] | None:
    """Finds if a source IP failed auth across >= min_unique_users distinct usernames in a sliding window."""
    timed: list[tuple[datetime.datetime, str, dict[str, Any]]] = [
        (ts, user, e) for ts, user, e in events if ts is not None and user
    ]
    if len(timed) < min_unique_users:
        return None

    sorted_timed = sorted(timed, key=lambda x: x[0])
    left = 0
    window_delta = datetime.timedelta(seconds=window_seconds)
    max_users: set[str] = set()
    max_slice: list[dict[str, Any]] = []

    for right in range(len(sorted_timed)):
        right_ts = sorted_timed[right][0]
        while right_ts - sorted_timed[left][0] > window_delta:
            left += 1
        window_slice = sorted_timed[left : right + 1]
        unique_users = {u for _, u, _ in window_slice}
        if len(unique_users) >= min_unique_users and len(unique_users) > len(max_users):
            max_users = unique_users
            max_slice = [e for _, _, e in window_slice]

    if len(max_users) >= min_unique_users:
        return max_users, max_slice
    return None


def _deduplicate_events(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Drops duplicate dict events sharing an identical (source, event_id) pair.

    Scoping deduplication by producer identity matches EventNormalizer/persistence
    semantics so identical event_ids from distinct sources are never dropped.
    """
    deduped: list[dict[str, Any]] = []
    seen_ids: set[tuple[str, str]] = set()
    for e in events:
        if not isinstance(e, dict):
            continue
        raw_id = e.get("event_id")
        if raw_id is not None:
            eid = str(raw_id).strip()
            if eid:
                source = str(e.get("source") or "").strip()
                key = (source, eid)
                if key in seen_ids:
                    continue
                seen_ids.add(key)
        deduped.append(e)
    return deduped


def evaluate_detection_rules(
    events: list[dict[str, Any]],
    window_seconds: int = 300,
    statistical_outliers_count: int = 0,
) -> DetectionResult:
    """Evaluates windowed deterministic SOC rules across normalized event records.

    Rules implemented:
    - RULE_RANSOMWARE_INDICATOR: Ransomware event type, extension, or non-benign ransom indicator
    - RULE_RANSOMWARE_MASS_ENCRYPTION: >= 20 file encryption events per source/host within window
    - RULE_BRUTE_FORCE_AUTH: >= 5 failed auth attempts per (source_ip, user) within sliding window
    - RULE_PASSWORD_SPRAY: >= 5 distinct usernames with failed auth from same source_ip within window
    - RULE_PORT_SCAN_REJECT: >= 10 distinct rejected/closed destination ports per source_ip within window
    """
    unique_events = _deduplicate_events(events)
    if not unique_events:
        return DetectionResult(
            is_attack=False,
            classification="None",
            rule_matches=(),
            statistical_outliers_count=statistical_outliers_count,
            rules_version=RULES_VERSION,
        )

    rule_matches: list[RuleMatch] = []

    # 1. Ransomware Detection:
    # 1a. RULE_RANSOMWARE_INDICATOR: Contextual file extension / ransomware indicators
    rw_indicator_events: list[dict[str, Any]] = []
    for e in unique_events:
        event_type = str(e.get("event_type", "")).strip().lower()
        details = str(e.get("details", "")).strip().lower()
        has_ext = _RANSOMWARE_EXT_RE.search(details) is not None
        has_ransom_note = "ransom note" in details or "ransom_note" in details
        has_rw_term = "ransomware" in details
        is_benign_ctx = _BENIGN_CONTEXT_RE.search(details) is not None
        if (
            event_type == "ransomware"
            or has_ext
            or (has_ransom_note and (event_type in _FILE_ENCRYPTION_TYPES or not is_benign_ctx))
            or (has_rw_term and (event_type in _FILE_ENCRYPTION_TYPES or not is_benign_ctx))
        ):
            rw_indicator_events.append(e)

    if rw_indicator_events:
        matched_ids = [str(e["event_id"]) for e in rw_indicator_events if e.get("event_id")]
        matched_keys = [
            (str(e.get("source") or "").strip(), str(e["event_id"]).strip())
            for e in rw_indicator_events
            if e.get("event_id")
        ]
        rule_matches.append(
            RuleMatch(
                rule_id="RULE_RANSOMWARE_INDICATOR",
                rule_name="Ransomware File Extension/Keyword Indicator",
                confidence=0.90,
                matched_event_ids=tuple(matched_ids),
                matched_event_keys=tuple(matched_keys),
                indicators={"count": len(rw_indicator_events)},
            )
        )

    # 1b. RULE_RANSOMWARE_MASS_ENCRYPTION: >= 20 file encryption events per source/host within window
    mass_encryptions: dict[tuple[str, str], list[tuple[datetime.datetime | None, dict[str, Any]]]] = (
        defaultdict(list)
    )
    for e in unique_events:
        event_type = str(e.get("event_type", "")).strip().lower()
        details = str(e.get("details", "")).strip().lower()
        has_ext = _RANSOMWARE_EXT_RE.search(details) is not None
        is_benign_ctx = _BENIGN_CONTEXT_RE.search(details) is not None
        is_file_encrypt_detail = (
            "encrypt" in details and ("file" in event_type or "file" in details or "disk" in details)
        )
        is_encryption = (
            event_type in _FILE_ENCRYPTION_TYPES
            or has_ext
            or (is_file_encrypt_detail and not is_benign_ctx)
        )
        if not is_encryption:
            continue
        src_entity = str(e.get("source_ip") or e.get("host") or "").strip()
        if not src_entity:
            # Never merge unrelated events lacking host/source_ip into a shared "unknown" bucket
            continue
        user = str(e.get("user") or e.get("username") or "").strip()
        ts = _parse_timestamp(e.get("timestamp"))
        mass_encryptions[(src_entity, user)].append((ts, e))

    for (ip, user), attempts in mass_encryptions.items():
        matched_window = _find_windowed_events(attempts, window_seconds=window_seconds, min_count=20)
        if matched_window:
            matched_ids = [str(e["event_id"]) for e in matched_window if e.get("event_id")]
            matched_keys = [
                (str(e.get("source") or "").strip(), str(e["event_id"]).strip())
                for e in matched_window
                if e.get("event_id")
            ]
            rule_matches.append(
                RuleMatch(
                    rule_id="RULE_RANSOMWARE_MASS_ENCRYPTION",
                    rule_name="Mass File Encryption Attack",
                    confidence=0.98,
                    matched_event_ids=tuple(matched_ids),
                    matched_event_keys=tuple(matched_keys),
                    indicators={
                        "source_ip": ip,
                        "user": user,
                        "encryption_count": len(matched_window),
                    },
                )
            )

    # 2. Authentication Rules: Brute Force & Password Spraying (strictly auth event types)
    failed_logins: dict[tuple[str, str], list[tuple[datetime.datetime | None, dict[str, Any]]]] = (
        defaultdict(list)
    )
    spray_by_ip: dict[str, list[tuple[datetime.datetime | None, str, dict[str, Any]]]] = (
        defaultdict(list)
    )
    for e in unique_events:
        status = str(e.get("status", "")).strip().lower()
        event_type = str(e.get("event_type", "")).strip().lower()

        is_auth = event_type in _AUTH_EVENT_TYPES or "auth" in event_type
        is_failure = status in _AUTH_FAILURE_STATUSES
        if not (is_auth and is_failure):
            continue

        src_ip = str(e.get("source_ip") or "").strip()
        if not src_ip:
            # Never aggregate unrelated missing-source_ip authentication events together
            continue
        user = str(e.get("user") or e.get("username") or "").strip()
        if not user:
            continue

        ts = _parse_timestamp(e.get("timestamp"))
        failed_logins[(src_ip, user)].append((ts, e))
        spray_by_ip[src_ip].append((ts, user, e))

    for (ip, user), attempts in failed_logins.items():
        matched_window = _find_windowed_events(attempts, window_seconds=window_seconds, min_count=5)
        if matched_window:
            matched_ids = [str(e["event_id"]) for e in matched_window if e.get("event_id")]
            matched_keys = [
                (str(e.get("source") or "").strip(), str(e["event_id"]).strip())
                for e in matched_window
                if e.get("event_id")
            ]
            rule_matches.append(
                RuleMatch(
                    rule_id="RULE_BRUTE_FORCE_AUTH",
                    rule_name="Repeated Failed Authentication Attempts",
                    confidence=0.85,
                    matched_event_ids=tuple(matched_ids),
                    matched_event_keys=tuple(matched_keys),
                    indicators={
                        "source_ip": ip,
                        "user": user,
                        "attempt_count": len(matched_window),
                    },
                )
            )

    for ip, spray_events in spray_by_ip.items():
        spray_match = _find_windowed_password_spray(
            spray_events, window_seconds=window_seconds, min_unique_users=5
        )
        if spray_match:
            unique_users, matched_slice = spray_match
            matched_ids = [str(e["event_id"]) for e in matched_slice if e.get("event_id")]
            matched_keys = [
                (str(e.get("source") or "").strip(), str(e["event_id"]).strip())
                for e in matched_slice
                if e.get("event_id")
            ]
            rule_matches.append(
                RuleMatch(
                    rule_id="RULE_PASSWORD_SPRAY",
                    rule_name="Multi-Account Password Spraying",
                    confidence=0.85,
                    matched_event_ids=tuple(matched_ids),
                    matched_event_keys=tuple(matched_keys),
                    indicators={
                        "source_ip": ip,
                        "unique_users_count": len(unique_users),
                    },
                )
            )

    # 3. Port Scan Rule (rejected/closed ports only; grouped by source_ip, >= 10 distinct ports)
    scans_by_ip: dict[str, list[tuple[datetime.datetime | None, dict[str, Any]]]] = defaultdict(list)
    for e in unique_events:
        status = str(e.get("status", "")).strip().lower()
        if status not in _REJECT_STATUSES:
            continue
        src_ip = str(e.get("source_ip") or "").strip()
        port = parse_valid_port(e.get("destination_port"))
        if src_ip and port is not None:
            ts = _parse_timestamp(e.get("timestamp"))
            scans_by_ip[src_ip].append((ts, e))

    for ip, ip_events in scans_by_ip.items():
        scan_match = _find_windowed_port_scan(ip_events, window_seconds=window_seconds, min_unique_ports=10)
        if scan_match:
            unique_ports, matched_slice = scan_match
            matched_ids = [str(e["event_id"]) for e in matched_slice if e.get("event_id")]
            matched_keys = [
                (str(e.get("source") or "").strip(), str(e["event_id"]).strip())
                for e in matched_slice
                if e.get("event_id")
            ]
            rule_matches.append(
                RuleMatch(
                    rule_id="RULE_PORT_SCAN_REJECT",
                    rule_name="Multi-Port Connection Probing",
                    confidence=0.80,
                    matched_event_ids=tuple(matched_ids),
                    matched_event_keys=tuple(matched_keys),
                    indicators={
                        "source_ip": ip,
                        "unique_ports_count": len(unique_ports),
                    },
                )
            )

    # Determine classification precedence hierarchy
    rule_ids = {rm.rule_id for rm in rule_matches}
    if "RULE_RANSOMWARE_MASS_ENCRYPTION" in rule_ids or "RULE_RANSOMWARE_INDICATOR" in rule_ids:
        classification = "Ransomware"
    elif "RULE_BRUTE_FORCE_AUTH" in rule_ids or "RULE_PASSWORD_SPRAY" in rule_ids:
        classification = "Brute Force"
    elif "RULE_PORT_SCAN_REJECT" in rule_ids:
        classification = "Port Scan"
    elif rule_matches:
        classification = "Suspicious IP Activity"
    else:
        classification = "None"

    return DetectionResult(
        is_attack=len(rule_matches) > 0,
        classification=classification,
        rule_matches=tuple(rule_matches),
        statistical_outliers_count=statistical_outliers_count,
        rules_version=RULES_VERSION,
    )
