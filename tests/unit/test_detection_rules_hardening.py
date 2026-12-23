from __future__ import annotations

from datetime import UTC, datetime, timedelta

from zylar.analysis.correlation_service import build_correlation_graph
from zylar.analysis.detection_rules import RULES_VERSION, evaluate_detection_rules


def test_single_locked_file_triggers_indicator_not_mass_encryption():
    """A single event with .locked extension triggers indicator rule, not mass encryption."""
    single_event = [
        {
            "event_id": "ev-1",
            "timestamp": datetime.now(UTC).isoformat(),
            "event_type": "file_modification",
            "details": "User renamed file to important_doc.locked",
            "source_ip": "10.0.0.5",
            "user": "victim_alice",
        }
    ]
    res = evaluate_detection_rules(single_event)
    rule_ids = [m.rule_id for m in res.rule_matches]
    assert "RULE_RANSOMWARE_INDICATOR" in rule_ids
    assert "RULE_RANSOMWARE_MASS_ENCRYPTION" not in rule_ids


def test_mass_encryption_requires_twenty_events_in_sliding_window_per_entity():
    """Mass encryption rule requires >= 20 file encryption events within sliding window for same entity."""
    events = [
        {
            "event_id": f"ev-{i}",
            "timestamp": datetime.now(UTC).isoformat(),
            "event_type": "file_encryption",
            "details": f"File {i} encrypted with key",
            "source_ip": "10.0.0.5",
            "user": "victim_alice",
        }
        for i in range(20)
    ]
    res = evaluate_detection_rules(events, window_seconds=300)
    rule_ids = [m.rule_id for m in res.rule_matches]
    assert "RULE_RANSOMWARE_MASS_ENCRYPTION" in rule_ids


def test_correlation_graph_bounds_entity_strings_with_hash_suffix():
    """Excessively long entity strings must be safely bounded to 128 chars while preserving uniqueness."""
    long_user = "x" * 200
    events = [
        {
            "source_ip": "192.168.1.100",
            "user": long_user,
            "destination_port": 22,
            "timestamp": datetime.now(UTC).isoformat(),
        }
    ]
    graph_res = build_correlation_graph(events)
    user_entities = [e for e in graph_res.top_entities if e.startswith("User:")]
    assert len(user_entities) > 0
    entity = user_entities[0]
    assert len(entity) <= 128
    assert "_" in entity  # includes hash suffix


def test_rules_version_updated():
    assert RULES_VERSION == "2026.12.1"


def test_allowed_multi_port_traffic_does_not_trigger_port_scan():
    now = datetime.now(UTC)
    events = [
        {
            "event_id": f"allow-{port}",
            "source_ip": "10.10.0.5",
            "destination_port": port,
            "status": "allowed",
            "event_type": "network",
            "timestamp": (now + timedelta(seconds=idx)).isoformat(),
        }
        for idx, port in enumerate(range(1000, 1020))
    ]
    res = evaluate_detection_rules(events)
    assert not any(rm.rule_id == "RULE_PORT_SCAN_REJECT" for rm in res.rule_matches)


def test_firewall_reject_on_port_22_does_not_trigger_brute_force():
    now = datetime.now(UTC)
    events = [
        {
            "event_id": f"fw-{i}",
            "source_ip": "203.0.113.10",
            "user": "ops",
            "destination_port": 22,
            "status": "rejected",
            "event_type": "firewall",
            "timestamp": (now + timedelta(seconds=i)).isoformat(),
        }
        for i in range(8)
    ]
    res = evaluate_detection_rules(events)
    assert not any(rm.rule_id == "RULE_BRUTE_FORCE_AUTH" for rm in res.rule_matches)


def test_password_spray_detected_across_distinct_users():
    now = datetime.now(UTC)
    users = ["alice", "bob", "carol", "dave", "eve"]
    events = [
        {
            "event_id": f"spray-{u}",
            "source_ip": "198.51.100.200",
            "user": u,
            "destination_port": 22,
            "status": "failed",
            "event_type": "ssh_login",
            "timestamp": (now + timedelta(seconds=idx * 5)).isoformat(),
        }
        for idx, u in enumerate(users)
    ]
    res = evaluate_detection_rules(events)
    assert res.is_attack is True
    assert res.classification == "Brute Force"
    assert any(rm.rule_id == "RULE_PASSWORD_SPRAY" for rm in res.rule_matches)
    match = next(rm for rm in res.rule_matches if rm.rule_id == "RULE_PASSWORD_SPRAY")
    assert match.indicators["unique_users_count"] == 5


def test_benign_tls_backup_and_training_do_not_trigger_ransomware():
    now = datetime.now(UTC)
    events = [
        {
            "event_id": f"tls-{i}",
            "source_ip": "10.0.1.5",
            "user": "svc",
            "event_type": "network",
            "details": "TLS handshake encrypted HTTPS traffic using strong cipher",
            "timestamp": (now + timedelta(seconds=i)).isoformat(),
        }
        for i in range(25)
    ] + [
        {
            "event_id": "train-1",
            "source_ip": "10.0.1.9",
            "user": "alice",
            "event_type": "audit",
            "details": "Completed quarterly ransomware awareness training",
            "timestamp": now.isoformat(),
        },
        {
            "event_id": "bkp-1",
            "source_ip": "10.0.1.10",
            "user": "backup_svc",
            "event_type": "system",
            "details": "Nightly backup archive encrypted with approved key",
            "timestamp": now.isoformat(),
        },
    ]
    res = evaluate_detection_rules(events)
    assert not any(rm.rule_id.startswith("RULE_RANSOMWARE") for rm in res.rule_matches)


def test_duplicate_event_ids_do_not_amplify_brute_force_or_mass_encryption():
    now = datetime.now(UTC)
    # 10 copies of the same 2 failed auth events -> only 2 unique events (< 5)
    base_auth = [
        {
            "event_id": f"dup-bf-{i}",
            "source_ip": "198.51.100.44",
            "user": "root",
            "event_type": "authentication",
            "status": "failed",
            "timestamp": (now + timedelta(seconds=i)).isoformat(),
        }
        for i in range(2)
    ]
    res_bf = evaluate_detection_rules(base_auth * 5)
    assert not any(rm.rule_id == "RULE_BRUTE_FORCE_AUTH" for rm in res_bf.rule_matches)

    # 25 copies of a single file encryption event -> only 1 unique event (< 20)
    single_enc = {
        "event_id": "dup-enc-1",
        "source_ip": "10.0.0.50",
        "user": "victim",
        "event_type": "file_encryption",
        "details": "Renamed report.docx to report.docx.locked",
        "timestamp": now.isoformat(),
    }
    res_enc = evaluate_detection_rules([single_enc] * 25)
    assert not any(rm.rule_id == "RULE_RANSOMWARE_MASS_ENCRYPTION" for rm in res_enc.rule_matches)


def test_missing_source_ip_never_aggregates_unrelated_events():
    now = datetime.now(UTC)
    auth_events = [
        {
            "event_id": f"noip-auth-{i}",
            "user": "root",
            "event_type": "authentication",
            "status": "failed",
            "timestamp": (now + timedelta(seconds=i)).isoformat(),
        }
        for i in range(6)
    ]
    enc_events = [
        {
            "event_id": f"noip-enc-{i}",
            "user": "alice",
            "event_type": "file_encryption",
            "details": "Modified file.locked",
            "timestamp": (now + timedelta(seconds=i)).isoformat(),
        }
        for i in range(22)
    ]
    res = evaluate_detection_rules(auth_events + enc_events)
    assert not any(rm.rule_id == "RULE_BRUTE_FORCE_AUTH" for rm in res.rule_matches)
    assert not any(rm.rule_id == "RULE_PASSWORD_SPRAY" for rm in res.rule_matches)
    assert not any(rm.rule_id == "RULE_RANSOMWARE_MASS_ENCRYPTION" for rm in res.rule_matches)


def test_deduplication_scoped_by_producer_identity():
    """Same event_id from distinct sources must not suppress alerts; same source still deduplicates."""
    now = datetime.now(UTC)
    cross_source = [
        {
            "source": "source-a",
            "event_id": "shared-1",
            "event_type": "info",
            "details": "Benign startup message",
            "timestamp": now.isoformat(),
        },
        {
            "source": "source-b",
            "event_id": "shared-1",
            "event_type": "ransomware",
            "details": "Detected ransomware payload",
            "timestamp": now.isoformat(),
        },
    ]
    res = evaluate_detection_rules(cross_source)
    assert res.is_attack is True
    assert any(rm.rule_id == "RULE_RANSOMWARE_INDICATOR" for rm in res.rule_matches)


def test_benign_context_filters_ransom_note_text_only():
    now = datetime.now(UTC)
    events = [
        {
            "source": "audit",
            "event_id": "edu-note-1",
            "event_type": "audit",
            "details": "Completed training on how to recognize a ransom note",
            "timestamp": now.isoformat(),
        }
    ]
    res = evaluate_detection_rules(events)
    assert res.is_attack is False


def test_canonical_username_case_preserved_in_grouping():
    now = datetime.now(UTC)
    auth_events = [
        {
            "source": "ssh",
            "event_id": f"case-auth-lower-{i}",
            "source_ip": "198.51.100.77",
            "user": "alice",
            "event_type": "authentication",
            "status": "failed",
            "timestamp": (now + timedelta(seconds=i)).isoformat(),
        }
        for i in range(3)
    ] + [
        {
            "source": "ssh",
            "event_id": f"case-auth-upper-{i}",
            "source_ip": "198.51.100.77",
            "user": "Alice",
            "event_type": "authentication",
            "status": "failed",
            "timestamp": (now + timedelta(seconds=3 + i)).isoformat(),
        }
        for i in range(2)
    ]
    res = evaluate_detection_rules(auth_events)
    assert not any(rm.rule_id == "RULE_BRUTE_FORCE_AUTH" for rm in res.rule_matches)


def test_producer_scoped_identity_preserved_in_anomaly_consumer():
    """Five distinct sources sharing event_id='1' must all remain in detect_anomalies_node output."""
    from agents.anomaly_agent import detect_anomalies_node

    now = datetime.now(UTC)
    events = [
        {
            "source": f"producer-{i}",
            "event_id": "1",
            "source_ip": "198.51.100.88",
            "user": f"user_{i}",
            "event_type": "authentication",
            "status": "failed",
            "timestamp": (now + timedelta(seconds=i)).isoformat(),
        }
        for i in range(5)
    ]
    out = detect_anomalies_node({"parsed_events": events})  # type: ignore[arg-type]
    assert len(out["anomalies"]) == 5
    assert {e["source"] for e in out["anomalies"]} == {f"producer-{i}" for i in range(5)}
