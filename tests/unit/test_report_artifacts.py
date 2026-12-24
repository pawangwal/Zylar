from __future__ import annotations

import hashlib
import json
import os
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest
from agents import report_agent
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.orm import sessionmaker

from api import main as api_main
from zylar.core.security import Role, UserPrincipal, get_current_user
from zylar.persistence.models import IncidentModel, ReportArtifactModel


@compiles(JSONB, "sqlite")
def _compile_jsonb(_element, _compiler, **_kw) -> str:
    return "JSON"


@compiles(PGUUID, "sqlite")
def _compile_uuid(_element, _compiler, **_kw) -> str:
    return "CHAR(36)"


def _make_sqlite_session_factory(tmp_path: Path):
    engine = create_engine(f"sqlite:///{tmp_path / 'reports.db'}", future=True)
    with engine.begin() as conn:
        conn.execute(
            text(
                """
                CREATE TABLE incidents (
                    id CHAR(36) PRIMARY KEY,
                    incident_id VARCHAR(64) NOT NULL UNIQUE,
                    idempotency_key VARCHAR(128) NOT NULL UNIQUE,
                    timestamp DATETIME NOT NULL,
                    attack_classification VARCHAR(64) NOT NULL,
                    risk_score INTEGER NOT NULL,
                    risk_category VARCHAR(32) NOT NULL,
                    mitigation_plan JSON NOT NULL DEFAULT '[]',
                    threat_intel JSON NOT NULL DEFAULT '{}',
                    anomalous_events_count INTEGER NOT NULL DEFAULT 0,
                    status VARCHAR(32) NOT NULL DEFAULT 'NEW',
                    enrichment_status VARCHAR(24) NOT NULL DEFAULT 'PENDING',
                    enrichment_attempts INTEGER NOT NULL DEFAULT 0,
                    enrichment_generation INTEGER NOT NULL DEFAULT 0,
                    enrichment_next_retry_at DATETIME,
                    enrichment_owner VARCHAR(128),
                    enrichment_lease_expires_at DATETIME,
                    enrichment_last_error VARCHAR(256),
                    report_content_version INTEGER NOT NULL DEFAULT 1,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
        )
        conn.execute(
            text(
                """
                CREATE TABLE report_artifacts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id VARCHAR(64) NOT NULL,
                    format VARCHAR(16) NOT NULL CHECK (format IN ('json', 'pdf')),
                    status VARCHAR(24) NOT NULL DEFAULT 'PENDING'
                        CHECK (status IN ('PENDING', 'AVAILABLE', 'FAILED')),
                    current_version INTEGER NOT NULL DEFAULT 0 CHECK (current_version >= 0),
                    artifact_relpath VARCHAR(256),
                    content_sha256 VARCHAR(64),
                    artifact_schema_version INTEGER NOT NULL DEFAULT 1,
                    error_code VARCHAR(64),
                    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE (incident_id, format)
                )
                """
            )
        )
    return sessionmaker(bind=engine, expire_on_commit=False), engine


def test_resolve_immutable_artifact_path_and_validation(tmp_path: Path) -> None:
    digest = hashlib.sha256(b"payload").hexdigest()
    target, relpath = report_agent.resolve_immutable_artifact_path(
        "ZYLAR-INC-1234", 3, digest, "json", base_dir=tmp_path
    )
    assert relpath == f"ZYLAR-INC-1234/v3.{digest}.json"
    assert target == (tmp_path / relpath).resolve()

    with pytest.raises(ValueError, match="reserved device name"):
        report_agent.resolve_immutable_artifact_path("CON", 1, digest, "json", base_dir=tmp_path)
    with pytest.raises(ValueError, match="reserved device name"):
        report_agent.resolve_safe_report_path("NUL", "pdf", base_dir=tmp_path)
    with pytest.raises(ValueError, match="content_version"):
        report_agent.resolve_immutable_artifact_path("INC-1", 0, digest, "json", base_dir=tmp_path)
    with pytest.raises(ValueError, match="content_sha256"):
        report_agent.resolve_immutable_artifact_path("INC-1", 1, "bad", "json", base_dir=tmp_path)


def test_save_report_artifacts_requires_session_factory_or_explicit_flag(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="session_factory"):
        report_agent.save_report_artifacts({"incident_id": "INC-NO-SF"}, [])


def test_publish_report_artifact_atomic_cas_and_orphan_reconcile(tmp_path: Path) -> None:
    session_factory, engine = _make_sqlite_session_factory(tmp_path)
    try:
        reports_root = tmp_path / "reports"
        v1 = b'{"incident_id": "INC-CAS", "v": 1}'
        v2 = b'{"incident_id": "INC-CAS", "v": 2}'
        v2_alt = b'{"incident_id": "INC-CAS", "v": 2, "tampered": true}'

        # First publish v2 -> AVAILABLE
        r1 = report_agent.publish_report_artifact_atomic(
            incident_id="INC-CAS",
            fmt="json",
            data=v2,
            content_version=2,
            session_factory=session_factory,
            base_dir=reports_root,
        )
        assert r1["status"] == "AVAILABLE"
        assert r1["version"] == 2
        v2_path = reports_root / r1["relpath"]
        assert v2_path.read_bytes() == v2

        # No temp files left behind
        assert not [p for p in v2_path.parent.iterdir() if p.name.endswith(".tmp")]

        # Stale writer v1 -> STALE_REJECTED and v2 pointer + file untouched
        r_stale = report_agent.publish_report_artifact_atomic(
            incident_id="INC-CAS",
            fmt="json",
            data=v1,
            content_version=1,
            session_factory=session_factory,
            base_dir=reports_root,
        )
        assert r_stale["status"] == "STALE_REJECTED"
        assert r_stale["version"] == 2
        assert r_stale["relpath"] == r1["relpath"]
        assert v2_path.read_bytes() == v2

        # Same version, identical bytes -> IDEMPOTENT_NOOP
        r_idem = report_agent.publish_report_artifact_atomic(
            incident_id="INC-CAS",
            fmt="json",
            data=v2,
            content_version=2,
            session_factory=session_factory,
            base_dir=reports_root,
        )
        assert r_idem["status"] == "IDEMPOTENT_NOOP"

        # Same version, differing bytes -> CONFLICT; writer does NOT blindly unlink inline
        r_conf = report_agent.publish_report_artifact_atomic(
            incident_id="INC-CAS",
            fmt="json",
            data=v2_alt,
            content_version=2,
            session_factory=session_factory,
            base_dir=reports_root,
        )
        assert r_conf["status"] == "CONFLICT"
        assert r_conf["sha256"] == r1["sha256"]
        assert r_conf["relpath"] == r1["relpath"]
        rejected_sha = hashlib.sha256(v2_alt).hexdigest()
        orphan_path = v2_path.parent / f"v2.{rejected_sha}.json"
        assert orphan_path.exists()

        # Bounded DB-verified orphan cleanup setup
        old_ts = time.time() - 7200
        os.utime(orphan_path, (old_ts, old_ts))
        os.utime(v2_path, (old_ts, old_ts))
        # Default (quiescent_maintenance=False) MUST NOT delete orphan files autonomously
        dry_stats = report_agent.reconcile_orphan_report_artifacts(
            session_factory, reports_root, min_age_seconds=3600.0, max_entries=20
        )
        assert dry_stats["deleted_orphan"] == 0
        assert dry_stats["would_delete_orphan"] == 1
        assert orphan_path.exists()

        # Quiescent maintenance mode deletes aged unreferenced files, keeps live v2
        reap_stats = report_agent.reconcile_orphan_report_artifacts(
            session_factory,
            reports_root,
            min_age_seconds=3600.0,
            max_entries=20,
            quiescent_maintenance=True,
        )
        assert reap_stats["deleted_orphan"] == 1
        assert not orphan_path.exists()
        assert v2_path.exists()

        with session_factory() as s:
            row = s.execute(
                select(ReportArtifactModel).where(
                    ReportArtifactModel.incident_id == "INC-CAS",
                    ReportArtifactModel.format == "json",
                )
            ).scalar_one()
            assert row.current_version == 2
            assert row.artifact_relpath == r1["relpath"]
            assert row.content_sha256 == hashlib.sha256(v2).hexdigest()
    finally:
        engine.dispose()


def test_digest_collision_rejected_no_clobber(tmp_path: Path) -> None:
    data = b'{"ok": true}'
    digest = hashlib.sha256(data).hexdigest()
    target, _ = report_agent.resolve_immutable_artifact_path(
        "INC-COL", 1, digest, "json", base_dir=tmp_path
    )
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(b'{"tampered": true}')

    with pytest.raises(ValueError, match="digest collision"):
        report_agent.publish_report_artifact_atomic(
            incident_id="INC-COL",
            fmt="json",
            data=data,
            content_version=1,
            session_factory=None,
            base_dir=tmp_path,
        )


def test_independent_json_ok_pdf_unicode_failure_without_clobber(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    session_factory, engine = _make_sqlite_session_factory(tmp_path)
    monkeypatch.setattr(report_agent, "REPORTS_DIR", tmp_path / "reports")
    monkeypatch.setattr(report_agent, "_VENDORED_FONT_PATH", tmp_path / "missing1.ttf")
    monkeypatch.setattr(report_agent, "_SYSTEM_DEJAVU_FONT_PATH", tmp_path / "missing2.ttf")
    monkeypatch.delenv("ZYLAR_PDF_FONT_PATH", raising=False)
    monkeypatch.delenv("ZYLAR_PDF_FONT_SHA256", raising=False)
    try:
        report = {
            "incident_id": "INC-UNI",
            "timestamp": "2026-12-24T00:00:00Z",
            "attack_classification": "Brute Force — 日本語",
            "risk_score": 80,
            "risk_category": "High",
            "mitigation_plan": ["Block IP — überprüfen"],
        }
        statuses = report_agent.save_report_artifacts(
            report,
            report["mitigation_plan"],
            content_version=1,
            session_factory=session_factory,
        )
        assert statuses["json"] == "AVAILABLE"
        assert statuses["pdf"] == "FAILED:UNICODE_FONT_UNAVAILABLE"

        with session_factory() as s:
            rows = {
                r.format: r
                for r in s.execute(
                    select(ReportArtifactModel).where(ReportArtifactModel.incident_id == "INC-UNI")
                ).scalars()
            }
            assert rows["json"].status == "AVAILABLE"
            assert rows["pdf"].status == "FAILED"
            assert rows["pdf"].error_code == "UNICODE_FONT_UNAVAILABLE"
    finally:
        engine.dispose()


def test_pdf_font_sha256_required_and_verified(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_font = tmp_path / "font.ttf"
    fake_font.write_bytes(b"not-a-real-font")
    monkeypatch.setenv("ZYLAR_PDF_FONT_PATH", str(fake_font))
    monkeypatch.delenv("ZYLAR_PDF_FONT_SHA256", raising=False)

    with pytest.raises(ValueError, match="ZYLAR_PDF_FONT_SHA256"):
        report_agent._resolve_unicode_font()

    monkeypatch.setenv("ZYLAR_PDF_FONT_SHA256", "0" * 64)
    with pytest.raises(ValueError, match="SHA-256"):
        report_agent._resolve_unicode_font()


def test_api_get_reports_authoritative_db_pointers_and_legacy_opt_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    session_factory, engine = _make_sqlite_session_factory(tmp_path)
    reports_root = tmp_path / "reports"
    reports_root.mkdir()

    try:
        # 1. Committed DB-backed v10 report (with FAILED PDF recorded independently)
        doc_v10 = {
            "incident_id": "INC-VER",
            "timestamp": "2026-12-24T03:00:00Z",
            "ver": 10,
            "attack_classification": "Brute Force",
            "risk_score": 70,
            "risk_category": "High",
            "mitigation_plan": ["Block IP"],
            "threat_intel": {},
        }
        v10_bytes = json.dumps(doc_v10).encode("utf-8")
        report_agent.publish_report_artifact_atomic(
            incident_id="INC-VER",
            fmt="json",
            data=v10_bytes,
            content_version=10,
            session_factory=session_factory,
            base_dir=reports_root,
        )
        # 2. Committed DB-backed report whose file is tampered (DIGEST_MISMATCH)
        bad_bytes = b'{"incident_id": "INC-TAMPER", "timestamp": "2026-12-24T02:00:00Z"}'
        res_bad = report_agent.publish_report_artifact_atomic(
            incident_id="INC-TAMPER",
            fmt="json",
            data=bad_bytes,
            content_version=1,
            session_factory=session_factory,
            base_dir=reports_root,
        )
        (reports_root / res_bad["relpath"]).write_bytes(b'{"incident_id": "INC-TAMPER", "hacked": true}')

        # 3. Committed DB-backed report whose file is missing (FILE_MISSING)
        miss_bytes = b'{"incident_id": "INC-MISS", "timestamp": "2026-12-24T01:00:00Z"}'
        res_miss = report_agent.publish_report_artifact_atomic(
            incident_id="INC-MISS",
            fmt="json",
            data=miss_bytes,
            content_version=1,
            session_factory=session_factory,
            base_dir=reports_root,
        )
        (reports_root / res_miss["relpath"]).unlink()

        # 4. Seed incidents timestamps for stable ordering + FAILED pdf metadata
        with session_factory() as s:
            for iid, ts in (
                ("INC-VER", datetime(2026, 12, 24, 3, 0, tzinfo=UTC)),
                ("INC-TAMPER", datetime(2026, 12, 24, 2, 0, tzinfo=UTC)),
                ("INC-MISS", datetime(2026, 12, 24, 1, 0, tzinfo=UTC)),
            ):
                s.add(
                    IncidentModel(
                        id=uuid.uuid4(),
                        incident_id=iid,
                        idempotency_key=f"inc:v1:{hashlib.sha256(iid.encode()).hexdigest()}",
                        timestamp=ts,
                        attack_classification="Brute Force",
                        risk_score=70,
                        risk_category="High",
                    )
                )
            s.add(
                ReportArtifactModel(
                    incident_id="INC-VER",
                    format="pdf",
                    status="FAILED",
                    current_version=0,
                    error_code="UNICODE_FONT_UNAVAILABLE",
                )
            )
            s.commit()

        # 5. Uncommitted orphan file & legacy flat file MUST be hidden by default
        orphan_dir = reports_root / "INC-ORPHAN"
        orphan_dir.mkdir()
        (orphan_dir / f"v99.{'f' * 64}.json").write_text('{"incident_id": "INC-ORPHAN"}', encoding="utf-8")
        (reports_root / "INC-LEGACY.json").write_text(
            json.dumps({"incident_id": "INC-LEGACY", "timestamp": "2026-12-24T00:00:00Z"}),
            encoding="utf-8",
        )

        monkeypatch.setattr(api_main, "_get_reports_dir", lambda: str(reports_root))

        class _FakeDBMgr:
            def __init__(self, sf):
                self.session_factory = sf

        old_db_mgr = getattr(api_main.app.state, "db_manager", None)
        api_main.app.state.db_manager = _FakeDBMgr(session_factory)

        async def _fake_user() -> UserPrincipal:
            return UserPrincipal(subject="analyst-test", role=Role.ANALYST)

        api_main.app.dependency_overrides[get_current_user] = _fake_user
        try:
            client = TestClient(api_main.app)
            resp = client.get("/api/reports?limit=10&offset=0")
            assert resp.status_code == 200
            body = resp.json()
            assert body["total"] == 3
            assert body["skipped"] == 2
            assert [r["incident_id"] for r in body["reports"]] == ["INC-VER"]
            assert body["reports"][0]["ver"] == 10
            assert body["reports"][0]["artifacts"]["json"]["status"] == "AVAILABLE"
            assert body["reports"][0]["artifacts"]["pdf"]["status"] == "FAILED"
            assert body["reports"][0]["artifacts"]["pdf"]["error_code"] == "UNICODE_FONT_UNAVAILABLE"
            reasons = {u["incident_id"]: u["reason"] for u in body["unavailable_artifacts"]}
            assert reasons == {"INC-TAMPER": "DIGEST_MISMATCH", "INC-MISS": "FILE_MISSING"}

            # Explicit include_legacy=true surfaces historical flat file tagged clearly
            resp_legacy = client.get("/api/reports?limit=10&offset=0&include_legacy=true")
            assert resp_legacy.status_code == 200
            ids_legacy = [r["incident_id"] for r in resp_legacy.json()["reports"]]
            assert "INC-LEGACY" in ids_legacy
            assert "INC-ORPHAN" not in ids_legacy
            leg_doc = next(r for r in resp_legacy.json()["reports"] if r["incident_id"] == "INC-LEGACY")
            assert leg_doc["source"] == "legacy_filesystem"
        finally:
            api_main.app.dependency_overrides.pop(get_current_user, None)
            api_main.app.state.db_manager = old_db_mgr
    finally:
        engine.dispose()


def test_orphan_cleanup_interleaved_with_publication_never_deletes_committed_file(
    tmp_path: Path,
) -> None:
    """P10-FINAL-03: interleaved concurrent publication and quiescent cleanup never leave dangling pointers."""
    import threading

    session_factory, engine = _make_sqlite_session_factory(tmp_path)
    reports_root = tmp_path / "reports"
    reports_root.mkdir()
    errors: list[BaseException] = []

    def _publisher() -> None:
        try:
            for ver in range(1, 16):
                payload = json.dumps({"incident_id": "INC-RACE", "ver": ver}).encode("utf-8")
                report_agent.publish_report_artifact_atomic(
                    incident_id="INC-RACE",
                    fmt="json",
                    data=payload,
                    content_version=ver,
                    session_factory=session_factory,
                    base_dir=reports_root,
                )
        except BaseException as exc:
            errors.append(exc)

    def _cleaner() -> None:
        try:
            for _ in range(15):
                report_agent.reconcile_orphan_report_artifacts(
                    session_factory,
                    reports_root,
                    min_age_seconds=0.0,
                    max_entries=100,
                    quiescent_maintenance=True,
                )
        except BaseException as exc:
            errors.append(exc)

    try:
        tp = threading.Thread(target=_publisher)
        tc = threading.Thread(target=_cleaner)
        tp.start()
        tc.start()
        tp.join(timeout=15)
        tc.join(timeout=15)
        assert not errors
        with session_factory() as s:
            row = s.execute(
                select(ReportArtifactModel).where(
                    ReportArtifactModel.incident_id == "INC-RACE",
                    ReportArtifactModel.format == "json",
                )
            ).scalar_one()
            assert row.status == "AVAILABLE"
            assert row.artifact_relpath is not None
            assert (reports_root / row.artifact_relpath).is_file()
    finally:
        engine.dispose()


def test_api_reports_pdf_accessible_when_json_failed_and_legacy_dedup_across_pages(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P10-FINAL-05/09: failed JSON must not hide available PDF; legacy dedup checks all DB rows."""
    session_factory, engine = _make_sqlite_session_factory(tmp_path)
    reports_root = tmp_path / "reports"
    reports_root.mkdir()
    try:
        pdf_bytes = b"%PDF-1.4\n%test\n"
        report_agent.publish_report_artifact_atomic(
            incident_id="INC-PDF-ONLY",
            fmt="pdf",
            data=pdf_bytes,
            content_version=1,
            session_factory=session_factory,
            base_dir=reports_root,
        )
        json_bytes = b'{"incident_id": "INC-DB-P1", "timestamp": "2026-12-24T05:00:00Z"}'
        report_agent.publish_report_artifact_atomic(
            incident_id="INC-DB-P1",
            fmt="json",
            data=json_bytes,
            content_version=1,
            session_factory=session_factory,
            base_dir=reports_root,
        )
        # Legacy flat file with same incident_id as page-1 DB report must NOT reappear on page 2
        (reports_root / "INC-DB-P1.json").write_text(
            json.dumps({"incident_id": "INC-DB-P1", "legacy": True}), encoding="utf-8"
        )
        with session_factory() as s:
            s.add(
                IncidentModel(
                    id=uuid.uuid4(),
                    incident_id="INC-PDF-ONLY",
                    idempotency_key=f"inc:v1:{hashlib.sha256(b'pdf').hexdigest()}",
                    timestamp=datetime(2026, 12, 24, 4, 0, tzinfo=UTC),
                    attack_classification="Brute Force",
                    risk_score=60,
                    risk_category="Medium",
                    report_content_version=2,  # newer desired version -> PDF is stale
                )
            )
            s.add(
                IncidentModel(
                    id=uuid.uuid4(),
                    incident_id="INC-DB-P1",
                    idempotency_key=f"inc:v1:{hashlib.sha256(b'p1').hexdigest()}",
                    timestamp=datetime(2026, 12, 24, 5, 0, tzinfo=UTC),
                    attack_classification="Brute Force",
                    risk_score=70,
                    risk_category="High",
                    report_content_version=1,
                )
            )
            s.add(
                ReportArtifactModel(
                    incident_id="INC-PDF-ONLY",
                    format="json",
                    status="FAILED",
                    current_version=0,
                    error_code="IO_ERROR",
                )
            )
            s.commit()

        monkeypatch.setattr(api_main, "_get_reports_dir", lambda: str(reports_root))

        class _FakeDBMgr:
            def __init__(self, sf):
                self.session_factory = sf

        old_db_mgr = getattr(api_main.app.state, "db_manager", None)
        api_main.app.state.db_manager = _FakeDBMgr(session_factory)

        async def _fake_user() -> UserPrincipal:
            return UserPrincipal(subject="analyst-test", role=Role.ANALYST)

        api_main.app.dependency_overrides[get_current_user] = _fake_user
        try:
            client = TestClient(api_main.app)
            resp = client.get("/api/reports?limit=10&offset=0")
            assert resp.status_code == 200
            body = resp.json()
            assert body["total"] == 2
            by_id = {r["incident_id"]: r for r in body["reports"]}
            assert "INC-PDF-ONLY" in by_id
            pdf_meta = by_id["INC-PDF-ONLY"]["artifacts"]["pdf"]
            json_meta = by_id["INC-PDF-ONLY"]["artifacts"]["json"]
            assert pdf_meta["status"] == "AVAILABLE"
            assert pdf_meta["filesystem_verified"] is True
            assert pdf_meta["stale"] is True
            assert pdf_meta["availability"] == "stale"
            assert json_meta["status"] == "FAILED"
            assert json_meta["availability"] == "failed"

            # Page 2 with include_legacy=true must NOT duplicate INC-DB-P1
            resp_p2 = client.get("/api/reports?limit=5&offset=1&include_legacy=true")
            assert resp_p2.status_code == 200
            ids_p2 = [r["incident_id"] for r in resp_p2.json()["reports"]]
            assert "INC-DB-P1" not in ids_p2
        finally:
            api_main.app.dependency_overrides.pop(get_current_user, None)
            api_main.app.state.db_manager = old_db_mgr
    finally:
        engine.dispose()


def test_orphan_cleanup_bounds_root_entries_and_defaults_non_destructive(
    tmp_path: Path,
) -> None:
    """P10-PR-04: root-level directory enumeration is bounded and autonomous deletion is disabled."""
    session_factory, engine = _make_sqlite_session_factory(tmp_path)
    reports_root = tmp_path / "reports"
    reports_root.mkdir()
    for idx in range(10):
        d = reports_root / f"INC-BOUND-{idx:02d}"
        d.mkdir()
        (d / f"v1.{'a' * 64}.json").write_bytes(b"{}")

    try:
        stats = report_agent.reconcile_orphan_report_artifacts(
            session_factory,
            reports_root,
            min_age_seconds=0.0,
            max_entries=100,
            max_root_entries=3,
        )
        assert stats["root_scanned"] == 3
        assert stats["scanned"] == 3
        assert stats["deleted_orphan"] == 0
        assert stats["would_delete_orphan"] == 3
    finally:
        engine.dispose()
