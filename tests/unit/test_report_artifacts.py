from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from agents import report_agent
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import sessionmaker

from api import main as api_main
from zylar.core.security import Role, UserPrincipal, get_current_user
from zylar.persistence.models import ReportArtifactModel


def _make_sqlite_session_factory(tmp_path: Path):
    engine = create_engine(f"sqlite:///{tmp_path / 'reports.db'}", future=True)
    with engine.begin() as conn:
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
    assert relpath == f"ZYLAR-INC-1234/v3.{digest[:12]}.json"
    assert target == (tmp_path / relpath).resolve()

    with pytest.raises(ValueError, match="reserved device name"):
        report_agent.resolve_immutable_artifact_path("CON", 1, digest, "json", base_dir=tmp_path)
    with pytest.raises(ValueError, match="reserved device name"):
        report_agent.resolve_safe_report_path("NUL", "pdf", base_dir=tmp_path)
    with pytest.raises(ValueError, match="content_version"):
        report_agent.resolve_immutable_artifact_path("INC-1", 0, digest, "json", base_dir=tmp_path)
    with pytest.raises(ValueError, match="content_sha256"):
        report_agent.resolve_immutable_artifact_path("INC-1", 1, "bad", "json", base_dir=tmp_path)


def test_publish_report_artifact_atomic_cas_semantics(tmp_path: Path) -> None:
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

        # Same version, differing bytes -> CONFLICT, pointer untouched, and rejected file removed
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
        rejected_sha = hashlib.sha256(v2_alt).hexdigest()[:12]
        assert not (v2_path.parent / f"v2.{rejected_sha}.json").exists()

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


def test_prefix_collision_rejected(tmp_path: Path) -> None:
    data = b'{"ok": true}'
    digest = hashlib.sha256(data).hexdigest()
    target, _ = report_agent.resolve_immutable_artifact_path(
        "INC-COL", 1, digest, "json", base_dir=tmp_path
    )
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(b'{"tampered": true}')

    with pytest.raises(ValueError, match="prefix collision"):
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


def test_pdf_font_sha256_verification_rejects_mismatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_font = tmp_path / "font.ttf"
    fake_font.write_bytes(b"not-a-real-font")
    monkeypatch.setenv("ZYLAR_PDF_FONT_PATH", str(fake_font))
    monkeypatch.setenv("ZYLAR_PDF_FONT_SHA256", "0" * 64)

    with pytest.raises(ValueError, match="SHA-256"):
        report_agent._resolve_unicode_font()


def test_api_get_reports_pagination_numeric_version_and_bounds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    reports_root = tmp_path / "reports"
    reports_root.mkdir()

    # Immutable directory with v2 and v10 (v10 must win numerically, NOT v2!)
    inc_dir = reports_root / "INC-VER"
    inc_dir.mkdir()
    (inc_dir / f"v2.{'a' * 12}.json").write_text(
        json.dumps({"incident_id": "INC-VER", "timestamp": "2026-12-24T01:00:00Z", "ver": 2}),
        encoding="utf-8",
    )
    (inc_dir / f"v10.{'b' * 12}.json").write_text(
        json.dumps({"incident_id": "INC-VER", "timestamp": "2026-12-24T03:00:00Z", "ver": 10}),
        encoding="utf-8",
    )

    # Legacy flat JSON report
    (reports_root / "INC-LEGACY.json").write_text(
        json.dumps({"incident_id": "INC-LEGACY", "timestamp": "2026-12-24T02:00:00Z"}),
        encoding="utf-8",
    )

    # Oversized JSON (> 1 MiB) -> must be skipped
    (reports_root / "INC-BIG.json").write_bytes(b"{" + (b"x" * (1024 * 1024 + 10)) + b"}")

    # Corrupt JSON -> must be skipped
    (reports_root / "INC-BAD.json").write_text("{not-json", encoding="utf-8")

    # Valid non-object JSON -> must be skipped without HTTP 500
    (reports_root / "INC-LIST.json").write_text('["not", "an", "object"]', encoding="utf-8")

    monkeypatch.setattr(api_main, "_get_reports_dir", lambda: str(reports_root))

    async def _fake_user() -> UserPrincipal:
        return UserPrincipal(subject="analyst-test", role=Role.ANALYST)

    api_main.app.dependency_overrides[get_current_user] = _fake_user
    try:
        client = TestClient(api_main.app)
        resp = client.get("/api/reports?limit=1&offset=0")
        assert resp.status_code == 200
        body = resp.json()
        assert body["total"] == 2
        assert body["skipped"] == 3
        assert body["limit"] == 1
        assert body["offset"] == 0
        assert len(body["reports"]) == 1
        assert body["reports"][0]["incident_id"] == "INC-VER"
        assert body["reports"][0]["ver"] == 10

        resp2 = client.get("/api/reports?limit=1&offset=1")
        assert resp2.status_code == 200
        assert resp2.json()["reports"][0]["incident_id"] == "INC-LEGACY"
    finally:
        api_main.app.dependency_overrides.pop(get_current_user, None)
