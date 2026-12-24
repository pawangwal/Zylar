from __future__ import annotations

import datetime
import hashlib
import json
import logging
import os
import re
import stat
import uuid
from pathlib import Path
from typing import Any

from fpdf import FPDF, XPos, YPos
from sqlalchemy import select

from agents.state import AgentState
from zylar.analysis.risk_scoring import parse_valid_port
from zylar.core.llm_resilience import sanitize_untrusted_telemetry_text
from zylar.core.settings import get_settings
from zylar.domain.events import compute_incident_idempotency_key, compute_raw_event_hash
from zylar.persistence.dtos import EventRefData, IncidentCreate
from zylar.persistence.models import ReportArtifactModel
from zylar.persistence.unit_of_work import UnitOfWork

logger = logging.getLogger("ZYLAR-ReportAgent")

# Sentinel default; resolved dynamically from Settings.reports_dir so wheel imports
# never create or write directories inside site-packages.
REPORTS_DIR: Path | None = None

_SAFE_REPORT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_ALLOWED_REPORT_EXTS = frozenset({"json", "pdf"})
_WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)
ARTIFACT_SCHEMA_VERSION = 1
MAX_PDF_TEXT_CHARS = 4000
_VENDORED_FONT_PATH = (
    Path(__file__).resolve().parents[1] / "src" / "zylar" / "assets" / "fonts" / "DejaVuSans.ttf"
)
_SYSTEM_DEJAVU_FONT_PATH = Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf")


def _is_reparse_or_symlink(path: Path) -> bool:
    """Checks for POSIX symlinks and Windows NTFS reparse points without following."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    file_attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(file_attrs & reparse_flag)


def _fsync_directory_best_effort(directory: Path) -> None:
    """Calls `fsync` on the directory FD on POSIX (explicit no-op on Windows)."""
    if os.name != "posix":
        return
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    dir_fd = os.open(str(directory), dir_flags)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def get_reports_dir() -> Path:
    """Returns the resolved report root directory (Settings.reports_dir unless overridden)."""
    if REPORTS_DIR is not None:
        return Path(REPORTS_DIR).resolve()
    return Path(get_settings().reports_dir).resolve()


def resolve_safe_report_path(
    report_id: str,
    extension: str,
    base_dir: Path | None = None,
) -> Path:
    """Validates report identifier and resolves a contained, non-symlink path under base_dir."""
    if not isinstance(report_id, str) or not _SAFE_REPORT_ID_RE.fullmatch(report_id):
        raise ValueError("Invalid report identifier; must match ^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$.")
    if report_id.split(".", 1)[0].upper() in _WINDOWS_RESERVED_NAMES:
        raise ValueError("Invalid report identifier; reserved device name is forbidden.")
    ext = extension.strip().lower().lstrip(".")
    if ext not in _ALLOWED_REPORT_EXTS:
        raise ValueError(f"Unsupported report extension '{extension}'.")

    root = (base_dir if base_dir is not None else get_reports_dir()).resolve()
    candidate = root / f"{report_id}.{ext}"
    if _is_reparse_or_symlink(candidate):
        raise ValueError("Refusing to access symlink report target.")
    resolved = candidate.resolve(strict=False)
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise ValueError("Report target escapes REPORTS_DIR containment boundary.") from exc
    return resolved


def resolve_immutable_artifact_path(
    incident_id: str,
    content_version: int,
    content_sha256: str,
    extension: str,
    base_dir: Path | None = None,
) -> tuple[Path, str]:
    """Resolves an immutable digest-addressed artifact path `<id>/v<N>.<sha[:12]>.<ext>`."""
    if not isinstance(incident_id, str) or not _SAFE_REPORT_ID_RE.fullmatch(incident_id):
        raise ValueError("Invalid report identifier.")
    if incident_id.split(".", 1)[0].upper() in _WINDOWS_RESERVED_NAMES:
        raise ValueError("Invalid report identifier; reserved device name is forbidden.")
    if content_version < 1:
        raise ValueError("content_version must be >= 1.")
    ext = extension.strip().lower().lstrip(".")
    if ext not in _ALLOWED_REPORT_EXTS:
        raise ValueError(f"Unsupported report extension '{extension}'.")
    digest = content_sha256.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("content_sha256 must be a 64-character lowercase hex SHA-256 digest.")

    root = (base_dir if base_dir is not None else get_reports_dir()).resolve()
    relpath = f"{incident_id}/v{content_version}.{digest[:12]}.{ext}"
    inc_dir = root / incident_id
    if _is_reparse_or_symlink(inc_dir):
        raise ValueError("Refusing to access symlink incident report directory.")
    target = inc_dir / f"v{content_version}.{digest[:12]}.{ext}"
    if _is_reparse_or_symlink(target):
        raise ValueError("Refusing to access symlink report target.")
    resolved = target.resolve(strict=False)
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise ValueError("Artifact target escapes REPORTS_DIR containment boundary.") from exc
    return resolved, relpath


def _write_bytes_safely(target: Path, data: bytes) -> None:
    """Atomically writes bytes via unique same-directory temp file, fsync, os.replace, and dir fsync."""
    target.parent.mkdir(parents=True, exist_ok=True)
    if _is_reparse_or_symlink(target.parent) or _is_reparse_or_symlink(target):
        raise ValueError("Refusing to overwrite symlink/reparse report target.")

    tmp_name = f".{target.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
    tmp_path = target.parent / tmp_name
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(tmp_path), flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, target)
        _fsync_directory_best_effort(target.parent)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _resolve_unicode_font() -> Path | None:
    """Resolves a trusted Unicode TTF font with optional SHA-256 verification."""
    env_font = os.environ.get("ZYLAR_PDF_FONT_PATH", "").strip()
    env_sha = os.environ.get("ZYLAR_PDF_FONT_SHA256", "").strip().lower()
    if env_font:
        fp = Path(env_font)
        if not fp.is_file():
            raise ValueError("Configured ZYLAR_PDF_FONT_PATH does not exist.")
        if env_sha:
            actual = hashlib.sha256(fp.read_bytes()).hexdigest().lower()
            if actual != env_sha:
                raise ValueError("Configured ZYLAR_PDF_FONT_PATH failed SHA-256 verification.")
        return fp

    for candidate in (_VENDORED_FONT_PATH, _SYSTEM_DEJAVU_FONT_PATH):
        if candidate.is_file():
            return candidate
    return None


def _is_latin1_safe(text: str) -> bool:
    try:
        text.encode("latin-1")
        return True
    except UnicodeEncodeError:
        return False


def render_incident_pdf_bytes(
    report_content: dict[str, Any],
    mitigation_plan: list[str] | None = None,
) -> bytes:
    """Renders incident report PDF with multi_cell wrapping, control stripping, and Unicode safety.

    Raises `UnicodeEncodeError` if non-Latin-1 characters are present and no trusted
    Unicode TTF font is installed (never silently transliterates/corrupts Unicode).
    """
    authoritative_id = sanitize_untrusted_telemetry_text(
        report_content.get("incident_id", "UNKNOWN"), 64
    )
    timestamp_str = sanitize_untrusted_telemetry_text(report_content.get("timestamp", ""), 64)
    attack_classification = sanitize_untrusted_telemetry_text(
        report_content.get("attack_classification", ""), 128
    )
    risk_score = report_content.get("risk_score", 0)
    risk_category = sanitize_untrusted_telemetry_text(report_content.get("risk_category", ""), 64)
    steps = [
        sanitize_untrusted_telemetry_text(s, MAX_PDF_TEXT_CHARS)
        for s in (mitigation_plan or report_content.get("mitigation_plan") or [])
    ]

    all_text = "\n".join(
        [authoritative_id, timestamp_str, attack_classification, str(risk_score), risk_category, *steps]
    )
    font_path = _resolve_unicode_font()

    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()
    if font_path is not None:
        pdf.add_font("ZylarUnicode", "", str(font_path))
        pdf.set_font("ZylarUnicode", size=11)
    else:
        if not _is_latin1_safe(all_text):
            raise UnicodeEncodeError(
                "latin-1",
                all_text,
                0,
                1,
                "UNICODE_FONT_UNAVAILABLE: non-Latin-1 content requires a Unicode TTF font.",
            )
        pdf.set_font("helvetica", size=11)

    pdf.cell(0, 10, text="ZYLAR INCIDENT REPORT", new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="C")
    for line in (
        f"Incident ID: {authoritative_id}",
        f"Time: {timestamp_str}",
        f"Classification: {attack_classification}",
        f"Risk: {risk_score} ({risk_category})",
        "Mitigation Plan:",
    ):
        pdf.multi_cell(0, 7, text=line, new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    for step in steps:
        pdf.multi_cell(0, 7, text=f"- {step}", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    return bytes(pdf.output())


def publish_report_artifact_atomic(
    *,
    incident_id: str,
    fmt: str,
    data: bytes,
    content_version: int = 1,
    session_factory: Any | None = None,
    base_dir: Path | None = None,
) -> dict[str, Any]:
    """Publishes an immutable digest-addressed artifact and updates its DB pointer via CAS.

    Guarantees:
    - Rejected/stale writers (`version < current_version`) never overwrite a published file.
    - Same-version identical SHA-256 is an idempotent no-op.
    - Same-version differing SHA-256 is rejected with status `CONFLICT`.
    - JSON and PDF states are tracked independently.
    """
    digest = hashlib.sha256(data).hexdigest()
    target, relpath = resolve_immutable_artifact_path(
        incident_id=incident_id,
        content_version=content_version,
        content_sha256=digest,
        extension=fmt,
        base_dir=base_dir,
    )
    created_file = False
    if target.exists():
        if _is_reparse_or_symlink(target):
            raise ValueError("Refusing to read symlink/reparse artifact target.")
        existing_digest = hashlib.sha256(target.read_bytes()).hexdigest()
        if existing_digest != digest:
            raise ValueError("Immutable artifact prefix collision detected.")
    else:
        _write_bytes_safely(target, data)
        created_file = True

    if session_factory is None:
        return {"status": "AVAILABLE", "relpath": relpath, "sha256": digest, "version": content_version}

    from sqlalchemy.exc import IntegrityError

    with session_factory() as session:
        row = session.execute(
            select(ReportArtifactModel)
            .where(
                ReportArtifactModel.incident_id == incident_id,
                ReportArtifactModel.format == fmt,
            )
            .with_for_update()
        ).scalar_one_or_none()
        if row is None:
            # Conflict-safe first insert: savepoint handles concurrent race cleanly across PG & SQLite
            try:
                with session.begin_nested():
                    new_row = ReportArtifactModel(
                        incident_id=incident_id,
                        format=fmt,
                        status="AVAILABLE",
                        current_version=content_version,
                        artifact_relpath=relpath,
                        content_sha256=digest,
                        artifact_schema_version=ARTIFACT_SCHEMA_VERSION,
                        error_code=None,
                    )
                    session.add(new_row)
                    session.flush()
                session.commit()
                return {"status": "AVAILABLE", "relpath": relpath, "sha256": digest, "version": content_version}
            except IntegrityError:
                row = session.execute(
                    select(ReportArtifactModel)
                    .where(
                        ReportArtifactModel.incident_id == incident_id,
                        ReportArtifactModel.format == fmt,
                    )
                    .with_for_update()
                ).scalar_one()

        if content_version < int(row.current_version):
            session.rollback()
            if created_file:
                target.unlink(missing_ok=True)
            return {"status": "STALE_REJECTED", "relpath": row.artifact_relpath, "version": row.current_version}

        if content_version == int(row.current_version):
            if row.content_sha256 == digest:
                session.rollback()
                return {"status": "IDEMPOTENT_NOOP", "relpath": row.artifact_relpath, "sha256": digest, "version": content_version}
            session.rollback()
            if created_file:
                target.unlink(missing_ok=True)
            return {"status": "CONFLICT", "relpath": row.artifact_relpath, "sha256": row.content_sha256, "version": row.current_version}

        row.status = "AVAILABLE"
        row.current_version = content_version
        row.artifact_relpath = relpath
        row.content_sha256 = digest
        row.artifact_schema_version = ARTIFACT_SCHEMA_VERSION
        row.error_code = None
        session.commit()
        return {"status": "AVAILABLE", "relpath": relpath, "sha256": digest, "version": content_version}


def log_incident(incident_data: dict[str, Any]) -> None:
    """Deprecated compatibility stub.

    Incidents are now persisted via UnitOfWork to PostgreSQL.
    """
    pass


def parse_event_timestamp(ts_val: Any, event_id: str | None = None) -> datetime.datetime:
    """Parses and validates event timestamp; strictly rejects malformed or missing timestamps.

    Never fabricates current time for missing or invalid historical event times.
    """
    if ts_val is None or (isinstance(ts_val, str) and not ts_val.strip()):
        context = f" for event '{event_id}'" if event_id else ""
        raise ValueError(
            f"Event timestamp is missing or empty{context}; cannot fabricate current time."
        )

    if isinstance(ts_val, str):
        s = ts_val.strip()
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        try:
            dt = datetime.datetime.fromisoformat(s)
        except Exception as exc:
            context = f" for event '{event_id}'" if event_id else ""
            raise ValueError(f"Malformed event timestamp '{ts_val}'{context}: {exc}") from exc
    elif isinstance(ts_val, datetime.datetime):
        dt = ts_val
    else:
        context = f" for event '{event_id}'" if event_id else ""
        raise ValueError(f"Unsupported event timestamp type '{type(ts_val).__name__}'{context}")

    if dt.tzinfo is None or dt.tzinfo.utcoffset(dt) is None:
        dt = dt.replace(tzinfo=datetime.UTC)
    return dt.astimezone(datetime.UTC)


def extract_event_source(event_data: dict[str, Any]) -> str:
    """Canonical precedence for event source: source -> event_type -> 'soc_pipeline'."""
    src = event_data.get("source") or event_data.get("event_type") or "soc_pipeline"
    return str(src).strip() or "soc_pipeline"


def extract_or_compute_raw_hash(event_data: dict[str, Any]) -> str:
    """Extracts valid 64-char hex hash or delegates to canonical `compute_raw_event_hash()`."""
    raw_hash = event_data.get("raw_event_hash")
    if isinstance(raw_hash, str) and len(raw_hash.strip()) == 64:
        return raw_hash.strip().lower()
    hash_source = {k: v for k, v in event_data.items() if k != "raw_event_hash"}
    return compute_raw_event_hash(hash_source)


def _datetime_to_utc_micros(dt: datetime.datetime) -> int:
    aware = dt.replace(tzinfo=datetime.UTC) if dt.tzinfo is None else dt.astimezone(datetime.UTC)
    epoch = datetime.datetime(1970, 1, 1, tzinfo=datetime.UTC)
    delta = aware - epoch
    return (delta.days * 86_400 + delta.seconds) * 1_000_000 + delta.microseconds


def derive_event_reference_id(event_data: dict[str, Any], event_src: str, raw_hash: str) -> str:
    """Derives stable, deterministic reference ID following documented precedence:
    1. Stable upstream event ID (event_id or id)
    2. Documented Elasticsearch/source document ID (_id or doc_id)
    3. Deterministic identity derived from source and raw hash: f'evt-{event_src}-{raw_hash[:16]}'
    4. Raises ValueError if no deterministic identity exists (no random UUID fallback).
    """
    eid = event_data.get("event_id") or event_data.get("id")
    if eid and str(eid).strip():
        return str(eid).strip()

    doc_id = event_data.get("_id") or event_data.get("doc_id")
    if doc_id and str(doc_id).strip():
        return str(doc_id).strip()

    if raw_hash and len(raw_hash) >= 16:
        return f"evt-{event_src}-{raw_hash[:16]}"

    raise ValueError("Event missing event_id, doc_id, and raw_hash; refusing random UUID identity.")


def compute_canonical_event_signature(
    event_src: str,
    source_event_id: str,
    raw_hash: str,
    event_ts: datetime.datetime,
    source_ip: str | None,
    destination_port: int | None,
    user_identifier: str | None,
) -> str:
    """Encodes canonical event identity tuple as compact JSON array (no delimiter ambiguity)."""
    return json.dumps(
        [
            event_src,
            source_event_id,
            raw_hash,
            _datetime_to_utc_micros(event_ts),
            source_ip or "",
            destination_port if destination_port is not None else "",
            user_identifier or "",
        ],
        separators=(",", ":"),
        ensure_ascii=False,
    )


def compute_canonical_batch_fingerprint(anomalies: list[dict[str, Any]] | None) -> str:
    """Computes a deterministic 64-char SHA-256 fingerprint representing the canonical identities
    of all constituent anomalies in a batch.
    """
    if not anomalies:
        return hashlib.sha256(b"empty_anomaly_batch").hexdigest()

    signatures: list[str] = []
    for a in anomalies:
        if not isinstance(a, dict):
            continue
        raw_hash = extract_or_compute_raw_hash(a)
        event_src = extract_event_source(a)
        source_event_id = derive_event_reference_id(a, event_src, raw_hash)
        ts_val = a.get("timestamp")
        if ts_val:
            try:
                event_ts = parse_event_timestamp(ts_val, event_id=source_event_id)
            except Exception:
                event_ts = datetime.datetime.fromtimestamp(0, tz=datetime.UTC)
        else:
            event_ts = datetime.datetime.fromtimestamp(0, tz=datetime.UTC)

        source_ip = str(a["source_ip"]).strip() if a.get("source_ip") else None
        dest_port = parse_valid_port(a.get("destination_port"))
        user_id = (
            str(a.get("user") or a.get("username")).strip()
            if (a.get("user") or a.get("username"))
            else None
        )
        sig = compute_canonical_event_signature(
            event_src=event_src,
            source_event_id=source_event_id,
            raw_hash=raw_hash,
            event_ts=event_ts,
            source_ip=source_ip,
            destination_port=dest_port,
            user_identifier=user_id,
        )
        signatures.append(sig)

    signatures.sort()
    return hashlib.sha256("||".join(signatures).encode("utf-8")).hexdigest()


def _record_artifact_failure_if_absent(
    session_factory: Any,
    incident_id: str,
    fmt: str,
    error_code: str,
) -> None:
    """Records a FAILED artifact row only if no row exists (never clobbers AVAILABLE)."""
    from sqlalchemy.exc import IntegrityError

    try:
        with session_factory() as session:
            row = session.execute(
                select(ReportArtifactModel)
                .where(
                    ReportArtifactModel.incident_id == incident_id,
                    ReportArtifactModel.format == fmt,
                )
                .with_for_update()
            ).scalar_one_or_none()
            if row is None:
                try:
                    with session.begin_nested():
                        session.add(
                            ReportArtifactModel(
                                incident_id=incident_id,
                                format=fmt,
                                status="FAILED",
                                current_version=0,
                                error_code=error_code[:64],
                            )
                        )
                        session.flush()
                    session.commit()
                except IntegrityError:
                    session.rollback()
    except Exception as exc:
        logger.warning(
            "Failed to persist artifact failure status for %s/%s (%s).",
            incident_id,
            fmt,
            type(exc).__name__,
        )


def save_report_artifacts(
    report_content: dict[str, Any],
    mitigation_plan: list[str] | None = None,
    *,
    content_version: int = 1,
    session_factory: Any | None = None,
) -> dict[str, str]:
    """Saves JSON and PDF report artifacts atomically without database failure coupling."""
    authoritative_id = str(report_content.get("incident_id", "UNKNOWN"))
    statuses: dict[str, str] = {"json": "FAILED", "pdf": "FAILED"}

    # 1. Save JSON report artifact (atomic temp + fsync + replace; immutable versioned if session_factory given)
    try:
        json_bytes = json.dumps(report_content, indent=4, ensure_ascii=False).encode("utf-8")
        if session_factory is not None:
            res_j = publish_report_artifact_atomic(
                incident_id=authoritative_id,
                fmt="json",
                data=json_bytes,
                content_version=content_version,
                session_factory=session_factory,
            )
            statuses["json"] = str(res_j["status"])
        else:
            json_path = resolve_safe_report_path(authoritative_id, "json")
            _write_bytes_safely(json_path, json_bytes)
            statuses["json"] = "AVAILABLE"
    except Exception as exc:
        logger.warning(
            "Failed to write JSON report artifact (%s).",
            type(exc).__name__,
        )
        if session_factory is not None:
            _record_artifact_failure_if_absent(session_factory, authoritative_id, "json", type(exc).__name__)

    # 2. Save PDF report artifact (independent of JSON; Unicode-safe when font present)
    try:
        pdf_bytes = render_incident_pdf_bytes(report_content, mitigation_plan)
        if session_factory is not None:
            res_p = publish_report_artifact_atomic(
                incident_id=authoritative_id,
                fmt="pdf",
                data=pdf_bytes,
                content_version=content_version,
                session_factory=session_factory,
            )
            statuses["pdf"] = str(res_p["status"])
        else:
            pdf_path = resolve_safe_report_path(authoritative_id, "pdf")
            _write_bytes_safely(pdf_path, pdf_bytes)
            statuses["pdf"] = "AVAILABLE"
    except UnicodeEncodeError:
        statuses["pdf"] = "FAILED:UNICODE_FONT_UNAVAILABLE"
        logger.warning("Failed to render PDF report artifact (UNICODE_FONT_UNAVAILABLE).")
        if session_factory is not None:
            _record_artifact_failure_if_absent(
                session_factory, authoritative_id, "pdf", "UNICODE_FONT_UNAVAILABLE"
            )
    except Exception as exc:
        logger.warning(
            "Failed to render PDF report artifact (%s).",
            type(exc).__name__,
        )
        if session_factory is not None:
            _record_artifact_failure_if_absent(
                session_factory, authoritative_id, "pdf", type(exc).__name__
            )

    return statuses


def generate_report_node(state: AgentState) -> dict[str, Any]:
    """Generates the final incident report as JSON/PDF and optionally defers database persistence."""
    if state.get("attack_classification") == "None":
        return {"incident_id": "None", "report_content": {}}

    candidate_incident_id = f"ZYLAR-INC-{uuid.uuid4().hex[:16].upper()}"
    now_utc = datetime.datetime.now(datetime.UTC)

    # 1. Parse and extract constituent events canonically
    anomalies = state.get("anomalies") or []
    event_refs: list[EventRefData] = []
    event_identity_tuples: list[tuple[str, str, str, int]] = []

    for a in anomalies:
        raw_hash = extract_or_compute_raw_hash(a)
        event_src = extract_event_source(a)
        source_event_id = derive_event_reference_id(a, event_src, raw_hash)
        event_ts = parse_event_timestamp(a.get("timestamp"), event_id=source_event_id)
        source_ip = str(a["source_ip"]).strip() if a.get("source_ip") else None
        dest_port = parse_valid_port(a.get("destination_port"))
        user_id = (
            str(a.get("user") or a.get("username")).strip()
            if (a.get("user") or a.get("username"))
            else None
        )

        event_identity_tuples.append(
            (event_src, source_event_id, raw_hash, _datetime_to_utc_micros(event_ts))
        )

        event_refs.append(
            EventRefData(
                event_source=event_src,
                source_event_id=source_event_id,
                raw_event_hash=raw_hash,
                event_timestamp=event_ts,
                source_ip=source_ip,
                destination_port=dest_port,
                user_identifier=user_id,
            )
        )

    # 2. Establish stable, LLM-independent deterministic idempotency key (no UUID fallback)
    idempotency_key = state.get("idempotency_key")
    if not idempotency_key:
        det_res = state.get("detection_result")
        det_rule_id = (
            det_res.get("primary_rule_id")
            if isinstance(det_res, dict) and det_res.get("primary_rule_id")
            else None
        )
        idempotency_key = compute_incident_idempotency_key(
            event_identity_tuples,
            deterministic_rule_id=str(det_rule_id) if det_rule_id else None,
        )

    # 3. Build validated DTO
    raw_threat = state.get("threat_intel")
    if isinstance(raw_threat, dict):
        threat_dict = dict(raw_threat)
    elif raw_threat is None:
        threat_dict = {}
    else:
        threat_dict = {"data": raw_threat}

    if "risk_policy_version" in state:
        threat_dict["risk_policy_version"] = str(state["risk_policy_version"])
    if "risk_breakdown" in state:
        bd = state["risk_breakdown"]
        threat_dict["risk_breakdown"] = dict(bd) if hasattr(bd, "items") else bd
    batch_fingerprint = compute_canonical_batch_fingerprint(anomalies)
    threat_dict["batch_fingerprint"] = batch_fingerprint

    incident_dto = IncidentCreate(
        incident_id=candidate_incident_id,
        idempotency_key=idempotency_key,
        timestamp=now_utc,
        attack_classification=str(state.get("attack_classification") or "Unknown"),
        risk_score=int(state.get("risk_score", 0)),
        risk_category=str(state.get("risk_category") or "Low"),
        mitigation_plan=list(state.get("mitigation_plan") or []),
        threat_intel=threat_dict,
        anomalous_events_count=len(state.get("anomalies", [])),
        status="NEW",
        event_refs=event_refs,
        actor=str(state.get("actor") or "zylar-pipeline"),
        correlation_id=str(state.get("correlation_id") or ""),
    )

    # If persistence is deferred (e.g. caller manages atomic boundary with checkpoint),
    # return the validated incident DTO without committing or opening UnitOfWork.
    if state.get("defer_persistence"):
        timestamp_str = incident_dto.timestamp.isoformat().replace("+00:00", "Z")
        raw_bd = threat_dict.get("risk_breakdown", {})
        report_content = {
            "incident_id": candidate_incident_id,
            "timestamp": timestamp_str,
            "attack_classification": incident_dto.attack_classification,
            "risk_category": incident_dto.risk_category,
            "risk_score": incident_dto.risk_score,
            "risk_policy_version": str(threat_dict.get("risk_policy_version", "risk-policy-v1")),
            "risk_breakdown": dict(raw_bd) if hasattr(raw_bd, "items") else raw_bd,
            "batch_fingerprint": batch_fingerprint,
            "threat_intel": incident_dto.threat_intel,
            "mitigation_plan": incident_dto.mitigation_plan,
            "anomalous_events_count": incident_dto.anomalous_events_count,
            "idempotency_key": idempotency_key,
        }
        return {
            "incident_id": candidate_incident_id,
            "report_content": report_content,
            "incident_dto": incident_dto,
            "contributing_ips": state.get("contributing_ips"),
            "contributing_users": state.get("contributing_users"),
        }

    # Immediate persistence path (explicit commit required by UnitOfWork contract)
    with UnitOfWork() as uow:
        result = uow.persist_incident_lifecycle(
            incident_dto,
            source_ips=state.get("contributing_ips"),
            user_identifiers=state.get("contributing_users"),
        )
        uow.commit()

    authoritative_id = result.incident.incident_id
    if not result.created:
        logger.info(
            "Replay detected for idempotency key '%s'; reusing existing incident '%s'",
            idempotency_key,
            authoritative_id,
        )

    timestamp_str = result.incident.timestamp.isoformat().replace("+00:00", "Z")
    persisted_threat = (
        result.incident.threat_intel if isinstance(result.incident.threat_intel, dict) else {}
    )

    persisted_bd = persisted_threat.get("risk_breakdown", state.get("risk_breakdown", {}))
    report_content = {
        "incident_id": authoritative_id,
        "timestamp": timestamp_str,
        "attack_classification": result.incident.attack_classification,
        "risk_category": result.incident.risk_category,
        "risk_score": result.incident.risk_score,
        "risk_policy_version": str(
            persisted_threat.get(
                "risk_policy_version", state.get("risk_policy_version", "risk-policy-v1")
            )
        ),
        "risk_breakdown": dict(persisted_bd) if hasattr(persisted_bd, "items") else persisted_bd,
        "batch_fingerprint": str(persisted_threat.get("batch_fingerprint", batch_fingerprint)),
        "threat_intel": result.incident.threat_intel,
        "mitigation_plan": result.incident.mitigation_plan,
        "anomalous_events_count": result.incident.anomalous_events_count,
        "idempotency_key": idempotency_key,
    }

    save_report_artifacts(report_content, result.incident.mitigation_plan)
    return {"incident_id": authoritative_id, "report_content": report_content}
