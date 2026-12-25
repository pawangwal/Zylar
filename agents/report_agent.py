from __future__ import annotations

import datetime
import hashlib
import json
import logging
import os
import re
import stat
import threading
import time
import unicodedata
import uuid
from pathlib import Path
from typing import Any

from fpdf import FPDF, XPos, YPos
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, InterfaceError, OperationalError

from agents.state import AgentState
from zylar.analysis.risk_scoring import parse_valid_port
from zylar.core.llm_resilience import sanitize_untrusted_telemetry_text
from zylar.core.metrics import get_metrics_collector
from zylar.core.redaction import sanitize_exception_message
from zylar.core.settings import get_settings
from zylar.domain.events import (
    compute_incident_idempotency_key,
    compute_legacy_phase9_event_signature,
    compute_legacy_phase9_idempotency_key,
    compute_legacy_phase9_raw_event_hash,
    compute_raw_event_hash,
)
from zylar.persistence.dtos import EventRefData, IncidentCreate
from zylar.persistence.models import ReportArtifactModel
from zylar.persistence.repositories import _is_postgresql_session, _set_local_timeout_ms
from zylar.persistence.unit_of_work import UnitOfWork

logger = logging.getLogger("ZYLAR-ReportAgent")

# Sentinel default; resolved dynamically from Settings.reports_dir so wheel imports
# never create or write directories inside site-packages.
REPORTS_DIR: Path | None = None

_SAFE_REPORT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_HEX_64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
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
PERMANENT_REPORT_ERROR_CODES = frozenset(
    {"UNICODE_GLYPH_UNSUPPORTED", "UNICODE_FONT_UNAVAILABLE"}
)
# Process-local synchronization lock shared between artifact publishers and quiescent
# orphan cleanup. Cross-process cleanup MUST still run strictly in quiescent maintenance
# mode (`quiescent_maintenance=True`) with no active publisher processes.
_ARTIFACT_PUBLISH_LOCK = threading.RLock()
_VENDORED_FONT_PATH = (
    Path(__file__).resolve().parents[1] / "src" / "zylar" / "assets" / "fonts" / "DejaVuSans.ttf"
)
_SYSTEM_DEJAVU_FONT_PATH = Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf")

# Supported script/glyph contract (P10-EXIT-11):
# - Without a Unicode TTF font: ISO-8859-1 (Latin-1) only via PDF built-in Helvetica.
# - With verified Unicode TTF font (e.g. Debian `fonts-dejavu-core` DejaVuSans.ttf):
#   every printable character is verified strictly against the font's cmap table before
#   rendering; unsupported glyphs (e.g., CJK or emoji missing from the font) fail loudly
#   with `UnicodeEncodeError('UNICODE_GLYPH_UNSUPPORTED: ...')` instead of rendering tofu.
# - Complex bidirectional/Indic shaping is NOT claimed supported.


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
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    dir_fd = os.open(str(directory), dir_flags)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def get_reports_dir() -> Path:
    """Returns the unresolved report root path so callers can reject root symlinks/reparse points."""
    if REPORTS_DIR is not None:
        return Path(REPORTS_DIR)
    return Path(get_settings().reports_dir)


def _validate_report_id(report_id: str) -> None:
    if not isinstance(report_id, str) or not _SAFE_REPORT_ID_RE.fullmatch(report_id):
        raise ValueError("Invalid report identifier; must match ^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$.")
    if report_id.split(".", 1)[0].upper() in _WINDOWS_RESERVED_NAMES:
        raise ValueError("Invalid report identifier; reserved device name is forbidden.")


def resolve_safe_report_path(
    report_id: str,
    extension: str,
    base_dir: Path | None = None,
) -> Path:
    """Validates report identifier and resolves a contained, non-symlink path under base_dir."""
    _validate_report_id(report_id)
    ext = extension.strip().lower().lstrip(".")
    if ext not in _ALLOWED_REPORT_EXTS:
        raise ValueError(f"Unsupported report extension '{extension}'.")

    root_raw = base_dir if base_dir is not None else get_reports_dir()
    if _is_reparse_or_symlink(root_raw):
        raise ValueError("Refusing to use symlink/reparse REPORTS_DIR root.")
    root = root_raw.resolve()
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
    """Resolves a full-digest immutable artifact path `<id>/v<N>.<sha256>.<ext>`."""
    _validate_report_id(incident_id)
    if content_version < 1:
        raise ValueError("content_version must be >= 1.")
    ext = extension.strip().lower().lstrip(".")
    if ext not in _ALLOWED_REPORT_EXTS:
        raise ValueError(f"Unsupported report extension '{extension}'.")
    digest = content_sha256.strip().lower()
    if not _HEX_64_RE.fullmatch(digest):
        raise ValueError("content_sha256 must be a 64-character lowercase hex SHA-256 digest.")

    root_raw = base_dir if base_dir is not None else get_reports_dir()
    if _is_reparse_or_symlink(root_raw):
        raise ValueError("Refusing to use symlink/reparse REPORTS_DIR root.")
    root = root_raw.resolve()
    filename = f"v{content_version}.{digest}.{ext}"
    relpath = f"{incident_id}/{filename}"
    inc_dir = root / incident_id
    if _is_reparse_or_symlink(inc_dir):
        raise ValueError("Refusing to access symlink incident report directory.")
    target = inc_dir / filename
    if _is_reparse_or_symlink(target):
        raise ValueError("Refusing to access symlink report target.")
    resolved = target.resolve(strict=False)
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise ValueError("Artifact target escapes REPORTS_DIR containment boundary.") from exc
    return resolved, relpath


def _write_bytes_safely(target: Path, data: bytes, *, no_clobber: bool = False) -> bool:
    """Atomically writes bytes via unique same-directory temp file, fsync, and dir fsync.

    When `no_clobber=True`, refuses to overwrite an existing target (`os.link` atomic
    create on POSIX; safe existence check on Windows). Returns True if this call created
    `target`, False if `target` already existed with identical bytes.
    """
    parent_existed = target.parent.exists()
    target.parent.mkdir(parents=True, exist_ok=True)
    if not parent_existed:
        _fsync_directory_best_effort(target.parent.parent)
    if _is_reparse_or_symlink(target.parent) or _is_reparse_or_symlink(target):
        raise ValueError("Refusing to overwrite symlink/reparse report target.")

    expected_digest = hashlib.sha256(data).hexdigest() if no_clobber else ""
    tmp_name = f".{target.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
    tmp_path = target.parent / tmp_name
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(tmp_path), flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())

        if no_clobber:
            if os.name == "posix":
                try:
                    os.link(tmp_path, target)
                except FileExistsError:
                    tmp_path.unlink(missing_ok=True)
                    if _is_reparse_or_symlink(target):
                        raise ValueError("Refusing to read symlink/reparse artifact target.") from None
                    existing_digest = hashlib.sha256(target.read_bytes()).hexdigest()
                    if existing_digest != expected_digest:
                        raise ValueError("Immutable artifact digest collision detected.") from None
                    return False
                tmp_path.unlink(missing_ok=True)
                _fsync_directory_best_effort(target.parent)
                return True

            # Non-POSIX fallback: check non-existence and verify digest on collision
            if target.exists():
                tmp_path.unlink(missing_ok=True)
                if _is_reparse_or_symlink(target):
                    raise ValueError("Refusing to read symlink/reparse artifact target.")
                existing_digest = hashlib.sha256(target.read_bytes()).hexdigest()
                if existing_digest != expected_digest:
                    raise ValueError("Immutable artifact digest collision detected.")
                return False
            os.replace(tmp_path, target)
            return True

        os.replace(tmp_path, target)
        _fsync_directory_best_effort(target.parent)
        return True
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _resolve_unicode_font() -> Path | None:
    """Resolves a trusted Unicode TTF font.

    Requires a valid 64-character hex `ZYLAR_PDF_FONT_SHA256` whenever `ZYLAR_PDF_FONT_PATH`
    is configured (fail-closed; P10-EXIT-11).
    """
    env_font = os.environ.get("ZYLAR_PDF_FONT_PATH", "").strip()
    env_sha = os.environ.get("ZYLAR_PDF_FONT_SHA256", "").strip().lower()
    if env_font:
        if not env_sha or not _HEX_64_RE.fullmatch(env_sha):
            raise ValueError(
                "ZYLAR_PDF_FONT_SHA256 must be a valid 64-character hex SHA-256 checksum "
                "whenever ZYLAR_PDF_FONT_PATH is configured."
            )
        fp = Path(env_font)
        if not fp.is_file() or _is_reparse_or_symlink(fp):
            raise ValueError("Configured ZYLAR_PDF_FONT_PATH does not exist or is a symlink.")
        actual = hashlib.sha256(fp.read_bytes()).hexdigest().lower()
        if actual != env_sha:
            raise ValueError("Configured ZYLAR_PDF_FONT_PATH failed SHA-256 verification.")
        return fp

    for candidate in (_VENDORED_FONT_PATH, _SYSTEM_DEJAVU_FONT_PATH):
        if candidate.is_file() and not _is_reparse_or_symlink(candidate):
            return candidate
    return None


def _verify_font_glyph_coverage(font_path: Path, text: str) -> None:
    """Verifies every printable code point in `text` exists in `font_path`'s cmap table."""
    from fontTools.ttLib import TTFont

    with TTFont(str(font_path)) as tt:
        cmap = tt.getBestCmap() or {}
    missing: list[str] = []
    seen: set[int] = set()
    for ch in text:
        cp = ord(ch)
        if cp < 0x20 or cp in seen:
            continue
        seen.add(cp)
        if cp not in cmap:
            missing.append(f"U+{cp:04X}")
            if len(missing) >= 8:
                break
    if missing:
        raise UnicodeEncodeError(
            "unicode-font-cmap",
            text,
            0,
            1,
            f"UNICODE_GLYPH_UNSUPPORTED: font lacks glyph(s) for {', '.join(missing)}.",
        )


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
    """Renders incident report PDF with multi_cell wrapping, control stripping, and glyph verification.

    Raises `UnicodeEncodeError` if characters cannot be rendered cleanly with the active font
    (never silently emits missing glyphs or corrupts Unicode).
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
        [
            "ZYLAR INCIDENT REPORT",
            f"Incident ID: {authoritative_id}",
            f"Time: {timestamp_str}",
            f"Classification: {attack_classification}",
            f"Risk: {risk_score} ({risk_category})",
            "Mitigation Plan:",
            *(f"- {s}" for s in steps),
        ]
    )
    font_path = _resolve_unicode_font()

    raw_ts = report_content.get("timestamp")
    try:
        creation_dt = (
            parse_event_timestamp(raw_ts)
            if raw_ts is not None and str(raw_ts).strip()
            else datetime.datetime(1970, 1, 1, tzinfo=datetime.UTC)
        )
    except Exception:
        creation_dt = datetime.datetime(1970, 1, 1, tzinfo=datetime.UTC)

    pdf = FPDF()
    pdf.set_creation_date(creation_dt)
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()
    if font_path is not None:
        _verify_font_glyph_coverage(font_path, all_text)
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


def _apply_artifact_tx_timeouts(
    session: Any,
    *,
    deadline_monotonic: float | None = None,
    default_lock_timeout_ms: int = 5000,
) -> None:
    """Bounds PostgreSQL lock/statement/idle waits so artifact writes cannot stall workers."""
    if not _is_postgresql_session(session):
        return
    lock_ms = default_lock_timeout_ms
    stmt_ms = max(default_lock_timeout_ms, 5000)
    if deadline_monotonic is not None:
        remaining_ms = int((deadline_monotonic - time.monotonic()) * 1000)
        if remaining_ms <= 0:
            raise TimeoutError("Report artifact publication deadline exhausted.")
        lock_ms = max(1, min(lock_ms, remaining_ms))
        stmt_ms = max(1, min(stmt_ms, remaining_ms))
    _set_local_timeout_ms(session, "lock_timeout", lock_ms)
    _set_local_timeout_ms(session, "statement_timeout", stmt_ms)
    _set_local_timeout_ms(session, "idle_in_transaction_session_timeout", 10000)


def _reconcile_artifact_pointer(
    session_factory: Any,
    *,
    incident_id: str,
    fmt: str,
    expected_version: int,
    expected_sha256: str,
    deadline_monotonic: float | None = None,
) -> str:
    """Reconciles an uncertain DB commit on `report_artifacts` via a fresh read session."""
    try:
        with session_factory() as session:
            _apply_artifact_tx_timeouts(session, deadline_monotonic=deadline_monotonic)
            row = session.execute(
                select(ReportArtifactModel).where(
                    ReportArtifactModel.incident_id == incident_id,
                    ReportArtifactModel.format == fmt,
                )
            ).scalar_one_or_none()
            if row is None:
                return "COMMIT_UNCERTAIN"
            if int(row.current_version) == expected_version and row.content_sha256 == expected_sha256:
                return "AVAILABLE"
            if int(row.current_version) > expected_version:
                return "STALE_REJECTED"
            if int(row.current_version) == expected_version and row.content_sha256 != expected_sha256:
                return "CONFLICT"
            return "COMMIT_UNCERTAIN"
    except Exception:
        return "COMMIT_UNCERTAIN"


def publish_report_artifact_atomic(
    *,
    incident_id: str,
    fmt: str,
    data: bytes,
    content_version: int = 1,
    session_factory: Any | None = None,
    base_dir: Path | None = None,
    deadline_monotonic: float | None = None,
) -> dict[str, Any]:
    """Publishes a full-digest immutable artifact with no-clobber write and DB CAS pointer.

    Guarantees (P10-EXIT-09):
    - Full 64-character SHA-256 digest in filename (`<id>/v<N>.<sha256>.<ext>`).
    - Atomic no-clobber creation (never overwrites an existing immutable file).
    - Rejected/stale writers never delete immutable files based on local ownership assumptions;
      orphan cleanup is performed exclusively by bounded DB-verified `reconcile_orphan_report_artifacts()`.
    - Uncertain DB commits are reconciled explicitly via fresh read rather than blindly failing or deleting.
    """
    digest = hashlib.sha256(data).hexdigest()
    target, relpath = resolve_immutable_artifact_path(
        incident_id=incident_id,
        content_version=content_version,
        content_sha256=digest,
        extension=fmt,
        base_dir=base_dir,
    )
    with _ARTIFACT_PUBLISH_LOCK:
        _write_bytes_safely(target, data, no_clobber=True)

        if session_factory is None:
            return {
                "status": "AVAILABLE",
                "relpath": relpath,
                "sha256": digest,
                "version": content_version,
            }

        with session_factory() as session:
            _apply_artifact_tx_timeouts(session, deadline_monotonic=deadline_monotonic)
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
                    try:
                        session.commit()
                    except (OperationalError, InterfaceError, TimeoutError, OSError):
                        status_reconciled = _reconcile_artifact_pointer(
                            session_factory,
                            incident_id=incident_id,
                            fmt=fmt,
                            expected_version=content_version,
                            expected_sha256=digest,
                            deadline_monotonic=deadline_monotonic,
                        )
                        return {
                            "status": status_reconciled,
                            "relpath": relpath,
                            "sha256": digest,
                            "version": content_version,
                        }
                    return {
                        "status": "AVAILABLE",
                        "relpath": relpath,
                        "sha256": digest,
                        "version": content_version,
                    }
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
                return {
                    "status": "STALE_REJECTED",
                    "relpath": row.artifact_relpath,
                    "version": row.current_version,
                }

            if content_version == int(row.current_version):
                if row.status == "AVAILABLE" and row.content_sha256 == digest:
                    session.rollback()
                    return {
                        "status": "IDEMPOTENT_NOOP",
                        "relpath": row.artifact_relpath,
                        "sha256": digest,
                        "version": content_version,
                    }
                if row.status == "AVAILABLE":
                    session.rollback()
                    return {
                        "status": "CONFLICT",
                        "relpath": row.artifact_relpath,
                        "sha256": row.content_sha256,
                        "version": row.current_version,
                    }
                # Previously FAILED/PENDING at this same version -> allow recovery update

            row.status = "AVAILABLE"
            row.current_version = content_version
            row.artifact_relpath = relpath
            row.content_sha256 = digest
            row.artifact_schema_version = ARTIFACT_SCHEMA_VERSION
            row.error_code = None
            try:
                session.commit()
            except (OperationalError, InterfaceError, TimeoutError, OSError):
                status_reconciled = _reconcile_artifact_pointer(
                    session_factory,
                    incident_id=incident_id,
                    fmt=fmt,
                    expected_version=content_version,
                    expected_sha256=digest,
                    deadline_monotonic=deadline_monotonic,
                )
                return {
                    "status": status_reconciled,
                    "relpath": relpath,
                    "sha256": digest,
                    "version": content_version,
                }
            return {
                "status": "AVAILABLE",
                "relpath": relpath,
                "sha256": digest,
                "version": content_version,
            }


def reconcile_orphan_report_artifacts(
    session_factory: Any,
    base_dir: Path | None = None,
    *,
    min_age_seconds: float = 3600.0,
    max_entries: int = 100,
    max_root_entries: int | None = None,
    quiescent_maintenance: bool = False,
) -> dict[str, int]:
    """Bounded, DB-verified cleanup of stale `.tmp` and unreferenced immutable artifact files.

    Safety contract (P10-PR-04 / P10-FINAL-03):
    - Autonomous destructive orphan deletion is **disabled by default**. Callers MUST pass
      `quiescent_maintenance=True` (indicating verified quiescent maintenance with no competing
      publisher processes active) to perform unlinks. Without it, candidate files are only
      counted in `would_delete_*`.
    - `_ARTIFACT_PUBLISH_LOCK` is strictly **process-local** and does NOT provide cross-process
      coordination. Multi-process destructive cleanup MUST run strictly while quiescent.
    - Both root-level directory enumeration (`max_root_entries`, defaulting to `max_entries`)
      and nested file enumeration (`max_entries`) are strictly bounded via `os.scandir()`
      (never sorts full trees).
    - Never follows symlinks/reparse points.
    """
    stats = {
        "root_scanned": 0,
        "scanned": 0,
        "deleted_tmp": 0,
        "deleted_orphan": 0,
        "would_delete_tmp": 0,
        "would_delete_orphan": 0,
        "skipped": 0,
    }
    effective_max_root = max_entries if max_root_entries is None else max_root_entries
    if max_entries <= 0 or effective_max_root <= 0 or min_age_seconds < 0:
        return stats
    root_raw = base_dir if base_dir is not None else get_reports_dir()
    if _is_reparse_or_symlink(root_raw) or not root_raw.exists():
        return stats
    root = root_raw.resolve()
    now_wall = time.time()
    immutable_re = re.compile(r"^v(\d+)\.[0-9a-f]{64}\.(json|pdf)$")

    with os.scandir(root) as root_it:
        for dir_entry in root_it:
            if stats["root_scanned"] >= effective_max_root or stats["scanned"] >= max_entries:
                break
            stats["root_scanned"] += 1
            inc_dir = Path(dir_entry.path)
            try:
                if _is_reparse_or_symlink(inc_dir) or not dir_entry.is_dir(follow_symlinks=False):
                    continue
            except OSError:
                stats["skipped"] += 1
                continue
            if not _SAFE_REPORT_ID_RE.fullmatch(dir_entry.name):
                continue
            with os.scandir(inc_dir) as inc_it:
                for entry_de in inc_it:
                    if stats["scanned"] >= max_entries:
                        break
                    stats["scanned"] += 1
                    entry = Path(entry_de.path)
                    try:
                        if _is_reparse_or_symlink(entry):
                            stats["skipped"] += 1
                            continue
                        st = os.lstat(entry)
                        if not stat.S_ISREG(st.st_mode):
                            stats["skipped"] += 1
                            continue
                        if (now_wall - st.st_mtime) < min_age_seconds:
                            stats["skipped"] += 1
                            continue
                        if entry_de.name.startswith(".") and entry_de.name.endswith(".tmp"):
                            if quiescent_maintenance:
                                with _ARTIFACT_PUBLISH_LOCK:
                                    entry.unlink(missing_ok=True)
                                stats["deleted_tmp"] += 1
                            else:
                                stats["would_delete_tmp"] += 1
                            continue
                        m = immutable_re.match(entry_de.name)
                        if not m:
                            stats["skipped"] += 1
                            continue
                        relpath = f"{dir_entry.name}/{entry_de.name}"
                        fmt = m.group(2)
                        with _ARTIFACT_PUBLISH_LOCK:
                            with session_factory() as session:
                                ref_row = session.execute(
                                    select(ReportArtifactModel.id).where(
                                        ReportArtifactModel.incident_id == dir_entry.name,
                                        ReportArtifactModel.format == fmt,
                                        ReportArtifactModel.artifact_relpath == relpath,
                                    )
                                ).scalar_one_or_none()
                            if ref_row is None:
                                if quiescent_maintenance:
                                    entry.unlink(missing_ok=True)
                                    stats["deleted_orphan"] += 1
                                else:
                                    stats["would_delete_orphan"] += 1
                    except Exception:
                        stats["skipped"] += 1
    return stats


def build_report_content_from_incident(
    incident: Any,
    *,
    fallback_threat_intel: dict[str, Any] | None = None,
    fallback_policy_version: str = "risk-policy-v1",
    fallback_batch_fingerprint: str = "",
) -> dict[str, Any]:
    """Constructs authoritative report JSON content strictly from a persisted IncidentModel.

    Prevents mixing persisted classification/risk fields with conflicting newly generated
    advisory fields during replay or post-enrichment regeneration (P10-EXIT-03).
    """
    raw_ts = incident.timestamp
    if isinstance(raw_ts, datetime.datetime):
        aware_ts = raw_ts.replace(tzinfo=datetime.UTC) if raw_ts.tzinfo is None else raw_ts.astimezone(datetime.UTC)
        timestamp_str = aware_ts.isoformat().replace("+00:00", "Z")
    else:
        timestamp_str = str(raw_ts or "")

    persisted_threat = (
        dict(incident.threat_intel)
        if isinstance(incident.threat_intel, dict)
        else (dict(fallback_threat_intel) if isinstance(fallback_threat_intel, dict) else {})
    )
    persisted_bd = persisted_threat.get("risk_breakdown", {})
    report_ver = int(getattr(incident, "report_content_version", 1) or 1)
    return {
        "incident_id": str(incident.incident_id),
        "timestamp": timestamp_str,
        "attack_classification": str(incident.attack_classification),
        "risk_category": str(incident.risk_category),
        "risk_score": int(incident.risk_score),
        "risk_policy_version": str(
            persisted_threat.get("risk_policy_version", fallback_policy_version)
        ),
        "risk_breakdown": dict(persisted_bd) if hasattr(persisted_bd, "items") else persisted_bd,
        "batch_fingerprint": str(
            persisted_threat.get("batch_fingerprint", fallback_batch_fingerprint)
        ),
        "threat_intel": persisted_threat,
        "mitigation_plan": list(incident.mitigation_plan or []),
        "anomalous_events_count": int(incident.anomalous_events_count or 0),
        "idempotency_key": str(incident.idempotency_key),
        "report_content_version": report_ver,
    }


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
    """Validates strict 64-char hex SHA-256 or delegates to canonical `compute_raw_event_hash()`."""
    raw_hash = event_data.get("raw_event_hash")
    if raw_hash is not None:
        if not isinstance(raw_hash, str) or not _HEX_64_RE.fullmatch(raw_hash.strip()):
            raise ValueError("Invalid raw_event_hash: must be a 64-character hex SHA-256 string.")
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
    *,
    content_version: int = 0,
    is_permanent: bool = False,
    deadline_monotonic: float | None = None,
) -> None:
    """Records a FAILED artifact row without clobbering an AVAILABLE publication.

    For permanent rendering failures (e.g. unsupported Unicode glyphs), records
    `current_version = content_version` so bounded report reconciliation does not
    retry the same version endlessly until content_version advances.
    """
    recorded_version = int(content_version) if is_permanent else 0
    try:
        with session_factory() as session:
            _apply_artifact_tx_timeouts(session, deadline_monotonic=deadline_monotonic)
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
                                current_version=recorded_version,
                                error_code=error_code[:64],
                            )
                        )
                        session.flush()
                    session.commit()
                except IntegrityError:
                    session.rollback()
            elif row.status != "AVAILABLE" and int(row.current_version or 0) <= recorded_version:
                row.status = "FAILED"
                row.current_version = max(int(row.current_version or 0), recorded_version)
                row.error_code = error_code[:64]
                session.commit()
    except Exception as exc:
        logger.warning(
            "Failed to persist artifact failure status for %s/%s (%s): %s",
            incident_id,
            fmt,
            type(exc).__name__,
            sanitize_exception_message(exc, max_len=256),
        )


def save_report_artifacts(
    report_content: dict[str, Any],
    mitigation_plan: list[str] | None = None,
    *,
    content_version: int = 1,
    session_factory: Any | None = None,
    allow_filesystem_only: bool = False,
    deadline_monotonic: float | None = None,
) -> dict[str, str]:
    """Saves JSON and PDF report artifacts atomically via DB-backed `report_artifacts` pointers.

    Normal runtime execution MUST pass `session_factory`. Standalone filesystem-only mode
    requires explicit `allow_filesystem_only=True` (P10-EXIT-03).
    """
    if session_factory is None and not allow_filesystem_only:
        raise ValueError(
            "save_report_artifacts requires an authoritative session_factory; "
            "pass allow_filesystem_only=True only for explicit standalone filesystem mode."
        )

    authoritative_id = str(report_content.get("incident_id", "UNKNOWN"))
    statuses: dict[str, str] = {"json": "FAILED", "pdf": "FAILED"}
    collector = get_metrics_collector()

    # 1. Save JSON report artifact (independent of PDF)
    try:
        json_bytes = json.dumps(
            report_content, indent=4, sort_keys=True, ensure_ascii=False
        ).encode("utf-8")
        if session_factory is not None:
            res_j = publish_report_artifact_atomic(
                incident_id=authoritative_id,
                fmt="json",
                data=json_bytes,
                content_version=content_version,
                session_factory=session_factory,
                deadline_monotonic=deadline_monotonic,
            )
            statuses["json"] = str(res_j["status"])
        else:
            json_path = resolve_safe_report_path(authoritative_id, "json")
            _write_bytes_safely(json_path, json_bytes, no_clobber=False)
            statuses["json"] = "AVAILABLE"
    except Exception as exc:
        logger.warning(
            "Failed to write JSON report artifact (%s): %s",
            type(exc).__name__,
            sanitize_exception_message(exc, max_len=256),
        )
        if session_factory is not None:
            _record_artifact_failure_if_absent(
                session_factory,
                authoritative_id,
                "json",
                type(exc).__name__,
                deadline_monotonic=deadline_monotonic,
            )
    collector.record_report_publication("json", statuses["json"])

    # 2. Save PDF report artifact (independent of JSON; strict Unicode glyph verification)
    try:
        pdf_bytes = render_incident_pdf_bytes(report_content, mitigation_plan)
        if session_factory is not None:
            res_p = publish_report_artifact_atomic(
                incident_id=authoritative_id,
                fmt="pdf",
                data=pdf_bytes,
                content_version=content_version,
                session_factory=session_factory,
                deadline_monotonic=deadline_monotonic,
            )
            statuses["pdf"] = str(res_p["status"])
        else:
            pdf_path = resolve_safe_report_path(authoritative_id, "pdf")
            _write_bytes_safely(pdf_path, pdf_bytes, no_clobber=False)
            statuses["pdf"] = "AVAILABLE"
    except UnicodeEncodeError as u_exc:
        reason = (
            "UNICODE_GLYPH_UNSUPPORTED"
            if "UNICODE_GLYPH_UNSUPPORTED" in str(u_exc)
            else "UNICODE_FONT_UNAVAILABLE"
        )
        statuses["pdf"] = f"FAILED:{reason}"
        logger.warning("Failed to render PDF report artifact (%s).", reason)
        if session_factory is not None:
            _record_artifact_failure_if_absent(
                session_factory,
                authoritative_id,
                "pdf",
                reason,
                content_version=content_version,
                is_permanent=True,
                deadline_monotonic=deadline_monotonic,
            )
    except Exception as exc:
        logger.warning(
            "Failed to render PDF report artifact (%s): %s",
            type(exc).__name__,
            sanitize_exception_message(exc, max_len=256),
        )
        if session_factory is not None:
            _record_artifact_failure_if_absent(
                session_factory,
                authoritative_id,
                "pdf",
                type(exc).__name__,
                deadline_monotonic=deadline_monotonic,
            )
    collector.record_report_publication("pdf", statuses["pdf"])

    return statuses


def generate_report_node(state: AgentState) -> dict[str, Any]:
    """Generates the final incident report as JSON/PDF and optionally defers database persistence."""
    if state.get("attack_classification") == "None":
        return {"incident_id": "None", "report_content": {}}

    candidate_incident_id = f"ZYLAR-INC-{uuid.uuid4().hex[:16].upper()}"
    now_utc = datetime.datetime.now(datetime.UTC)

    # 1. Parse, validate, and canonically deduplicate constituent events (P10-EXIT-06)
    anomalies = state.get("anomalies") or []
    event_refs_by_key: dict[tuple[str, str], EventRefData] = {}
    event_identity_tuples: list[tuple[str, str, str, int]] = []
    legacy_sigs_canonical: list[str] = []
    legacy_sigs_pipe: list[str] = []
    legacy_raw_hashes_by_ref: dict[tuple[str, str], set[str]] = {}

    for a in anomalies:
        raw_hash = extract_or_compute_raw_hash(a)
        event_src = unicodedata.normalize("NFC", extract_event_source(a))
        source_event_id = unicodedata.normalize(
            "NFC", derive_event_reference_id(a, event_src, raw_hash)
        )
        event_ts = parse_event_timestamp(a.get("timestamp"), event_id=source_event_id)
        ts_us = _datetime_to_utc_micros(event_ts)
        source_ip = (
            unicodedata.normalize("NFC", str(a["source_ip"]).strip())
            if a.get("source_ip")
            else None
        )
        dest_port = parse_valid_port(a.get("destination_port"))
        user_id = (
            unicodedata.normalize("NFC", str(a.get("user") or a.get("username")).strip())
            if (a.get("user") or a.get("username"))
            else None
        )

        ref_obj = EventRefData(
            event_source=event_src,
            source_event_id=source_event_id,
            raw_event_hash=raw_hash,
            event_timestamp=event_ts,
            source_ip=source_ip,
            destination_port=dest_port,
            user_identifier=user_id,
        )
        dedup_key = (event_src, source_event_id)
        existing_ref = event_refs_by_key.get(dedup_key)
        if existing_ref is not None:
            if existing_ref != ref_obj:
                raise ValueError(
                    f"Conflicting duplicate event reference '{event_src}:{source_event_id}' in batch."
                )
            continue
        event_refs_by_key[dedup_key] = ref_obj

        event_identity_tuples.append((event_src, source_event_id, raw_hash, ts_us))
        legacy_sigs_canonical.append(
            compute_legacy_phase9_event_signature(
                event_src=event_src,
                source_event_id=source_event_id,
                raw_hash=raw_hash,
                event_ts=event_ts,
                source_ip=source_ip,
                destination_port=dest_port,
                user_identifier=user_id,
            )
        )
        legacy_pipe_hash = compute_legacy_phase9_raw_event_hash(a)
        legacy_raw_hashes_by_ref.setdefault(dedup_key, set()).add(legacy_pipe_hash)
        legacy_sigs_pipe.append(
            compute_legacy_phase9_event_signature(
                event_src=event_src,
                source_event_id=source_event_id,
                raw_hash=legacy_pipe_hash,
                event_ts=event_ts,
                source_ip=source_ip,
                destination_port=dest_port,
                user_identifier=user_id,
            )
        )

    event_refs = sorted(
        event_refs_by_key.values(),
        key=lambda r: (r.event_source, r.source_event_id),
    )

    # 2. Establish stable, LLM-independent deterministic idempotency key (no UUID fallback)
    explicit_key = state.get("idempotency_key")
    det_res = state.get("detection_result")
    det_rule_id = (
        str(det_res.get("primary_rule_id")).strip()
        if isinstance(det_res, dict) and det_res.get("primary_rule_id")
        else None
    )
    classification = str(state.get("attack_classification") or "Unknown")
    if explicit_key:
        idempotency_key = str(explicit_key)
        is_canonical_auto_key = False
        legacy_keys: list[str] = []
    else:
        idempotency_key = compute_incident_idempotency_key(
            event_identity_tuples,
            deterministic_rule_id=det_rule_id,
        )
        is_canonical_auto_key = True
        legacy_keys = sorted(
            {
                compute_legacy_phase9_idempotency_key(classification, legacy_sigs_pipe),
                compute_legacy_phase9_idempotency_key(classification, legacy_sigs_canonical),
            }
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
    if det_rule_id:
        threat_dict["primary_rule_id"] = det_rule_id
    batch_fingerprint = compute_canonical_batch_fingerprint(anomalies)
    threat_dict["batch_fingerprint"] = batch_fingerprint

    # Determine intentional enrichment_status (P10-FINAL-07):
    # - Deferred deterministic ingestion with enrichment enabled -> PENDING
    # - Disabled enrichment or explicitly skipped low-risk/no-anomaly -> SKIPPED
    # - Inline enrichment that succeeded -> COMPLETE (prevent double enrichment)
    llm_status = str(state.get("_llm_status") or "").strip().lower()
    if state.get("defer_enrichment"):
        init_enrichment_status = "PENDING" if get_settings().enrichment_enabled else "SKIPPED"
    elif llm_status == "ok":
        init_enrichment_status = "COMPLETE"
    elif llm_status in ("skipped_low_risk", "skipped_deferred") or not get_settings().enrichment_enabled:
        init_enrichment_status = "SKIPPED"
    else:
        init_enrichment_status = "PENDING"

    incident_dto = IncidentCreate(
        incident_id=candidate_incident_id,
        idempotency_key=idempotency_key,
        timestamp=now_utc,
        attack_classification=classification,
        risk_score=int(state.get("risk_score", 0)),
        risk_category=str(state.get("risk_category") or "Low"),
        mitigation_plan=list(state.get("mitigation_plan") or []),
        threat_intel=threat_dict,
        anomalous_events_count=len(event_refs),
        status="NEW",
        enrichment_status=init_enrichment_status,
        event_refs=event_refs,
        actor=str(state.get("actor") or "zylar-pipeline"),
        correlation_id=str(state.get("correlation_id") or ""),
        is_canonical_auto_key=is_canonical_auto_key,
        legacy_idempotency_keys=legacy_keys,
        legacy_raw_hashes_by_ref=legacy_raw_hashes_by_ref if is_canonical_auto_key else {},
        primary_rule_id=det_rule_id,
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
            "report_content_version": 1,
        }
        return {
            "incident_id": candidate_incident_id,
            "report_content": report_content,
            "incident_dto": incident_dto,
            "contributing_ips": state.get("contributing_ips"),
            "contributing_users": state.get("contributing_users"),
        }

    # Immediate persistence path (explicit commit required by UnitOfWork contract).
    # Extract detached-safe scalar fields and report payload BEFORE commit so custom
    # session factories with default `expire_on_commit=True` never raise DetachedInstanceError.
    provided_sf = state.get("session_factory")
    with UnitOfWork(provided_sf) as uow:
        active_sf = uow.session_factory
        result = uow.persist_incident_lifecycle(
            incident_dto,
            source_ips=state.get("contributing_ips"),
            user_identifiers=state.get("contributing_users"),
        )
        authoritative_id = str(result.incident.incident_id)
        was_created = bool(result.created)
        resolved_ikey = str(result.idempotency_key)
        mitigation_plan_snapshot = list(result.incident.mitigation_plan or [])
        persisted_version = int(getattr(result.incident, "report_content_version", 1) or 1)
        report_content = build_report_content_from_incident(
            result.incident,
            fallback_threat_intel=incident_dto.threat_intel,
            fallback_policy_version=str(state.get("risk_policy_version", "risk-policy-v1")),
            fallback_batch_fingerprint=batch_fingerprint,
        )
        uow.commit()

    if not was_created:
        logger.info(
            "Replay detected for idempotency key '%s'; reusing existing incident '%s'",
            resolved_ikey,
            authoritative_id,
        )

    # Post-commit artifact publication errors are isolated and never fail incident creation.
    try:
        save_report_artifacts(
            report_content,
            mitigation_plan_snapshot,
            content_version=persisted_version,
            session_factory=active_sf,
        )
    except Exception as exc:
        logger.warning(
            "Post-commit report artifact publication failed for %s (%s): %s",
            authoritative_id,
            type(exc).__name__,
            sanitize_exception_message(exc, max_len=256),
        )
    return {"incident_id": authoritative_id, "report_content": report_content}
