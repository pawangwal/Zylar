"""Shared fail-closed isolation, credential redaction, and subprocess safety helpers for M10.1 drills/demo.

These helpers provide:
- SQLAlchemy `make_url()` parsing rejecting libpq query/env overrides, multi-host specs, and Unix sockets.
- Positive Docker container ownership verification (labels + loopback mapped port) beyond DB naming.
- Allowlisted child environments (never leaking parent `ZYLAR_*` or `PG*` secrets).
- Restricted-permission `PGPASSFILE` creation with libpq escaping and no `PGPASSWORD` usage.
- Redaction of URL userinfo, query-string secrets, auth headers, KV secrets, and literal secret values.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from sqlalchemy.engine import URL, make_url

LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})

DISALLOWED_DB_NAMES: frozenset[str] = frozenset(
    {"", "zylar_db", "postgres", "template0", "template1"}
)

DISALLOWED_DB_TOKENS: tuple[str, ...] = ("prod", "production", "staging", "live")

FORBIDDEN_QUERY_PARAMS: frozenset[str] = frozenset(
    {
        "host",
        "hostaddr",
        "port",
        "dbname",
        "database",
        "service",
        "servicefile",
        "passfile",
        "target_session_attrs",
        "sslkey",
        "sslpassword",
        "sslcert",
        "sslrootcert",
        "sslcrl",
        "sslcrldir",
        "options",
        "user",
        "password",
    }
)

FORBIDDEN_PG_ENV_VARS: tuple[str, ...] = (
    "PGHOST",
    "PGHOSTADDR",
    "PGPORT",
    "PGDATABASE",
    "PGSERVICE",
    "PGSERVICEFILE",
    "PGSYSCONFDIR",
    "PGPASSFILE",
    "PGPASSWORD",
    "PGSSLPASSWORD",
    "PGOPTIONS",
    "PGUSER",
    "PGSSLKEY",
    "PGSSLCERT",
    "PGSSLROOTCERT",
    "PGSSLCRL",
    "PGSSLCRLDIR",
    "PGTARGETSESSIONATTRS",
    "PGLOADBALANCEHOSTS",
)

_ALLOWLISTED_CHILD_ENV_KEYS: tuple[str, ...] = (
    "PATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "HOME",
    "USERPROFILE",
    "SYSTEMROOT",
    "WINDIR",
    "TEMP",
    "TMP",
    "TMPDIR",
    "PYTHONPATH",
)

_PG_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")

DRILL_ISOLATION_LABEL_KEY = "zylar.drill.isolation"
DRILL_RUN_ID_LABEL_KEY = "zylar.drill.run_id"


def validate_pg_identifier(value: str, label: str = "identifier") -> str:
    """Validates a PostgreSQL identifier (database, user, role) to prevent flag/SQL injection."""
    clean = (value or "").strip()
    if not clean or clean.startswith("-") or not _PG_IDENT_RE.fullmatch(clean):
        raise ValueError(
            f"Safety violation: invalid PostgreSQL {label} (must match {_PG_IDENT_RE.pattern})."
        )
    return clean


def validate_no_libpq_env_overrides(env: Mapping[str, str] | None = None) -> None:
    """Fails closed if inherited libpq `PG*` environment variables could redirect connections or leak creds."""
    source = os.environ if env is None else env
    present = [var for var in FORBIDDEN_PG_ENV_VARS if (source.get(var) or "").strip()]
    if present:
        raise RuntimeError(
            f"Safety violation: inherited libpq override env var(s) are forbidden: {present}."
        )


def parse_and_validate_db_url(
    raw_url: str,
    *,
    allow_sqlite: bool = False,
    require_loopback: bool = True,
    allowed_db_prefixes: tuple[str, ...] = (),
    disallowed_db_names: frozenset[str] = DISALLOWED_DB_NAMES,
    env: Mapping[str, str] | None = None,
) -> URL:
    """Parses a database URL with SQLAlchemy `make_url()` and enforces fail-closed isolation guards."""
    raw = (raw_url or "").strip()
    if not raw:
        raise ValueError("Safety violation: database URL is empty.")

    try:
        parsed = make_url(raw)
    except Exception as exc:
        raise ValueError(f"Safety violation: invalid database URL ({type(exc).__name__}).") from None

    backend = parsed.get_backend_name().lower()
    if backend == "sqlite":
        if not allow_sqlite:
            raise ValueError("Safety violation: SQLite database URL is not permitted here.")
        return parsed

    if backend != "postgresql":
        raise ValueError(f"Safety violation: unsupported database backend '{backend}'.")

    validate_no_libpq_env_overrides(env)

    # Reject libpq query-parameter overrides
    if parsed.query:
        query_keys = {k.strip().lower() for k in parsed.query.keys()}
        blocked = sorted(query_keys & FORBIDDEN_QUERY_PARAMS)
        if blocked:
            raise ValueError(
                f"Safety violation: forbidden PostgreSQL URI query override(s): {blocked}."
            )

    host = (parsed.host or "").strip()
    host_lower = host.lower()
    if "," in host or "%2c" in host_lower or "%2c" in raw.lower().split("?", 1)[0]:
        raise ValueError("Safety violation: multi-host PostgreSQL URLs are forbidden.")
    if not host or host_lower.startswith("/") or "%2f" in host_lower:
        raise ValueError("Safety violation: Unix socket or empty PostgreSQL host is forbidden.")
    if require_loopback and host_lower not in LOOPBACK_HOSTS:
        raise ValueError(
            f"Safety violation: non-loopback PostgreSQL host '{host}' is forbidden for isolated execution."
        )

    db_name = (parsed.database or "").strip()
    if not db_name or "/" in db_name:
        raise ValueError("Safety violation: database name is missing or invalid.")
    validate_pg_identifier(db_name, label="database name")

    db_lower = db_name.lower()
    if db_lower in disallowed_db_names:
        raise ValueError(f"Safety violation: protected database '{db_name}' is forbidden.")
    if any(tok in db_lower for tok in DISALLOWED_DB_TOKENS):
        raise ValueError(
            f"Safety violation: database name '{db_name}' matches a protected environment token."
        )
    if allowed_db_prefixes and not db_lower.startswith(allowed_db_prefixes):
        raise ValueError(
            f"Safety violation: database name '{db_name}' must start with one of {allowed_db_prefixes}."
        )

    if parsed.port is not None and not (1 <= parsed.port <= 65535):
        raise ValueError(f"Safety violation: invalid PostgreSQL port {parsed.port}.")

    if not parsed.username:
        raise ValueError("Safety violation: PostgreSQL username is required.")
    validate_pg_identifier(parsed.username, label="username")

    return parsed


def redact_sensitive_text(
    text: str,
    *,
    extra_secrets: Sequence[str] = (),
    max_len: int = 2000,
) -> str:
    """Delegates redaction to shared `zylar.core.redaction.sanitize_text` (single source of truth)."""
    from zylar.core.redaction import sanitize_text

    return sanitize_text(text, extra_secrets=extra_secrets, max_len=max_len, strip_sql=True)


def redact_db_url(raw_url: str) -> str:
    """Returns a safe redacted string representation of a database URL (IPv6-safe, query-scrubbed)."""
    try:
        parsed = make_url((raw_url or "").strip())
        safe_query = {
            k: ("***" if k.strip().lower() in FORBIDDEN_QUERY_PARAMS else v)
            for k, v in parsed.query.items()
        }
        return parsed.set(query=safe_query).render_as_string(hide_password=True)
    except Exception:
        return "[redacted-database-url]"


def build_allowlisted_child_env(
    *,
    source_env: Mapping[str, str] | None = None,
    extra: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Constructs a minimal allowlisted environment excluding all inherited `ZYLAR_*` and `PG*` secrets."""
    src = os.environ if source_env is None else source_env
    child: dict[str, str] = {}
    for key in _ALLOWLISTED_CHILD_ENV_KEYS:
        val = src.get(key)
        if val is not None:
            child[key] = val
    if extra:
        for k, v in extra.items():
            if k.upper() == "PGPASSWORD":
                raise ValueError("Safety violation: PGPASSWORD must never be set in child environments.")
            child[k] = v
    return child


def escape_pgpass_field(value: str, label: str = "field") -> str:
    """Escapes a single field for libpq `PGPASSFILE` format (`\\` then `:`).

    Rejects CR, LF, and NUL to prevent line injection into `.pgpass`.
    """
    if "\n" in value or "\r" in value or "\x00" in value:
        raise ValueError(f"Safety violation: disallowed control character in PGPASSFILE {label}.")
    return value.replace("\\", "\\\\").replace(":", "\\:")


def write_pgpass_file(
    pgpass_path: Path,
    entries: Sequence[tuple[str, int, str, str, str]],
) -> None:
    """Creates a restricted-permission `PGPASSFILE` (`0o600`, `O_CREAT|O_EXCL|O_NOFOLLOW`) on POSIX.

    Fails closed on native Windows because POSIX mode bits do not enforce NTFS ACLs.
    """
    if os.name != "posix":
        raise RuntimeError(
            "Safety violation: PGPASSFILE creation requires a POSIX environment for enforced 0o600 permissions."
        )

    lines: list[str] = []
    for host, port, database, username, password in entries:
        line = ":".join(
            [
                escape_pgpass_field(host, "host"),
                escape_pgpass_field(str(port), "port"),
                escape_pgpass_field(database, "database"),
                escape_pgpass_field(username, "username"),
                escape_pgpass_field(password, "password"),
            ]
        )
        lines.append(line)

    payload = ("\n".join(lines) + "\n").encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(pgpass_path), flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
    except Exception:
        try:
            pgpass_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def verify_owned_docker_container(
    container_id: str,
    *,
    expected_run_id: str,
    expected_label_key: str = DRILL_ISOLATION_LABEL_KEY,
    expected_run_id_key: str = DRILL_RUN_ID_LABEL_KEY,
    expected_host: str | None = None,
    expected_host_port: int | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> None:
    """Verifies positive Docker container ownership labels (and optional loopback port binding).

    Database names, localhost addresses, env flags, and DB comments alone are never accepted
    as proof of isolation.
    """
    cid = (container_id or "").strip()
    rid = (expected_run_id or "").strip()
    if not cid or cid.startswith("-") or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", cid):
        raise RuntimeError("Safety violation: missing or invalid expected ephemeral container ID.")
    if not rid or not re.fullmatch(r"[A-Za-z0-9_-]{4,64}", rid):
        raise RuntimeError("Safety violation: missing or invalid expected drill run ID.")

    # Verify active Docker context points strictly to a local daemon socket/pipe so a remote
    # context cannot satisfy container labels while callers connect to local loopback.
    try:
        ctx_res = runner(
            ["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
            capture_output=True,
            text=True,
            timeout=10,
            env=build_allowlisted_child_env(),
        )
    except Exception as exc:
        raise RuntimeError(
            f"Safety violation: failed to inspect active Docker context ({type(exc).__name__})."
        ) from None
    if ctx_res.returncode != 0:
        raise RuntimeError(
            "Safety violation: could not verify active Docker context endpoint."
        )
    docker_endpoint = ctx_res.stdout.strip().lower()
    if not (
        docker_endpoint.startswith("unix://")
        or docker_endpoint.startswith("npipe://")
    ):
        raise RuntimeError(
            "Safety violation: refusing non-local Docker context endpoint for loopback database ownership check."
        )

    fmt = (
        f'{{{{index .Config.Labels "{expected_label_key}"}}}}|'
        f'{{{{index .Config.Labels "{expected_run_id_key}"}}}}|'
        f'{{{{json .NetworkSettings.Ports}}}}'
    )
    try:
        res = runner(
            ["docker", "inspect", "--format", fmt, cid],
            capture_output=True,
            text=True,
            timeout=10,
            env=build_allowlisted_child_env(),
        )
    except Exception as exc:
        raise RuntimeError(
            f"Safety violation: failed to inspect ephemeral container ownership ({type(exc).__name__})."
        ) from None

    if res.returncode != 0:
        raise RuntimeError(
            "Safety violation: could not verify ephemeral container ownership via docker inspect."
        )

    parts = res.stdout.strip().split("|", 2)
    if len(parts) != 3:
        raise RuntimeError("Safety violation: unexpected docker inspect ownership output.")

    iso_val, run_val, ports_json = parts
    if iso_val != "true" or run_val != rid:
        raise RuntimeError(
            "Safety violation: container ownership labels do not match expected drill isolation run."
        )

    if expected_host_port is not None:
        try:
            ports = json.loads(ports_json) if ports_json and ports_json != "null" else {}
        except ValueError:
            raise RuntimeError("Safety violation: invalid container port metadata.") from None

        norm_host = (expected_host or "").strip().lower() if expected_host is not None else None
        if norm_host is not None and norm_host not in ("127.0.0.1", "::1"):
            raise RuntimeError(
                "Safety violation: explicit loopback IP literal (127.0.0.1 or ::1) is required "
                "when matching ephemeral container port binding."
            )

        bindings = ports.get("5432/tcp") or []
        matched = False
        for b in bindings:
            hip = str(b.get("HostIp", "")).strip()
            hport = str(b.get("HostPort", "")).strip()
            host_ok = hip == norm_host if norm_host is not None else hip in ("127.0.0.1", "::1")
            if host_ok and hport == str(expected_host_port):
                matched = True
                break
        if not matched:
            raise RuntimeError(
                f"Safety violation: target loopback endpoint '{norm_host or 'loopback'}:{expected_host_port}' "
                "does not match verified ephemeral container port binding."
            )


def safe_subprocess_kwargs(
    *,
    timeout: float,
    env: Mapping[str, str],
) -> dict[str, Any]:
    """Returns standard bounded, non-shell subprocess keyword arguments."""
    if timeout <= 0:
        raise ValueError("subprocess timeout must be positive.")
    return {
        "shell": False,
        "timeout": timeout,
        "env": dict(env),
        "text": True,
    }
