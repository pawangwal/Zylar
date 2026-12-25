"""Global pytest isolation configuration.

Guarantees tests never implicitly load developer `.env` files and fail closed
when operational, overridden, or unverified PostgreSQL connection settings are
inherited via URLs, query parameters, or libpq `PG*` environment variables.

NOTE: URL host/name checks in `validate_test_database_url()` are a fail-closed
guardrail against accidental operational connections — NOT proof of cluster
ownership. Role-mutating and destructive migration tests MUST use dedicated
test-owned ephemeral Docker PostgreSQL clusters verified by ownership labels.
"""

from __future__ import annotations

import os
import urllib.parse

SAFE_UNREACHABLE_DB_URL = (
    "postgresql+psycopg://disposable:unused@127.0.0.1:59999/zylar_never_connect"
)
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_DISALLOWED_DB_TOKENS = ("prod", "production", "staging", "live")
_ALLOWED_DB_PREFIXES = ("zylar_test", "zylar_ci", "zylar_p9", "zylar_ephemeral")
_ALLOWED_DB_SUFFIXES = ("_test", "_ci")
_FORBIDDEN_QUERY_PARAMS = frozenset(
    {
        "host",
        "hostaddr",
        "port",
        "dbname",
        "service",
        "servicefile",
        "passfile",
        "target_session_attrs",
    }
)
_FORBIDDEN_PG_ENV_VARS = (
    "PGHOST",
    "PGHOSTADDR",
    "PGPORT",
    "PGDATABASE",
    "PGSERVICE",
    "PGSERVICEFILE",
)


def validate_test_database_url(url: str) -> None:
    """Fails closed if a test process inherits an operational, overridden, or unverified DB URL.

    Guardrail only (not cluster-ownership proof): rejects query-parameter overrides
    (host/hostaddr/port/dbname/service/servicefile/passfile/target_session_attrs),
    Unix sockets, multi-host specs, non-loopback hosts, and unapproved database names.
    """
    raw = (url or "").strip()
    if raw == SAFE_UNREACHABLE_DB_URL:
        return
    if not raw:
        raise RuntimeError("ZYLAR_DATABASE_URL is empty; refusing test execution.")

    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme.startswith("sqlite"):
        return

    # Reject libpq/psycopg URI query parameters that can silently redirect host/port/db/service
    if parsed.query:
        query_keys = {
            k.strip().lower()
            for k, _ in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        }
        blocked = sorted(query_keys & _FORBIDDEN_QUERY_PARAMS)
        if blocked:
            raise RuntimeError(
                f"Refusing test execution with forbidden PostgreSQL URI query override(s): {blocked}."
            )

    raw_netloc = parsed.netloc
    if "," in raw_netloc or "%2c" in raw_netloc.lower():
        raise RuntimeError(
            "Refusing test execution against multi-host PostgreSQL connection string."
        )

    host = (parsed.hostname or "").strip().lower()
    if host.startswith("/") or host not in _LOOPBACK_HOSTS:
        raise RuntimeError(
            f"Refusing test execution against non-loopback or socket database host '{host or '<empty>'}'."
        )

    db_name = parsed.path.lstrip("/").strip().lower()
    if not db_name or "/" in db_name or db_name == "zylar_db":
        raise RuntimeError(
            f"Refusing test execution against operational/unspecified database '{db_name or '<empty>'}'."
        )
    if any(tok in db_name for tok in _DISALLOWED_DB_TOKENS):
        raise RuntimeError(
            f"Refusing test execution against protected environment database '{db_name}'."
        )
    is_disposable_name = db_name.startswith(_ALLOWED_DB_PREFIXES) or db_name.endswith(
        _ALLOWED_DB_SUFFIXES
    )
    if not is_disposable_name:
        raise RuntimeError(
            f"Refusing test execution against unverified database name '{db_name}'. "
            "Use a loopback disposable database matching zylar_test*/zylar_ci*/zylar_p9*/zylar_ephemeral*. "
            "Note: naming alone is a guardrail, not cluster-ownership proof."
        )


def validate_no_libpq_env_overrides(env: dict[str, str] | os._Environ[str] | None = None) -> None:
    """Fails closed if inherited libpq `PG*` env vars can redirect test database connections."""
    source = os.environ if env is None else env
    present = [var for var in _FORBIDDEN_PG_ENV_VARS if (source.get(var) or "").strip()]
    if present:
        raise RuntimeError(
            f"Refusing test execution with inherited libpq connection override env var(s): {present}."
        )


# Disable implicit `.env` file loading inside pydantic-settings for all pytest processes
os.environ["ZYLAR_DISABLE_ENV_FILE"] = "1"

# Supply safe non-operational defaults only when the test runner has not explicitly set them
os.environ.setdefault("ZYLAR_ENVIRONMENT", "test")
os.environ.setdefault("ZYLAR_ENABLE_INGESTION_SCHEDULER", "false")
os.environ.setdefault("ZYLAR_DATABASE_URL", SAFE_UNREACHABLE_DB_URL)
os.environ.setdefault(
    "ZYLAR_AUTH_SIGNING_KEY",
    "test-ephemeral-signing-key-32-chars-minimum!",
)

# Fail closed immediately on libpq env overrides or operational/unverified DB URLs
validate_no_libpq_env_overrides()
validate_test_database_url(os.environ["ZYLAR_DATABASE_URL"])
if (os.environ.get("ZYLAR_ADMIN_DATABASE_URL") or "").strip():
    validate_test_database_url(os.environ["ZYLAR_ADMIN_DATABASE_URL"])


import pytest  # noqa: E402


@pytest.fixture(autouse=True)
def _reset_global_llm_circuit_breaker() -> None:
    """Prevents process-global LLM circuit-breaker state from leaking across tests."""
    from zylar.core.llm_resilience import reset_llm_circuit_breaker

    reset_llm_circuit_breaker()
