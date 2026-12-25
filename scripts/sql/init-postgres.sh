#!/bin/bash
set -euo pipefail

echo "Initializing Zylar PostgreSQL database roles..."

# Fail closed when ZYLAR_ENVIRONMENT is unset, empty, or whitespace-only so
# staging/production deployments can never silently fall back to development passwords.
if [[ -z "${ZYLAR_ENVIRONMENT+x}" || -z "${ZYLAR_ENVIRONMENT//[[:space:]]/}" ]]; then
  echo "ERROR: ZYLAR_ENVIRONMENT must be explicitly set (development, test, testing, staging, or production)." >&2
  exit 1
fi

RAW_ENV_NAME="${ZYLAR_ENVIRONMENT}"
ENV_NAME="$(printf '%s' "${RAW_ENV_NAME}" | tr '[:upper:]' '[:lower:]' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
case "${ENV_NAME}" in
  production|staging)
    : "${ZYLAR_MIGRATION_DB_PASSWORD:?ZYLAR_MIGRATION_DB_PASSWORD must be set in ${ENV_NAME}}"
    : "${ZYLAR_APP_DB_PASSWORD:?ZYLAR_APP_DB_PASSWORD must be set in ${ENV_NAME}}"
    : "${ZYLAR_READ_DB_PASSWORD:?ZYLAR_READ_DB_PASSWORD must be set in ${ENV_NAME}}"
    MIG_PW="${ZYLAR_MIGRATION_DB_PASSWORD}"
    APP_PW="${ZYLAR_APP_DB_PASSWORD}"
    READ_PW="${ZYLAR_READ_DB_PASSWORD}"
    ;;
  development|test|testing)
    MIG_PW="${ZYLAR_MIGRATION_DB_PASSWORD:-dev_migration_pass_123}"
    APP_PW="${ZYLAR_APP_DB_PASSWORD:-dev_app_pass_123}"
    READ_PW="${ZYLAR_READ_DB_PASSWORD:-dev_read_pass_123}"
    ;;
  *)
    echo "ERROR: Invalid ZYLAR_ENVIRONMENT '${RAW_ENV_NAME}'." >&2
    exit 1
    ;;
esac

# Validate PostgreSQL identifiers passed to psql flags so values cannot inject options.
validate_pg_ident() {
  local label="$1"
  local raw="$2"
  if [[ -z "${raw}" || "${raw}" == -* || ! "${raw}" =~ ^[A-Za-z_][A-Za-z0-9_]{0,62}$ ]]; then
    echo "ERROR: Invalid ${label}." >&2
    exit 1
  fi
}

validate_pg_ident "POSTGRES_USER" "${POSTGRES_USER:-}"
validate_pg_ident "POSTGRES_DB" "${POSTGRES_DB:-}"

# Reject empty passwords and ASCII control characters (incl. CR, LF, TAB, NUL)
# before feeding psql \set over stdin so control chars cannot break out of \set.
validate_role_password() {
  local label="$1"
  local raw="$2"
  if [[ -z "${raw}" || -z "${raw//[[:space:]]/}" ]]; then
    echo "ERROR: ${label} must not be empty or whitespace-only." >&2
    exit 1
  fi
  if [[ "${raw}" == *$'\n'* || "${raw}" == *$'\r'* || "${raw}" == *$'\t'* ]]; then
    echo "ERROR: ${label} contains disallowed control characters." >&2
    exit 1
  fi
  # Append sentinel 'X' so command substitution never strips trailing control chars
  local cleaned
  cleaned="$(LC_ALL=C printf '%sX' "${raw}" | LC_ALL=C tr -d '\001-\037\177')"
  if [[ "${cleaned}" != "${raw}X" ]]; then
    echo "ERROR: ${label} contains disallowed control characters." >&2
    exit 1
  fi
}

validate_production_password_strength() {
  local label="$1"
  local raw="$2"
  if [[ "${#raw}" -lt 16 ]]; then
    echo "ERROR: ${label} must be at least 16 characters in ${ENV_NAME}." >&2
    exit 1
  fi
  local lower
  lower="$(printf '%s' "${raw}" | tr '[:upper:]' '[:lower:]')"
  case "${lower}" in
    dev_migration_pass_123|dev_app_pass_123|dev_read_pass_123|change-me|changeme|password|admin|postgres|root|secret|12345678)
      echo "ERROR: ${label} must not use a known placeholder password in ${ENV_NAME}." >&2
      exit 1
      ;;
  esac
}

# Escape backslashes first (psql \set decodes backslashes inside quoted args),
# then single quotes, and feed via stdin so passwords never appear in /proc/<pid>/cmdline.
sql_escape() {
  local raw="$1"
  raw="${raw//\\/\\\\}"
  printf '%s' "${raw//\'/\'\'}"
}

validate_role_password "ZYLAR_MIGRATION_DB_PASSWORD" "${MIG_PW}"
validate_role_password "ZYLAR_APP_DB_PASSWORD" "${APP_PW}"
validate_role_password "ZYLAR_READ_DB_PASSWORD" "${READ_PW}"

if [[ "${ENV_NAME}" == "production" || "${ENV_NAME}" == "staging" ]]; then
  validate_production_password_strength "ZYLAR_MIGRATION_DB_PASSWORD" "${MIG_PW}"
  validate_production_password_strength "ZYLAR_APP_DB_PASSWORD" "${APP_PW}"
  validate_production_password_strength "ZYLAR_READ_DB_PASSWORD" "${READ_PW}"
  if [[ "${MIG_PW}" == "${APP_PW}" || "${MIG_PW}" == "${READ_PW}" || "${APP_PW}" == "${READ_PW}" ]]; then
    echo "ERROR: Role passwords must be distinct in ${ENV_NAME}." >&2
    exit 1
  fi
fi

# Note: Runs BEFORE Alembic migrations on fresh volume init.
# Post-migration least-privilege table/column grants are applied by the dedicated
# one-shot 'grant-roles' service after 'alembic upgrade head' completes.
# Use `psql -X` (--no-psqlrc) to prevent arbitrary rc-file execution.
{
  printf "\\set migration_password '%s'\n" "$(sql_escape "${MIG_PW}")"
  printf "\\set app_password '%s'\n" "$(sql_escape "${APP_PW}")"
  printf "\\set read_password '%s'\n" "$(sql_escape "${READ_PW}")"
  cat /scripts/sql/00_init_roles.sql
} | psql -X -v ON_ERROR_STOP=1 --username "${POSTGRES_USER}" --dbname "${POSTGRES_DB}"

echo "Zylar PostgreSQL initial roles created successfully."
