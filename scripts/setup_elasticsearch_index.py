#!/usr/bin/env python3
"""Zylar Elasticsearch Index Provisioning & Mapping Verification CLI.

Thin CLI entry point wrapping `zylar.ingestion.elasticsearch_index`.
Defaults to verification-only mode in ALL environments; explicit `--allow-create`
is required to create a missing index on fresh installations or isolated CI.
Fails closed on authentication/authorization failures, invalid settings,
disallowed index names, and incompatible mappings, without exposing secrets.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys

from elasticsearch import ApiError, Elasticsearch
from elasticsearch.exceptions import ConnectionError as ESConnectionError
from elasticsearch.exceptions import ConnectionTimeout, TransportError

from zylar.core.security import sanitize_audit_details
from zylar.core.settings import Settings, get_settings
from zylar.ingestion.elasticsearch_index import (
    MAX_INDEX_NAME_BYTES,
    MIN_EVENT_ID_IGNORE_ABOVE,
    ZYLAR_LOG_INDEX_MAPPINGS,
    ZYLAR_LOG_INDEX_SETTINGS,
    ensure_elasticsearch_index,
    validate_index_mapping,
    validate_index_name,
)

__all__ = [
    "MAX_INDEX_NAME_BYTES",
    "MIN_EVENT_ID_IGNORE_ABOVE",
    "ZYLAR_LOG_INDEX_MAPPINGS",
    "ZYLAR_LOG_INDEX_SETTINGS",
    "ensure_elasticsearch_index",
    "main",
    "parse_arguments",
    "validate_index_mapping",
    "validate_index_name",
]

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("zylar.setup_es_index")


def parse_arguments(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Idempotently provision and validate the configured Zylar Elasticsearch index."
    )
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="Verify index existence and mappings without creating the index (default).",
    )
    parser.add_argument(
        "--allow-create",
        action="store_true",
        help="Explicitly authorize index creation for fresh installations or disposable CI.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate settings and index name and print the mapping specification without connecting.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_arguments(argv)
    if args.verify_only and args.allow_create:
        logger.error("Cannot combine --verify-only and --allow-create.")
        return 1

    try:
        settings: Settings = get_settings()
    except Exception as exc:
        logger.error("Invalid Zylar settings (%s).", type(exc).__name__)
        return 1

    try:
        index_name = validate_index_name(settings.elasticsearch_index)
    except Exception as exc:
        logger.error(
            "Invalid Elasticsearch index name (%s): %s",
            type(exc).__name__,
            sanitize_audit_details(str(exc)),
        )
        return 1

    # Always default to verification-only across every environment unless
    # --allow-create is explicitly supplied.
    effective_verify_only = not bool(args.allow_create)

    if args.dry_run:
        spec = {
            "index": index_name,
            "verify_only": effective_verify_only,
            "settings": ZYLAR_LOG_INDEX_SETTINGS,
            "mappings": ZYLAR_LOG_INDEX_MAPPINGS,
        }
        print(json.dumps(spec, indent=2))
        logger.info("Dry run OK for index '%s' (verify_only=%s).", index_name, effective_verify_only)
        return 0

    es: Elasticsearch | None = None
    try:
        es = Elasticsearch(**settings.elasticsearch_client_kwargs)
    except Exception as exc:
        logger.error(
            "Failed to construct Elasticsearch client for index '%s' (error_type=%s).",
            index_name,
            type(exc).__name__,
        )
        return 1

    try:
        status = ensure_elasticsearch_index(es, index_name, verify_only=effective_verify_only)
        logger.info(
            "Elasticsearch index provisioning complete: index='%s' status=%s",
            index_name,
            status,
        )
        return 0
    except (ApiError, ESConnectionError, ConnectionTimeout, TransportError, OSError) as exc:
        status_code = getattr(exc, "status_code", None)
        logger.error(
            "Elasticsearch provisioning failed for index '%s' (error_type=%s, status_code=%s).",
            index_name,
            type(exc).__name__,
            status_code,
        )
        return 1
    except (ValueError, RuntimeError) as exc:
        logger.error(
            "Elasticsearch provisioning failed validation for index '%s': %s",
            index_name,
            sanitize_audit_details(str(exc)),
        )
        return 1
    except Exception as exc:
        logger.error(
            "Elasticsearch provisioning failed unexpectedly for index '%s' (error_type=%s).",
            index_name,
            type(exc).__name__,
        )
        return 1
    finally:
        if es is not None:
            try:
                es.close()
            except Exception as close_exc:
                logger.warning(
                    "Failed to close Elasticsearch client cleanly (error_type=%s).",
                    type(close_exc).__name__,
                )


if __name__ == "__main__":
    sys.exit(main())
