"""Reusable Elasticsearch index provisioning and mapping verification for Zylar.

Defines the canonical log index settings and mappings required for deterministic
checkpointed ingestion (`timestamp` as `date`, `event_id.keyword` as `keyword`,
and `_source` enabled) and validates concrete index names and mappings fail-closed.
"""

from __future__ import annotations

import logging
import re
from typing import Any

from elasticsearch import ApiError, Elasticsearch

logger = logging.getLogger("zylar.ingestion.elasticsearch_index")

# Conservative concrete-index naming policy: lowercase alphanumeric start,
# limited to lowercase ASCII letters, digits, '.', '_', and '-' (max 255 bytes).
_CONCRETE_INDEX_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,254}$")
MAX_INDEX_NAME_BYTES = 255
# NormalizedEvent.event_id and PostgreSQL columns (source_event_id, last_processed_id,
# dead_letter_events.event_id) enforce max length 128; 256 >= 128 and matches ES default.
MIN_EVENT_ID_IGNORE_ABOVE = 256
COMPATIBLE_TIMESTAMP_FORMATS = frozenset(
    {
        "strict_date_optional_time",
        "strict_date_optional_time||epoch_millis",
        "date_optional_time",
        "date_optional_time||epoch_millis",
    }
)

# Explicit schema required by ingestion queries (range + ascending sort + search_after)
# and downstream anomaly/classification agents.
ZYLAR_LOG_INDEX_MAPPINGS: dict[str, Any] = {
    "properties": {
        "timestamp": {"type": "date"},
        "event_id": {
            "type": "text",
            "fields": {
                "keyword": {
                    "type": "keyword",
                    "ignore_above": MIN_EVENT_ID_IGNORE_ABOVE,
                }
            },
        },
        "event_type": {"type": "keyword"},
        "source": {"type": "keyword"},
        "source_ip": {"type": "ip"},
        "destination_port": {"type": "integer"},
        "user": {
            "type": "text",
            "fields": {
                "keyword": {
                    "type": "keyword",
                    "ignore_above": MIN_EVENT_ID_IGNORE_ABOVE,
                }
            },
        },
        "status": {"type": "keyword"},
        "details": {"type": "text"},
    }
}

# Single-node development/qualification defaults: 1 primary shard, 0 replicas so
# cluster health stays green on single-node Compose/CI Elasticsearch containers.
ZYLAR_LOG_INDEX_SETTINGS: dict[str, Any] = {
    "number_of_shards": 1,
    "number_of_replicas": 0,
}


def validate_index_name(index_name: str) -> str:
    """Enforce a conservative concrete-index naming policy.

    Rejects empty strings, uppercase characters, ASCII control characters,
    remote-cluster expressions (':'), wildcards ('*', '?'), invalid separators,
    unsupported leading characters ('-', '_', '+', '.'), path traversal ('..'),
    and names exceeding 255 UTF-8 bytes.
    """
    if not isinstance(index_name, str):
        raise ValueError("Elasticsearch index name must be a string.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in index_name):
        raise ValueError("Elasticsearch index name contains disallowed control characters.")
    if index_name != index_name.strip():
        raise ValueError("Elasticsearch index name must not have leading or trailing whitespace.")
    if not index_name:
        raise ValueError("Elasticsearch index name must not be empty.")
    if len(index_name.encode("utf-8")) > MAX_INDEX_NAME_BYTES:
        raise ValueError(
            f"Elasticsearch index name exceeds {MAX_INDEX_NAME_BYTES} UTF-8 bytes."
        )
    if ".." in index_name:
        raise ValueError("Elasticsearch index name must not contain '..'.")
    if not _CONCRETE_INDEX_RE.fullmatch(index_name):
        raise ValueError(
            f"Elasticsearch index name {index_name!r} violates concrete lowercase naming policy."
        )
    return index_name


def validate_index_mapping(mapping_response: dict[str, Any], index_name: str) -> None:
    """Verify cursor fields and _source availability satisfy the ingestion contract."""
    if index_name not in mapping_response:
        raise RuntimeError(
            f"Mapping response did not contain configured index {index_name!r}."
        )
    mappings_obj = mapping_response[index_name].get("mappings", {})
    if not isinstance(mappings_obj, dict):
        raise RuntimeError(f"Index {index_name!r} mappings object is invalid.")

    source_cfg = mappings_obj.get("_source")
    if isinstance(source_cfg, dict) and source_cfg.get("enabled") is False:
        raise RuntimeError(
            f"Incompatible mapping for {index_name!r}: '_source.enabled' must not be false."
        )

    props = mappings_obj.get("properties", {})
    if not isinstance(props, dict):
        raise RuntimeError(f"Index {index_name!r} mappings.properties is invalid.")

    # 1. timestamp: date, indexed, doc_values enabled, ISO-8601 compatible, strict parsing
    ts_prop = props.get("timestamp")
    if not isinstance(ts_prop, dict) or ts_prop.get("type") != "date":
        ts_type = ts_prop.get("type") if isinstance(ts_prop, dict) else None
        raise RuntimeError(
            f"Incompatible mapping for {index_name!r}: field 'timestamp' must have type "
            f"'date', found {ts_type!r}."
        )
    if ts_prop.get("doc_values") is False:
        raise RuntimeError(
            f"Incompatible mapping for {index_name!r}: field 'timestamp' must have "
            "doc_values enabled for range/sort."
        )
    if ts_prop.get("index") is False:
        raise RuntimeError(
            f"Incompatible mapping for {index_name!r}: field 'timestamp' must be "
            "indexed for range queries."
        )
    if ts_prop.get("ignore_malformed") is True:
        raise RuntimeError(
            f"Incompatible mapping for {index_name!r}: field 'timestamp' must not set "
            "ignore_malformed=true."
        )
    ts_format = ts_prop.get("format")
    if ts_format is not None and ts_format not in COMPATIBLE_TIMESTAMP_FORMATS:
        raise RuntimeError(
            f"Incompatible mapping for {index_name!r}: field 'timestamp' format "
            f"{ts_format!r} may break ISO-8601 checkpoint semantics."
        )

    # 2. event_id.keyword: keyword, doc_values enabled, indexed, sufficient ignore_above,
    #    no normalizer, and no synthetic null_value
    event_id_prop = props.get("event_id")
    if isinstance(event_id_prop, dict) and event_id_prop.get("null_value") is not None:
        raise RuntimeError(
            f"Incompatible mapping for {index_name!r}: field 'event_id' must not "
            "define null_value."
        )
    event_id_kw = (
        event_id_prop.get("fields", {}).get("keyword")
        if isinstance(event_id_prop, dict)
        else None
    )
    if not isinstance(event_id_kw, dict) or event_id_kw.get("type") != "keyword":
        kw_type = event_id_kw.get("type") if isinstance(event_id_kw, dict) else None
        raise RuntimeError(
            f"Incompatible mapping for {index_name!r}: field 'event_id.keyword' must have type "
            f"'keyword', found {kw_type!r}."
        )
    if event_id_kw.get("doc_values") is False:
        raise RuntimeError(
            f"Incompatible mapping for {index_name!r}: field 'event_id.keyword' must have "
            "doc_values enabled for sorting."
        )
    if event_id_kw.get("index") is False:
        raise RuntimeError(
            f"Incompatible mapping for {index_name!r}: field 'event_id.keyword' must be indexed."
        )
    if event_id_kw.get("normalizer") is not None:
        raise RuntimeError(
            f"Incompatible mapping for {index_name!r}: field 'event_id.keyword' must not "
            "use a normalizer that alters lexicographical cursor order."
        )
    if event_id_kw.get("null_value") is not None:
        raise RuntimeError(
            f"Incompatible mapping for {index_name!r}: field 'event_id.keyword' must not "
            "define null_value."
        )
    ignore_above = event_id_kw.get("ignore_above")
    if ignore_above is not None and (
        not isinstance(ignore_above, int)
        or isinstance(ignore_above, bool)
        or ignore_above < MIN_EVENT_ID_IGNORE_ABOVE
    ):
        raise RuntimeError(
            f"Incompatible mapping for {index_name!r}: field 'event_id.keyword' ignore_above "
            f"must be >= {MIN_EVENT_ID_IGNORE_ABOVE}, found {ignore_above!r}."
        )


def ensure_elasticsearch_index(
    es: Elasticsearch,
    index_name: str,
    *,
    verify_only: bool = False,
) -> str:
    """Idempotently provision and verify the configured Zylar Elasticsearch index.

    Returns:
        "created" if newly created, or "verified" if already present and compatible.
    """
    name = validate_index_name(index_name)

    exists = bool(es.indices.exists(index=name))
    created = False

    if not exists:
        if verify_only:
            raise RuntimeError(
                f"Configured Elasticsearch index {name!r} does not exist (--verify-only)."
            )
        try:
            es.indices.create(
                index=name,
                settings=ZYLAR_LOG_INDEX_SETTINGS,
                mappings=ZYLAR_LOG_INDEX_MAPPINGS,
            )
            created = True
            logger.info("Created Elasticsearch index '%s' with explicit Zylar mappings.", name)
        except ApiError as exc:
            # Tolerate benign race if another initializer created the index concurrently.
            err_type = ""
            if isinstance(exc.body, dict):
                err_type = str(exc.body.get("error", {}).get("type", ""))
            if err_type == "resource_already_exists_exception":
                logger.info(
                    "Elasticsearch index '%s' already created concurrently; validating mapping.",
                    name,
                )
            else:
                raise

    mapping_resp = es.indices.get_mapping(index=name)
    validate_index_mapping(dict(mapping_resp), name)
    logger.info("Verified required mappings ('timestamp', 'event_id.keyword') on index '%s'.", name)
    return "created" if created else "verified"
