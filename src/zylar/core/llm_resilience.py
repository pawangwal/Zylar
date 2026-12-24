"""Bounded LLM resilience primitives: circuit breaker, telemetry framing sanitizer, and Ollama timeouts."""

from __future__ import annotations

import re
import threading
import time
from typing import Any

import httpx
import ollama

from zylar.core.settings import Settings

_UNTRUSTED_TAG_RE = re.compile(r"</?\s*untrusted_telemetry[^>]*>", re.IGNORECASE)
# Strip ASCII controls (0x00-0x1f except space, 0x7f), C1 controls (0x80-0x9f), and BiDi overrides/isolates
_DISALLOWED_CHARS_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]"
)


class CircuitBreakerOpenError(RuntimeError):
    """Raised when the local Ollama circuit breaker is open and fast-failing calls."""


class CircuitBreaker:
    """Thread-safe in-process circuit breaker for advisory LLM enrichment."""

    def __init__(self, failure_threshold: int = 3, cooldown_seconds: float = 30.0) -> None:
        if failure_threshold < 1:
            raise ValueError("failure_threshold must be >= 1.")
        if cooldown_seconds <= 0:
            raise ValueError("cooldown_seconds must be positive.")
        self._failure_threshold = failure_threshold
        self._cooldown_seconds = cooldown_seconds
        self._lock = threading.Lock()
        self._state: str = "CLOSED"  # CLOSED, OPEN, HALF_OPEN
        self._half_open_in_flight: bool = False
        self._consecutive_failures: int = 0
        self._opened_at: float = 0.0

    @property
    def state(self) -> str:
        with self._lock:
            if (
                self._state == "OPEN"
                and (time.monotonic() - self._opened_at) >= self._cooldown_seconds
            ):
                self._state = "HALF_OPEN"
                self._half_open_in_flight = False
            return self._state

    def allow_request(self) -> bool:
        with self._lock:
            if self._state == "CLOSED":
                return True
            if self._state == "OPEN":
                if (time.monotonic() - self._opened_at) >= self._cooldown_seconds:
                    self._state = "HALF_OPEN"
                    self._half_open_in_flight = True
                    return True
                return False
            # HALF_OPEN: allow exactly one probe request at a time
            if not self._half_open_in_flight:
                self._half_open_in_flight = True
                return True
            return False

    def record_success(self) -> None:
        with self._lock:
            self._consecutive_failures = 0
            self._state = "CLOSED"
            self._half_open_in_flight = False
            self._opened_at = 0.0

    def record_failure(self) -> None:
        with self._lock:
            self._consecutive_failures += 1
            if self._state == "HALF_OPEN" or self._consecutive_failures >= self._failure_threshold:
                self._state = "OPEN"
                self._half_open_in_flight = False
                self._opened_at = time.monotonic()

    def release_half_open_probe(self) -> None:
        """Releases an unused HALF_OPEN probe slot on non-transport errors without tripping OPEN."""
        with self._lock:
            if self._state == "HALF_OPEN":
                self._half_open_in_flight = False

    def reset(self) -> None:
        with self._lock:
            self._state = "CLOSED"
            self._half_open_in_flight = False
            self._consecutive_failures = 0
            self._opened_at = 0.0


_shared_breaker: CircuitBreaker | None = None
_breaker_lock = threading.Lock()


def get_llm_circuit_breaker(settings: Settings | None = None) -> CircuitBreaker:
    """Returns the process-wide advisory Ollama circuit breaker."""
    global _shared_breaker
    with _breaker_lock:
        if _shared_breaker is None:
            threshold = settings.ollama_circuit_breaker_failures if settings else 3
            cooldown = settings.ollama_circuit_breaker_cooldown_seconds if settings else 30.0
            _shared_breaker = CircuitBreaker(
                failure_threshold=threshold,
                cooldown_seconds=cooldown,
            )
        return _shared_breaker


def reset_llm_circuit_breaker() -> None:
    """Resets the shared circuit breaker (intended for tests)."""
    global _shared_breaker
    with _breaker_lock:
        _shared_breaker = None


def sanitize_untrusted_telemetry_text(value: Any, max_len: int) -> str:
    """Bounds untrusted telemetry text, strips control/BiDi chars, and neutralizes framing tags."""
    text = str(value if value is not None else "")
    cleaned = _DISALLOWED_CHARS_RE.sub(" ", text)
    cleaned = _UNTRUSTED_TAG_RE.sub("[untrusted_telemetry_tag]", cleaned)
    return cleaned[:max_len]


def build_ollama_client(settings: Settings, *, remaining_deadline_seconds: float | None = None) -> Any:
    """Constructs an `ollama.Client` with bounded connect/read/total HTTP timeouts."""
    connect_t = float(settings.ollama_connect_timeout_seconds)
    read_t = float(settings.ollama_read_timeout_seconds)
    if remaining_deadline_seconds is not None:
        if remaining_deadline_seconds <= 0:
            raise TimeoutError("Total LLM enrichment deadline exhausted.")
        connect_t = min(connect_t, remaining_deadline_seconds)
        read_t = min(read_t, remaining_deadline_seconds)

    timeout = httpx.Timeout(
        connect=connect_t,
        read=read_t,
        write=connect_t,
        pool=connect_t,
    )
    return ollama.Client(
        host=str(settings.ollama_url),
        timeout=timeout,
    )
