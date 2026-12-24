"""Bounded LLM resilience primitives: circuit breaker, deadline runner, telemetry sanitizer, and Ollama client.

Timeout vs overall execution deadline note:
  `httpx.Timeout(connect, read, write, pool)` bounds individual socket phases — it is NOT a
  guaranteed total wall-clock execution deadline if a server trickles bytes slowly or stalls
  across multiple calls. `run_with_deadline()` enforces a bounded wall-clock wait using a daemon
  thread, **with the explicit limitation that abandoning a waiting thread in Python does NOT
  terminate underlying Ollama model execution or network I/O on the server side**.
"""

from __future__ import annotations

import re
import threading
import time
from collections.abc import Callable
from typing import Any

import httpx
import ollama

from zylar.core.settings import Settings

_UNTRUSTED_TAG_RE = re.compile(r"</?\s*untrusted_telemetry[^>]*>", re.IGNORECASE)
# Strip ASCII controls (0x00-0x1f except space, 0x7f), C1 controls (0x80-0x9f), and BiDi overrides/isolates
_DISALLOWED_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")


class CircuitBreakerOpenError(RuntimeError):
    """Raised when the local Ollama circuit breaker is open and fast-failing calls."""


class LLMCapacityExhaustedError(RuntimeError):
    """Raised when the bounded in-flight LLM execution capacity is full.

    Because abandoning a waiting Python thread does NOT stop underlying model execution,
    capacity remains occupied until the underlying thread terminates.
    """


DEFAULT_MAX_IN_FLIGHT_LLM_CALLS = 2
_llm_inflight_semaphore = threading.BoundedSemaphore(DEFAULT_MAX_IN_FLIGHT_LLM_CALLS)


def get_llm_inflight_semaphore() -> threading.BoundedSemaphore:
    """Returns the process-wide bounded semaphore limiting concurrent LLM execution threads."""
    return _llm_inflight_semaphore


class CircuitBreaker:
    """Thread-safe in-process circuit breaker with probe-token fencing for HALF_OPEN."""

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
        self._half_open_token: int | None = None
        self._next_token: int = 1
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
                self._half_open_token = None
            return self._state

    def acquire_probe(self) -> tuple[bool, int | None]:
        """Single admission boundary returning `(allowed, probe_token)`.

        In `HALF_OPEN`, exactly one caller receives a non-None `probe_token`.
        Callers MUST pass that token to `record_success`, `record_failure`, or
        `release_half_open_probe` so a stale/abandoned caller cannot clobber a newer probe.
        """
        with self._lock:
            if self._state == "CLOSED":
                return True, None
            if self._state == "OPEN":
                if (time.monotonic() - self._opened_at) >= self._cooldown_seconds:
                    self._state = "HALF_OPEN"
                    self._half_open_in_flight = True
                    token = self._next_token
                    self._next_token += 1
                    self._half_open_token = token
                    return True, token
                return False, None
            # HALF_OPEN: allow exactly one probe request at a time
            if not self._half_open_in_flight:
                self._half_open_in_flight = True
                token = self._next_token
                self._next_token += 1
                self._half_open_token = token
                return True, token
            return False, None

    def allow_request(self) -> bool:
        """Backward-compatible boolean wrapper around `acquire_probe()`."""
        allowed, _ = self.acquire_probe()
        return allowed

    def record_success(self, probe_token: int | None = None) -> None:
        with self._lock:
            if probe_token is not None:
                if self._state != "HALF_OPEN" or self._half_open_token != probe_token:
                    return
            elif self._state != "CLOSED":
                return
            self._consecutive_failures = 0
            self._state = "CLOSED"
            self._half_open_in_flight = False
            self._half_open_token = None
            self._opened_at = 0.0

    def record_failure(self, probe_token: int | None = None) -> None:
        with self._lock:
            if probe_token is not None:
                if self._state != "HALF_OPEN" or self._half_open_token != probe_token:
                    return
            elif self._state != "CLOSED":
                return
            self._consecutive_failures += 1
            if self._state == "HALF_OPEN" or self._consecutive_failures >= self._failure_threshold:
                self._state = "OPEN"
                self._half_open_in_flight = False
                self._half_open_token = None
                self._opened_at = time.monotonic()

    def release_half_open_probe(self, probe_token: int | None = None) -> None:
        """Releases an unused HALF_OPEN probe slot without tripping OPEN."""
        with self._lock:
            if (
                probe_token is None
                or self._state != "HALF_OPEN"
                or self._half_open_token != probe_token
            ):
                return
            self._half_open_in_flight = False
            self._half_open_token = None

    def reset(self) -> None:
        with self._lock:
            self._state = "CLOSED"
            self._half_open_in_flight = False
            self._half_open_token = None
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


def remaining_deadline_seconds(deadline_monotonic: float | None) -> float | None:
    """Returns positive seconds remaining until `deadline_monotonic`, or raises `TimeoutError`."""
    if deadline_monotonic is None:
        return None
    remaining = deadline_monotonic - time.monotonic()
    if remaining <= 0.0:
        raise TimeoutError("Total LLM enrichment deadline exhausted.")
    return remaining


def run_with_deadline[T](
    fn: Callable[[], T],
    deadline_monotonic: float,
    *,
    max_in_flight_semaphore: threading.BoundedSemaphore | None = None,
) -> T:
    """Runs `fn` in a daemon thread under bounded in-flight capacity and waits until `deadline_monotonic`.

    IMPORTANT: Raising `TimeoutError` here unblocks the caller promptly when a slow server
    trickles bytes past per-phase socket timeouts, **but does NOT terminate the underlying
    worker thread or Ollama model generation on the server side**.
    To prevent unbounded accumulation of abandoned threads, the bounded in-flight semaphore
    slot is acquired before spawning the thread and released ONLY in the worker thread's
    `finally` block after underlying execution actually terminates.
    """
    remaining = remaining_deadline_seconds(deadline_monotonic)
    assert remaining is not None

    sem = max_in_flight_semaphore if max_in_flight_semaphore is not None else _llm_inflight_semaphore
    if not sem.acquire(blocking=False):
        raise LLMCapacityExhaustedError(
            "Bounded in-flight LLM call capacity exhausted (previous call(s) still draining)."
        )

    done = threading.Event()
    outcome: dict[str, Any] = {}

    def _target() -> None:
        try:
            outcome["value"] = fn()
        except BaseException as exc:
            outcome["error"] = exc
        finally:
            try:
                sem.release()
            finally:
                done.set()

    try:
        worker = threading.Thread(target=_target, name="zylar-llm-call", daemon=True)
        worker.start()
    except BaseException:
        sem.release()
        raise

    if not done.wait(timeout=remaining):
        raise TimeoutError(
            "Overall LLM execution deadline exceeded (underlying call may still be draining)."
        )
    if "error" in outcome:
        raise outcome["error"]
    return outcome["value"]


def build_ollama_client(
    settings: Settings, *, remaining_deadline_seconds: float | None = None
) -> Any:
    """Constructs an `ollama.Client` with per-phase connect/read/write/pool HTTP timeouts.

    Note: `httpx.Timeout` bounds individual transport phases; combine with `run_with_deadline()`
    to enforce an overall caller wall-clock deadline.
    """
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
