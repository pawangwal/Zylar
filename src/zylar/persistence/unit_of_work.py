from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

from sqlalchemy.orm import Session, sessionmaker

from zylar.persistence.database import get_database_manager, sanitize_error_message
from zylar.persistence.dtos import IncidentCreate, PersistIncidentResult
from zylar.persistence.exceptions import PersistenceError
from zylar.persistence.repositories import (
    CheckpointRepository,
    IncidentRepository,
    OffenderHistoryRepository,
    UserRepository,
    WorkerInstanceRepository,
)

logger = logging.getLogger("zylar.persistence.uow")


class UnitOfWork:
    """Transaction coordinator and session boundary owner for Zylar persistence operations.

    Enforces **explicit commit ownership**:
    - Entering starts a new session and binds repository helpers.
    - Leaving without calling `commit()` **always rolls back** (never silently auto-commits).
    - Exceptions inside the context trigger rollback and discard post-commit actions.
    - Commit failures trigger rollback, discard post-commit actions, and re-raise.
    - Re-entering an already active `UnitOfWork` raises `PersistenceError`.
    - Exiting clears every repository reference (`incidents`, `offenders`, `checkpoints`,
      `users`, `workers`) and closes the underlying session.
    """

    def __init__(self, session_factory: sessionmaker[Session] | None = None) -> None:
        self._session_factory = session_factory
        self._session: Session | None = None
        self._committed: bool = False
        self._post_commit_actions: list[Callable[[], None]] = []
        self.incidents: IncidentRepository | None = None
        self.offenders: OffenderHistoryRepository | None = None
        self.checkpoints: CheckpointRepository | None = None
        self.users: UserRepository | None = None
        self.workers: WorkerInstanceRepository | None = None

    @property
    def session_factory(self) -> sessionmaker[Session] | None:
        """Returns the session factory bound to this UnitOfWork."""
        return self._session_factory

    @property
    def session(self) -> Session:
        """Returns the active SQLAlchemy session owned by this UnitOfWork."""
        if self._session is None:
            raise PersistenceError("UnitOfWork is not active. Use 'with UnitOfWork():' context.")
        return self._session

    def add_post_commit_action(self, action: Callable[[], None]) -> None:
        """Registers a callback to execute strictly after successful transaction commit.

        If the transaction rolls back or commit raises an error, the callback will not execute.
        """
        if self._session is None:
            raise PersistenceError("Cannot register post-commit action: UnitOfWork is not active.")
        if self._committed:
            raise PersistenceError(
                "Cannot register post-commit action: UnitOfWork has already committed."
            )
        self._post_commit_actions.append(action)

    def __enter__(self) -> UnitOfWork:
        if self._session is not None:
            raise PersistenceError("UnitOfWork is already active and cannot be re-entered.")
        if self._session_factory is None:
            self._session_factory = get_database_manager().session_factory
        self._session = self._session_factory()
        self._committed = False
        self._post_commit_actions.clear()
        self.incidents = IncidentRepository(self._session)
        self.offenders = OffenderHistoryRepository(self._session)
        self.checkpoints = CheckpointRepository(self._session)
        self.users = UserRepository(self._session)
        self.workers = WorkerInstanceRepository(self._session)
        return self

    def commit(self) -> None:
        """Commits the active transaction and executes registered post-commit actions."""
        if self._session is None:
            raise PersistenceError("Cannot commit: UnitOfWork is not active.")
        if self._committed:
            raise PersistenceError("Cannot commit: UnitOfWork has already committed.")

        try:
            self._session.commit()
        except Exception:
            self._post_commit_actions.clear()
            try:
                self._session.rollback()
            except Exception as rb_exc:
                logger.warning(
                    "Rollback after failed commit raised %s: %s",
                    type(rb_exc).__name__,
                    sanitize_error_message(rb_exc),
                )
            raise

        self._committed = True
        # Clear repository references immediately on commit so post-commit writes on the
        # same UnitOfWork context fail loudly instead of starting an implicit transaction
        # that would be silently discarded on exit.
        self.incidents = None
        self.offenders = None
        self.checkpoints = None
        self.users = None
        self.workers = None

        # Execute post-commit actions strictly after successful database commit
        actions = list(self._post_commit_actions)
        self._post_commit_actions.clear()
        for action in actions:
            try:
                action()
            except Exception as exc:
                logger.error(
                    "Error executing post-commit action (%s): %s",
                    type(exc).__name__,
                    sanitize_error_message(exc),
                )

    def rollback(self) -> None:
        """Rolls back the active transaction and discards any queued post-commit actions."""
        self._post_commit_actions.clear()
        if self._session is not None:
            self._session.rollback()

    def persist_incident_lifecycle(
        self,
        data: IncidentCreate,
        source_ips: list[str] | None = None,
        user_identifiers: list[str] | None = None,
    ) -> PersistIncidentResult:
        """Atomically persists an incident and updates offender histories in the active transaction.

        Caller MUST call `uow.commit()` explicitly to persist changes.
        If the incident already exists with matching payload (idempotency replay):
          - Returns existing incident with created=False
          - Offender recurrence counts are NOT incremented
        If newly created:
          - Persists incident, event references, risk history, and audit log
          - Atomically increments offender recurrence counts for associated IPs and users
          - Enqueues durable incident persistence metric to be emitted strictly on commit
        """
        if self.incidents is None or self.offenders is None:
            raise PersistenceError("UnitOfWork must be active to persist an incident lifecycle.")

        result = self.incidents.create_incident(data)

        if result.created:
            ips = (
                source_ips
                if source_ips is not None
                else [ref.source_ip for ref in data.event_refs if ref.source_ip]
            )
            users = (
                user_identifiers
                if user_identifiers is not None
                else [ref.user_identifier for ref in data.event_refs if ref.user_identifier]
            )
            if ips or users:
                self.offenders.record_offenses(
                    ips=ips,
                    users=users,
                    risk_score=data.risk_score,
                    timestamp=data.timestamp,
                )

            # Queue metric increment strictly on successful commit
            from zylar.core.metrics import get_metrics_collector

            self.add_post_commit_action(
                lambda: get_metrics_collector().record_incidents_persisted(1)
            )

        return result

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: Any,
    ) -> None:
        if self._session is not None:
            try:
                if not self._committed:
                    try:
                        self.rollback()
                    except Exception as rb_exc:
                        logger.warning(
                            "Rollback on UnitOfWork exit raised %s: %s",
                            type(rb_exc).__name__,
                            sanitize_error_message(rb_exc),
                        )
                        if exc_type is None:
                            raise
            finally:
                self._post_commit_actions.clear()
                try:
                    self._session.close()
                finally:
                    self._session = None
                    self._committed = False
                    self.incidents = None
                    self.offenders = None
                    self.checkpoints = None
                    self.users = None
                    self.workers = None
