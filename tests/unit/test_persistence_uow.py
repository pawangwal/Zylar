from __future__ import annotations

from unittest.mock import MagicMock

import pytest
from sqlalchemy.orm import Session, sessionmaker

from zylar.persistence.dtos import IncidentCreate, PersistIncidentResult
from zylar.persistence.exceptions import PersistenceError
from zylar.persistence.models import IncidentModel
from zylar.persistence.unit_of_work import UnitOfWork


def test_uow_access_outside_context_raises_persistence_error():
    uow = UnitOfWork()
    with pytest.raises(PersistenceError, match="not active"):
        _ = uow.session


def test_uow_lifecycle_rolls_back_on_uncommitted_clean_exit():
    mock_session = MagicMock(spec=Session)
    mock_factory = MagicMock(spec=sessionmaker, return_value=mock_session)

    executed: list[str] = []
    uow = UnitOfWork(session_factory=mock_factory)
    with uow:
        assert uow.session is mock_session
        assert uow.incidents is not None
        assert uow.offenders is not None
        assert uow.checkpoints is not None
        assert uow.users is not None
        assert uow.workers is not None
        uow.add_post_commit_action(lambda: executed.append("never"))

    mock_session.commit.assert_not_called()
    mock_session.rollback.assert_called_once()
    mock_session.close.assert_called_once()
    assert executed == []
    assert uow.incidents is None
    assert uow.offenders is None
    assert uow.checkpoints is None
    assert uow.users is None
    assert uow.workers is None


def test_uow_guards_reentry_and_repeated_commit_and_handles_commit_failure(caplog):
    mock_session = MagicMock(spec=Session)
    mock_factory = MagicMock(spec=sessionmaker, return_value=mock_session)

    uow = UnitOfWork(session_factory=mock_factory)
    with uow:
        with pytest.raises(PersistenceError, match="cannot be re-entered"):
            with uow:
                pass
        uow.commit()
        with pytest.raises(PersistenceError, match="already committed"):
            uow.commit()
        with pytest.raises(PersistenceError, match="already committed"):
            uow.add_post_commit_action(lambda: None)

    # Commit failure rolls back, discards post-commit actions, and re-raises
    failing_session = MagicMock(spec=Session)
    failing_session.commit.side_effect = RuntimeError("db commit dropped")
    failing_factory = MagicMock(spec=sessionmaker, return_value=failing_session)
    executed: list[str] = []
    uow2 = UnitOfWork(session_factory=failing_factory)
    with pytest.raises(RuntimeError, match="db commit dropped"):
        with uow2:
            uow2.add_post_commit_action(lambda: executed.append("must_not_run"))
            uow2.commit()
    assert executed == []
    assert failing_session.rollback.call_count >= 1
    failing_session.close.assert_called_once()
    assert uow2.users is None
    assert uow2.workers is None

    # Post-commit action errors are sanitized before logging
    clean_session = MagicMock(spec=Session)
    clean_factory = MagicMock(spec=sessionmaker, return_value=clean_session)
    uow3 = UnitOfWork(session_factory=clean_factory)
    with caplog.at_level("ERROR"):
        with uow3:
            uow3.add_post_commit_action(
                lambda: (_ for _ in ()).throw(
                    RuntimeError("boom postgresql://u:TopSecretPw99@db/zylar")
                )
            )
            uow3.commit()
    assert "TopSecretPw99" not in caplog.text


def test_uow_lifecycle_rollback_on_exception():
    mock_session = MagicMock(spec=Session)
    mock_factory = MagicMock(spec=sessionmaker, return_value=mock_session)

    uow = UnitOfWork(session_factory=mock_factory)
    with pytest.raises(RuntimeError, match="operation failed"):
        with uow:
            raise RuntimeError("operation failed")

    mock_session.rollback.assert_called_once()
    mock_session.commit.assert_not_called()
    mock_session.close.assert_called_once()


def test_uow_explicit_commit():
    mock_session = MagicMock(spec=Session)
    mock_factory = MagicMock(spec=sessionmaker, return_value=mock_session)

    uow = UnitOfWork(session_factory=mock_factory)
    with uow:
        uow.commit()

    # Commit called once by explicit commit; exit block should not duplicate commit
    mock_session.commit.assert_called_once()
    mock_session.close.assert_called_once()


def test_persist_incident_lifecycle_increments_offenders_on_creation():
    mock_session = MagicMock(spec=Session)
    mock_factory = MagicMock(spec=sessionmaker, return_value=mock_session)

    uow = UnitOfWork(session_factory=mock_factory)
    with uow:
        # Mock repository methods
        mock_inc = MagicMock()
        mock_off = MagicMock()
        uow.incidents = mock_inc
        uow.offenders = mock_off

        dummy_incident = MagicMock(spec=IncidentModel)
        mock_inc.create_incident.return_value = PersistIncidentResult(
            incident=dummy_incident,
            created=True,
            idempotency_key="key-new",
        )

        mock_data = MagicMock(spec=IncidentCreate)
        mock_data.risk_score = 80
        mock_data.timestamp = MagicMock()
        mock_data.event_refs = []

        result = uow.persist_incident_lifecycle(
            mock_data,
            source_ips=["192.168.1.100"],
            user_identifiers=["analyst_evil"],
        )

        assert result.created is True
        mock_inc.create_incident.assert_called_once_with(mock_data)
        mock_off.record_offenses.assert_called_once_with(
            ips=["192.168.1.100"],
            users=["analyst_evil"],
            risk_score=80,
            timestamp=mock_data.timestamp,
        )


def test_persist_incident_lifecycle_does_not_increment_offenders_on_duplicate():
    mock_session = MagicMock(spec=Session)
    mock_factory = MagicMock(spec=sessionmaker, return_value=mock_session)

    uow = UnitOfWork(session_factory=mock_factory)
    with uow:
        mock_inc = MagicMock()
        mock_off = MagicMock()
        uow.incidents = mock_inc
        uow.offenders = mock_off

        dummy_incident = MagicMock(spec=IncidentModel)
        mock_inc.create_incident.return_value = PersistIncidentResult(
            incident=dummy_incident,
            created=False,  # Replay duplicate!
            idempotency_key="key-existing",
        )

        mock_data = MagicMock(spec=IncidentCreate)
        mock_data.event_refs = []

        result = uow.persist_incident_lifecycle(
            mock_data,
            source_ips=["192.168.1.100"],
            user_identifiers=["analyst_evil"],
        )

        assert result.created is False
        mock_inc.create_incident.assert_called_once_with(mock_data)
        # MUST NOT increment offender history on duplicate replay!
        mock_off.record_offenses.assert_not_called()


def test_uow_post_commit_actions_execute_strictly_after_successful_commit():
    mock_session = MagicMock(spec=Session)
    mock_factory = MagicMock(spec=sessionmaker, return_value=mock_session)

    executed: list[str] = []

    uow = UnitOfWork(session_factory=mock_factory)
    with uow:
        uow.add_post_commit_action(lambda: executed.append("action_1"))
        uow.add_post_commit_action(lambda: executed.append("action_2"))
        assert len(executed) == 0  # Not executed before commit
        uow.commit()
        assert executed == ["action_1", "action_2"]

    # Exit should not duplicate post-commit action execution
    assert executed == ["action_1", "action_2"]


def test_uow_post_commit_actions_discarded_on_rollback():
    mock_session = MagicMock(spec=Session)
    mock_factory = MagicMock(spec=sessionmaker, return_value=mock_session)

    executed: list[str] = []

    uow = UnitOfWork(session_factory=mock_factory)
    with pytest.raises(ValueError, match="forced error"):
        with uow:
            uow.add_post_commit_action(lambda: executed.append("never_run"))
            raise ValueError("forced error")

    mock_session.rollback.assert_called_once()
    assert executed == []


def test_persist_incident_lifecycle_emits_metric_only_on_commit():
    from zylar.core.metrics import get_metrics_collector

    collector = get_metrics_collector()
    collector.reset()

    mock_session = MagicMock(spec=Session)
    mock_factory = MagicMock(spec=sessionmaker, return_value=mock_session)

    uow = UnitOfWork(session_factory=mock_factory)
    with uow:
        mock_inc = MagicMock()
        mock_off = MagicMock()
        uow.incidents = mock_inc
        uow.offenders = mock_off

        dummy_incident = MagicMock(spec=IncidentModel)
        mock_inc.create_incident.return_value = PersistIncidentResult(
            incident=dummy_incident,
            created=True,
            idempotency_key="key-created",
        )

        mock_data = MagicMock(spec=IncidentCreate)
        mock_data.risk_score = 75
        mock_data.timestamp = MagicMock()
        mock_data.event_refs = []

        result = uow.persist_incident_lifecycle(mock_data)
        assert result.created is True

        # In-flight transaction: metric MUST NOT be incremented yet
        assert collector._incidents_persisted == 0
        uow.commit()

        # Post-commit: metric incremented exactly once
        assert collector._incidents_persisted == 1


def test_persist_incident_lifecycle_rollback_does_not_increment_metric():
    from zylar.core.metrics import get_metrics_collector

    collector = get_metrics_collector()
    collector.reset()

    mock_session = MagicMock(spec=Session)
    mock_factory = MagicMock(spec=sessionmaker, return_value=mock_session)

    uow = UnitOfWork(session_factory=mock_factory)
    with uow:
        mock_inc = MagicMock()
        mock_off = MagicMock()
        uow.incidents = mock_inc
        uow.offenders = mock_off

        dummy_incident = MagicMock(spec=IncidentModel)
        mock_inc.create_incident.return_value = PersistIncidentResult(
            incident=dummy_incident,
            created=True,
            idempotency_key="key-created",
        )

        mock_data = MagicMock(spec=IncidentCreate)
        mock_data.risk_score = 75
        mock_data.timestamp = MagicMock()
        mock_data.event_refs = []

        result = uow.persist_incident_lifecycle(mock_data)
        assert result.created is True
        assert collector._incidents_persisted == 0

        uow.rollback()
        assert collector._incidents_persisted == 0


def test_persist_incident_lifecycle_replay_does_not_emit_metric():
    from zylar.core.metrics import get_metrics_collector

    collector = get_metrics_collector()
    collector.reset()

    mock_session = MagicMock(spec=Session)
    mock_factory = MagicMock(spec=sessionmaker, return_value=mock_session)

    uow = UnitOfWork(session_factory=mock_factory)
    with uow:
        mock_inc = MagicMock()
        mock_off = MagicMock()
        uow.incidents = mock_inc
        uow.offenders = mock_off

        dummy_incident = MagicMock(spec=IncidentModel)
        mock_inc.create_incident.return_value = PersistIncidentResult(
            incident=dummy_incident,
            created=False,  # Replay duplicate
            idempotency_key="key-duplicate",
        )

        mock_data = MagicMock(spec=IncidentCreate)
        mock_data.event_refs = []

        result = uow.persist_incident_lifecycle(mock_data)
        assert result.created is False
        uow.commit()

        # Duplicate replay must not increment persisted incidents counter
        assert collector._incidents_persisted == 0


def test_user_repository_create_user_savepoint_preserves_outer_transaction():
    """UserRepository.create_user() uses a savepoint so caught ConstraintViolationError keeps earlier outer writes."""
    from datetime import UTC, datetime

    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from zylar.persistence.exceptions import ConstraintViolationError
    from zylar.persistence.models import Base, IPHistoryModel
    from zylar.persistence.repositories import UserRepository

    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(
        engine,
        tables=[Base.metadata.tables["users"], Base.metadata.tables["ip_history"]],
    )
    session_factory = sessionmaker(bind=engine)

    with session_factory() as session:
        UserRepository(session).create_user("existing_op", "hash1", "analyst")
        session.commit()

    with session_factory() as session:
        session.add(
            IPHistoryModel(
                ip_address="198.51.100.77",
                offense_count=1,
                last_seen=datetime(2026, 12, 22, 12, 0, tzinfo=UTC),
                last_risk_score=50,
            )
        )
        session.flush()
        with pytest.raises(ConstraintViolationError, match="already exists"):
            UserRepository(session).create_user("existing_op", "hash2", "analyst")
        session.commit()

    with session_factory() as session:
        assert session.query(IPHistoryModel).count() == 1

    engine.dispose()
