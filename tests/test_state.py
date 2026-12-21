from __future__ import annotations

import pytest

from civilization.state import (
    ALLOWED_TRANSITIONS,
    InvalidTransition,
    PipelineStatus,
    can_transition,
    transition,
)


def test_all_statuses_are_known_transition_keys():
    assert set(ALLOWED_TRANSITIONS) == set(PipelineStatus) | {None}


def test_valid_transitions():
    state = {"status": None}
    transition(state, PipelineStatus.RUNNING)
    assert state["status"] == "running"
    transition(state, PipelineStatus.AWAITING_HUMAN_APPROVAL)
    transition(state, PipelineStatus.PUBLISHED)
    assert state["status"] == "published"


def test_failure_transitions_and_retry():
    state = {"status": "running"}
    transition(state, "analyze_failed")
    transition(state, "running")
    transition(state, "build_failed")
    transition(state, "running")
    transition(state, "changes_requested")
    transition(state, "running")
    transition(state, "awaiting_human_approval")
    assert can_transition("awaiting_human_approval", "published")
    assert can_transition("awaiting_human_approval", "running")


def test_invalid_transitions_raise():
    state = {"status": "running"}
    with pytest.raises(InvalidTransition):
        transition(state, "published")
    state = {"status": "analyze_failed"}
    with pytest.raises(InvalidTransition):
        transition(state, "published")
    with pytest.raises(InvalidTransition):
        transition(state, "not_a_real_status")


def test_same_status_is_idempotent():
    state = {"status": "running"}
    transition(state, "running")
    assert state["status"] == "running"
    assert can_transition("running", "running") is True
    assert can_transition("running", None) is False
