"""Pipeline state machine for the Cloud Civilization."""

from __future__ import annotations

from enum import Enum

from .common import CivilizationError


class PipelineStatus(str, Enum):
    """Statuses stored in workspace/<repo>-pipeline.json."""

    RUNNING = "running"
    ANALYZE_FAILED = "analyze_failed"
    AWAITING_BUILDER_WORK_ORDER = "awaiting_builder_work_order"
    BUILD_FAILED = "build_failed"
    CHANGES_REQUESTED = "changes_requested"
    REVIEW_FAILED = "review_failed"
    AWAITING_HUMAN_APPROVAL = "awaiting_human_approval"
    PUBLISHED = "published"


class InvalidTransition(CivilizationError, ValueError):
    """Raised when a pipeline status transition is not allowed."""


ALLOWED_TRANSITIONS: dict[PipelineStatus | None, set[PipelineStatus]] = {
    None: {PipelineStatus.RUNNING},
    PipelineStatus.RUNNING: {
        PipelineStatus.ANALYZE_FAILED,
        PipelineStatus.AWAITING_BUILDER_WORK_ORDER,
        PipelineStatus.BUILD_FAILED,
        PipelineStatus.CHANGES_REQUESTED,
        PipelineStatus.REVIEW_FAILED,
        PipelineStatus.AWAITING_HUMAN_APPROVAL,
    },
    PipelineStatus.ANALYZE_FAILED: {PipelineStatus.RUNNING},
    PipelineStatus.AWAITING_BUILDER_WORK_ORDER: {PipelineStatus.RUNNING},
    PipelineStatus.BUILD_FAILED: {PipelineStatus.RUNNING},
    PipelineStatus.CHANGES_REQUESTED: {PipelineStatus.RUNNING},
    PipelineStatus.REVIEW_FAILED: {PipelineStatus.RUNNING},
    PipelineStatus.AWAITING_HUMAN_APPROVAL: {PipelineStatus.PUBLISHED, PipelineStatus.RUNNING},
    PipelineStatus.PUBLISHED: {PipelineStatus.RUNNING},
}


def coerce_status(value: str | PipelineStatus | None) -> PipelineStatus | None:
    """Convert a raw value into a PipelineStatus (or None for an empty value)."""
    if value is None or value == "":
        return None
    if isinstance(value, PipelineStatus):
        return value
    try:
        return PipelineStatus(value)
    except ValueError as exc:
        raise InvalidTransition(f"Unknown pipeline status: {value!r}") from exc


def can_transition(old: str | PipelineStatus | None, new: str | PipelineStatus) -> bool:
    """Return True when moving from *old* to *new* is allowed."""
    old_status = coerce_status(old)
    new_status = coerce_status(new)
    if new_status is None:
        return False
    if old_status == new_status:
        return True
    return new_status in ALLOWED_TRANSITIONS.get(old_status, set())


def transition(state: dict, new_status: str | PipelineStatus) -> PipelineStatus:
    """Validate and apply a status transition on a pipeline state dict."""
    old_status = coerce_status(state.get("status"))
    new = coerce_status(new_status)
    if new is None:
        raise InvalidTransition("Pipeline status cannot be empty")
    if old_status == new:
        state["status"] = new.value
        return new
    if new not in ALLOWED_TRANSITIONS.get(old_status, set()):
        old_value = old_status.value if old_status else None
        raise InvalidTransition(f"Invalid pipeline transition: {old_value} -> {new.value}")
    state["status"] = new.value
    return new
