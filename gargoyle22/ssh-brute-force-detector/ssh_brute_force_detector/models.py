"""Shared value objects. Times are UTC Unix seconds."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Event:
    event_id: str
    timestamp: float
    host: str
    ip: str
    username: str
    result: str  # failure or success; only canonical auth outcomes count


@dataclass(frozen=True)
class InputRecord:
    text: str
    event_id: str
    checkpoint: dict
