"""Shared user-facing error type for the SplitFlap MQTT TLS add-on."""

from __future__ import annotations


class ProvisionError(Exception):
    """An error that is safe and useful to show to the user."""
