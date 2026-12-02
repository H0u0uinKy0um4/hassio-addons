"""Minimal Supervisor API client used by the SplitFlap TLS add-on."""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Any

import requests

from errors import ProvisionError

DEFAULT_SUPERVISOR_URL = "http://supervisor"
S6_CONTAINER_ENV = Path("/run/s6/container_environment")
MOSQUITTO_SLUG = "core_mosquitto"


def _token_from(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if value:
        return value
    try:
        return (S6_CONTAINER_ENV / name).read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def read_supervisor_token() -> str:
    """Read the Supervisor token from the environment or the s6 environment."""
    for name in ("SUPERVISOR_TOKEN", "HASSIO_TOKEN"):
        token = _token_from(name)
        if token:
            return token
    return ""


class SupervisorClient:
    """Small wrapper around the Supervisor REST API.

    The client never logs request bodies or add-on options: the Mosquitto
    options can contain user passwords.
    """

    def __init__(
        self,
        token: str | None = None,
        base_url: str | None = None,
        session: requests.Session | None = None,
        timeout: int = 30,
    ) -> None:
        self.token = token if token is not None else read_supervisor_token()
        self.base_url = (base_url or os.environ.get("SUPERVISOR_URL", DEFAULT_SUPERVISOR_URL)).rstrip("/")
        self.session = session or requests.Session()
        self.timeout = timeout

    def _request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if not self.token:
            raise ProvisionError(
                "Supervisor API is not reachable: no Supervisor token. "
                "Start this add-on from Home Assistant (Settings > Add-ons), not with docker run."
            )
        url = f"{self.base_url}{path}"
        headers = {"Authorization": f"Bearer {self.token}"}
        try:
            response = self.session.request(
                method,
                url,
                headers=headers,
                json=payload,
                timeout=self.timeout,
            )
        except requests.RequestException as exc:
            raise ProvisionError(
                "Supervisor request failed. Check that Home Assistant Supervisor is running."
            ) from exc

        data: dict[str, Any] | None = None
        try:
            parsed = response.json()
            if isinstance(parsed, dict):
                data = parsed
        except ValueError:
            data = None

        if response.status_code >= 400:
            message = str(data.get("message") or "") if data else ""
            if response.status_code == 404 or "does not exist" in message.lower():
                raise ProvisionError("The requested add-on is not installed in the Supervisor.")
            raise ProvisionError(
                f"Supervisor request failed: {message or f'HTTP {response.status_code}'}."
            )

        if data is None:
            raise ProvisionError("Supervisor returned an invalid response.")
        if data.get("result") == "error":
            message = str(data.get("message") or "unknown error")
            raise ProvisionError(f"Supervisor request failed: {message}")
        payload_data = data.get("data")
        if not isinstance(payload_data, dict):
            if payload_data is None:
                return {}
            raise ProvisionError("Supervisor returned an unexpected response.")
        return payload_data

    def find_mosquitto(self) -> str:
        """Return the installed Mosquitto add-on slug."""
        data = self._request("GET", "/addons")
        addons: Any = data.get("addons") if isinstance(data, dict) else None
        if not isinstance(addons, list):
            addons = data if isinstance(data, list) else []
        installed = [
            addon
            for addon in addons
            if isinstance(addon, dict) and addon.get("installed") is not False
        ]
        for addon in installed:
            if addon.get("slug") == MOSQUITTO_SLUG:
                return MOSQUITTO_SLUG
        for addon in installed:
            haystack = f"{addon.get('slug', '')} {addon.get('name', '')}".lower()
            slug = str(addon.get("slug") or "")
            if slug and "mosquitto" in haystack:
                return slug
        try:
            self.addon_info(MOSQUITTO_SLUG)
            return MOSQUITTO_SLUG
        except ProvisionError:
            raise ProvisionError(
                "Mosquitto broker add-on is not installed. Install it from the add-on store, "
                "start it, then try again."
            ) from None

    def addon_info(self, slug: str) -> dict[str, Any]:
        data = self._request("GET", f"/addons/{slug}/info")
        if not isinstance(data, dict) or not data:
            raise ProvisionError(f"Supervisor returned no information for the add-on {slug}.")
        return data

    def set_addon_options(
        self,
        slug: str,
        options: dict[str, Any],
        network: dict[str, Any] | None = None,
    ) -> None:
        payload: dict[str, Any] = {"options": options}
        if network is not None:
            payload["network"] = network
        self._request("POST", f"/addons/{slug}/options", payload)

    def restart_addon(self, slug: str) -> None:
        self._request("POST", f"/addons/{slug}/restart")

    def wait_until_started(self, slug: str, timeout: float = 60.0) -> None:
        deadline = time.monotonic() + timeout
        last_state = ""
        while time.monotonic() < deadline:
            info = self.addon_info(slug)
            state = str(info.get("state") or "")
            if state == "started":
                return
            if state:
                last_state = state
            if state in {"error", "stopped"}:
                # The add-on may briefly be stopped during a restart; keep
                # polling until the timeout so a normal restart can finish.
                pass
            time.sleep(1)
        raise ProvisionError(
            f"{slug} did not report 'started' within {timeout:.0f}s "
            f"(last state: {last_state or 'unknown'})."
        )
