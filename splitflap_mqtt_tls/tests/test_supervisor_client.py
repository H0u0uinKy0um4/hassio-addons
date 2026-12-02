"""Tests for the Supervisor API client and token handling."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest import mock

SHARE = Path(__file__).resolve().parents[1] / "rootfs" / "usr" / "share" / "splitflap_mqtt_tls"
if str(SHARE) not in sys.path:
    sys.path.insert(0, str(SHARE))

import requests

from errors import ProvisionError
from supervisor_client import SupervisorClient


class FakeResponse:
    def __init__(self, status_code: int, payload: object) -> None:
        self.status_code = status_code
        self._payload = payload
        self.text = str(payload)

    def json(self) -> object:
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload


class FakeSession:
    def __init__(self, responses: list[FakeResponse | Exception]) -> None:
        self.responses = list(responses)
        self.calls: list[dict[str, object]] = []

    def request(self, method: str, url: str, **kwargs: object) -> FakeResponse:
        self.calls.append({"method": method, "url": url, **kwargs})
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response


def ok(data: object) -> FakeResponse:
    return FakeResponse(200, {"result": "ok", "data": data})


class SupervisorClientTest(unittest.TestCase):
    def make_client(self, responses: list[FakeResponse | Exception]) -> tuple[SupervisorClient, FakeSession]:
        session = FakeSession(responses)
        client = SupervisorClient(token="test-token", base_url="http://supervisor", session=session)  # type: ignore[arg-type]
        return client, session

    def test_uses_bearer_token(self) -> None:
        client, session = self.make_client(
            [ok({"addons": [{"slug": "core_mosquitto", "installed": True}]})]
        )
        self.assertEqual(client.find_mosquitto(), "core_mosquitto")
        call = session.calls[0]
        self.assertEqual(call["method"], "GET")
        self.assertEqual(call["url"], "http://supervisor/addons")
        self.assertEqual(call["headers"], {"Authorization": "Bearer test-token"})

    def test_missing_token_fails_plainly(self) -> None:
        client = SupervisorClient(token="", base_url="http://supervisor")
        with self.assertRaises(ProvisionError) as caught:
            client.addon_info("core_mosquitto")
        self.assertIn("no Supervisor token", str(caught.exception))

    def test_discovers_mosquitto_by_name_when_slug_differs(self) -> None:
        client, _ = self.make_client(
            [ok({"addons": [{"slug": "local_mosquitto", "name": "Mosquitto broker", "installed": True}]})]
        )
        self.assertEqual(client.find_mosquitto(), "local_mosquitto")

    def test_ignores_explicitly_uninstalled_entries(self) -> None:
        client, _ = self.make_client(
            [
                ok({"addons": [{"slug": "core_mosquitto", "installed": False}]}),
                FakeResponse(404, {"result": "error", "message": "App does not exist"}),
            ]
        )
        with self.assertRaises(ProvisionError) as caught:
            client.find_mosquitto()
        self.assertIn("not installed", str(caught.exception))

    def test_set_options_and_restart_payloads(self) -> None:
        client, session = self.make_client([ok({}), ok({})])
        client.set_addon_options("core_mosquitto", {"certfile": "x"}, network={"8883/tcp": 8883})
        client.restart_addon("core_mosquitto")
        self.assertEqual(session.calls[0]["method"], "POST")
        self.assertEqual(session.calls[0]["url"], "http://supervisor/addons/core_mosquitto/options")
        self.assertEqual(
            session.calls[0]["json"],
            {"options": {"certfile": "x"}, "network": {"8883/tcp": 8883}},
        )
        self.assertEqual(session.calls[1]["url"], "http://supervisor/addons/core_mosquitto/restart")

    def test_wait_for_started_polls_until_running(self) -> None:
        client, session = self.make_client(
            [
                ok({"state": "starting"}),
                ok({"state": "started"}),
            ]
        )
        with mock.patch("supervisor_client.time.sleep", return_value=None):
            client.wait_until_started("core_mosquitto", timeout=5)
        self.assertEqual(len(session.calls), 2)

    def test_wait_timeout_reports_last_state(self) -> None:
        client, _ = self.make_client([ok({"state": "stopped"})] * 2)
        with mock.patch("supervisor_client.time.monotonic", side_effect=[0.0, 1.0, 2.0, 3.0]):
            with mock.patch("supervisor_client.time.sleep", return_value=None):
                with self.assertRaises(ProvisionError) as caught:
                    client.wait_until_started("core_mosquitto", timeout=2)
        self.assertIn("stopped", str(caught.exception))

    def test_http_error_is_wrapped(self) -> None:
        client, _ = self.make_client([FakeResponse(400, {"result": "error", "message": "bad options"})])
        with self.assertRaises(ProvisionError) as caught:
            client.set_addon_options("core_mosquitto", {})
        self.assertIn("bad options", str(caught.exception))

    def test_result_error_is_wrapped(self) -> None:
        client, _ = self.make_client([FakeResponse(200, {"result": "error", "message": "nope"})])
        with self.assertRaises(ProvisionError) as caught:
            client.addon_info("core_mosquitto")
        self.assertIn("nope", str(caught.exception))

    def test_invalid_json_is_reported(self) -> None:
        client, _ = self.make_client([FakeResponse(200, ValueError("not json"))])
        with self.assertRaises(ProvisionError) as caught:
            client.addon_info("core_mosquitto")
        self.assertIn("invalid response", str(caught.exception))

    def test_connection_error_is_wrapped(self) -> None:
        client, _ = self.make_client([requests.ConnectionError("down")])
        with self.assertRaises(ProvisionError) as caught:
            client.addon_info("core_mosquitto")
        self.assertIn("Supervisor request failed", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
