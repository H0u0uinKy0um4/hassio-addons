"""Route-level tests for the ingress UI and JSON API."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

SHARE = Path(__file__).resolve().parents[1] / "rootfs" / "usr" / "share" / "splitflap_mqtt_tls"
if str(SHARE) not in sys.path:
    sys.path.insert(0, str(SHARE))

from app import create_app
from tls_materials import TLSStore

DNS = "homeassistant.local"
IP = "10.0.1.46"


class FakeClient:
    def __init__(self) -> None:
        self.slug = "core_mosquitto"
        self.options: dict[str, Any] = {"logins": [], "certfile": "fullchain.pem", "keyfile": "privkey.pem"}
        self.network: dict[str, Any] = {"1883/tcp": 1883, "8883/tcp": None}
        self.state = "started"
        self.calls: list[str] = []

    def find_mosquitto(self) -> str:
        return self.slug

    def addon_info(self, slug: str) -> dict[str, Any]:
        return {
            "slug": slug,
            "options": dict(self.options),
            "network": dict(self.network),
            "state": self.state,
        }

    def set_addon_options(
        self,
        slug: str,
        options: dict[str, Any],
        network: dict[str, Any] | None = None,
    ) -> None:
        self.calls.append("options")
        self.options = dict(options)
        if network is not None:
            self.network = dict(network)

    def restart_addon(self, slug: str) -> None:
        self.calls.append("restart")
        self.state = "started"

    def wait_until_started(self, slug: str, timeout: float = 60.0) -> None:
        self.calls.append("wait")


class AppTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.store = TLSStore(Path(self._tmp.name))
        self.client = FakeClient()
        app = create_app(self.store, self.client)  # type: ignore[arg-type]
        app.config.update(TESTING=True)
        self.http = app.test_client()

    def _install(self) -> dict[str, Any]:
        response = self.http.post("/api/install", json={"dns": DNS, "ip": IP})
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        return response.get_json()

    def test_health(self) -> None:
        response = self.http.get("/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {"ok": True})

    def test_index_has_copy_button_and_usb_instructions(self) -> None:
        body = self.http.get("/").get_data(as_text=True)
        self.assertIn("Copy CA PEM", body)
        self.assertIn("ca set", body)
        self.assertIn("Public CA certificate", body)
        self.assertIn("Rotate CA", body)

    def test_status_before_install_has_no_private_material(self) -> None:
        response = self.http.get("/api/status")
        data = response.get_json()
        self.assertEqual(response.status_code, 200)
        self.assertFalse(data["status"]["initialized"])
        self.assertNotIn("PRIVATE KEY", response.get_data(as_text=True))

    def test_install_provisions_and_configures_mosquitto(self) -> None:
        data = self._install()
        self.assertTrue(data["ok"])
        self.assertIn("generated a new ca", data["message"].lower())
        self.assertTrue(self.store.ca_cert_path.exists())
        self.assertEqual(self.client.options["certfile"], "splitflap/broker.crt")
        self.assertEqual(self.client.options["keyfile"], "splitflap/broker.key")
        self.assertEqual(self.client.network["8883/tcp"], 8883)
        self.assertIn("restart", self.client.calls)
        self.assertIn("BEGIN CERTIFICATE", data["status"]["ca"]["pem"])
        self.assertTrue(data["status"]["re_paste_required"])
        self.assertNotIn("PRIVATE KEY", json.dumps(data))

    def test_install_is_idempotent_via_http(self) -> None:
        self._install()
        self.client.calls.clear()
        data = self._install()
        self.assertIn("already up to date", data["message"].lower())
        self.assertEqual(self.client.calls, [])

    def test_install_rejects_invalid_input(self) -> None:
        response = self.http.post("/api/install", json={"dns": "http://bad", "ip": IP})
        self.assertEqual(response.status_code, 400)
        self.assertFalse(response.get_json()["ok"])
        self.assertFalse(self.store.ca_cert_path.exists())

    def test_rotate_requires_explicit_confirmation(self) -> None:
        self._install()
        old = self.store.ca_cert_path.read_bytes()
        response = self.http.post("/api/rotate-ca", json={"dns": DNS, "ip": IP, "confirm": "no"})
        self.assertEqual(response.status_code, 400)
        self.assertIn("ROTATE", response.get_json()["message"])
        self.assertEqual(self.store.ca_cert_path.read_bytes(), old)

    def test_rotate_with_confirmation_changes_ca(self) -> None:
        self._install()
        old = self.store.ca_cert_path.read_bytes()
        response = self.http.post(
            "/api/rotate-ca", json={"dns": DNS, "ip": IP, "confirm": "ROTATE"}
        )
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        self.assertNotEqual(self.store.ca_cert_path.read_bytes(), old)
        self.assertTrue(response.get_json()["status"]["re_paste_required"])

    def test_reissue_and_ack_repaste(self) -> None:
        self._install()
        ca_before = self.store.ca_cert_path.read_bytes()
        response = self.http.post("/api/reissue", json={"dns": DNS, "ip": IP})
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        self.assertEqual(self.store.ca_cert_path.read_bytes(), ca_before)

        ack = self.http.post("/api/ack-repaste", json={})
        self.assertEqual(ack.status_code, 200)
        self.assertFalse(ack.get_json()["status"]["re_paste_required"])

    def test_conflict_returns_plain_400(self) -> None:
        other = self.store.ssl_root / "other.pem"
        other.parent.mkdir(parents=True, exist_ok=True)
        other.write_text("x", encoding="utf-8")
        self.client.options["certfile"] = "other.pem"
        self.client.options["keyfile"] = "other.pem"
        response = self.http.post("/api/install", json={"dns": DNS, "ip": IP})
        self.assertEqual(response.status_code, 400)
        message = response.get_json()["message"].lower()
        self.assertIn("8883", message)
        self.assertIn("will not overwrite", message)
        self.assertFalse(self.store.ca_cert_path.exists())

    def test_invalid_json_is_a_plain_error(self) -> None:
        response = self.http.post("/api/install", data="not json", content_type="application/json")
        self.assertEqual(response.status_code, 400)
        self.assertFalse(response.get_json()["ok"])

    def test_unknown_route_is_404(self) -> None:
        self.assertEqual(self.http.get("/nope").status_code, 404)


if __name__ == "__main__":
    unittest.main()
