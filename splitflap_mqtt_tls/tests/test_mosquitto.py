"""Tests for Mosquitto option merging, conflict detection, and restart."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

SHARE = Path(__file__).resolve().parents[1] / "rootfs" / "usr" / "share" / "splitflap_mqtt_tls"
if str(SHARE) not in sys.path:
    sys.path.insert(0, str(SHARE))

from errors import ProvisionError
from mosquitto import _merge_options, apply_configuration, preflight
from tls_materials import TLSStore, install

DNS = "homeassistant.local"
IP = "10.0.1.46"


class FakeClient:
    """Minimal SupervisorClient double that records calls."""

    def __init__(self, options: dict[str, Any] | None = None, network: dict[str, Any] | None = None) -> None:
        self.slug = "core_mosquitto"
        self.options = dict(options or {})
        self.network = dict(network) if network is not None else None
        self.state = "started"
        self.calls: list[tuple[str, Any]] = []
        self.fail_options = False
        self.fail_restart = False

    def find_mosquitto(self) -> str:
        return self.slug

    def addon_info(self, slug: str) -> dict[str, Any]:
        info: dict[str, Any] = {
            "slug": slug,
            "options": dict(self.options),
            "state": self.state,
        }
        if self.network is not None:
            info["network"] = dict(self.network)
        return info

    def set_addon_options(
        self,
        slug: str,
        options: dict[str, Any],
        network: dict[str, Any] | None = None,
    ) -> None:
        if self.fail_options:
            raise ProvisionError("options rejected")
        self.calls.append(("options", (dict(options), dict(network) if network else None)))
        self.options = dict(options)
        if network is not None:
            self.network = dict(network)

    def restart_addon(self, slug: str) -> None:
        if self.fail_restart:
            raise ProvisionError("restart rejected")
        self.calls.append(("restart", slug))
        self.state = "started"

    def wait_until_started(self, slug: str, timeout: float = 60.0) -> None:
        self.calls.append(("wait", slug))


class MosquittoTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.store = TLSStore(Path(self._tmp.name))
        install(self.store, DNS, IP)

    def test_merge_preserves_unrelated_options(self) -> None:
        current = {
            "logins": [{"username": "u", "password": "p"}],
            "require_certificate": False,
            "certfile": "fullchain.pem",
            "keyfile": "privkey.pem",
            "customize": {"active": True, "folder": "mosquitto"},
        }
        merged = _merge_options(self.store, current)
        self.assertEqual(merged["logins"], current["logins"])
        self.assertEqual(merged["customize"], current["customize"])
        self.assertEqual(merged["certfile"], "splitflap/broker.crt")
        self.assertEqual(merged["keyfile"], "splitflap/broker.key")
        self.assertFalse(merged["require_certificate"])

    def test_apply_merges_options_and_restarts(self) -> None:
        client = FakeClient(
            options={"logins": [{"username": "u", "password": "p"}], "certfile": "fullchain.pem"},
            network={"1883/tcp": 1883, "8883/tcp": None},
        )
        result = apply_configuration(self.store, client)  # type: ignore[arg-type]
        self.assertTrue(result["changed"])
        self.assertTrue(result["restarted"])
        self.assertEqual(client.options["certfile"], "splitflap/broker.crt")
        self.assertEqual(client.options["keyfile"], "splitflap/broker.key")
        self.assertEqual(client.options["logins"], [{"username": "u", "password": "p"}])
        self.assertEqual(client.network["8883/tcp"], 8883)
        self.assertEqual(client.network["1883/tcp"], 1883)
        self.assertIn(("restart", "core_mosquitto"), client.calls)

    def test_already_configured_is_a_noop(self) -> None:
        client = FakeClient(
            options={
                "certfile": "splitflap/broker.crt",
                "keyfile": "splitflap/broker.key",
                "require_certificate": False,
            },
            network={"8883/tcp": 8883},
        )
        result = apply_configuration(self.store, client)  # type: ignore[arg-type]
        self.assertFalse(result["changed"])
        self.assertFalse(result["restarted"])
        self.assertEqual(client.calls, [])

    def test_force_restart_still_posts_and_restarts(self) -> None:
        client = FakeClient(
            options={
                "certfile": "splitflap/broker.crt",
                "keyfile": "splitflap/broker.key",
                "require_certificate": False,
            },
            network={"8883/tcp": 8883},
        )
        result = apply_configuration(self.store, client, force_restart=True)  # type: ignore[arg-type]
        self.assertTrue(result["restarted"])
        self.assertIn(("restart", "core_mosquitto"), client.calls)

    def test_conflict_with_existing_certificate_fails(self) -> None:
        other = self.store.ssl_root / "other.pem"
        other.write_text("not used", encoding="utf-8")
        client = FakeClient(options={"certfile": "other.pem", "keyfile": "other.pem"})
        with self.assertRaises(ProvisionError) as caught:
            preflight(self.store, client)  # type: ignore[arg-type]
        message = str(caught.exception).lower()
        self.assertIn("8883", message)
        self.assertIn("will not overwrite", message)
        self.assertEqual(client.calls, [])

    def test_stale_nonexistent_certfile_is_not_a_conflict(self) -> None:
        client = FakeClient(options={"certfile": "missing.pem", "keyfile": "missing.pem"})
        preflight(self.store, client)  # type: ignore[arg-type]

    def test_options_failure_is_wrapped_after_files_are_written(self) -> None:
        client = FakeClient(options={})
        client.fail_options = True
        with self.assertRaises(ProvisionError) as caught:
            apply_configuration(self.store, client)  # type: ignore[arg-type]
        self.assertIn("configuring or restarting core_mosquitto failed", str(caught.exception))
        self.assertTrue(self.store.broker_cert_path.exists())

    def test_restart_failure_is_wrapped(self) -> None:
        client = FakeClient(options={})
        client.fail_restart = True
        with self.assertRaises(ProvisionError) as caught:
            apply_configuration(self.store, client)  # type: ignore[arg-type]
        self.assertIn("configuring or restarting core_mosquitto failed", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
