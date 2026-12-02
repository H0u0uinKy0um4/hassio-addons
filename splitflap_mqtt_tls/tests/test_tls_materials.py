"""Tests for the shared-CA and broker certificate lifecycle."""

from __future__ import annotations

import ipaddress
import socket
import ssl
import stat
import sys
import tempfile
import threading
import unittest
from pathlib import Path

SHARE = Path(__file__).resolve().parents[1] / "rootfs" / "usr" / "share" / "splitflap_mqtt_tls"
if str(SHARE) not in sys.path:
    sys.path.insert(0, str(SHARE))

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from errors import ProvisionError
from tls_materials import (
    TLSStore,
    _public_key_der,
    _load_certificate,
    _load_private_key,
    acknowledge_repaste,
    install,
    read_status,
    reissue_broker,
    validate_broker_material,
    validate_dns_name,
    validate_ipv4,
)

DNS = "homeassistant.local"
IP = "10.0.1.46"


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


class TLSMaterialsTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.store = TLSStore(Path(self._tmp.name))

    def _install(self) -> None:
        result = install(self.store, DNS, IP)
        self.assertTrue(result.ca_changed)
        self.assertTrue(result.broker_changed)

    def test_install_writes_expected_files_with_modes(self) -> None:
        self._install()
        self.assertEqual(_mode(self.store.ca_key_path), 0o600)
        self.assertEqual(_mode(self.store.ca_cert_path), 0o644)
        self.assertEqual(_mode(self.store.broker_key_path), 0o600)
        self.assertEqual(_mode(self.store.broker_cert_path), 0o644)
        for path in (
            self.store.ca_key_path,
            self.store.ca_cert_path,
            self.store.broker_key_path,
            self.store.broker_cert_path,
        ):
            self.assertGreater(path.stat().st_size, 0, path)

    def test_ca_is_a_ca_and_broker_is_signed_by_it(self) -> None:
        self._install()
        ca_key = _load_private_key(self.store.ca_key_path)
        ca_cert = _load_certificate(self.store.ca_cert_path)
        broker_key = _load_private_key(self.store.broker_key_path)
        broker_cert = _load_certificate(self.store.broker_cert_path)
        assert ca_key and ca_cert and broker_key and broker_cert

        constraints = ca_cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        self.assertTrue(constraints.ca)
        self.assertEqual(broker_cert.issuer, ca_cert.subject)
        self.assertEqual(
            _public_key_der(broker_key.public_key()),
            _public_key_der(broker_cert.public_key()),
        )
        ca_cert.public_key().verify(
            broker_cert.signature,
            broker_cert.tbs_certificate_bytes,
            ec.ECDSA(hashes.SHA256()),
        )

    def test_broker_sans_cover_dns_and_ipv4(self) -> None:
        self._install()
        broker_cert = _load_certificate(self.store.broker_cert_path)
        assert broker_cert
        san = broker_cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        self.assertIn(DNS, san.get_values_for_type(x509.DNSName))
        self.assertIn(ipaddress.IPv4Address(IP), san.get_values_for_type(x509.IPAddress))

    def _tls_handshake(self, server_hostname: str) -> None:
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.load_cert_chain(self.store.broker_cert_path, self.store.broker_key_path)

        ready = threading.Event()
        port_box: list[int] = []
        errors: list[BaseException] = []

        def serve() -> None:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
                    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    listener.bind(("127.0.0.1", 0))
                    listener.listen(1)
                    listener.settimeout(5)
                    port_box.append(listener.getsockname()[1])
                    ready.set()
                    connection, _ = listener.accept()
                    with connection:
                        with server_context.wrap_socket(connection, server_side=True) as tls:
                            tls.settimeout(5)
                            tls.recv(1)
            except BaseException as exc:  # noqa: BLE001 - surfaced in the test thread
                errors.append(exc)
                ready.set()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        self.assertTrue(ready.wait(5), "TLS test server did not start")
        self.assertEqual(errors, [])

        client_context = ssl.create_default_context(cafile=str(self.store.ca_cert_path))
        client_context.check_hostname = True
        with socket.create_connection(("127.0.0.1", port_box[0]), timeout=5) as raw:
            with client_context.wrap_socket(raw, server_hostname=server_hostname) as tls:
                tls.sendall(b"x")
        thread.join(5)
        self.assertEqual(errors, [])

    def test_generated_chain_verifies_for_dns_and_ip(self) -> None:
        self._install()
        self._tls_handshake(DNS)
        self._tls_handshake(IP)

    def test_second_install_is_idempotent(self) -> None:
        self._install()
        ca_fingerprint = read_status(self.store)["ca"]["fingerprint"]
        broker_before = self.store.broker_cert_path.read_bytes()
        result = install(self.store, DNS, IP)
        self.assertFalse(result.changed)
        self.assertFalse(result.ca_changed)
        self.assertFalse(result.broker_changed)
        self.assertEqual(read_status(self.store)["ca"]["fingerprint"], ca_fingerprint)
        self.assertEqual(self.store.broker_cert_path.read_bytes(), broker_before)

    def test_reissue_keeps_ca_and_changes_broker(self) -> None:
        self._install()
        ca_before = self.store.ca_cert_path.read_bytes()
        broker_before = self.store.broker_cert_path.read_bytes()
        result = reissue_broker(self.store, DNS, IP)
        self.assertFalse(result.ca_changed)
        self.assertTrue(result.broker_changed)
        self.assertEqual(self.store.ca_cert_path.read_bytes(), ca_before)
        self.assertNotEqual(self.store.broker_cert_path.read_bytes(), broker_before)
        validate_broker_material(self.store)

    def test_reissue_does_not_require_repasting(self) -> None:
        self._install()
        acknowledge_repaste(self.store)
        result = reissue_broker(self.store, DNS, IP)
        self.assertFalse(result.status["re_paste_required"])

    def test_install_reissues_when_sans_change(self) -> None:
        self._install()
        result = install(self.store, "broker.local", "10.0.0.5")
        self.assertTrue(result.broker_changed)
        self.assertFalse(result.ca_changed)
        status = read_status(self.store)
        self.assertEqual(status["broker"]["dns"], "broker.local")
        self.assertEqual(status["broker"]["ip"], "10.0.0.5")

    def test_rotate_ca_changes_ca_and_requires_repaste(self) -> None:
        self._install()
        old_ca = self.store.ca_cert_path.read_bytes()
        acknowledge_repaste(self.store)
        self.assertFalse(read_status(self.store)["re_paste_required"])
        result = install(self.store, DNS, IP, rotate_ca=True)
        self.assertTrue(result.ca_changed)
        self.assertTrue(result.broker_changed)
        self.assertNotEqual(self.store.ca_cert_path.read_bytes(), old_ca)
        self.assertTrue(result.status["re_paste_required"])
        self.assertTrue(read_status(self.store)["warnings"])
        self.assertEqual(result.status["ca"]["created"], read_status(self.store)["ca"]["created"])

    def test_missing_ca_key_fails_without_overwriting(self) -> None:
        self._install()
        self.store.ca_key_path.unlink()
        with self.assertRaises(ProvisionError) as caught:
            install(self.store, DNS, IP)
        self.assertIn("ca.key", str(caught.exception))
        self.assertTrue(self.store.ca_cert_path.exists())

    def test_ca_cert_key_mismatch_fails(self) -> None:
        self._install()
        ca_key = _load_private_key(self.store.ca_key_path)
        assert ca_key
        # Replace the CA key with a different key but keep the certificate.
        from cryptography.hazmat.primitives.asymmetric import ec

        other = ec.generate_private_key(ec.SECP256R1())
        self.store.ca_key_path.write_bytes(
            other.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        with self.assertRaises(ProvisionError) as caught:
            install(self.store, DNS, IP)
        self.assertIn("mismatch", str(caught.exception).lower())

    def test_broker_cert_key_mismatch_is_reported(self) -> None:
        self._install()
        from cryptography.hazmat.primitives.asymmetric import ec

        other = ec.generate_private_key(ec.SECP256R1())
        self.store.broker_key_path.write_bytes(
            other.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        with self.assertRaises(ProvisionError) as caught:
            install(self.store, DNS, IP)
        self.assertIn("mismatch", str(caught.exception).lower())

    def test_status_never_contains_private_key_material(self) -> None:
        self._install()
        status = read_status(self.store)
        rendered = repr(status)
        self.assertNotIn("PRIVATE KEY", rendered)
        self.assertNotIn("BEGIN EC PRIVATE KEY", rendered)
        self.assertIn("BEGIN CERTIFICATE", status["ca"]["pem"])
        self.assertNotIn("pem", status.get("broker") or {})

    def test_validators_reject_bad_input(self) -> None:
        for value in ["", "http://x", "a/b", "a:8883", "a b", "-bad.local"]:
            with self.subTest(value=value):
                with self.assertRaises(ProvisionError):
                    validate_dns_name(value)
        self.assertEqual(validate_dns_name("Broker.Local."), "Broker.Local")
        for value in ["", "300.1.1.1", "not-an-ip", "1.2.3"]:
            with self.subTest(value=value):
                with self.assertRaises(ProvisionError):
                    validate_ipv4(value)
        self.assertEqual(validate_ipv4(" 10.0.1.46 "), "10.0.1.46")

    def test_acknowledge_requires_existing_ca(self) -> None:
        with self.assertRaises(ProvisionError):
            acknowledge_repaste(self.store)


if __name__ == "__main__":
    unittest.main()
