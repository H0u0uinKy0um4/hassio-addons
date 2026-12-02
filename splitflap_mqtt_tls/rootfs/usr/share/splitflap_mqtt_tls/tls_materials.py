"""Shared-CA and broker certificate lifecycle for SplitFlap MQTT TLS.

The add-on owns one ECDSA P-256 CA. The CA private key never leaves
``/ssl/splitflap``. A broker key and certificate are generated locally and the
public CA certificate is shown to the user for USB provisioning of devices.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import tempfile
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from errors import ProvisionError

CA_COMMON_NAME = "SplitFlap MQTT CA"
CA_VALIDITY_DAYS = 3650
BROKER_VALIDITY_DAYS = 825
RENEW_BEFORE_DAYS = 30
STATE_SCHEMA = 1

_DNS_LABEL_RE = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _fingerprint(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex().upper()


def format_fingerprint(cert: x509.Certificate) -> str:
    """Return a colon-separated SHA-256 fingerprint."""
    digest = _fingerprint(cert)
    return "sha256:" + ":".join(digest[index : index + 2] for index in range(0, len(digest), 2))


def validate_dns_name(raw: str) -> str:
    """Validate and return a broker DNS or mDNS name."""
    name = (raw or "").strip().rstrip(".")
    if not name:
        raise ProvisionError("Broker DNS name is required.")
    lowered = name.lower()
    if lowered.startswith(("http://", "https://")):
        raise ProvisionError("Enter only the broker DNS name, without a scheme.")
    if "/" in name or ":" in name or " " in name:
        raise ProvisionError("Enter only the broker DNS name, without a port or path.")
    if len(name) > 253:
        raise ProvisionError("Broker DNS name is too long.")
    if not all(_DNS_LABEL_RE.match(label) for label in name.split(".")):
        raise ProvisionError("Broker DNS name is not a valid hostname.")
    return name


def validate_ipv4(raw: str) -> str:
    """Validate and return a normalized broker IPv4 address."""
    value = (raw or "").strip()
    if not value:
        raise ProvisionError("Broker IPv4 address is required.")
    try:
        return str(ipaddress.IPv4Address(value))
    except ipaddress.AddressValueError as exc:
        raise ProvisionError("Broker address must be a valid IPv4 address.") from exc


@dataclass(frozen=True)
class TLSStore:
    """Paths for the add-on's public and private TLS material."""

    ssl_root: Path
    folder: str = "splitflap"

    @classmethod
    def default(cls) -> "TLSStore":
        return cls(Path(os.environ.get("SPLFLAP_SSL_ROOT", "/ssl")))

    @property
    def root(self) -> Path:
        return self.ssl_root / self.folder

    @property
    def ca_key_path(self) -> Path:
        return self.root / "ca.key"

    @property
    def ca_cert_path(self) -> Path:
        return self.root / "ca.crt"

    @property
    def broker_key_path(self) -> Path:
        return self.root / "broker.key"

    @property
    def broker_cert_path(self) -> Path:
        return self.root / "broker.crt"

    @property
    def state_path(self) -> Path:
        return self.root / "state.json"

    @property
    def broker_cert_option(self) -> str:
        """Path relative to /ssl, as expected by the Mosquitto add-on."""
        return f"{self.folder}/broker.crt"

    @property
    def broker_key_option(self) -> str:
        """Path relative to /ssl, as expected by the Mosquitto add-on."""
        return f"{self.folder}/broker.key"

    def ensure_root(self) -> None:
        try:
            self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(self.root, 0o700)
        except OSError as exc:
            raise ProvisionError(
                f"Could not prepare {self.root}: {exc}. Check that /ssl is writable."
            ) from exc


def _public_key_der(key: Any) -> bytes:
    return key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def _cert_pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def _key_pem(key: ec.EllipticCurvePrivateKey) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")


def _key_usage(*, ca: bool) -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=not ca,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=ca,
        crl_sign=ca,
        encipher_only=False,
        decipher_only=False,
    )


def generate_ca() -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    """Generate a fresh self-signed ECDSA P-256 CA."""
    now = _now()
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, CA_COMMON_NAME)])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=CA_VALIDITY_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(_key_usage(ca=True), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return key, certificate


def generate_broker_certificate(
    ca_key: ec.EllipticCurvePrivateKey,
    ca_cert: x509.Certificate,
    dns_name: str,
    ip_address: str,
) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    """Generate a broker key and a certificate signed by the add-on CA."""
    now = _now()
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dns_name)])
    san = x509.SubjectAlternativeName(
        [
            x509.DNSName(dns_name),
            x509.IPAddress(ipaddress.IPv4Address(ip_address)),
        ]
    )
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=BROKER_VALIDITY_DAYS))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(_key_usage(ca=False), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(san, critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    return key, certificate


def _write_atomic(path: Path, data: bytes, mode: int) -> None:
    temporary_path: Path | None = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
        temporary_path = Path(temporary)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
            os.fchmod(handle.fileno(), mode)
        os.replace(temporary_path, path)
        os.chmod(path, mode)
    except OSError as exc:
        raise ProvisionError(f"Could not write {path}: {exc}.") from exc
    finally:
        if temporary_path is not None:
            try:
                temporary_path.unlink(missing_ok=True)
            except OSError:
                pass


def _read_bytes(path: Path) -> bytes | None:
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ProvisionError(f"Could not read {path}: {exc}.") from exc


def _load_certificate(path: Path) -> x509.Certificate | None:
    data = _read_bytes(path)
    if data is None:
        return None
    try:
        return x509.load_pem_x509_certificate(data)
    except ValueError as exc:
        raise ProvisionError(f"{path} is not a valid PEM certificate.") from exc


def _load_private_key(path: Path) -> ec.EllipticCurvePrivateKey | None:
    data = _read_bytes(path)
    if data is None:
        return None
    try:
        key = serialization.load_pem_private_key(data, password=None)
    except (TypeError, ValueError) as exc:
        raise ProvisionError(f"{path} is not a valid unencrypted PEM private key.") from exc
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
        raise ProvisionError(f"{path} is not an ECDSA P-256 private key.")
    return key


def _verify_signature(cert: x509.Certificate, issuer: x509.Certificate) -> None:
    public_key = issuer.public_key()
    if not isinstance(public_key, ec.EllipticCurvePublicKey):
        raise ProvisionError("The CA public key is not an ECDSA key.")
    if cert.signature_hash_algorithm is None:
        raise ProvisionError("The certificate uses an unsupported signature algorithm.")
    try:
        public_key.verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            ec.ECDSA(cert.signature_hash_algorithm),
        )
    except InvalidSignature as exc:
        raise ProvisionError("Certificate signature does not verify against the CA.") from exc


def _check_ca_pair(key: ec.EllipticCurvePrivateKey, cert: x509.Certificate) -> None:
    if _public_key_der(key.public_key()) != _public_key_der(cert.public_key()):
        raise ProvisionError(
            "CA cert/key mismatch: /ssl/splitflap/ca.crt does not match "
            "/ssl/splitflap/ca.key. Restore the matching key or rotate the CA."
        )
    if cert.issuer != cert.subject:
        raise ProvisionError("CA certificate is not self-signed.")
    try:
        _verify_signature(cert, cert)
    except ProvisionError as exc:
        raise ProvisionError("CA certificate signature is invalid.") from exc
    try:
        constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound as exc:
        raise ProvisionError("CA certificate has no BasicConstraints extension.") from exc
    if not constraints.ca:
        raise ProvisionError("The stored CA certificate is not a CA certificate.")
    if cert.not_valid_after_utc < _now():
        raise ProvisionError("The CA certificate has expired. Rotate the CA explicitly.")
    if cert.not_valid_before_utc > _now():
        raise ProvisionError("The CA certificate is not valid yet. Check the system clock.")


def _broker_reissue_reason(
    key: ec.EllipticCurvePrivateKey,
    cert: x509.Certificate,
    ca_cert: x509.Certificate,
    dns_name: str,
    ip_address: str,
) -> str | None:
    """Return why the broker certificate must be reissued, or None to reuse it."""
    if _public_key_der(key.public_key()) != _public_key_der(cert.public_key()):
        raise ProvisionError(
            "Cert/key mismatch: /ssl/splitflap/broker.crt does not match "
            "/ssl/splitflap/broker.key. Use 'Reissue broker certificate' to repair "
            "it without changing the CA."
        )
    if cert.issuer != ca_cert.subject:
        return "broker certificate was not issued by the add-on CA"
    try:
        _verify_signature(cert, ca_cert)
    except ProvisionError:
        return "broker certificate signature does not verify against the add-on CA"

    now = _now()
    if cert.not_valid_after_utc < now + timedelta(days=RENEW_BEFORE_DAYS):
        return "broker certificate expires soon"
    if cert.not_valid_before_utc > now:
        return "broker certificate is not valid yet"

    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return "broker certificate has no SANs"
    dns_ok = any(name.lower() == dns_name.lower() for name in san.get_values_for_type(x509.DNSName))
    ip_ok = ipaddress.IPv4Address(ip_address) in san.get_values_for_type(x509.IPAddress)
    if not dns_ok or not ip_ok:
        return "broker certificate SANs do not match the requested host and address"
    return None


def load_state(store: TLSStore) -> dict[str, Any]:
    data = _read_bytes(store.state_path)
    if data is None:
        return {}
    try:
        parsed = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def save_state(store: TLSStore, state: dict[str, Any]) -> None:
    payload = json.dumps(state, indent=2, sort_keys=True).encode("utf-8") + b"\n"
    _write_atomic(store.state_path, payload, 0o644)


def _extract_sans(cert: x509.Certificate) -> list[str]:
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return []
    values = [str(name) for name in san.get_values_for_type(x509.DNSName)]
    values.extend(str(name) for name in san.get_values_for_type(x509.IPAddress))
    return values


def _broker_info(cert: x509.Certificate) -> dict[str, Any]:
    dns_values = []
    ip_values = []
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns_values = [str(name) for name in san.get_values_for_type(x509.DNSName)]
        ip_values = [str(name) for name in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        pass
    return {
        "fingerprint": format_fingerprint(cert),
        "not_after": _iso(cert.not_valid_after_utc),
        "dns": dns_values[0] if dns_values else None,
        "ip": ip_values[0] if ip_values else None,
        "sans": _extract_sans(cert),
    }


def read_status(store: TLSStore) -> dict[str, Any]:
    """Return public status without ever reading private keys into the response."""
    state = load_state(store)
    status: dict[str, Any] = {
        "initialized": False,
        "ca": None,
        "broker": None,
        "re_paste_required": bool(state.get("re_paste_required")),
        "warnings": [],
        "errors": [],
    }

    ca_key_exists = store.ca_key_path.exists()
    ca_cert_exists = store.ca_cert_path.exists()
    ca_cert: x509.Certificate | None = None

    if ca_cert_exists:
        try:
            ca_cert = _load_certificate(store.ca_cert_path)
        except ProvisionError as exc:
            status["errors"].append(str(exc))
        if ca_cert is not None:
            status["initialized"] = True
            status["ca"] = {
                "pem": _cert_pem(ca_cert),
                "fingerprint": format_fingerprint(ca_cert),
                "not_after": _iso(ca_cert.not_valid_after_utc),
                "created": state.get("ca_created"),
            }
            stored_fingerprint = state.get("ca_fingerprint_sha256")
            if stored_fingerprint and stored_fingerprint != _fingerprint(ca_cert):
                status["warnings"].append(
                    "The CA on disk differs from the last CA recorded by this add-on. "
                    "Re-paste /ssl/splitflap/ca.crt on every device."
                )
        if not ca_key_exists:
            status["errors"].append(
                "CA private key is missing at /ssl/splitflap/ca.key. Restore it from a backup, "
                "or rotate the CA explicitly."
            )
    elif ca_key_exists:
        status["errors"].append(
            "CA private key exists but the public CA certificate is missing. "
            "Rotate the CA to rebuild both files."
        )
    else:
        if store.broker_cert_path.exists() or store.broker_key_path.exists():
            status["errors"].append(
                "Broker certificate files exist without a CA. Rotate the CA to rebuild everything."
            )

    if ca_cert is not None:
        if store.broker_cert_path.exists():
            try:
                broker_cert = _load_certificate(store.broker_cert_path)
            except ProvisionError as exc:
                status["errors"].append(str(exc))
                broker_cert = None
            if broker_cert is not None:
                status["broker"] = _broker_info(broker_cert)
                if broker_cert.not_valid_after_utc < _now():
                    status["warnings"].append("Broker certificate has expired. Reissue it.")
                elif broker_cert.not_valid_after_utc < _now() + timedelta(days=RENEW_BEFORE_DAYS):
                    status["warnings"].append("Broker certificate expires soon. Reissue it.")
                if store.broker_key_path.exists():
                    try:
                        broker_key = _load_private_key(store.broker_key_path)
                    except ProvisionError as exc:
                        status["errors"].append(str(exc))
                        broker_key = None
                    if broker_key is not None and (
                        _public_key_der(broker_key.public_key())
                        != _public_key_der(broker_cert.public_key())
                    ):
                        status["errors"].append(
                            "Cert/key mismatch: broker.crt does not match broker.key. "
                            "Use 'Reissue broker certificate' to repair it."
                        )
                else:
                    status["warnings"].append(
                        "Broker private key is missing. Reissue the broker certificate."
                    )
        elif store.broker_key_path.exists():
            status["warnings"].append(
                "Broker private key exists but broker.crt is missing. Reissue the broker certificate."
            )

    if status["re_paste_required"]:
        status["warnings"].append(
            "The CA is new or was rotated. Re-paste /ssl/splitflap/ca.crt on every device "
            "with `ca set` before it can connect."
        )

    return status


@dataclass
class InstallResult:
    """Outcome of a material install, reissue, or rotation."""

    ca_changed: bool
    broker_changed: bool
    status: dict[str, Any]

    @property
    def changed(self) -> bool:
        return self.ca_changed or self.broker_changed


def _write_ca(
    store: TLSStore,
    key: ec.EllipticCurvePrivateKey,
    cert: x509.Certificate,
) -> None:
    _write_atomic(store.ca_key_path, _key_pem(key).encode("ascii"), 0o600)
    _write_atomic(store.ca_cert_path, _cert_pem(cert).encode("ascii"), 0o644)


def _write_broker(
    store: TLSStore,
    key: ec.EllipticCurvePrivateKey,
    cert: x509.Certificate,
    ca_cert: x509.Certificate,
) -> None:
    chain = _cert_pem(cert).rstrip() + "\n" + _cert_pem(ca_cert).rstrip() + "\n"
    _write_atomic(store.broker_key_path, _key_pem(key).encode("ascii"), 0o600)
    _write_atomic(store.broker_cert_path, chain.encode("ascii"), 0o644)


def _state_for(
    *,
    previous: dict[str, Any],
    ca_cert: x509.Certificate,
    broker_cert: x509.Certificate,
    dns_name: str,
    ip_address: str,
    re_paste_required: bool,
    rotated: bool,
) -> dict[str, Any]:
    now = _iso(_now())
    state = {
        "schema": STATE_SCHEMA,
        "ca_fingerprint_sha256": _fingerprint(ca_cert),
        "ca_not_after": _iso(ca_cert.not_valid_after_utc),
        "ca_created": now if rotated else (previous.get("ca_created") or now),
        "broker_dns": dns_name,
        "broker_ip": ip_address,
        "broker_not_after": _iso(broker_cert.not_valid_after_utc),
        "re_paste_required": re_paste_required,
        "updated_at": now,
    }
    if rotated:
        state["rotated_at"] = now
    elif previous.get("rotated_at"):
        state["rotated_at"] = previous["rotated_at"]
    return state


def install(
    store: TLSStore,
    dns_name_raw: str,
    ip_address_raw: str,
    *,
    rotate_ca: bool = False,
) -> InstallResult:
    """Create or repair CA and broker material.

    The CA is generated only when it does not exist (or when explicitly
    rotated). A missing or mismatched CA key is an error, because silently
    replacing it would break every device that already trusts the old CA.
    """
    dns_name = validate_dns_name(dns_name_raw)
    ip_address = validate_ipv4(ip_address_raw)
    store.ensure_root()
    previous = load_state(store)

    ca_key: ec.EllipticCurvePrivateKey | None = None
    ca_cert: x509.Certificate | None = None
    ca_changed = False
    re_paste_required = bool(previous.get("re_paste_required"))

    ca_key_exists = store.ca_key_path.exists()
    ca_cert_exists = store.ca_cert_path.exists()

    if rotate_ca:
        ca_key, ca_cert = generate_ca()
        _write_ca(store, ca_key, ca_cert)
        ca_changed = True
        re_paste_required = True
    elif not ca_key_exists and not ca_cert_exists:
        ca_key, ca_cert = generate_ca()
        _write_ca(store, ca_key, ca_cert)
        ca_changed = True
        re_paste_required = True
    else:
        if ca_key_exists and not ca_cert_exists:
            raise ProvisionError(
                "CA private key exists but /ssl/splitflap/ca.crt is missing. "
                "Restore the public CA certificate, or rotate the CA explicitly."
            )
        if ca_cert_exists and not ca_key_exists:
            raise ProvisionError(
                "CA private key is missing at /ssl/splitflap/ca.key. Devices still "
                "trust the existing CA, so it is not replaced automatically. Restore "
                "the key from a backup, or rotate the CA explicitly."
            )
        ca_key = _load_private_key(store.ca_key_path)
        ca_cert = _load_certificate(store.ca_cert_path)
        assert ca_key is not None and ca_cert is not None
        _check_ca_pair(ca_key, ca_cert)

    assert ca_key is not None and ca_cert is not None

    broker_key: ec.EllipticCurvePrivateKey | None = None
    broker_cert: x509.Certificate | None = None
    broker_changed = False

    if store.broker_key_path.exists():
        broker_key = _load_private_key(store.broker_key_path)
    if store.broker_cert_path.exists():
        broker_cert = _load_certificate(store.broker_cert_path)

    if ca_changed:
        broker_reason = "CA changed"
    elif broker_key is None or broker_cert is None:
        broker_reason = "broker material is incomplete"
    else:
        broker_reason = _broker_reissue_reason(broker_key, broker_cert, ca_cert, dns_name, ip_address)

    if broker_reason is not None:
        broker_key, broker_cert = generate_broker_certificate(ca_key, ca_cert, dns_name, ip_address)
        _write_broker(store, broker_key, broker_cert, ca_cert)
        broker_changed = True

    assert broker_cert is not None
    state = _state_for(
        previous=previous,
        ca_cert=ca_cert,
        broker_cert=broker_cert,
        dns_name=dns_name,
        ip_address=ip_address,
        re_paste_required=re_paste_required,
        rotated=rotate_ca,
    )
    save_state(store, state)
    return InstallResult(ca_changed=ca_changed, broker_changed=broker_changed, status=read_status(store))


def reissue_broker(store: TLSStore, dns_name_raw: str, ip_address_raw: str) -> InstallResult:
    """Issue a fresh broker certificate without changing the CA."""
    dns_name = validate_dns_name(dns_name_raw)
    ip_address = validate_ipv4(ip_address_raw)
    if not store.ca_key_path.exists() or not store.ca_cert_path.exists():
        raise ProvisionError(
            "CA is not initialized. Run the install first so the CA exists before "
            "reissuing the broker certificate."
        )
    ca_key = _load_private_key(store.ca_key_path)
    ca_cert = _load_certificate(store.ca_cert_path)
    assert ca_key is not None and ca_cert is not None
    _check_ca_pair(ca_key, ca_cert)

    previous = load_state(store)
    broker_key, broker_cert = generate_broker_certificate(ca_key, ca_cert, dns_name, ip_address)
    _write_broker(store, broker_key, broker_cert, ca_cert)
    state = _state_for(
        previous=previous,
        ca_cert=ca_cert,
        broker_cert=broker_cert,
        dns_name=dns_name,
        ip_address=ip_address,
        re_paste_required=bool(previous.get("re_paste_required")),
        rotated=False,
    )
    save_state(store, state)
    return InstallResult(ca_changed=False, broker_changed=True, status=read_status(store))


def validate_broker_material(store: TLSStore) -> None:
    """Validate the on-disk CA and broker key/cert pairing before use."""
    ca_key = _load_private_key(store.ca_key_path)
    ca_cert = _load_certificate(store.ca_cert_path)
    broker_key = _load_private_key(store.broker_key_path)
    broker_cert = _load_certificate(store.broker_cert_path)
    if ca_key is None or ca_cert is None:
        raise ProvisionError("CA material is incomplete. Run the install first.")
    if broker_key is None or broker_cert is None:
        raise ProvisionError("Broker key or certificate is missing. Run the install first.")
    _check_ca_pair(ca_key, ca_cert)
    if _public_key_der(broker_key.public_key()) != _public_key_der(broker_cert.public_key()):
        raise ProvisionError(
            "Cert/key mismatch: broker.crt does not match broker.key. "
            "Reissue the broker certificate."
        )
    if broker_cert.issuer != ca_cert.subject:
        raise ProvisionError("Broker certificate was not issued by the add-on CA.")
    _verify_signature(broker_cert, ca_cert)
    if broker_cert.not_valid_after_utc < _now():
        raise ProvisionError("Broker certificate has expired. Reissue it.")


def acknowledge_repaste(store: TLSStore) -> dict[str, Any]:
    """Clear the re-paste warning after the user has pasted the CA on devices."""
    state = load_state(store)
    if not state:
        raise ProvisionError("No CA has been generated yet.")
    state["re_paste_required"] = False
    state["updated_at"] = _iso(_now())
    save_state(store, state)
    return read_status(store)
