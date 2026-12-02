#!/usr/bin/env python3
"""SplitFlap MQTT TLS provisioning add-on."""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import stat
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtensionOID, NameOID
from flask import Flask, Response, request

SUPERVISOR_URL = "http://supervisor"
S6_CONTAINER_ENV = Path("/run/s6/container_environment")
SSL_CERT_PATH = Path("/ssl/splitflap-mqtt.crt")
SSL_KEY_PATH = Path("/ssl/splitflap-mqtt.key")
MOSQUITTO_SLUG = "core_mosquitto"
LISTEN_PORT = 8099

app = Flask(__name__)

REDACTED = "[REDACTED]"
SENSITIVE_KEYS = {"token", "key", "private_key", "privatekey", "csr", "cert", "ca"}


class ProvisionError(Exception):
    """User-facing provisioning error."""


def sanitize_text(value: str, secrets: list[str]) -> str:
    """Mask secrets in text."""
    redacted = value
    for secret in secrets:
        if secret:
            redacted = redacted.replace(secret, REDACTED)
    return redacted


def sanitize_obj(obj: Any, secrets: list[str]) -> Any:
    """Mask secrets in a structure for logging."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if k.lower() in SENSITIVE_KEYS:
                out[k] = REDACTED
            else:
                out[k] = sanitize_obj(v, secrets)
        return out
    if isinstance(obj, list):
        return [sanitize_obj(v, secrets) for v in obj]
    if isinstance(obj, str):
        return sanitize_text(obj, secrets)
    return obj


class SecretFilter(logging.Filter):
    """Logging filter that masks known secrets."""

    def __init__(self) -> None:
        super().__init__()
        self.secrets: list[str] = []

    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage()
        sanitized = sanitize_text(msg, self.secrets)
        if sanitized != msg:
            record.msg = sanitized
            record.args = ()
        return True


secret_filter = SecretFilter()
logging.basicFilter = None
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
for handler in logging.getLogger().handlers:
    handler.addFilter(secret_filter)
logging.getLogger("werkzeug").setLevel(logging.WARNING)
for handler in logging.getLogger("werkzeug").handlers:
    handler.addFilter(secret_filter)

logger = logging.getLogger(__name__)


def register_secrets(*values: str | None) -> None:
    for value in values:
        if value and value not in secret_filter.secrets:
            secret_filter.secrets.append(value)


def supervisor_token() -> str:
    """Return the Supervisor API token provided by Home Assistant.

    The token is injected as an environment variable, but when the process is
    started by s6-overlay the container environment lives in
    /run/s6/container_environment instead (see `with-contenv` in run.sh), so
    both places are checked.
    """
    for name in ("SUPERVISOR_TOKEN", "HASSIO_TOKEN"):
        token = os.environ.get(name, "").strip()
        if token:
            return token
        try:
            token = (S6_CONTAINER_ENV / name).read_text(encoding="utf-8").strip()
        except OSError:
            continue
        if token:
            return token
    return ""


def normalize_device_url(raw: str) -> str:
    url = raw.strip()
    if not url:
        raise ProvisionError("Device URL is required.")
    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "http://" + url
    url = url.rstrip("/")
    # Basic sanity: must have a host
    m = re.match(r"^https?://([^/:]+)(:\d+)?$", url, re.IGNORECASE)
    if not m:
        # Allow paths? issue shows base URL; keep strict-ish but friendly
        m2 = re.match(r"^https?://([^/]+)", url, re.IGNORECASE)
        if not m2:
            raise ProvisionError("Device URL is invalid.")
        url = url.split("/")[0] + "//" + m2.group(1)
    return url


def normalize_broker_host(raw: str) -> str:
    host = raw.strip()
    if not host:
        raise ProvisionError("Broker host is required.")
    # Strip scheme/port/path if user pasted a URL
    host = re.sub(r"^https?://", "", host, flags=re.IGNORECASE)
    host = host.split("/")[0]
    # Remove port for plain hostname:port input, but be careful with IPv6
    if host.startswith("[") and "]" in host:
        host = host[1 : host.index("]")]
    elif ":" in host and host.count(":") == 1:
        maybe_host, maybe_port = host.rsplit(":", 1)
        if maybe_port.isdigit():
            host = maybe_host
    if not host:
        raise ProvisionError("Broker host is invalid.")
    return host


def generate_key_and_csr(broker_host: str) -> tuple[ec.EllipticCurvePrivateKey, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    san = build_san(broker_host)
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, broker_host)]))
        .add_extension(x509.SubjectAlternativeName([san]), critical=False)
        .sign(key, hashes.SHA256())
    )
    csr_pem = csr.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    return key, csr_pem


def build_san(host: str) -> x509.GeneralName:
    try:
        ip = ipaddress.ip_address(host)
        return x509.IPAddress(ip)
    except ValueError:
        return x509.DNSName(host)


def normalize_sign_path(raw: str) -> str:
    path = raw.strip() or "/cert/sign"
    if not path.startswith("/"):
        path = "/" + path
    return path


def device_candidates(device_url: str) -> list[str]:
    """URLs to try for the device API, in order.

    The SplitFlap cert server listens on port 81 while the device web UI uses
    port 80, so a URL without an explicit port is retried on 81.
    """
    candidates = [device_url]
    parsed = urlsplit(device_url)
    if parsed.port is None and parsed.hostname:
        candidates.append(f"{parsed.scheme}://{parsed.hostname}:81")
    return candidates


def device_error_detail(resp: requests.Response, token: str) -> str:
    """Return the device's own error text, with the token masked."""
    detail = ""
    try:
        body = resp.json()
        if isinstance(body, dict):
            detail = str(body.get("error") or body.get("message") or "")
        elif isinstance(body, str):
            detail = body
    except Exception:
        detail = resp.text[:200]
    return sanitize_text(detail, [token])


def is_host_mismatch(detail: str) -> bool:
    lowered = detail.lower()
    return "san" in lowered or "mqtt host" in lowered or "host mismatch" in lowered


def required_sans(detail: str, existing: list[str]) -> list[str]:
    """Hosts named by the device that the CSR must cover but does not yet."""
    found: list[str] = []
    for match in re.finditer(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", detail):
        found.append(match.group(0))
    for match in re.finditer(r"mqtt host\s+([^\s,;)\]]+)", detail, re.IGNORECASE):
        found.append(match.group(1).strip("'\""))
    extra: list[str] = []
    for host in found:
        if host not in existing and host not in extra:
            extra.append(host)
    return extra


def request_device_cert(
    device_url: str, sign_path: str, token: str, csr_pem: str, hosts: list[str]
) -> dict[str, Any]:
    payload = {"csr": csr_pem, "hosts": hosts}
    token_query = quote(token, safe="")
    candidates = device_candidates(device_url)
    safe_endpoint = f"{device_url}{sign_path}"
    resp: requests.Response | None = None
    for index, base in enumerate(candidates):
        safe_endpoint = f"{base}{sign_path}"
        endpoint = f"{safe_endpoint}?token={token_query}"
        try:
            resp = requests.post(endpoint, json=payload, timeout=20)
        except requests.RequestException as exc:
            logger.info("Device request failed: %s", sanitize_text(str(exc), [token]))
            raise ProvisionError(
                f"Device is unreachable at {base}. Check the device URL (including its port) and network connectivity."
            ) from exc
        if resp.status_code == 404 and index + 1 < len(candidates):
            logger.info("No signing endpoint at %s, trying %s", safe_endpoint, candidates[index + 1])
            continue
        break
    assert resp is not None

    detail = device_error_detail(resp, token)
    if resp.status_code >= 400:
        logger.info(
            "Device returned error status=%s url=%s detail=%s body=%s",
            resp.status_code,
            safe_endpoint,
            detail,
            sanitize_text(resp.text[:300], [token]),
        )

    # The device refuses CSRs whose SANs miss its configured MQTT host; it
    # names that host in the error, so request it and try once more.
    if resp.status_code >= 400 and is_host_mismatch(detail):
        extra = required_sans(detail, hosts)
        if extra:
            logger.info("Device requires SANs for %s, retrying with them", ", ".join(extra))
            merged = hosts + extra
            try:
                resp = requests.post(
                    f"{safe_endpoint}?token={token_query}", json={"csr": csr_pem, "hosts": merged}, timeout=20
                )
            except requests.RequestException as exc:
                logger.info("Device request failed: %s", sanitize_text(str(exc), [token]))
                raise ProvisionError(
                    f"Device is unreachable at {safe_endpoint}. Check the device URL and network connectivity."
                ) from exc
            detail = device_error_detail(resp, token)
            if resp.status_code >= 400:
                logger.info(
                    "Device returned error status=%s url=%s detail=%s", resp.status_code, safe_endpoint, detail
                )

    if resp.status_code in (401, 403):
        raise ProvisionError("Token is invalid, expired, or already used.")
    if resp.status_code >= 400:
        if "token" in detail.lower() or "expired" in detail.lower() or "used" in detail.lower():
            raise ProvisionError("Token is invalid, expired, or already used.")
        if is_host_mismatch(detail):
            raise ProvisionError(f"Host mismatch: {detail or 'the device rejected the requested SAN hosts.'}")
        if resp.status_code == 404:
            tried = ", ".join(f"{base}{sign_path}" for base in candidates)
            raise ProvisionError(
                f"The device has no signing endpoint at {tried}. "
                "Check the URL printed by `cert serve` on the device and use its exact host, port and path."
            )
        raise ProvisionError(
            f"Device rejected the signing request (HTTP {resp.status_code}) at {safe_endpoint}."
        )

    try:
        data = resp.json()
    except Exception as exc:
        raise ProvisionError("Device returned an invalid response.") from exc
    if not isinstance(data, dict):
        raise ProvisionError("Device returned an invalid response.")
    return data


def load_pem_cert(pem: str, label: str) -> x509.Certificate:
    try:
        return x509.load_pem_x509_certificate(pem.encode("utf-8"))
    except Exception as exc:
        raise ProvisionError(f"Device returned an invalid {label}.") from exc


def verify_cert(cert: x509.Certificate, ca: x509.Certificate, key: ec.EllipticCurvePrivateKey, broker_host: str) -> None:
    # Verify cert is signed by CA
    if cert.issuer != ca.subject:
        raise ProvisionError("Certificate verification failed: certificate issuer does not match the returned CA.")
    ca_pub = ca.public_key()
    try:
        if isinstance(ca_pub, ec.EllipticCurvePublicKey):
            if cert.signature_hash_algorithm is None:
                raise ProvisionError("Certificate verification failed: unsupported CA signature algorithm.")
            ca_pub.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))
        else:
            # Generic fallback for other key types
            if cert.signature_hash_algorithm is None:
                raise ProvisionError("Certificate verification failed: unsupported CA signature algorithm.")
            from cryptography.hazmat.primitives.asymmetric import padding, rsa

            if isinstance(ca_pub, rsa.RSAPublicKey):
                ca_pub.verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), cert.signature_hash_algorithm)
            else:
                raise ProvisionError("Certificate verification failed: unsupported CA key type.")
    except ProvisionError:
        raise
    except Exception as exc:
        raise ProvisionError("Certificate verification failed: certificate is not signed by the returned CA.") from exc

    # Verify public key matches generated key
    cert_pub = cert.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    key_pub = key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if cert_pub != key_pub:
        raise ProvisionError("Cert/key mismatch: the returned certificate does not match the generated key.")

    # Verify SANs cover broker host
    try:
        san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        sans = san_ext.value
    except x509.ExtensionNotFound as exc:
        raise ProvisionError("Host mismatch: the returned certificate has no SANs covering the broker host.") from exc

    host_ok = False
    try:
        ip = ipaddress.ip_address(broker_host)
        for name in sans.get_values_for_type(x509.IPAddress):
            if name == ip:
                host_ok = True
                break
    except ValueError:
        for name in sans.get_values_for_type(x509.DNSName):
            if name.lower() == broker_host.lower():
                host_ok = True
                break
    if not host_ok:
        raise ProvisionError("Host mismatch: the returned certificate SANs do not cover the broker host.")


def write_ssl_files(cert_pem: str, ca_pem: str, key: ec.EllipticCurvePrivateKey) -> None:
    SSL_CERT_PATH.parent.mkdir(parents=True, exist_ok=True)
    cert_content = cert_pem.strip() + "\n" + ca_pem.strip() + "\n"
    key_content = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    # Write key first with restrictive perms, then cert
    tmp_key = SSL_KEY_PATH.with_suffix(".key.tmp")
    tmp_cert = SSL_CERT_PATH.with_suffix(".crt.tmp")
    try:
        with open(tmp_key, "wb") as f:
            f.write(key_content)
        os.fchmod(f.fileno(), 0o600)
        os.replace(tmp_key, SSL_KEY_PATH)
        os.chmod(SSL_KEY_PATH, 0o600)

        with open(tmp_cert, "w", encoding="utf-8") as f:
            f.write(cert_content)
        os.fchmod(f.fileno(), 0o644)
        os.replace(tmp_cert, SSL_CERT_PATH)
        os.chmod(SSL_CERT_PATH, 0o644)
    finally:
        for p in (tmp_key, tmp_cert):
            try:
                if p.exists():
                    p.unlink()
            except Exception:
                pass


def supervisor_request(method: str, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    token = supervisor_token()
    if not token:
        raise ProvisionError(
            "Supervisor API is not reachable: no Supervisor token. "
            "Start this add-on from Home Assistant (Settings > Add-ons), not with docker run."
        )
    url = f"{SUPERVISOR_URL}{path}"
    headers = {"Authorization": f"Bearer {token}"}
    try:
        resp = requests.request(method, url, headers=headers, json=payload, timeout=30)
    except requests.RequestException as exc:
        logger.info("Supervisor request failed: %s", exc)
        raise ProvisionError("Supervisor request failed. Check Home Assistant Supervisor status.") from exc

    data: dict[str, Any] | None = None
    try:
        parsed = resp.json()
        if isinstance(parsed, dict):
            data = parsed
    except Exception:
        data = None

    if resp.status_code >= 400:
        message = ""
        if data:
            message = str(data.get("message") or "")
        logger.info(
            "Supervisor error status=%s path=%s message=%s body=%s",
            resp.status_code,
            path,
            message,
            resp.text[:300],
        )
        raise ProvisionError(f"Supervisor request failed: {message or f'HTTP {resp.status_code}'}.")

    if data is None:
        raise ProvisionError("Supervisor returned an invalid response.")
    if data.get("result") == "error":
        message = str(data.get("message") or "unknown error")
        logger.info("Supervisor API error path=%s message=%s", path, message)
        raise ProvisionError(f"Supervisor request failed: {message}")
    return data


def installed_addons() -> list[dict[str, Any]]:
    """Return the installed add-ons as reported by the Supervisor.

    `/addons` only lists installed add-ons, but the entries do not always
    carry an `installed` flag, so only an explicit false is excluded.
    """
    data = supervisor_request("GET", "/addons")
    body = data.get("data")
    if isinstance(body, dict):
        addons = body.get("addons")
    elif isinstance(body, list):
        addons = body
    else:
        logger.info("Unexpected /addons response: %s", str(data)[:300])
        return []
    if not isinstance(addons, list):
        logger.info("Unexpected /addons response: %s", str(data)[:300])
        return []
    found = [addon for addon in addons if isinstance(addon, dict) and addon.get("installed") is not False]
    logger.info(
        "Supervisor reports %d installed add-on(s): %s",
        len(found),
        ", ".join(str(addon.get("slug")) for addon in found[:20]) or "none",
    )
    return found


def find_mosquitto_slug() -> str:
    """Return the slug of the installed Mosquitto broker add-on.

    The slug depends on the repository the add-on came from
    (core_mosquitto for the official store, a hashed prefix for custom
    repositories), so it is discovered instead of assumed.
    """
    addons = installed_addons()
    for addon in addons:
        if addon.get("slug") == MOSQUITTO_SLUG:
            return MOSQUITTO_SLUG
    for addon in addons:
        haystack = f"{addon.get('slug', '')} {addon.get('name', '')}".lower()
        if "mosquitto" in haystack:
            slug = str(addon.get("slug") or "")
            if slug:
                logger.info("Using Mosquitto add-on slug=%s", slug)
                return slug
    # Nothing matched in the list: fall back to probing the official slug.
    try:
        supervisor_request("GET", f"/addons/{MOSQUITTO_SLUG}/info")
    except ProvisionError:
        raise ProvisionError(
            "Mosquitto broker add-on is not installed. Install it from the add-on store, "
            "start it, then try again."
        ) from None
    return MOSQUITTO_SLUG


def ensure_mosquitto_available() -> dict[str, Any]:
    slug = find_mosquitto_slug()
    try:
        data = supervisor_request("GET", f"/addons/{slug}/info")
    except ProvisionError as exc:
        raise ProvisionError(f"Supervisor could not read the Mosquitto add-on info ({slug}): {exc}") from exc
    addon = data.get("data")
    if not isinstance(addon, dict):
        raise ProvisionError(f"Supervisor returned no info for the Mosquitto add-on ({slug}).")
    addon.setdefault("slug", slug)
    return addon


def configure_mosquitto() -> None:
    addon = ensure_mosquitto_available()
    slug = str(addon.get("slug") or MOSQUITTO_SLUG)
    options = addon.get("options", {})
    if not isinstance(options, dict):
        options = {}
    merged = dict(options)
    merged["certfile"] = "splitflap-mqtt.crt"
    merged["keyfile"] = "splitflap-mqtt.key"
    merged["require_certificate"] = False

    supervisor_request("POST", f"/addons/{slug}/options", {"options": merged})
    supervisor_request("POST", f"/addons/{slug}/restart")


def provision(
    device_url_raw: str, token: str, broker_host_raw: str, sign_path_raw: str = "/cert/sign"
) -> dict[str, Any]:
    device_url = normalize_device_url(device_url_raw)
    broker_host = normalize_broker_host(broker_host_raw)
    sign_path = normalize_sign_path(sign_path_raw)
    token = token.strip()
    if not token:
        raise ProvisionError("One-time token is required.")

    register_secrets(token)

    # Fail early if Mosquitto is missing
    ensure_mosquitto_available()

    key, csr_pem = generate_key_and_csr(broker_host)
    register_secrets(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode("utf-8", errors="ignore")
    )

    data = request_device_cert(device_url, sign_path, token, csr_pem, [broker_host])

    cert_pem = data.get("cert")
    ca_pem = data.get("ca")
    if not isinstance(cert_pem, str) or not cert_pem.strip():
        raise ProvisionError("Device returned an invalid response: missing certificate.")
    if not isinstance(ca_pem, str) or not ca_pem.strip():
        raise ProvisionError("Device returned an invalid response: missing CA certificate.")

    register_secrets(cert_pem, ca_pem)

    cert = load_pem_cert(cert_pem, "certificate")
    ca = load_pem_cert(ca_pem, "CA certificate")
    verify_cert(cert, ca, key, broker_host)

    write_ssl_files(cert_pem, ca_pem, key)
    configure_mosquitto()

    logger.info(
        "Provisioning completed for device=%s broker_host=%s",
        device_url,
        broker_host,
    )
    return {
        "ok": True,
        "message": (
            "Provisioning complete. Wrote /ssl/splitflap-mqtt.crt and /ssl/splitflap-mqtt.key, "
            "updated core_mosquitto options, and restarted core_mosquitto."
        ),
    }


INDEX_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>SplitFlap MQTT TLS</title>
  <style>
    :root { --bg:#f6f7f9; --card:#fff; --text:#1f2933; --muted:#52606d; --accent:#0b6e4f; --err:#b00020; --border:#d9e2ec; }
    body { font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 24px; }
    .card { max-width: 720px; margin: 0 auto; background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 24px; box-shadow: 0 1px 2px rgba(0,0,0,.04); }
    h1 { margin: 0 0 8px; font-size: 1.5rem; }
    p.lead { margin: 0 0 20px; color: var(--muted); }
    label { display: block; font-weight: 600; margin: 14px 0 6px; }
    input { width: 100%; box-sizing: border-box; padding: 10px 12px; border: 1px solid var(--border); border-radius: 8px; font-size: 1rem; }
    input:focus { outline: 2px solid #b7e4c7; border-color: var(--accent); }
    .hint { color: var(--muted); font-size: .9rem; margin-top: 4px; }
    button { margin-top: 20px; background: var(--accent); color: #fff; border: 0; padding: 10px 16px; border-radius: 8px; font-size: 1rem; cursor: pointer; }
    button:disabled { opacity: .6; cursor: wait; }
    #status { margin-top: 16px; padding: 12px; border-radius: 8px; display: none; white-space: pre-wrap; }
    #status.ok { display: block; background: #e8f5e9; color: #1b5e20; border: 1px solid #c8e6c9; }
    #status.err { display: block; background: #fdecea; color: var(--err); border: 1px solid #f5c2c7; }
    code { background: #f0f4f8; padding: 2px 4px; border-radius: 4px; }
  </style>
</head>
<body>
  <div class="card">
    <h1>SplitFlap MQTT TLS</h1>
    <p class="lead">Generate a broker key/CSR, have your SplitFlap device sign it, and configure Mosquitto for TLS.</p>
    <form id="form">
      <label for="device_url">Device URL</label>
      <input id="device_url" name="device_url" type="text" placeholder="http://splitflap.local:81" required autocomplete="off">
      <div class="hint">The base URL printed by <code>cert serve</code>, for example <code>http://splitflap.local:81</code>. If you leave the port out, port 81 (the certificate server) is tried automatically after the web UI rejects the request.</div>

      <label for="token">One-time token</label>
      <input id="token" name="token" type="password" placeholder="XXXX-XXXX" required autocomplete="off">
      <div class="hint">Shown by <code>cert serve</code> on the device. It is masked and never logged.</div>

      <label for="sign_path">Signing path</label>
      <input id="sign_path" name="sign_path" type="text" placeholder="/cert/sign" autocomplete="off">
      <div class="hint">Leave empty for <code>/cert/sign</code>. Change it if the device reports "unknown request" for that path.</div>

      <label for="broker_host">Broker host</label>
      <input id="broker_host" name="broker_host" type="text" placeholder="homeassistant.local" required autocomplete="off">
      <div class="hint">Hostname or IP clients use to reach Mosquitto. Must be covered by the certificate SANs.</div>

      <button id="submit" type="submit">Provision TLS certificate</button>
    </form>
    <div id="status"></div>
  </div>
  <script>
    const form = document.getElementById('form');
    const status = document.getElementById('status');
    const submit = document.getElementById('submit');
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      status.className = '';
      status.style.display = 'none';
      status.textContent = '';
      submit.disabled = true;
      submit.textContent = 'Provisioning...';
      try {
        const body = {
          device_url: document.getElementById('device_url').value,
          token: document.getElementById('token').value,
          broker_host: document.getElementById('broker_host').value,
          sign_path: document.getElementById('sign_path').value,
        };
        const resp = await fetch('provision', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body),
        });
        const data = await resp.json().catch(() => ({ ok: false, message: 'Invalid server response.' }));
        if (resp.ok && data.ok) {
          status.className = 'ok';
          status.textContent = data.message || 'Provisioning complete.';
        } else {
          status.className = 'err';
          status.textContent = data.message || 'Provisioning failed.';
        }
      } catch (err) {
        status.className = 'err';
        status.textContent = 'Provisioning failed: unable to reach the add-on.';
      } finally {
        submit.disabled = false;
        submit.textContent = 'Provision TLS certificate';
      }
    });
  </script>
</body>
</html>
"""


@app.get("/")
def index() -> Response:
    return Response(INDEX_HTML, mimetype="text/html")


@app.get("/health")
def health() -> tuple[dict[str, bool], int]:
    return {"ok": True}, 200


@app.post("/provision")
def provision_route() -> tuple[dict[str, Any], int]:
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return {"ok": False, "message": "Invalid request."}, 400

    device_url = str(payload.get("device_url") or "")
    token = str(payload.get("token") or "")
    broker_host = str(payload.get("broker_host") or "")
    sign_path = str(payload.get("sign_path") or "/cert/sign")
    register_secrets(token)

    try:
        result = provision(device_url, token, broker_host, sign_path)
        return result, 200
    except ProvisionError as exc:
        msg = sanitize_text(str(exc), [token])
        logger.info("Provisioning failed: %s", msg)
        return {"ok": False, "message": msg}, 400
    except Exception as exc:  # noqa: BLE001
        msg = sanitize_text(str(exc), [token])
        logger.error("Unexpected provisioning error: %s", msg)
        return {"ok": False, "message": "Unexpected error during provisioning."}, 500


if __name__ == "__main__":
    from waitress import serve

    if supervisor_token():
        logger.info("Supervisor token available.")
    else:
        logger.warning(
            "No Supervisor token found. Start this add-on from Home Assistant, "
            "provisioning will fail otherwise."
        )

    serve(app, host="0.0.0.0", port=LISTEN_PORT)
