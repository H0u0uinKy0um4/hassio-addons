#!/usr/bin/env python3
"""SplitFlap MQTT TLS add-on: shared-CA provisioning for Mosquitto and devices."""

from __future__ import annotations

import logging
import os
import re
from typing import Any

from flask import Flask, Response, jsonify, request
from werkzeug.exceptions import HTTPException

from errors import ProvisionError
from mosquitto import apply_configuration, preflight
from supervisor_client import SupervisorClient, read_supervisor_token
from tls_materials import (
    TLSStore,
    acknowledge_repaste,
    install,
    read_status,
    reissue_broker,
)

LISTEN_PORT = int(os.environ.get("SPLFLAP_PORT", "8099"))

_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)


class PrivateKeyFilter(logging.Filter):
    """Defence in depth: never emit PEM private keys, even from a traceback message."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:  # noqa: BLE001
            return True
        cleaned = _PRIVATE_KEY_RE.sub("[REDACTED PRIVATE KEY]", message)
        if cleaned != message:
            record.msg = cleaned
            record.args = ()
        return True


logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
for _handler in logging.getLogger().handlers:
    _handler.addFilter(PrivateKeyFilter())
logging.getLogger("werkzeug").setLevel(logging.WARNING)
for _handler in logging.getLogger("werkzeug").handlers:
    _handler.addFilter(PrivateKeyFilter())
logger = logging.getLogger(__name__)


def _status_payload(store: TLSStore) -> dict[str, Any]:
    status = read_status(store)
    broker = status.get("broker") or {}
    status["defaults"] = {
        "dns": broker.get("dns") or "homeassistant.local",
        "ip": broker.get("ip") or "",
    }
    return status


def _json_payload() -> dict[str, Any]:
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise ProvisionError("Invalid request.")
    return payload


def _require_confirmation(payload: dict[str, Any]) -> None:
    if str(payload.get("confirm") or "").strip() != "ROTATE":
        raise ProvisionError(
            "Type ROTATE to confirm replacing the CA. Every device must receive the new "
            "public CA with `ca set` before it can connect."
        )


def _install_message(result: Any, mosquitto: dict[str, Any], *, rotated: bool) -> str:
    parts: list[str] = []
    if result.ca_changed:
        parts.append("generated a new CA")
    if result.broker_changed:
        parts.append("issued a broker certificate")
    if not parts:
        parts.append("TLS material is already up to date")
    if mosquitto.get("restarted"):
        parts.append("updated core_mosquitto and restarted it")
    elif mosquitto.get("changed"):
        parts.append("updated core_mosquitto")
    else:
        parts.append("core_mosquitto was already configured")
    message = "; ".join(parts)
    message = message[:1].upper() + message[1:] + "."
    if rotated:
        message = (
            "CA rotated. The old CA is no longer trusted. "
            "Paste /ssl/splitflap/ca.crt on every device with `ca set` before it can connect. "
            + message
        )
    elif result.status.get("re_paste_required"):
        message += (
            " The CA is new: paste /ssl/splitflap/ca.crt on every device with `ca set` "
            "before it can connect."
        )
    return message


def _run_install(
    store: TLSStore,
    client: SupervisorClient,
    payload: dict[str, Any],
    *,
    rotate_ca: bool,
) -> dict[str, Any]:
    dns = str(payload.get("dns") or "")
    ip = str(payload.get("ip") or "")
    if rotate_ca:
        _require_confirmation(payload)
    preflight(store, client)
    result = install(store, dns, ip, rotate_ca=rotate_ca)
    try:
        mosquitto = apply_configuration(store, client, force_restart=result.changed)
    except ProvisionError as exc:
        raise ProvisionError(
            "TLS files were written, but configuring Mosquitto failed: " + str(exc)
        ) from exc
    return {
        "ok": True,
        "message": _install_message(result, mosquitto, rotated=rotate_ca),
        "status": _status_payload(store),
        "mosquitto": mosquitto,
    }


def create_app(
    store: TLSStore | None = None,
    client: SupervisorClient | None = None,
) -> Flask:
    store = store or TLSStore.default()
    client = client or SupervisorClient()
    app = Flask(__name__)
    app.config["JSON_SORT_KEYS"] = False

    @app.after_request
    def security_headers(response: Response) -> Response:
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.get("/")
    def index() -> Response:
        return Response(INDEX_HTML, mimetype="text/html")

    @app.get("/health")
    def health() -> tuple[dict[str, Any], int]:
        return {"ok": True}, 200

    @app.get("/api/status")
    def api_status() -> tuple[dict[str, Any], int]:
        return {"ok": True, "status": _status_payload(store)}, 200

    @app.post("/api/install")
    def api_install() -> tuple[dict[str, Any], int]:
        return _run_install(store, client, _json_payload(), rotate_ca=False), 200

    @app.post("/api/rotate-ca")
    def api_rotate_ca() -> tuple[dict[str, Any], int]:
        return _run_install(store, client, _json_payload(), rotate_ca=True), 200

    @app.post("/api/reissue")
    def api_reissue() -> tuple[dict[str, Any], int]:
        payload = _json_payload()
        dns = str(payload.get("dns") or "")
        ip = str(payload.get("ip") or "")
        preflight(store, client)
        result = reissue_broker(store, dns, ip)
        try:
            mosquitto = apply_configuration(store, client, force_restart=True)
        except ProvisionError as exc:
            raise ProvisionError(
                "TLS files were written, but configuring Mosquitto failed: " + str(exc)
            ) from exc
        message = "Broker certificate reissued. Devices do not need the CA pasted again."
        if result.status.get("re_paste_required"):
            message += " The pending CA re-paste is still required before devices can connect."
        if mosquitto.get("restarted"):
            message += " core_mosquitto was updated and restarted."
        return {
            "ok": True,
            "message": message,
            "status": _status_payload(store),
            "mosquitto": mosquitto,
        }, 200

    @app.post("/api/ack-repaste")
    def api_ack_repaste() -> tuple[dict[str, Any], int]:
        acknowledge_repaste(store)
        return {
            "ok": True,
            "message": "Re-paste acknowledgement recorded.",
            "status": _status_payload(store),
        }, 200

    @app.errorhandler(ProvisionError)
    def handle_provision_error(exc: ProvisionError) -> tuple[Any, int]:
        logger.info("Request failed: %s", exc)
        try:
            status = _status_payload(store)
        except Exception:  # noqa: BLE001
            status = None
        return jsonify({"ok": False, "message": str(exc), "status": status}), 400

    @app.errorhandler(Exception)
    def handle_unexpected_error(exc: Exception) -> Any:
        if isinstance(exc, HTTPException):
            return exc
        logger.error("Unexpected error: %s", exc)
        return (
            jsonify(
                {
                    "ok": False,
                    "message": "Unexpected error. Check the add-on logs for details.",
                }
            ),
            500,
        )

    return app


app = create_app()


INDEX_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>SplitFlap MQTT TLS</title>
  <style>
    :root {
      --bg: #f5f7f9;
      --card: #ffffff;
      --text: #1f2933;
      --muted: #52606d;
      --accent: #0b6e4f;
      --accent-dark: #084c37;
      --danger: #b00020;
      --warn-bg: #fff4e5;
      --warn-border: #f0b429;
      --err-bg: #fdecea;
      --err-border: #e57373;
      --ok-bg: #e8f5e9;
      --ok-border: #81c784;
      --border: #d9e2ec;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 24px 16px 48px;
      background: var(--bg);
      color: var(--text);
      font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
      line-height: 1.45;
    }
    main { max-width: 860px; margin: 0 auto; }
    header { margin-bottom: 20px; }
    h1 { margin: 0 0 6px; font-size: 1.6rem; }
    h2 { margin: 0 0 10px; font-size: 1.1rem; }
    p { margin: 0 0 12px; }
    .lead, .muted { color: var(--muted); }
    .small { font-size: .88rem; }
    code {
      background: #edf2f7;
      border-radius: 4px;
      padding: 1px 4px;
      font-size: .9em;
    }
    .panel {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 20px;
      margin-bottom: 16px;
      box-shadow: 0 1px 2px rgba(15, 23, 42, .04);
    }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 12px 20px;
    }
    .grid > div { min-width: 0; }
    .label {
      display: block;
      color: var(--muted);
      font-size: .78rem;
      font-weight: 600;
      letter-spacing: .03em;
      text-transform: uppercase;
    }
    .grid span:last-child {
      display: block;
      overflow-wrap: anywhere;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: .88rem;
    }
    label { display: block; font-weight: 600; margin: 14px 0 6px; }
    input, textarea {
      width: 100%;
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px 12px;
      font: inherit;
      color: var(--text);
      background: #fff;
    }
    input:focus, textarea:focus {
      outline: 2px solid #b7e4c7;
      border-color: var(--accent);
    }
    textarea {
      min-height: 260px;
      resize: vertical;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: .82rem;
      line-height: 1.35;
    }
    .actions {
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      margin-top: 16px;
    }
    button {
      border: 0;
      border-radius: 8px;
      padding: 10px 16px;
      font: inherit;
      font-weight: 600;
      color: #fff;
      background: var(--accent);
      cursor: pointer;
    }
    button:hover:not(:disabled) { background: var(--accent-dark); }
    button.secondary {
      background: #e4e9f0;
      color: var(--text);
    }
    button.secondary:hover:not(:disabled) { background: #d5dde8; }
    button.danger { background: var(--danger); }
    button.danger:hover:not(:disabled) { background: #8c0019; }
    button:disabled { opacity: .55; cursor: not-allowed; }
    .banner {
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 12px 14px;
      margin-top: 14px;
      white-space: pre-wrap;
    }
    .banner.warn { background: var(--warn-bg); border-color: var(--warn-border); }
    .banner.err { background: var(--err-bg); border-color: var(--err-border); }
    .banner.ok { background: var(--ok-bg); border-color: var(--ok-border); }
    .instructions {
      margin: 0 0 12px;
      padding: 12px;
      background: #f0f4f8;
      border-radius: 8px;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: .85rem;
      white-space: pre-wrap;
    }
    .advanced { border-style: dashed; }
    [hidden] { display: none !important; }
  </style>
</head>
<body>
  <main>
    <header>
      <h1>SplitFlap MQTT TLS</h1>
      <p class="lead">
        One private CA for Mosquitto and every SplitFlap master. The CA private key stays in
        <code>/ssl/splitflap</code> and is never shown or sent to a device.
      </p>
    </header>

    <section class="panel">
      <h2>Status</h2>
      <div class="grid">
        <div><span class="label">CA</span><span id="ca-state">Not initialized</span></div>
        <div><span class="label">CA fingerprint</span><span id="ca-fingerprint">&mdash;</span></div>
        <div><span class="label">CA valid until</span><span id="ca-not-after">&mdash;</span></div>
        <div><span class="label">Broker SANs</span><span id="broker-sans">&mdash;</span></div>
        <div><span class="label">Broker valid until</span><span id="broker-not-after">&mdash;</span></div>
      </div>
      <div id="repaste-banner" class="banner warn" hidden>
        <strong>CA re-paste required.</strong>
        Devices still trust the old CA. Paste the public CA below on every device with
        <code>ca set</code>, then confirm.
        <div class="actions">
          <button id="ack-btn" class="secondary" type="button">I re-pasted the CA on all devices</button>
        </div>
      </div>
      <div id="errors" class="banner err" hidden></div>
      <div id="warnings" class="banner warn" hidden></div>
    </section>

    <section class="panel">
      <h2>Broker certificate</h2>
      <p class="muted">
        Enter the DNS/mDNS name and IPv4 address clients use for Mosquitto. Both are added to
        the certificate SANs. The dedicated TLS listener stays on port 8883; the existing 1883
        listener is left alone.
      </p>
      <form id="install-form">
        <label for="dns">Broker DNS / mDNS name</label>
        <input id="dns" name="dns" type="text" placeholder="homeassistant.local" autocomplete="off" required>
        <label for="ip">Broker IPv4 address</label>
        <input id="ip" name="ip" type="text" placeholder="10.0.1.46" autocomplete="off" required>
        <div class="actions">
          <button id="install-btn" type="submit">Install / repair TLS</button>
          <button id="reissue-btn" class="secondary" type="button">Reissue broker certificate</button>
        </div>
      </form>
      <p class="muted small">
        Reissuing keeps the same CA, so devices do not need the CA pasted again. Use it after
        changing the broker host or when the certificate is near expiry.
      </p>
    </section>

    <section class="panel">
      <h2>Public CA certificate</h2>
      <p class="muted">This is public material. Paste it into each SplitFlap master over USB:</p>
      <pre class="instructions">ca set
&lt;paste the PEM below&gt;
.</pre>
      <textarea id="ca-pem" readonly spellcheck="false" placeholder="The CA appears here after the first install."></textarea>
      <div class="actions">
        <button id="copy-btn" class="secondary" type="button">Copy CA PEM</button>
      </div>
      <p class="muted small">The private key is never shown, logged, or sent to a device.</p>
    </section>

    <section class="panel advanced">
      <h2>Rotate CA</h2>
      <p class="muted">
        Rotating replaces the CA and the broker certificate. Every device must receive the new
        public CA with <code>ca set</code>; existing clients will fail until they do.
      </p>
      <label for="rotate-confirm">Type <code>ROTATE</code> to confirm</label>
      <input id="rotate-confirm" type="text" autocomplete="off" placeholder="ROTATE">
      <div class="actions">
        <button id="rotate-btn" class="danger" type="button">Rotate CA and reissue broker certificate</button>
      </div>
    </section>

    <div id="notice" class="banner" hidden></div>
  </main>

  <script>
    const el = (id) => document.getElementById(id);
    let busy = false;

    function setNotice(message, kind) {
      const node = el('notice');
      node.className = 'banner ' + (kind || '');
      node.textContent = message || '';
      node.hidden = !message;
    }

    function setBusy(value) {
      busy = value;
      document.querySelectorAll('button').forEach((button) => { button.disabled = value; });
      document.querySelectorAll('input, textarea').forEach((input) => { input.disabled = value; });
      if (!value) {
        el('copy-btn').disabled = !el('ca-pem').value;
      }
    }

    async function api(path, body) {
      const options = { method: body === undefined ? 'GET' : 'POST', headers: {} };
      if (body !== undefined) {
        options.headers['Content-Type'] = 'application/json';
        options.body = JSON.stringify(body);
      }
      const response = await fetch(path, options);
      let data;
      try {
        data = await response.json();
      } catch (error) {
        throw new Error('The add-on returned an invalid response.');
      }
      if (!response.ok || data.ok === false) {
        const failure = new Error(data.message || `Request failed (HTTP ${response.status}).`);
        if (data.status) {
          failure.status = data.status;
        }
        throw failure;
      }
      return data;
    }

    function render(status) {
      if (!status) {
        return;
      }
      const ca = status.ca || {};
      const broker = status.broker || {};
      el('ca-state').textContent = status.initialized ? 'Initialized' : 'Not initialized';
      el('ca-fingerprint').textContent = ca.fingerprint || '\u2014';
      el('ca-not-after').textContent = ca.not_after || '\u2014';
      el('broker-sans').textContent =
        broker.sans && broker.sans.length ? broker.sans.join(', ') : '\u2014';
      el('broker-not-after').textContent = broker.not_after || '\u2014';
      el('ca-pem').value = ca.pem || '';
      el('copy-btn').disabled = !ca.pem || busy;

      const defaults = status.defaults || {};
      if (!el('dns').value && defaults.dns) {
        el('dns').value = defaults.dns;
      }
      if (!el('ip').value && defaults.ip) {
        el('ip').value = defaults.ip;
      }

      el('repaste-banner').hidden = !status.re_paste_required;
      const errors = el('errors');
      errors.hidden = !(status.errors && status.errors.length);
      errors.textContent = (status.errors || []).join(' ');
      const warnings = el('warnings');
      warnings.hidden = !(status.warnings && status.warnings.length);
      warnings.textContent = (status.warnings || []).join(' ');
    }

    async function refresh() {
      try {
        const data = await api('api/status');
        render(data.status);
      } catch (error) {
        setNotice(error.message, 'err');
        if (error.status) {
          render(error.status);
        }
      }
    }

    async function runAction(path, body) {
      if (busy) {
        return;
      }
      setBusy(true);
      setNotice('');
      try {
        const data = await api(path, body);
        render(data.status);
        setNotice(data.message || 'Done.', 'ok');
      } catch (error) {
        if (error.status) {
          render(error.status);
        }
        setNotice(error.message, 'err');
      } finally {
        setBusy(false);
      }
    }

    el('install-form').addEventListener('submit', (event) => {
      event.preventDefault();
      runAction('api/install', { dns: el('dns').value, ip: el('ip').value });
    });

    el('reissue-btn').addEventListener('click', () => {
      const message = 'Reissue the broker certificate? Devices do not need the CA pasted again.';
      if (!window.confirm(message)) {
        return;
      }
      runAction('api/reissue', { dns: el('dns').value, ip: el('ip').value });
    });

    el('rotate-btn').addEventListener('click', () => {
      const confirmation = el('rotate-confirm').value.trim();
      if (confirmation !== 'ROTATE') {
        setNotice('Type ROTATE to confirm replacing the CA.', 'err');
        return;
      }
      const message = 'Rotate the CA? Every device must receive the new public CA before it can connect.';
      if (!window.confirm(message)) {
        return;
      }
      runAction('api/rotate-ca', {
        dns: el('dns').value,
        ip: el('ip').value,
        confirm: confirmation,
      });
    });

    el('ack-btn').addEventListener('click', () => runAction('api/ack-repaste', {}));

    el('copy-btn').addEventListener('click', async () => {
      const pem = el('ca-pem').value;
      if (!pem) {
        return;
      }
      try {
        await navigator.clipboard.writeText(pem);
      } catch (error) {
        el('ca-pem').select();
        document.execCommand('copy');
      }
      setNotice('CA PEM copied.', 'ok');
    });

    refresh();
  </script>
</body>
</html>
"""


if __name__ == "__main__":
    from waitress import serve

    if read_supervisor_token():
        logger.info("Supervisor token available.")
    else:
        logger.warning(
            "No Supervisor token found. Start this add-on from Home Assistant; "
            "Mosquitto configuration will fail otherwise."
        )
    serve(app, host="0.0.0.0", port=LISTEN_PORT)
