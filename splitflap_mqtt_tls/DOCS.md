# SplitFlap MQTT TLS

This add-on provisions Mosquitto TLS certificates using a SplitFlap device's one-time signing endpoint.

## Usage

1. Install and start the **Mosquitto broker** add-on (`core_mosquitto`).
2. On the SplitFlap device, run `cert serve` and note the one-time token.
3. Open this add-on's web UI.
4. Enter:
   - **Device URL**: base URL printed by `cert serve`, including its port, for example `http://splitflap.local:81`.
     The certificate server usually runs on a different port than the device's web UI; if the device logs
     `Unknown HTTP request`, the URL is pointing at the wrong server.
   - **One-time token**: token shown by `cert serve`.
   - **Signing path**: leave empty for `/cert/sign`; set it only if the device uses another path.
   - **Broker host**: hostname or IP clients use to reach Mosquitto (must be covered by certificate SANs).
5. Click **Provision TLS certificate**.

## What it does

- Generates an EC P-256 private key and CSR locally.
- POSTs the CSR to `<device URL><signing path>?token=<token>` (default `http://<device>:81/cert/sign`).
- Verifies the returned certificate against the returned CA, checks key match, and checks SAN coverage.
- Writes:
  - `/ssl/splitflap-mqtt.crt` (server cert + CA chain, mode `0644`)
  - `/ssl/splitflap-mqtt.key` (private key, mode `0600`)
- Updates `core_mosquitto` options, merging `certfile`, `keyfile`, and `require_certificate: false` without dropping other options.
- Restarts `core_mosquitto`.

## Errors

The add-on reports plain errors for unreachable device, invalid/expired/used token, host/SAN mismatch, missing Mosquitto add-on, cert/key mismatch, and Supervisor failures. Token and key values are masked in UI and logs.
