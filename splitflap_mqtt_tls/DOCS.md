# SplitFlap MQTT TLS

This add-on owns one private certificate authority (CA) for SplitFlap, issues the
Mosquitto broker certificate, and shows the public CA so every SplitFlap master can
trust the broker over MQTT/TLS.

The CA private key stays in `/ssl/splitflap/ca.key`. It is never sent to a device,
shown in the UI, or written to logs.

## Requirements

- Home Assistant OS with the **Mosquitto broker** add-on (`core_mosquitto`) installed.
  The add-on targets the 2026.x+ Mosquitto options schema (`certfile`, `keyfile`,
  `require_certificate`).
- A SplitFlap master running firmware `1.3.0.0` or newer (`MASTER_MQTT_COMPAT 3`).
  The shared-CA `ca` commands (`ca set`, `ca show`, `ca reset`) arrived in `1.3.0.0`.
- The broker DNS/mDNS name and IPv4 address that devices use to reach Mosquitto.

## Usage

1. Install and start the **Mosquitto broker** add-on.
2. Install this add-on and open **SplitFlap MQTT TLS** in the sidebar.
3. Enter the broker **DNS / mDNS name** and **IPv4 address**. Both are written to the
   broker certificate SANs.
4. Click **Install / repair TLS**.
5. On each SplitFlap master, paste the public CA over USB:

   ```
   ca set
   <paste the public CA PEM from this page>
   .
   ```

   Finish with a single `.` line. Repeat for every master.
6. Connect the master to Mosquitto on port `8883` with certificate verification
   enabled.
7. After the first install, use **Copy CA PEM** and confirm the devices connect.

Running **Install / repair TLS** again is safe. It reuses the existing CA and broker
certificate when nothing changed.

## Files

| File | Mode | Purpose |
| --- | --- | --- |
| `/ssl/splitflap/ca.key` | `0600` | CA private key. Never leaves the add-on. |
| `/ssl/splitflap/ca.crt` | `0644` | Public CA certificate pasted into devices. |
| `/ssl/splitflap/broker.key` | `0600` | Mosquitto private key. |
| `/ssl/splitflap/broker.crt` | `0644` | Broker certificate + CA chain. |

## Mosquitto configuration

The add-on uses the Supervisor API with `Authorization: Bearer $SUPERVISOR_TOKEN` to:

- discover the installed Mosquitto add-on;
- merge `certfile`, `keyfile`, and `require_certificate: false` into its options;
- make sure only the dedicated TLS listener on `8883` is enabled;
- POST the merged options and restart `core_mosquitto`;
- wait until it reports `started`.

Existing `1883` clients, users, ACLs, and unrelated options are left untouched. The
add-on refuses to apply a change if an unrelated option would change, and it validates
the CA/broker key pairing and merged options before POSTing anything.

If port `8883` already uses a different certificate, the add-on stops with a clear
error instead of overwriting it. Remove or reconfigure that certificate first.

## Reissue versus rotation

- **Reissue broker certificate** keeps the same CA and issues a fresh broker
  certificate, for example after changing the broker host or before expiry. Devices do
  not need the CA pasted again.
- **Rotate CA** replaces the CA and broker certificate. Every device must receive the
  new public CA with `ca set` before it can connect. Type `ROTATE` to confirm.

After a first install or CA rotation, the UI keeps a re-paste warning until you confirm
that all devices have the new CA.

## Errors

Plain errors are shown for missing CA key, CA or broker cert/key mismatch, port
conflict, invalid DNS/IP input, Supervisor option or restart failure, and rotation
without re-pasting. Private keys and Supervisor tokens are never displayed or logged.
