# Changelog

## 1.0.0

Shared-CA provisioning v1. This replaces the earlier device-generated CSR/token
implementation.

- Generate and persist one ECDSA P-256 CA at `/ssl/splitflap/ca.key` (mode `0600`).
  The CA private key is never sent to a device, shown in the UI, or logged.
- Generate the Mosquitto key at `/ssl/splitflap/broker.key` (mode `0600`) and a broker
  certificate signed by the CA, with SANs for both the DNS/mDNS name and the IPv4
  address.
- Write `/ssl/splitflap/broker.crt` (server certificate + CA chain, mode `0644`) and
  `/ssl/splitflap/ca.crt` (public CA, mode `0644`).
- Show the public CA PEM in the ingress UI with a copy button and the `ca set` USB
  instructions.
- Configure only the dedicated TLS listener on `8883` through the Supervisor options
  API, leaving `1883`, users, ACLs, and unrelated options untouched.
- Refuse to overwrite an existing certificate already used on `8883`.
- Validate CA/broker key pairing and merged options before POSTing options and
  restarting `core_mosquitto`.
- Report plain errors for missing CA key, cert/key mismatch, port conflict, Supervisor
  option/restart failure, and CA rotation without re-pasting.
- Reuse existing material on re-run; reissue the broker certificate without changing
  the CA, or rotate the CA with explicit confirmation.

### Earlier CSR/token implementation (superseded)

The 1.0.0–1.0.5 line asked a device to sign a broker CSR through a one-time token.
That contract was replaced by the shared-CA design above.
