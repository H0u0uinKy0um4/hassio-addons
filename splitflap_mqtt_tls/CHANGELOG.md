# Changelog

## 1.0.1

- Fix "Supervisor token is not available": `run.sh` now starts through `with-contenv` so
  s6-overlay exposes `SUPERVISOR_TOKEN`, and the token is also read from
  `/run/s6/container_environment` as a fallback.
- Remove the `supervisor_token` option; the token is injected by the Supervisor and never
  needs to be entered by the user.
- `init: false` again, as required for the S6 overlay based images.
- Log whether the Supervisor token was found at startup.

## 1.0.0

- Initial release.
- Ingress UI for SplitFlap device certificate signing.
- Writes Mosquitto TLS cert/key to `/ssl` and configures `core_mosquitto`.
