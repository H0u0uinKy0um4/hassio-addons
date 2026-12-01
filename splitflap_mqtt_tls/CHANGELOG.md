# Changelog

## 1.0.5

- A device URL without an explicit port is retried on port 81, where the SplitFlap cert
  server listens, instead of failing against the web UI on port 80.
- The 404 error lists every URL that was tried.

## 1.0.4

- The signing endpoint path can be set in the UI (default `/cert/sign`), for devices whose
  cert server uses a different route.
- A 404 from the device now says the URL has no signing endpoint there and points at the
  host/port printed by `cert serve`, instead of a bare "HTTP 404".
- Log the URL tried and the device response body; the one-time token is URL-encoded in the
  query string and never written to the log.
- DOCS: device URL must include the certificate server's port.

## 1.0.3

- `/addons` entries without an `installed` flag were dropped, so discovery found no
  add-ons at all. Only an explicit `installed: false` is excluded now, and a list shape is
  handled too.
- Fall back to probing `core_mosquitto` when the list yields no match.
- Log the installed add-on slugs reported by the Supervisor.

## 1.0.2

- Discover the installed Mosquitto broker slug through `/addons` instead of assuming
  `core_mosquitto`, so add-ons installed from other repositories are found.
- Stop treating a missing `installed` flag in `/addons/<slug>/info` as "not installed".
- Log Supervisor error bodies to make API failures diagnosable.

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
