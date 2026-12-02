# SplitFlap MQTT TLS

Home Assistant add-on that owns one private ECDSA P-256 CA for SplitFlap, issues the
Mosquitto broker certificate, and shows the public CA for USB installation on every
master.

It writes key and certificate material under `/ssl/splitflap`, configures only the
dedicated Mosquitto TLS listener on port `8883`, and leaves the existing `1883`
listener, users, ACLs, and unrelated options untouched. The CA private key never leaves
the add-on.

See [DOCS.md](DOCS.md) for setup, the `ca set` USB flow, file permissions, reissue and
rotation behaviour, and error handling.
