# SplitFlap MQTT TLS

Home Assistant add-on that provisions a Mosquitto TLS certificate from a SplitFlap device.

It generates an EC private key and CSR locally, asks the device to sign the CSR, verifies the returned certificate, writes the key/cert into `/ssl`, and configures the `core_mosquitto` add-on.
