"""Configure the official Mosquitto add-on to use the SplitFlap certificate."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from errors import ProvisionError
from supervisor_client import SupervisorClient
from tls_materials import TLSStore, validate_broker_material

TLS_PORT = "8883/tcp"
HOST_PORT = 8883


def _resolve_ssl_path(store: TLSStore, value: str) -> Path:
    # The Mosquitto add-on prefixes every option with /ssl/. Treat the option
    # as a relative path so a leading slash cannot escape the mounted volume.
    return store.ssl_root / value.lstrip("/")


def _string_option(options: dict[str, Any], name: str) -> str | None:
    value = options.get(name)
    return value if isinstance(value, str) and value.strip() else None


def _check_certificate_conflict(store: TLSStore, options: dict[str, Any]) -> None:
    """Refuse to replace a certificate that another TLS listener is using."""
    certfile = _string_option(options, "certfile")
    keyfile = _string_option(options, "keyfile")
    conflicts: list[str] = []
    if certfile and certfile != store.broker_cert_option:
        candidate = _resolve_ssl_path(store, certfile)
        if candidate.exists():
            conflicts.append(f"certfile={certfile}")
    if keyfile and keyfile != store.broker_key_option:
        candidate = _resolve_ssl_path(store, keyfile)
        if candidate.exists():
            conflicts.append(f"keyfile={keyfile}")
    if conflicts:
        details = ", ".join(conflicts)
        raise ProvisionError(
            "Port 8883 already uses another TLS certificate in core_mosquitto "
            f"({details}). SplitFlap will not overwrite it. Remove or reconfigure "
            "that certificate first, then try again."
        )


def preflight(store: TLSStore, client: SupervisorClient) -> dict[str, Any]:
    """Check that Mosquitto is installed and 8883 is not owned by another cert."""
    slug = client.find_mosquitto()
    info = client.addon_info(slug)
    options = info.get("options")
    if not isinstance(options, dict):
        options = {}
    _check_certificate_conflict(store, options)
    return info


def _merge_options(store: TLSStore, current: dict[str, Any]) -> dict[str, Any]:
    merged = dict(current)
    merged["certfile"] = store.broker_cert_option
    merged["keyfile"] = store.broker_key_option
    merged["require_certificate"] = False
    return merged


def _validate_options(current: dict[str, Any], merged: dict[str, Any], store: TLSStore) -> None:
    if not isinstance(merged.get("certfile"), str):
        raise ProvisionError("Refusing to apply an invalid certfile option.")
    if not isinstance(merged.get("keyfile"), str):
        raise ProvisionError("Refusing to apply an invalid keyfile option.")
    if not isinstance(merged.get("require_certificate"), bool):
        raise ProvisionError("Refusing to apply an invalid require_certificate option.")
    for key, value in current.items():
        if key in {"certfile", "keyfile", "require_certificate"}:
            continue
        if merged.get(key) != value:
            raise ProvisionError(
                f"Refusing to apply Mosquitto options: unrelated option {key!r} would change."
            )
    for path in (store.broker_cert_path, store.broker_key_path):
        if not path.exists() or path.stat().st_size == 0:
            raise ProvisionError(f"TLS file {path} is missing or empty.")


def _network_update(info: dict[str, Any]) -> dict[str, Any] | None:
    network = info.get("network")
    if not isinstance(network, dict):
        return None
    if TLS_PORT not in network:
        return None
    if network.get(TLS_PORT) is not None:
        return None
    merged = dict(network)
    merged[TLS_PORT] = HOST_PORT
    return merged


def apply_configuration(
    store: TLSStore,
    client: SupervisorClient,
    *,
    force_restart: bool = False,
) -> dict[str, Any]:
    """Merge and apply Mosquitto TLS options, then restart the add-on."""
    slug = client.find_mosquitto()
    info = client.addon_info(slug)
    current = info.get("options")
    if not isinstance(current, dict):
        current = {}

    _check_certificate_conflict(store, current)
    validate_broker_material(store)

    merged = _merge_options(store, current)
    _validate_options(current, merged, store)
    network = _network_update(info)
    options_match = merged == current

    state = str(info.get("state") or "")
    port_ready = network is None
    if options_match and port_ready and not force_restart and state == "started":
        return {"slug": slug, "changed": False, "restarted": False}

    try:
        client.set_addon_options(slug, merged, network=network)
        client.restart_addon(slug)
        client.wait_until_started(slug)
    except ProvisionError as exc:
        raise ProvisionError(
            "TLS files are in place, but configuring or restarting core_mosquitto failed: "
            f"{exc}"
        ) from exc

    return {"slug": slug, "changed": True, "restarted": True}
