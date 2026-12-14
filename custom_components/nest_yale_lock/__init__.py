#!/usr/bin/env python3
import logging
import asyncio
import voluptuous as vol
from homeassistant.config_entries import ConfigEntry
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers.service import async_register_admin_service
from homeassistant.core import HomeAssistant, ServiceCall
from homeassistant.exceptions import (
    ConfigEntryNotReady,
    ConfigEntryAuthFailed,
    HomeAssistantError,
)
from .const import (
    DOMAIN,
    PLATFORMS,
    CONF_DEBUG_ATTRIBUTES,
    CONF_STALE_STATE_MAX_SECONDS,
    DEFAULT_DEBUG_ATTRIBUTES,
    DEFAULT_STALE_STATE_MAX_SECONDS,
    SERVICE_RESET_CONNECTION,
)
from .api_client import NestAPIClient
from .coordinator import NestCoordinator

_LOGGER = logging.getLogger(__name__)

# This integration is config-entry only (no YAML options)
CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)

SERVICE_RESET_CONNECTION_SCHEMA = vol.Schema(
    {
        vol.Optional("entry_id"): cv.string,
    }
)


def _active_coordinators(hass: HomeAssistant) -> dict[str, NestCoordinator]:
    """Return currently active coordinators keyed by config entry id."""
    domain_data = hass.data.get(DOMAIN, {})
    active: dict[str, NestCoordinator] = {}
    for key, value in domain_data.items():
        if isinstance(key, str) and isinstance(value, NestCoordinator):
            active[key] = value
    return active


def _cleanup_non_device_registry_entries(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Remove stale entities/devices that are not keyed by canonical DEVICE_* ids."""
    entity_registry = er.async_get(hass)
    entity_entries = er.async_entries_for_config_entry(entity_registry, entry.entry_id)
    has_device_style_entity_ids = any(
        isinstance(entity_entry.unique_id, str) and "DEVICE_" in entity_entry.unique_id
        for entity_entry in entity_entries
    )

    removed_entities = 0
    for entity_entry in entity_entries:
        unique_id = entity_entry.unique_id
        if not isinstance(unique_id, str):
            continue
        if not unique_id.startswith(f"{DOMAIN}_"):
            continue
        if unique_id.startswith(f"{DOMAIN}_USER_"):
            entity_registry.async_remove(entity_entry.entity_id)
            removed_entities += 1
            continue
        if has_device_style_entity_ids and "DEVICE_" not in unique_id:
            entity_registry.async_remove(entity_entry.entity_id)
            removed_entities += 1

    device_registry = dr.async_get(hass)
    device_entries = dr.async_entries_for_config_entry(device_registry, entry.entry_id)
    has_device_style_identifiers = any(
        domain == DOMAIN and isinstance(identifier, str) and identifier.startswith("DEVICE_")
        for device in device_entries
        for domain, identifier in device.identifiers
    )

    removed_devices = 0
    for device in device_entries:
        domain_identifiers = [
            identifier
            for domain, identifier in device.identifiers
            if domain == DOMAIN and isinstance(identifier, str)
        ]
        if not domain_identifiers:
            continue
        has_device_identifier = any(identifier.startswith("DEVICE_") for identifier in domain_identifiers)
        has_user_identifier = any(identifier.startswith("USER_") for identifier in domain_identifiers)
        stale_non_device = has_device_style_identifiers and not has_device_identifier
        if (has_user_identifier or stale_non_device) and device_registry.async_remove_device(device.id):
            removed_devices += 1

    if removed_entities or removed_devices:
        _LOGGER.warning(
            "Removed stale non-device Nest Yale registry entries for %s: entities=%d devices=%d",
            entry.entry_id,
            removed_entities,
            removed_devices,
        )


def _resolve_target_coordinators(
    hass: HomeAssistant,
    entry_id: str | None,
) -> dict[str, NestCoordinator]:
    """Resolve coordinators for an optional entry id filter."""
    coordinators = _active_coordinators(hass)
    if not coordinators:
        raise HomeAssistantError("No active Nest Yale config entries found.")
    if entry_id:
        coordinator = coordinators.get(entry_id)
        if coordinator is None:
            raise HomeAssistantError(f"Entry id '{entry_id}' is not active.")
        return {entry_id: coordinator}
    return coordinators


def _register_services(hass: HomeAssistant) -> None:
    """Register integration services once per running Home Assistant instance."""
    if hass.services.has_service(DOMAIN, SERVICE_RESET_CONNECTION):
        return

    async def handle_reset_connection(call: ServiceCall) -> None:
        entry_id = call.data.get("entry_id")
        coordinators = _resolve_target_coordinators(hass, entry_id)
        for target_entry_id in coordinators:
            _LOGGER.info("Reloading Nest Yale entry %s via service call", target_entry_id)
            await hass.config_entries.async_reload(target_entry_id)

    async_register_admin_service(
        hass,
        DOMAIN,
        SERVICE_RESET_CONNECTION,
        handle_reset_connection,
        schema=SERVICE_RESET_CONNECTION_SCHEMA,
    )


def _unregister_services_if_idle(hass: HomeAssistant) -> None:
    """Remove integration services when no active config entries remain."""
    if _active_coordinators(hass):
        return
    if hass.services.has_service(DOMAIN, SERVICE_RESET_CONNECTION):
        hass.services.async_remove(DOMAIN, SERVICE_RESET_CONNECTION)


async def async_setup(hass: HomeAssistant, config: dict) -> bool:
    """Set up the Nest Yale component."""
    _LOGGER.debug("Starting async_setup for Nest Yale component")
    return True


async def _async_update_listener(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Handle config entry updates (e.g., options)."""
    _LOGGER.debug("Reloading entry %s after options update", entry.entry_id)
    await hass.config_entries.async_reload(entry.entry_id)

async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Set up Nest Yale Lock from a config entry."""
    _LOGGER.debug("Starting async_setup_entry for entry_id: %s, title: %s", entry.entry_id, entry.title)
    # Normal behavior: avoid emitting extra startup diagnostics at WARNING

    issue_token = entry.data.get("issue_token")
    cookies = entry.data.get("cookies")

    if not issue_token or not cookies:
        _LOGGER.error("Missing required authentication credentials")
        return False

    conn = None
    try:
        _LOGGER.debug("Creating NestAPIClient")
        conn = await NestAPIClient.create(
            hass,
            issue_token,
            None,
            cookies,
            auth_failure_raises=True,
        )
        _LOGGER.debug("Creating NestCoordinator")
        coordinator = NestCoordinator(hass, conn, entry.entry_id)
        options = entry.options
        coordinator._stale_max_seconds = options.get(
            CONF_STALE_STATE_MAX_SECONDS, DEFAULT_STALE_STATE_MAX_SECONDS
        )
        coordinator.debug_attributes_enabled = bool(
            options.get(CONF_DEBUG_ATTRIBUTES, DEFAULT_DEBUG_ATTRIBUTES)
        )
        _LOGGER.debug("Setting up coordinator")
        await coordinator.async_setup()
        # Best-effort initial refresh without blocking startup
        try:
            await asyncio.wait_for(coordinator.async_refresh(), timeout=5)
        except asyncio.TimeoutError:
            _LOGGER.warning("Initial refresh timed out after 5s; continuing with observer updates")
        except Exception as err:
            _LOGGER.debug("Initial refresh failed (non-blocking): %s", err)
        _LOGGER.debug("Coordinator setup complete, initial data: %s", coordinator.data)
        if not coordinator.data:
            _LOGGER.warning("Initial data still empty; waiting for observer updates (entities will use last-known state)")
    except asyncio.CancelledError:
        if conn:
            await conn.close()
        raise
    except ConfigEntryAuthFailed as err:
        if conn:
            await conn.close()
        _LOGGER.warning("Authentication failed for entry %s: %s", entry.entry_id, err)
        raise
    except Exception as e:
        if conn:
            await conn.close()
        _LOGGER.error("Failed to initialize API client or coordinator: %s", e, exc_info=True)
        raise ConfigEntryNotReady(f"Failed to initialize: {e}") from e

    hass.data.setdefault(DOMAIN, {})[entry.entry_id] = coordinator
    _cleanup_non_device_registry_entries(hass, entry)
    entry.async_on_unload(entry.add_update_listener(_async_update_listener))
    hass.data[DOMAIN].setdefault("entities", [])
    # Reset per-entry added ids on setup to avoid stale rediscovery state.
    added_map = hass.data[DOMAIN].setdefault("added_lock_ids", {})
    added_map[entry.entry_id] = set()
    added_map = hass.data[DOMAIN].setdefault("added_sensor_ids", {})
    added_map[entry.entry_id] = set()
    added_map = hass.data[DOMAIN].setdefault("added_binary_sensor_ids", {})
    added_map[entry.entry_id] = set()
    added_map = hass.data[DOMAIN].setdefault("added_switch_ids", {})
    added_map[entry.entry_id] = set()
    added_map = hass.data[DOMAIN].setdefault("added_select_ids", {})
    added_map[entry.entry_id] = set()
    _register_services(hass)

    _LOGGER.debug("Forwarding setup to platforms: %s", PLATFORMS)
    try:
        await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
        _LOGGER.debug("Successfully forwarded setup to platforms")
    except (Exception, asyncio.CancelledError) as e:
        hass.data[DOMAIN].pop(entry.entry_id, None)
        await coordinator.async_unload()
        _unregister_services_if_idle(hass)
        if isinstance(e, asyncio.CancelledError):
            raise
        _LOGGER.error("Failed to forward entry setups to platforms: %s", e, exc_info=True)
        return False

    _LOGGER.info("Nest Yale Lock integration successfully set up for entry_id: %s", entry.entry_id)
    return True

async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Unload a config entry."""
    _LOGGER.debug("Unloading Nest Yale Lock integration for entry_id: %s", entry.entry_id)

    coordinator = hass.data[DOMAIN].pop(entry.entry_id, None)
    if coordinator:
        _LOGGER.debug("Unloading coordinator")
        await coordinator.async_unload()

    hass.data[DOMAIN]["entities"] = []
    # Clear per-entry added ids so re-adding the integration can discover devices
    try:
        added_map = hass.data[DOMAIN].get("added_lock_ids")
        if isinstance(added_map, dict) and entry.entry_id in added_map:
            added_map.pop(entry.entry_id, None)
        added_map = hass.data[DOMAIN].get("added_sensor_ids")
        if isinstance(added_map, dict) and entry.entry_id in added_map:
            added_map.pop(entry.entry_id, None)
        added_map = hass.data[DOMAIN].get("added_binary_sensor_ids")
        if isinstance(added_map, dict) and entry.entry_id in added_map:
            added_map.pop(entry.entry_id, None)
        added_map = hass.data[DOMAIN].get("added_switch_ids")
        if isinstance(added_map, dict) and entry.entry_id in added_map:
            added_map.pop(entry.entry_id, None)
        added_map = hass.data[DOMAIN].get("added_select_ids")
        if isinstance(added_map, dict) and entry.entry_id in added_map:
            added_map.pop(entry.entry_id, None)
    except Exception:
        pass
    try:
        result = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
        _unregister_services_if_idle(hass)
        _LOGGER.debug("Unload platforms result: %s", result)
        return result
    except Exception as e:
        _LOGGER.error("Failed to unload platforms: %s", e, exc_info=True)
        return False
