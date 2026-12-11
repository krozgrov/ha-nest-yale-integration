[![GitHub release](https://img.shields.io/github/release/krozgrov/ha-nest-yale-integration.svg)](https://github.com/krozgrov/ha-nest-yale-integration/releases)
[![GitHub stars](https://img.shields.io/github/stars/krozgrov/ha-nest-yale-integration.svg)](https://github.com/krozgrov/ha-nest-yale-integration/stargazers)
![GitHub License](https://img.shields.io/github/license/krozgrov/ha-nest-yale-integration)

# Google Nest x Yale Lock Integration for Home Assistant

An integration for Home Assistant that connects your Google Nest x Yale Lock, enabling control directly from Home Assistant using reverse-engineered protobuf messaging.

## Sponsor

A lot of effort is going into this integration. So if you can afford it and want to support me:

<a href="https://www.buymeacoffee.com/krozgrov" target="_blank"><img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me A Coffee" style="height: 60px !important;width: 217px !important;" ></a>

## Features

- Real-time Yale lock state via Nest Observe stream (with fallback refresh)
- Manual lock / unlock commands
- Battery level sensor with percentage display
- Last action sensor (Physical/Keypad/Remote, etc.)
- Auto-Lock switch and Auto-Lock duration selector
- Tamper binary sensor
- Serial number and firmware shown in the Device Info card
- Options: stale state timeout + masked debug attributes
- Translated entity names (no hardcoded English labels)

## Status

Core lock and unlock commands work reliably, and state updates are handled via an Observe stream with automatic reconnection, fallback refresh, and reauthentication support.

> **Note**: This integration depends on reverse-engineered protobuf messages from the [Homebridge Nest Plugin](https://github.com/chrisjshull/homebridge-nest). While the core functionality is stable, some advanced features may be limited due to incomplete protobuf message mappings.

Latest stable release: `2026.12.11`.

Release `2026.12.11` adds integration icons for Home Assistant 2026.3 and later. Restart Home Assistant after updating.

Release `2026.11.16` makes protobuf type URL normalization explicit and limits GitHub Actions token permissions, resolving all four CodeQL alerts. Protobuf decoding behavior is preserved. Restart Home Assistant after updating.

Release `2026.10.25` updates device-registry lookups for Home Assistant 2026.8 and later, addressing the `async_get_device` deprecation warning while retaining compatibility with older supported Home Assistant versions. Restart Home Assistant after updating.

Release `2026.10.07` fixes state refresh failures on Home Assistant 2026.10 by replacing removed protobuf field descriptor checks. Restart Home Assistant after updating.

## Release 2026.09.28 - Lock action user IDs and automation events

Release `2026.09.28` adds the acting user ID to each lock's Last Action sensor and a `nest_yale_lock_action` event for newly timestamped completed actions. Restart Home Assistant after updating.

The Last Action sensor's `user_id` attribute identifies the actor. Its `code_users` attribute maps PIN slot numbers to user IDs without exposing passcode digits. The `agent_id` attribute reports the raw acting agent from Nest; for app or remote actions where Nest omits the originator, `user_id` falls back to the agent when it is a user. The event includes `device_id`, `method`, `user_id`, `agent_id`, and `timestamp`. The first observed action after startup establishes the event baseline; subsequent newly timestamped actions fire an event, even if the same user unlocks twice.

## Release 2026.04.06 - Native Nest coexistence hotfix

- Fixes the native Home Assistant Nest import collision caused by vendored `google.rpc` descriptors.
- Gateway v1 protobufs now use the runtime-installed `google.rpc.status_pb2` module so Home Assistant core and this integration share a single `google/rpc/status.proto` descriptor pool.
- Shared protobuf reuse remains limited to overlapping `nest.*` / `weave.*` modules.
- Removes unsupported guest passcode feature claims from this README until that workflow is validated end-to-end.

## Release 2026.03.28 - Area ownership and reliability fixes

- Home Assistant now owns final area placement for Nest Yale devices.
- The integration no longer creates Home Assistant areas or reassigns devices from Nest `where_label`.
- Shared protobuf imports now avoid duplicate descriptor collisions when another custom integration ships the same Nest/Weave schemas.
- Firmware metadata now normalizes additional field aliases so the Home Assistant Device Info card shows the correct firmware version.
- Companion entities now populate faster at startup and avoid lingering temporary unavailable states.

## Current Area Behavior

- Home Assistant owns final area assignment for Nest Yale devices.
- The integration does not create Home Assistant areas or overwrite manual area placement from Nest `where_label`.
- Nest `where_label` remains available in entity attributes so the app-side location is still visible for reference.

## Known Limitations

- Logs may show `DecodeError in StreamBody: Error parsing message with type 'nest.rpc.StreamBody'` due to incomplete protobuf decoding. This is **harmless** and does not affect functionality.
- API response formats and authentication flows may change, potentially causing breaking updates.

## Installation

You can install the **Google Nest x Yale Lock** integration either via **HACS** or by **manual copy**.

### Option 1 — Install via HACS (Recommended)

1. **Add the Custom Repository**
   - In Home Assistant, open **HACS → Integrations → ⋮ (three dots) → Custom Repositories**.
   - Add the repository URL:
     ```
     https://github.com/krozgrov/ha-nest-yale-integration
     ```
   - Select **Integration** as the category and click **Add**.

2. **Install the Integration**
   - Search for **Nest Yale Lock** in HACS and click **Download**.
   - Once installed, restart Home Assistant.

### Option 2 — Manual Installation

1. Copy the custom component folder into your Home Assistant configuration directory:
2. Restart Home Assistant to load the integration.

### Configuration

1. Go to **Settings → Devices & Services → Add Integration → Google Nest x Yale Lock**.
2. Provide:
- **Issue token URL** – the `iframerpc?action=issueToken` URL captured from your Nest web session.
- **Cookies** – the raw cookie header string copied from your browser (e.g.  
  `__Secure-3PSID=…; __Host-3PLSID=…`).
3. Complete the setup wizard.

The integration will automatically reuse the same headers and protobuf payloads as the standalone test client.

### Options (Optional)

After setup, open the integration options to:
- Configure the stale-state timeout (unavailable after inactivity)
- Enable masked debug attributes (diagnostics only)

### Verify Installation

After onboarding:
- Ensure the lock entity appears under **Devices & Services**.
- Test operation using:
- `lock.lock`
- `lock.unlock`
service calls.
 - Verify entities: Battery sensor, Last Action sensor, Tamper binary sensor, Auto-Lock switch, Auto-Lock Duration select.

## Maintainer Prerelease Workflow

For local development, create a virtual environment and install the test dependencies:

```bash
python -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m unittest discover -s tests -v
```

1. Copy the release-notes template:
   ```bash
   cp release-notes/TEMPLATE.md release-notes/<tag>.md
   ```
2. Make the first non-empty line in `release-notes/<tag>.md` a plain-text HACS summary.
3. Update `custom_components/nest_yale_lock/manifest.json` so `version` matches `<tag>`.
4. Cut the GitHub prerelease from the release-candidate branch:
   ```bash
   scripts/cut_prerelease.sh <tag> release-notes/<tag>.md <target_branch>
   ```

## License

This project is licensed under the MIT License.

## Acknowledgements

- Thanks to [@chrisjshull](https://github.com/chrisjshull) and contributors of the [Homebridge Nest Plugin](https://github.com/chrisjshull/homebridge-nest) for foundational protocol insights.
- Thanks to [BarelyFunctionalCode](https://github.com/BarelyFunctionalCode) for the time spent decoding the Nest protobuf streams—this integration would not function without that reverse-engineering work.
