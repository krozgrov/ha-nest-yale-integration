[![GitHub release](https://img.shields.io/github/release/krozgrov/ha-nest-yale-integration.svg)](https://github.com/krozgrov/ha-nest-yale-integration/releases)
[![GitHub stars](https://img.shields.io/github/stars/krozgrov/ha-nest-yale-integration.svg)](https://github.com/krozgrov/ha-nest-yale-integration/stargazers)
![GitHub License](https://img.shields.io/github/license/krozgrov/ha-nest-yale-integration)

# Google Nest x Yale Lock Integration for Home Assistant

Lock and unlock your Google Nest x Yale Lock from Home Assistant, check the battery and tamper sensors, and use lock activity in automations.

**Install:** Search for **Google Nest x Yale** in **Settings → Marketplace**, or see the [installation options](#installation).

---

## Sponsor

If you find this integration useful, consider supporting development.

<a href="https://www.buymeacoffee.com/krozgrov" target="_blank"><img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me A Coffee" style="height: 60px !important;width: 217px !important;" ></a>

---

## 2026.12.22 – Lock commands with Nest Legacy (Latest stable)

Fixes a protobuf error that could prevent locking and unlocking from Home Assistant even while manual changes appeared correctly. The fix also covers auto-relock settings.

Update to [2026.12.22](https://github.com/krozgrov/ha-nest-yale-integration/releases/tag/2026.12.22) through Marketplace or HACS, then restart Home Assistant. You can remove the manual workaround by installing this update.

---

## 2026.12.14 – Access controls and lock state

- Only administrators can run `nest_yale_lock.reset_connection`. The guest PIN actions have been removed pending real-lock testing. Remove calls to `set_guest_passcode` and `delete_guest_passcode` from automations before upgrading.
- Setup and reauthentication mask both credentials. Each entry has its own cookie jar. Logs omit login responses, token values and raw lock messages.
- Temporary sign-in failures retry automatically. Unloading the integration stops token renewal.
- The lock shows **Unknown** until Nest reports the bolt position. PIN-only updates preserve the last reported position.
- If the auto-lock delay is unknown, wait for the lock to report it before turning on auto-lock. The integration no longer writes a one-minute default.

[2026.12.14 release notes](https://github.com/krozgrov/ha-nest-yale-integration/releases/tag/2026.12.14)

---

# **Nest x Yale Lock Features**

- Lock and unlock from Home Assistant.
- Turn Auto-Lock on or off and select the delay.
- Check the battery percentage and tamper status.
- See whether the last action came from the keypad, a physical turn or a remote command.
- Find the serial number and firmware version in **Device Info**.
- View translated entity names in supported languages.

### **Area Assignments**

Assign the lock to an area in Home Assistant. The integration keeps your choice and never creates areas from Nest locations. The lock entity’s `where_label` attribute shows the Nest location when available.

---

# Installation

## Prerequisites

1. A working Home Assistant installation.
2. A Google account with access to your lock at [home.nest.com](https://home.nest.com/).

## Home Assistant Marketplace (recommended)

1. In Home Assistant 2026.11 or later, open **Settings → Marketplace** as an administrator.
2. Search for **Google Nest x Yale** and open the result.
3. Select **Install** and confirm. Restart Home Assistant if prompted.
4. Continue to [Configuration](#configuration) if setup does not open automatically.

## HACS

If your Home Assistant installation uses HACS, open **HACS**, search for **Google Nest x Yale**, select the integration, and choose **Download**. Restart Home Assistant, then continue to [Configuration](#configuration).

The integration is in the default catalog. You do not need to add a custom repository.

## Manual installation

1. Download the source ZIP from the [latest stable release](https://github.com/krozgrov/ha-nest-yale-integration/releases/latest).
2. Extract it and copy the entire `custom_components/nest_yale_lock` folder into the `custom_components` directory of your Home Assistant configuration.
3. Restart Home Assistant, then continue to [Configuration](#configuration).

---

# **Configuration**

## Setup

Follow the [homebridge-nest Google account instructions](https://github.com/chrisjshull/homebridge-nest#using-a-google-account) for the cookies method. Stop after copying `issueToken` and `cookies`. Paste them into Home Assistant as follows.

1. Go to **Settings → Devices & Services → Add Integration**.
2. Search for **Google Nest x Yale**.
3. Enter both values from the same Nest web session.
   - **Issue Token URL** — the full request URL containing `iframerpc?action=issueToken`.
   - **Cookies** — the complete value of the request’s `Cookie` header.
4. Submit the form and check that the lock appears under **Devices & Services**.

Keep both values private. If Home Assistant asks you to sign in again, provide a fresh pair from the same session.

## Options

- **Stale state timeout** controls how long the lock can go without an update before Home Assistant marks it unavailable.
- **Debug attributes** add masked diagnostic information to entity attributes.

## Verify Installation

Check for the Battery, Last Action, Tamper, Auto-Lock and Auto-Lock Duration entities. When you can observe the door, test `lock.lock` and `lock.unlock` and confirm that the displayed state follows the lock.

---

# **API Details**

The integration uses reverse-engineered Nest protobuf messages. The Observe stream delivers real-time updates. If the stream stalls, the integration attempts to reconnect and refresh the lock state.

Changes to Nest’s API or Google’s sign-in flow can interrupt updates. Some messages may produce a `DecodeError` for `nest.rpc.StreamBody`. If the lock stops updating, include the error name in your report.

---

# **Lock Action Events**

Use `nest_yale_lock_action` as an event trigger in Home Assistant. The first action observed after startup sets the baseline. Each completed action with a newer timestamp fires an event, even when the same user unlocks twice.

Each event includes `device_id`, `method`, `user_id`, `agent_id` and `timestamp`.

### Last Action Sensor

| Attribute | Meaning |
|---|---|
| `user_id` | The ID of the user who acted. If Nest omits the originator for a remote action, the integration uses the agent ID when it identifies a user. |
| `agent_id` | The acting agent reported by Nest. |
| `code_users` | PIN slot numbers mapped to user IDs. Passcode digits stay private. |

---

<details>
<summary>Maintainer prerelease workflow</summary>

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

The script also deletes older releases and tags according to the retention settings in `baseline.config.json`. Review those settings before running it.

</details>

---

# Acknowledgements

- Thanks to [@chrisjshull](https://github.com/chrisjshull) and contributors of the [Homebridge Nest Plugin](https://github.com/chrisjshull/homebridge-nest) for foundational protocol insights.
- Thanks to [BarelyFunctionalCode](https://github.com/BarelyFunctionalCode) for the time spent decoding the Nest protobuf streams—this integration would not function without that reverse-engineering work.

---

# License

MIT License – see [LICENSE](LICENSE) for details.

---

# Support

[Open an issue](https://github.com/krozgrov/ha-nest-yale-integration/issues) for bugs or feature requests. Include your Home Assistant version, integration version and steps to reproduce the problem.

To enable debug logging, merge the following settings into `configuration.yaml` and restart Home Assistant.

```yaml
logger:
  default: warning
  logs:
    custom_components.nest_yale_lock: debug
```

Turn debug logging off after troubleshooting. Remove cookies, tokens, request URLs and personal identifiers before sharing any excerpts.
