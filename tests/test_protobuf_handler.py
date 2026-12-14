"""Unit tests for protobuf handler compatibility helpers."""

from __future__ import annotations

from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch

try:
    from google.protobuf.any_pb2 import Any  # noqa: F401
except Exception:
    HAS_PROTOBUF = False
else:
    HAS_PROTOBUF = True

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKAGE_ROOT = REPO_ROOT / "custom_components"
MODULE_PATH = PACKAGE_ROOT / "nest_yale_lock" / "protobuf_handler.py"

if HAS_PROTOBUF:
    custom_components_pkg = sys.modules.setdefault("custom_components", types.ModuleType("custom_components"))
    custom_components_pkg.__path__ = [str(PACKAGE_ROOT)]

    nest_pkg = sys.modules.setdefault(
        "custom_components.nest_yale_lock",
        types.ModuleType("custom_components.nest_yale_lock"),
    )
    nest_pkg.__path__ = [str(PACKAGE_ROOT / "nest_yale_lock")]

    SPEC = spec_from_file_location("custom_components.nest_yale_lock.protobuf_handler", MODULE_PATH)
    if SPEC is None or SPEC.loader is None:
        raise RuntimeError(f"Unable to load protobuf handler from {MODULE_PATH}")
    PROTOBUF_HANDLER = module_from_spec(SPEC)
    sys.modules[SPEC.name] = PROTOBUF_HANDLER
    SPEC.loader.exec_module(PROTOBUF_HANDLER)

    NestProtobufHandler = PROTOBUF_HANDLER.NestProtobufHandler


class TestProtobufHandler(unittest.TestCase):
    def setUp(self) -> None:
        if not HAS_PROTOBUF:
            self.skipTest("google.protobuf runtime is required")
        self.handler = NestProtobufHandler()

    def test_pin_only_update_preserves_unlocked_state_and_discards_digits(self):
        trait = PROTOBUF_HANDLER.weave_security_pb2.UserPincodesSettingsTrait()
        trait.userPincodes[1].pincode = b"987654"
        message = Any()
        message.Pack(trait)
        updates = {"DEVICE_1": {trait.DESCRIPTOR.full_name: [{"any_msg": message}]}}
        with patch.object(self.handler, "_parse_v2_observe", return_value=updates):
            result = self.handler._process_v2_observe(b"test")
        change = result["yale"]["DEVICE_1"]
        self.assertNotIn("bolt_locked", change)
        self.assertNotIn("actuator_state", change)
        self.assertFalse(({"bolt_locked": False} | change)["bolt_locked"])
        self.assertNotIn("987654", str(result))
        self.assertTrue(next(iter(result["all_traits"].values()))["data"]["user_pincodes"]["1"]["has_passcode"])

    def test_normalize_any_type_preserves_payload_and_unpacking(self) -> None:
        trait = PROTOBUF_HANDLER.weave_security_pb2.BoltLockTrait()
        trait.lockedState = trait.BOLT_LOCKED_STATE_LOCKED
        message = Any()
        message.Pack(trait, type_url_prefix="type.nestlabs.com/")
        original = message.SerializeToString()

        normalized = PROTOBUF_HANDLER._normalize_any_type(message)

        self.assertEqual(
            "type.googleapis.com/" + trait.DESCRIPTOR.full_name,
            normalized.type_url,
        )
        self.assertEqual(message.value, normalized.value)
        decoded = type(trait)()
        self.assertTrue(normalized.Unpack(decoded))
        self.assertEqual(trait, decoded)
        self.assertEqual(original, message.SerializeToString())

    def test_normalize_any_type_leaves_other_prefixes_unchanged(self) -> None:
        for type_url in (
            "",
            "type.googleapis.com/weave.trait.security.BoltLockTrait",
            "https://example.com/type.nestlabs.com/weave.trait.security.BoltLockTrait",
            "type.nestlabs.com.evil.example/weave.trait.security.BoltLockTrait",
            "evil.type.nestlabs.com/weave.trait.security.BoltLockTrait",
        ):
            with self.subTest(type_url=type_url):
                message = Any(type_url=type_url, value=b"payload")
                self.assertIs(message, PROTOBUF_HANDLER._normalize_any_type(message))
                self.assertEqual(type_url, message.type_url)
                self.assertEqual(b"payload", message.value)

    def test_normalize_any_type_replaces_only_leading_prefix(self) -> None:
        message = Any(
            type_url="type.nestlabs.com/example/type.nestlabs.com/Trait",
            value=b"payload",
        )

        normalized = PROTOBUF_HANDLER._normalize_any_type(message)

        self.assertEqual(
            "type.googleapis.com/example/type.nestlabs.com/Trait",
            normalized.type_url,
        )
        self.assertEqual(b"payload", normalized.value)

    def test_decode_device_identity_data_supports_camel_case_fields(self) -> None:
        class _Wrapper:
            def __init__(self, value):
                self.value = value

        class _Trait:
            serialNumber = "SERIAL123"
            fwVersion = "1.2.3"
            manufacturer = _Wrapper("Yale")
            modelName = _Wrapper("Nest x Yale")

            def HasField(self, name):
                return name in {"manufacturer", "modelName"}

        decoded = PROTOBUF_HANDLER._decode_device_identity_data(_Trait())

        self.assertEqual(
            {
                "serial_number": "SERIAL123",
                "firmware_version": "1.2.3",
                "manufacturer": "Yale",
                "model": "Nest x Yale",
            },
            decoded,
        )

    def test_decode_device_identity_data_supports_software_version_field(self) -> None:
        class _Wrapper:
            def __init__(self, value):
                self.value = value

        class _Trait:
            serialNumber = "SERIAL123"
            softwareVersion = "1.2-7"
            manufacturer = _Wrapper("Yale")
            modelName = _Wrapper("Nest x Yale")

            def HasField(self, name):
                return name in {"manufacturer", "modelName"}

        decoded = PROTOBUF_HANDLER._decode_device_identity_data(_Trait())

        self.assertEqual("1.2-7", decoded["firmware_version"])

    def test_apply_structure_info_trait_supports_camel_case_legacy_id(self) -> None:
        class _Structure:
            legacyId = "STRUCTURE.018C86E39308F29F"

        locks_data = {"yale": {}}

        self.handler._apply_structure_info_trait(
            "STRUCTURE_018C86E39308F29F",
            _Structure(),
            locks_data,
        )

        self.assertEqual("018C86E39308F29F", locks_data["structure_id"])

    def test_apply_bolt_lock_trait_supports_snake_case_fields(self) -> None:
        class _Timestamp:
            def ToJsonString(self):
                return "2026-03-28T13:00:00Z"

        class _Originator:
            resource_id = "USER_123"

        class _Actor:
            method = PROTOBUF_HANDLER.weave_security_pb2.BoltLockTrait.BOLT_LOCK_ACTOR_METHOD_PHYSICAL
            originator = _Originator()

        class _BoltLock:
            locked_state = PROTOBUF_HANDLER.weave_security_pb2.BoltLockTrait.BOLT_LOCKED_STATE_LOCKED
            actuator_state = PROTOBUF_HANDLER.weave_security_pb2.BoltLockTrait.BOLT_ACTUATOR_STATE_OK
            bolt_lock_actor = _Actor()
            locked_state_last_changed_at = _Timestamp()

            def HasField(self, name):
                return name == "locked_state_last_changed_at"

        locks_data = {"yale": {}, "user_id": "USER_ACCOUNT"}

        self.handler._apply_bolt_lock_trait("DEVICE_1", _BoltLock(), locks_data)

        device = locks_data["yale"]["DEVICE_1"]
        self.assertTrue(device["bolt_locked"])
        self.assertFalse(device["bolt_moving"])
        self.assertEqual("Physical", device["last_action"])
        self.assertEqual("USER_123", device["last_action_user_id"])
        self.assertEqual("2026-03-28T13:00:00Z", device["last_action_timestamp"])
        self.assertEqual("USER_ACCOUNT", locks_data["user_id"])

        other_lock = types.SimpleNamespace(
            locked_state=_BoltLock.locked_state,
            actuator_state=_BoltLock.actuator_state,
            bolt_lock_actor=types.SimpleNamespace(
                method=_Actor.method,
                originator=types.SimpleNamespace(resource_id="USER_456"),
            ),
        )
        self.handler._apply_bolt_lock_trait("DEVICE_2", other_lock, locks_data)
        self.assertEqual("USER_456", locks_data["yale"]["DEVICE_2"]["last_action_user_id"])
        self.assertEqual("USER_123", locks_data["yale"]["DEVICE_1"]["last_action_user_id"])
        self.assertEqual("USER_ACCOUNT", locks_data["user_id"])

        other_lock.bolt_lock_actor.originator = None
        self.handler._apply_bolt_lock_trait("DEVICE_2", other_lock, locks_data)
        self.assertIsNone(locks_data["yale"]["DEVICE_2"]["last_action_user_id"])

        remote = PROTOBUF_HANDLER.weave_security_pb2.BoltLockTrait.BOLT_LOCK_ACTOR_METHOD_REMOTE_USER_EXPLICIT
        other_lock.bolt_lock_actor = types.SimpleNamespace(
            method=remote,
            originator=None,
            agent=types.SimpleNamespace(resource_id="USER_789"),
        )
        self.handler._apply_bolt_lock_trait("DEVICE_2", other_lock, locks_data)
        device = locks_data["yale"]["DEVICE_2"]
        self.assertEqual("Remote", device["last_action"])
        self.assertEqual("USER_789", device["last_action_user_id"])
        self.assertEqual("USER_789", device["last_action_agent_id"])

        other_lock.bolt_lock_actor.agent = types.SimpleNamespace(resource_id="DEVICE_PHONE")
        self.handler._apply_bolt_lock_trait("DEVICE_2", other_lock, locks_data)
        self.assertIsNone(locks_data["yale"]["DEVICE_2"]["last_action_user_id"])
        self.assertEqual("DEVICE_PHONE", locks_data["yale"]["DEVICE_2"]["last_action_agent_id"])

    def test_apply_bolt_lock_settings_trait_supports_snake_case_fields(self) -> None:
        class _Duration:
            seconds = 60

        class _Settings:
            auto_relock_on = True
            auto_relock_duration = _Duration()

            def HasField(self, name):
                return name == "auto_relock_duration"

        locks_data = {"yale": {}}
        self.handler._apply_bolt_lock_settings_trait("DEVICE_1", _Settings(), locks_data)

        device = locks_data["yale"]["DEVICE_1"]
        self.assertTrue(device["auto_relock_on"])
        self.assertEqual(60, device["auto_relock_duration"])

    def test_apply_tamper_trait_supports_snake_case_fields(self) -> None:
        class _Tamper:
            tamper_state = 2

        locks_data = {"yale": {}}
        self.handler._apply_tamper_trait("DEVICE_1", _Tamper(), locks_data)

        device = locks_data["yale"]["DEVICE_1"]
        self.assertEqual(2, device["tamper_state"])
        self.assertTrue(device["tamper_detected"])
        self.assertEqual("Tampered", device["tamper"])


if __name__ == "__main__":
    unittest.main()
