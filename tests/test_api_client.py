"""Unit tests for Nest API client metadata helpers."""

from __future__ import annotations

from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import asyncio
import sys
import types
import unittest
from unittest.mock import AsyncMock, Mock, call, patch

try:
    from google.protobuf.any_pb2 import Any  # noqa: F401
except Exception:
    HAS_PROTOBUF = False
else:
    HAS_PROTOBUF = True

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKAGE_ROOT = REPO_ROOT / "custom_components"
MODULE_PATH = PACKAGE_ROOT / "nest_yale_lock" / "api_client.py"

custom_components_pkg = sys.modules.setdefault("custom_components", types.ModuleType("custom_components"))
custom_components_pkg.__path__ = [str(PACKAGE_ROOT)]

nest_pkg = sys.modules.setdefault(
    "custom_components.nest_yale_lock",
    types.ModuleType("custom_components.nest_yale_lock"),
)
nest_pkg.__path__ = [str(PACKAGE_ROOT / "nest_yale_lock")]

homeassistant_pkg = sys.modules.setdefault("homeassistant", types.ModuleType("homeassistant"))
helpers_pkg = sys.modules.setdefault("homeassistant.helpers", types.ModuleType("homeassistant.helpers"))
aiohttp_client_pkg = sys.modules.setdefault(
    "homeassistant.helpers.aiohttp_client",
    types.ModuleType("homeassistant.helpers.aiohttp_client"),
)
exceptions_pkg = sys.modules.setdefault(
    "homeassistant.exceptions",
    types.ModuleType("homeassistant.exceptions"),
)
aiohttp_pkg = sys.modules.setdefault("aiohttp", types.ModuleType("aiohttp"))
jwt_pkg = sys.modules.setdefault("jwt", types.ModuleType("jwt"))


class _ClientError(Exception):
    pass


class _ClientResponseError(_ClientError):
    def __init__(self, *args, status: int | None = None, message: str = "", headers=None, **kwargs):
        super().__init__(message or f"status={status}")
        self.status = status
        self.message = message
        self.headers = headers


class _ClientTimeout:
    def __init__(self, total=None):
        self.total = total


class _ClientSession:
    closed = False

    def detach(self):
        self.closed = True


def _async_create_clientsession(_hass, *, auto_cleanup):
    return _ClientSession()


class _ConfigEntryAuthFailed(Exception):
    pass


aiohttp_client_pkg.async_create_clientsession = _async_create_clientsession
exceptions_pkg.ConfigEntryAuthFailed = _ConfigEntryAuthFailed
homeassistant_pkg.helpers = helpers_pkg
helpers_pkg.aiohttp_client = aiohttp_client_pkg
homeassistant_pkg.exceptions = exceptions_pkg
aiohttp_pkg.ClientError = _ClientError
aiohttp_pkg.ClientResponseError = _ClientResponseError
aiohttp_pkg.ClientTimeout = _ClientTimeout
aiohttp_pkg.ClientSession = _ClientSession
jwt_pkg.decode = lambda *args, **kwargs: {}

SPEC = spec_from_file_location("custom_components.nest_yale_lock.api_client", MODULE_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"Unable to load API client from {MODULE_PATH}")
if HAS_PROTOBUF:
    API_CLIENT = module_from_spec(SPEC)
    sys.modules[SPEC.name] = API_CLIENT
    SPEC.loader.exec_module(API_CLIENT)

    NestAPIClient = API_CLIENT.NestAPIClient


class TestApiClientMetadata(unittest.TestCase):
    def setUp(self) -> None:
        if not HAS_PROTOBUF:
            self.skipTest("google.protobuf runtime is required")

    def _make_client(self) -> NestAPIClient:
        client = NestAPIClient.__new__(NestAPIClient)
        client._structure_id = "018C86E39308F29F"
        client.current_state = {
            "devices": {"locks": {}},
            "all_traits": {},
        }
        client.auth_data = {}
        return client

    def test_get_device_metadata_accepts_software_version_keys(self) -> None:
        client = self._make_client()
        client.current_state["devices"]["locks"]["DEVICE_1"] = {
            "device_id": "DEVICE_1",
            "serial_number": "SERIAL123",
            "softwareVersion": "1.2-7",
        }

        metadata = client.get_device_metadata("DEVICE_1")

        self.assertEqual("1.2-7", metadata["firmware_revision"])

    def test_get_device_metadata_falls_back_to_auth_data_software_version(self) -> None:
        client = self._make_client()
        client.current_state["devices"]["locks"]["DEVICE_1"] = {
            "device_id": "DEVICE_1",
            "serial_number": "SERIAL123",
        }
        client.auth_data = {
            "devices": [
                {
                    "device_id": "DEVICE_1",
                    "serial_number": "SERIAL123",
                    "softwareVersion": "1.2-7",
                }
            ]
        }

        metadata = client.get_device_metadata("DEVICE_1")

        self.assertEqual("1.2-7", metadata["firmware_revision"])


class _Response:
    def __init__(self, status, data):
        self.status = status
        self.json = AsyncMock(return_value=data)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        pass


@unittest.skipUnless(HAS_PROTOBUF, "google.protobuf runtime is required")
class TestTokenRenewal(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.client = NestAPIClient(None, "private-url", None, "sid=private-cookie", True)
        self.addAsyncCleanup(self.client.close)
        self.session = self.client.session
        self.session.get = Mock(return_value=_Response(200, {"access_token": "private-google"}))
        self.session.post = Mock(return_value=_Response(200, {"jwt": "private-jwt"}))
        self.client.fetch_structure_id = AsyncMock(return_value=None)
        self.client._schedule_legacy_name_refresh = Mock()

    async def test_transient_errors_back_off_without_reauth(self):
        for method, status in (("get", 429), ("get", 503), ("post", 503), ("post", 401)):
            with self.subTest(method=method, status=status), patch.object(
                self.session, method, return_value=_Response(status, {"error": "private-body"})
            ) as request, patch("asyncio.sleep") as sleep, self.assertLogs(level="DEBUG") as logs:
                with self.assertRaisesRegex(API_CLIENT.TokenUnavailable, str(status)):
                    await self.client.authenticate()
                self.assertEqual(request.call_count, 3)
                self.assertEqual(sleep.await_args_list, [call(15), call(30)])
                self.assertNotIn("private-", str(logs.output))

    async def test_logout_does_not_persist_across_attempts(self):
        with patch("asyncio.sleep") as sleep:
            for status, data in ((200, {"error": "USER_LOGGED_OUT"}), (401, {"detail": "No active session"})):
                self.session.get.return_value = _Response(status, data)
                with self.assertRaises(_ConfigEntryAuthFailed):
                    await self.client.authenticate()
            sleep.assert_not_awaited()
            self.session.get.side_effect = _ClientError("private-url")
            with self.assertLogs() as logs, self.assertRaises(API_CLIENT.TokenUnavailable) as error:
                await self.client.authenticate()
            self.assertNotIn("private-", str(logs.output) + str(error.exception))

    async def test_malformed_response_recovers(self):
        invalid = _Response(200, None)
        invalid.json.side_effect = ValueError("private-body")
        self.session.get.side_effect = [invalid, _Response(200, {}), self.session.get.return_value]
        with patch("asyncio.sleep"), self.assertLogs(level="DEBUG") as logs:
            await self.client.authenticate()
        self.assertEqual(self.client.access_token, "private-jwt")
        self.assertNotIn("private-", str(logs.output))

    async def test_close_cancels_timer_and_detaches_session(self):
        await self.client.authenticate()
        timer = self.client._reauth_task
        await asyncio.sleep(0)
        await self.client.close()
        self.assertTrue(timer.done())
        self.assertIsNone(self.client._reauth_task)
        self.assertTrue(self.session.closed)
        self.client._schedule_reauth()
        await self.client._reset_session()
        self.assertIsNone(self.client._reauth_task)
        self.assertIs(self.session, self.client.session)

    async def test_sessions_are_independent_across_clients_and_resets(self):
        other = NestAPIClient(None, "other", None, "sid=other")
        self.addAsyncCleanup(other.close)
        self.assertIsNot(self.session, other.session)
        await self.client._reset_session()
        self.assertTrue(self.session.closed)
        self.assertFalse(other.session.closed)
        self.assertIsNot(self.session, self.client.session)
        self.assertIs(self.client.connection.session, self.client.session)

    async def test_unknown_delay_prevents_auto_lock_write(self):
        self.client.connection.post = AsyncMock()
        with self.assertRaisesRegex(ValueError, "duration"):
            await self.client.update_bolt_lock_settings("DEVICE_1", auto_relock_on=True)
        self.client.connection.post.assert_not_awaited()
        self.session.get.assert_not_called()

    async def test_renewal_retries_then_resumes_normal_schedule(self):
        self.client.on_session_expired = Mock()
        self.session.get.side_effect = [TimeoutError()] * 3 + [self.session.get.return_value]
        with patch("asyncio.sleep") as sleep, self.assertLogs():
            await self.client._renew_token()
            self.assertEqual(sleep.await_args_list, [call(3300), call(15), call(30), call(60)])
        self.client.on_session_expired.assert_not_called()
        self.assertIsNotNone(self.client._reauth_task)
        self.assertEqual(self.client.access_token, "private-jwt")

    async def test_confirmed_logout_stops_renewal_and_requests_reauth(self):
        self.client.on_session_expired = Mock()
        self.session.get.return_value = _Response(200, {"error": "USER_LOGGED_OUT"})
        with patch("asyncio.sleep"), self.assertLogs():
            await self.client._renew_token()
        self.client.on_session_expired.assert_called_once_with()
        self.assertIsNone(self.client._reauth_task)

    async def test_close_during_renewal(self):
        started = asyncio.Event()

        async def pending(session):
            started.set()
            await asyncio.Event().wait()

        self.client.authenticator.authenticate = pending
        with patch.object(API_CLIENT, "API_GOOGLE_REAUTH_MINUTES", 0):
            self.client._schedule_reauth()
            task = self.client._reauth_task
            await asyncio.wait_for(started.wait(), timeout=1)
            await self.client.close()
            self.assertTrue(task.cancelled())
            self.assertIsNone(self.client._reauth_task)


@unittest.skipUnless(HAS_PROTOBUF, "google.protobuf runtime is required")
class TestSeparateGatewayPool(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        from google.protobuf import descriptor_pool, message_factory

        # Model Nest Legacy loading the gateway and Any in a separate pool.
        pool = descriptor_pool.DescriptorPool()
        loaded = set()

        def register(file):
            if file.name in loaded:
                return
            for dependency in file.dependencies:
                register(dependency)
            pool.AddSerializedFile(file.serialized_pb)
            loaded.add(file.name)

        self.gateway = API_CLIENT.v1_pb2
        register(self.gateway.ResourceCommand.DESCRIPTOR.file)
        isolated = types.SimpleNamespace()
        for name, descriptor in self.gateway.DESCRIPTOR.message_types_by_name.items():
            cls = message_factory.GetMessageClass(pool.FindMessageTypeByName(descriptor.full_name))
            setattr(isolated, name, cls)
        self.assertIsNot(type(isolated.ResourceCommand().command), Any)
        gateway_patch = patch.object(API_CLIENT, "v1_pb2", isolated)
        gateway_patch.start()
        self.addCleanup(gateway_patch.stop)

        self.client = NestAPIClient(None, "url", None, "cookie", True)
        self.addAsyncCleanup(self.client.close)
        self.client.access_token = "test"
        self.client._candidate_bases = Mock(return_value=["https://example.invalid"])
        self.client.connection.post = AsyncMock(return_value=b"")
        self.client._parse_v1_operation_status = Mock(return_value=(0, None))

    async def test_lock_and_unlock(self):
        bolt = API_CLIENT.weave_security_pb2.BoltLockTrait
        for state in (bolt.BOLT_STATE_EXTENDED, bolt.BOLT_STATE_RETRACTED):
            change = bolt.BoltLockChangeRequest(state=state)
            url = "type.nestlabs.com/" + change.DESCRIPTOR.full_name
            for value in (change, change.SerializeToString()):
                await self.client.send_command(
                    {"traitLabel": "bolt_lock", "command": {"type_url": url, "value": value}},
                    "DEVICE",
                )
                data = self.client.connection.post.await_args.args[2]
                request = self.gateway.SendCommandRequest.FromString(data)
                command, = request.resourceCommands
                self.assertEqual(command.traitLabel, "bolt_lock")
                self.assertEqual(command.command.type_url, url)
                self.assertEqual(command.command.value, change.SerializeToString())

    async def test_standard_and_enhanced_settings(self):
        enhanced = API_CLIENT.nest_security_pb2.EnhancedBoltLockSettingsTrait
        standard = API_CLIENT.weave_security_pb2.BoltLockSettingsTrait
        name = enhanced.DESCRIPTOR.full_name
        self.client.current_state = {
            "traits": {"DEVICE": {name: enhanced()}},
            "trait_labels": {"DEVICE": {name: "enhanced"}},
        }
        await self.client.update_bolt_lock_settings(
            "DEVICE", auto_relock_on=True, auto_relock_duration=60
        )
        calls = self.client.connection.post.await_args_list
        self.assertEqual(len(calls), 2)
        for sent, label, trait in zip(calls, ["enhanced", "bolt_lock_settings"], [enhanced, standard]):
            batch = self.gateway.BatchUpdateStateRequest.FromString(sent.args[2])
            update, = batch.batchUpdateStateRequest
            self.assertEqual(update.traitRequest.traitLabel, label)
            self.assertEqual(update.state.type_url, "type.nestlabs.com/" + trait.DESCRIPTOR.full_name)
            settings = trait.FromString(update.state.value)
            self.assertTrue(settings.autoRelockOn)
            self.assertEqual(settings.autoRelockDuration.seconds, 60)


if __name__ == "__main__":
    unittest.main()
