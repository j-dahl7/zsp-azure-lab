"""Endpoint and orchestration tests for the Durable access lifecycle saga."""

from __future__ import annotations

import json
import os
import sys
import types
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import AsyncMock, patch


FUNCTION_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(FUNCTION_DIR))


def _module(name: str) -> types.ModuleType:
    module = types.ModuleType(name)
    sys.modules[name] = module
    return module


azure_module = sys.modules.setdefault("azure", types.ModuleType("azure"))
functions_module = _module("azure.functions")
durable_module = _module("azure.durable_functions")
azure_module.functions = functions_module
azure_module.durable_functions = durable_module


class HttpResponse:
    def __init__(self, body, *, status_code=200, mimetype=None, headers=None):
        self.body = body
        self.status_code = status_code
        self.mimetype = mimetype
        self.headers = headers or {}

    def get_body(self):
        return self.body.encode("utf-8")


class AuthLevel:
    FUNCTION = "function"


class DFApp:
    def __init__(self, **kwargs):
        self.kwargs = kwargs

    def __getattr__(self, name):
        def decorator_factory(**kwargs):
            def decorator(function):
                return function

            return decorator

        return decorator_factory


class RetryOptions:
    def __init__(self, first_interval, max_attempts):
        self.first_interval = first_interval
        self.max_attempts = max_attempts


class EntityId:
    def __init__(self, name, key):
        self.name = name
        self.key = key


functions_module.HttpResponse = HttpResponse
functions_module.HttpRequest = object
functions_module.TimerRequest = object
functions_module.AuthLevel = AuthLevel
durable_module.DFApp = DFApp
durable_module.DurableOrchestrationContext = object
durable_module.DurableEntityContext = object
durable_module.RetryOptions = RetryOptions
durable_module.EntityId = EntityId


async def _placeholder(*args, **kwargs):
    raise AssertionError("test did not patch deployment dependency")


admin_module = _module("admin_access")
admin_module.ensure_admin_entitlement_absent = _placeholder
admin_module.grant_admin_access = _placeholder
admin_module.revoke_admin_access = _placeholder
nhi_module = _module("nhi_access")
nhi_module.ensure_nhi_entitlement_absent = _placeholder
nhi_module.grant_nhi_access = _placeholder
nhi_module.revoke_nhi_access = _placeholder
# Admission rejects a role the gateway holds no definition ID for, and only the
# keys of that map are read, so the stub carries the deployed role names alone.
nhi_module.ROLE_DEFINITIONS = dict.fromkeys(
    (
        "Key Vault Secrets User",
        "Key Vault Reader",
        "Storage Blob Data Reader",
        "Storage Blob Data Contributor",
        "Reader",
    )
)
audit_module = _module("audit")
audit_module.log_access_event = _placeholder
audit_module.require_audit_configuration = lambda: ("https://dce.example", "dcr-test")
audit_module.audit_configuration_status = lambda: {"ready": True, "issues": []}

from access_safety import (  # noqa: E402
    PreexistingEntitlementError,
    build_nhi_assignment_id,
    build_nhi_assignment_name,
)
import function_app  # noqa: E402


USER_ID = "11111111-1111-4111-8111-111111111111"
GROUP_ID = "22222222-2222-4222-8222-222222222222"
SP_ID = "33333333-3333-4333-8333-333333333333"
SUBSCRIPTION_ID = "44444444-4444-4444-8444-444444444444"
SCOPE = (
    f"/subscriptions/{SUBSCRIPTION_ID}/resourceGroups/rg-zsp/"
    "providers/Microsoft.KeyVault/vaults/example"
)
OTHER_USER_ID = "66666666-6666-4666-8666-666666666666"
OTHER_GROUP_ID = "77777777-7777-4777-8777-777777777777"
OTHER_SP_ID = "88888888-8888-4888-8888-888888888888"
OTHER_SCOPE = (
    f"/subscriptions/{SUBSCRIPTION_ID}/resourceGroups/rg-elsewhere/"
    "providers/Microsoft.KeyVault/vaults/production"
)


class FakeRequest:
    def __init__(self, body, *, instance_id="instance-123", headers=None, params=None):
        self.body = body
        self.url = "https://zsp-test.azurewebsites.net/api/nhi-access"
        self.route_params = {"instance_id": instance_id}
        self.headers = {"x-functions-key": "test-key"} if headers is None else headers
        self.params = params or {}

    def get_json(self):
        return self.body


class FakeDurableClient:
    def __init__(self, error=None, instance_id="instance-123"):
        self.error = error
        self.instance_id = instance_id
        self.calls = []

    async def start_new(self, name, *, client_input):
        self.calls.append((name, client_input))
        if self.error:
            raise self.error
        return self.instance_id

    def create_check_status_response(self, _request, instance_id):
        raise AssertionError("Durable management responses must never reach clients")


class EndpointSafetyTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        env = patch.dict(os.environ, {
            'WEBSITE_HOSTNAME': 'zsp-test.azurewebsites.net',
            'ALLOWED_ADMIN_USER_IDS': USER_ID, 'ALLOWED_ADMIN_GROUP_IDS': GROUP_ID,
            'ALLOWED_NHI_SP_OBJECT_IDS': SP_ID, 'ALLOWED_SCOPE_IDS': SCOPE,
            'MAX_ACCESS_DURATION_MINUTES': '480',
        })
        env.start()
        self.addCleanup(env.stop)

    async def test_admin_endpoint_starts_history_before_any_grant(self):
        grant = AsyncMock()
        client = FakeDurableClient()
        with (
            patch.dict(
                os.environ,
                {
                    "ALLOWED_ADMIN_USER_IDS": USER_ID,
                    "ALLOWED_ADMIN_GROUP_IDS": GROUP_ID,
                    "MAX_ACCESS_DURATION_MINUTES": "480",
                },
                clear=False,
            ),
            patch.object(function_app, "grant_admin_access", grant),
        ):
            response = await function_app.admin_access_request(
                FakeRequest(
                    {
                        "user_id": USER_ID,
                        "group_id": GROUP_ID,
                        "duration_minutes": 60,
                        "justification": "Incident response investigation",
                    }
                ),
                client,
            )

        self.assertEqual(response.status_code, 202)
        self.assertEqual(client.calls[0][0], function_app.LIFECYCLE_ORCHESTRATOR)
        self.assertEqual(client.calls[0][1]["access_type"], "admin")
        grant.assert_not_awaited()

    async def test_durable_start_failure_does_not_grant_inline_or_claim_confirmed_absence(self):
        grant = AsyncMock()
        client = FakeDurableClient(error=RuntimeError("durable storage unavailable"))
        with (
            patch.dict(
                os.environ,
                {
                    "ALLOWED_NHI_SP_OBJECT_IDS": SP_ID,
                    "ALLOWED_SCOPE_IDS": SCOPE,
                    "MAX_ACCESS_DURATION_MINUTES": "480",
                },
                clear=False,
            ),
            patch.object(function_app, "grant_nhi_access", grant),
        ):
            response = await function_app.nhi_access_request(
                FakeRequest(
                    {
                        "sp_object_id": SP_ID,
                        "scope": SCOPE,
                        "role": "Key Vault Secrets User",
                        "duration_minutes": 30,
                        "workflow_id": "nightly-backup",
                    }
                ),
                client,
            )

        self.assertEqual(response.status_code, 503)
        self.assertIn("outcome could not be confirmed", json.loads(response.body)["error"])
        grant.assert_not_awaited()

    async def test_boolean_duration_is_rejected_before_orchestration(self):
        client = FakeDurableClient()
        response = await function_app.admin_access_request(
            FakeRequest(
                {
                    "user_id": USER_ID,
                    "group_id": GROUP_ID,
                    "duration_minutes": True,
                    "justification": "Incident response investigation",
                }
            ),
            client,
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(client.calls, [])

    async def test_backup_timer_only_starts_one_bundle_orchestration(self):
        grant = AsyncMock()
        storage_scope = SCOPE.replace("Microsoft.KeyVault/vaults/example", "Microsoft.Storage/storageAccounts/example")
        client = FakeDurableClient()
        with (
            patch.dict(
                os.environ,
                {
                    "BACKUP_SP_OBJECT_ID": SP_ID,
                    "KEYVAULT_RESOURCE_ID": SCOPE,
                    "STORAGE_RESOURCE_ID": storage_scope,
                    "BACKUP_JOB_DURATION_MINUTES": "35",
                    "MAX_ACCESS_DURATION_MINUTES": "480",
                },
                clear=False,
            ),
            patch.object(function_app, "grant_nhi_access", grant),
        ):
            await function_app.backup_job_access_grant(object(), client)

        self.assertEqual(len(client.calls), 1)
        name, payload = client.calls[0]
        self.assertEqual(name, function_app.LIFECYCLE_ORCHESTRATOR)
        self.assertEqual(payload["access_type"], "nhi_bundle")
        self.assertEqual(datetime.fromisoformat(payload['expires_at']) - datetime.fromisoformat(payload['admitted_at']),
                         timedelta(minutes=35))
        self.assertEqual(len(payload["grants"]), 2)
        grant.assert_not_awaited()

    async def test_missing_audit_configuration_refuses_request_before_history(self):
        client = FakeDurableClient()
        with (
            patch.dict(
                os.environ,
                {
                    "ALLOWED_ADMIN_USER_IDS": USER_ID,
                    "ALLOWED_ADMIN_GROUP_IDS": GROUP_ID,
                },
                clear=True,
            ),
            patch.object(
                function_app,
                "require_audit_configuration",
                side_effect=RuntimeError("DCR_ENDPOINT is missing"),
            ),
        ):
            response = await function_app.admin_access_request(
                FakeRequest(
                    {
                        "user_id": USER_ID,
                        "group_id": GROUP_ID,
                        "duration_minutes": 60,
                        "justification": "Incident response investigation",
                    }
                ),
                client,
            )

        self.assertEqual(response.status_code, 503)
        self.assertIn("no access was granted", json.loads(response.body)["error"])
        self.assertEqual(client.calls, [])

    async def test_backup_timer_refuses_to_schedule_without_audit_configuration(self):
        storage_scope = SCOPE.replace(
            "Microsoft.KeyVault/vaults/example",
            "Microsoft.Storage/storageAccounts/example",
        )
        client = FakeDurableClient()
        with (
            patch.dict(
                os.environ,
                {
                    "BACKUP_SP_OBJECT_ID": SP_ID,
                    "KEYVAULT_RESOURCE_ID": SCOPE,
                    "STORAGE_RESOURCE_ID": storage_scope,
                },
                clear=True,
            ),
            patch.object(
                function_app,
                "require_audit_configuration",
                side_effect=RuntimeError("DCR_ENDPOINT is missing"),
            ),
        ):
            with self.assertRaisesRegex(RuntimeError, "DCR_ENDPOINT is missing"):
                await function_app.backup_job_access_grant(object(), client)

        self.assertEqual(client.calls, [])

    def test_health_is_degraded_when_audit_logging_is_not_ready(self):
        with patch.object(
            function_app,
            "audit_configuration_status",
            return_value={"ready": False, "issues": ["DCR_RULE_ID is missing"]},
        ):
            response = function_app.health_check(FakeRequest(None))

        payload = json.loads(response.body)
        self.assertEqual(response.status_code, 503)
        self.assertEqual(payload["status"], "degraded")
        self.assertEqual(payload["checks"]["audit_logging"]["status"], "not_ready")

    def test_backup_readiness_compares_declared_duration_with_maximum(self):
        for maximum, status in ((5, 503), (34, 503), (35, 200)):
            with patch.dict(os.environ, {"BACKUP_JOB_DURATION_MINUTES": "35", "MAX_ACCESS_DURATION_MINUTES": str(maximum)}):
                response = function_app.health_check(FakeRequest(None))
                self.assertEqual(response.status_code, status)

    def test_health_is_healthy_when_audit_logging_is_ready(self):
        response = function_app.health_check(FakeRequest(None))

        payload = json.loads(response.body)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(payload["status"], "healthy")
        self.assertEqual(payload["checks"]["audit_logging"]["status"], "ready")


class EndpointAllowlistTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        env = patch.dict(os.environ, {
            'WEBSITE_HOSTNAME': 'zsp-test.azurewebsites.net',
            'ALLOWED_ADMIN_USER_IDS': USER_ID, 'ALLOWED_ADMIN_GROUP_IDS': GROUP_ID,
            'ALLOWED_NHI_SP_OBJECT_IDS': SP_ID, 'ALLOWED_SCOPE_IDS': SCOPE,
            'MAX_ACCESS_DURATION_MINUTES': '480',
        })
        env.start()
        self.addCleanup(env.stop)

    """Cover the deny and unconfigured branches of both admission paths.

    Every environment here is patched with clear=True so an allowlist the machine
    happens to export cannot decide the outcome, and so an allowlist left out of a
    case is genuinely unset rather than inherited.
    """

    def _admin_body(self, **overrides):
        body = {
            "user_id": USER_ID,
            "group_id": GROUP_ID,
            "duration_minutes": 60,
            "justification": "Incident response investigation",
        }
        body.update(overrides)
        return body

    def _nhi_body(self, **overrides):
        body = {
            "sp_object_id": SP_ID,
            "scope": SCOPE,
            "role": "Key Vault Secrets User",
            "duration_minutes": 30,
            "workflow_id": "nightly-backup",
        }
        body.update(overrides)
        return body

    async def _admin_request(self, environment, body):
        client = FakeDurableClient()
        with patch.dict(os.environ, environment, clear=True):
            response = await function_app.admin_access_request(FakeRequest(body), client)
        return response, client

    async def _nhi_request(self, environment, body):
        client = FakeDurableClient()
        with patch.dict(os.environ, environment, clear=True):
            response = await function_app.nhi_access_request(FakeRequest(body), client)
        return response, client

    def _assert_refused(self, response, client, status_code, message):
        self.assertEqual(response.status_code, status_code)
        self.assertIn(message, json.loads(response.body)["error"])
        self.assertEqual(client.calls, [])

    async def test_admin_denies_a_group_outside_the_allowlist(self):
        response, client = await self._admin_request(
            {
                "ALLOWED_ADMIN_GROUP_IDS": OTHER_GROUP_ID,
                "ALLOWED_ADMIN_USER_IDS": USER_ID,
            },
            self._admin_body(),
        )

        self._assert_refused(response, client, 403, "Group is not allowed")

    async def test_admin_denies_a_user_outside_the_allowlist(self):
        response, client = await self._admin_request(
            {
                "ALLOWED_ADMIN_GROUP_IDS": GROUP_ID,
                "ALLOWED_ADMIN_USER_IDS": OTHER_USER_ID,
            },
            self._admin_body(),
        )

        self._assert_refused(response, client, 403, "User is not allowed")

    async def test_admin_refuses_when_the_group_allowlist_is_unset(self):
        response, client = await self._admin_request(
            {"ALLOWED_ADMIN_USER_IDS": USER_ID},
            self._admin_body(),
        )

        self._assert_refused(response, client, 503, "Admin group allowlist is not configured")

    async def test_admin_refuses_when_the_user_allowlist_is_unset(self):
        response, client = await self._admin_request(
            {"ALLOWED_ADMIN_GROUP_IDS": GROUP_ID},
            self._admin_body(),
        )

        self._assert_refused(response, client, 503, "Admin user allowlist is not configured")

    async def test_nhi_denies_a_service_principal_outside_the_allowlist(self):
        response, client = await self._nhi_request(
            {
                "ALLOWED_NHI_SP_OBJECT_IDS": OTHER_SP_ID,
                "ALLOWED_SCOPE_IDS": SCOPE,
            },
            self._nhi_body(),
        )

        self._assert_refused(response, client, 403, "Service principal is not allowed")

    async def test_nhi_denies_a_workflow_outside_the_allowlist(self):
        response, client = await self._nhi_request(
            {
                "ALLOWED_NHI_SP_OBJECT_IDS": SP_ID,
                "ALLOWED_WORKFLOW_IDS": "nightly-backup",
                "ALLOWED_SCOPE_IDS": SCOPE,
            },
            self._nhi_body(workflow_id="manual-test"),
        )

        self._assert_refused(response, client, 403, "Workflow ID is not allowed")

    async def test_nhi_denies_a_role_outside_the_allowlist(self):
        response, client = await self._nhi_request(
            {
                "ALLOWED_NHI_SP_OBJECT_IDS": SP_ID,
                "ALLOWED_NHI_ROLES": "Reader",
                "ALLOWED_SCOPE_IDS": SCOPE,
            },
            self._nhi_body(),
        )

        self._assert_refused(response, client, 403, "Role is not allowed")

    async def test_nhi_denies_a_scope_outside_the_allowlist(self):
        response, client = await self._nhi_request(
            {
                "ALLOWED_NHI_SP_OBJECT_IDS": SP_ID,
                "ALLOWED_SCOPE_IDS": OTHER_SCOPE,
            },
            self._nhi_body(),
        )

        self._assert_refused(response, client, 403, "Requested scope is not allowed")

    async def test_nhi_refuses_noncanonical_scope_before_starting_a_lifecycle(self):
        for suffix in ('/..', '/child/../other', '/%2e%2e', '/a\tb'):
            with self.subTest(suffix=suffix):
                response, client = await self._nhi_request(
                    {"ALLOWED_NHI_SP_OBJECT_IDS": SP_ID, "ALLOWED_SCOPE_IDS": SCOPE},
                    self._nhi_body(scope=SCOPE + suffix),
                )
                self._assert_refused(response, client, 400, "canonical")
                with patch.dict(os.environ, {"ALLOWED_SCOPE_IDS": SCOPE}, clear=True):
                    self.assertFalse(function_app._scope_is_allowed(SCOPE + suffix))

    async def test_nhi_refuses_when_the_service_principal_allowlist_is_unset(self):
        response, client = await self._nhi_request(
            {"ALLOWED_SCOPE_IDS": SCOPE},
            self._nhi_body(),
        )

        self._assert_refused(
            response, client, 503, "Service principal allowlist is not configured"
        )

    async def test_nhi_rejects_an_allowlisted_role_the_gateway_cannot_assign(self):
        # An operator can put any string in ALLOWED_NHI_ROLES. Admission has to
        # catch a role with no definition ID before the caller is told 202 and the
        # preflight fails on a missing map entry.
        response, client = await self._nhi_request(
            {
                "ALLOWED_NHI_SP_OBJECT_IDS": SP_ID,
                "ALLOWED_NHI_ROLES": "Owner",
                "ALLOWED_SCOPE_IDS": SCOPE,
            },
            self._nhi_body(role="Owner"),
        )

        self._assert_refused(response, client, 400, "Role is not supported by this gateway")

    async def test_admin_allows_an_allowlist_written_in_upper_case(self):
        response, client = await self._admin_request(
            {
                "WEBSITE_HOSTNAME": "zsp-test.azurewebsites.net",
                "ALLOWED_ADMIN_GROUP_IDS": GROUP_ID.upper(),
                "ALLOWED_ADMIN_USER_IDS": USER_ID.upper(),
            },
            self._admin_body(),
        )

        self.assertEqual(response.status_code, 202)
        self.assertEqual(client.calls[0][1]["access_type"], "admin")

    def test_object_id_comparison_casefolds_both_sides(self):
        self.assertTrue(function_app._object_id_is_allowed(USER_ID, {USER_ID.upper()}))
        self.assertTrue(function_app._object_id_is_allowed(USER_ID.upper(), {USER_ID}))
        self.assertFalse(function_app._object_id_is_allowed(USER_ID, {OTHER_USER_ID}))


class FakeOrchestrationContext:
    def __init__(self, input_data, *, instance_id="instance-123"):
        self.input_data = input_data
        self.instance_id = instance_id
        self.current_utc_datetime = datetime(2026, 7, 10, 18, 0, tzinfo=timezone.utc)
        self.activity_calls = []
        self.entity_calls = []
        self.task_all_calls = []
        self.custom_statuses = []
        self.timer_expiry = None

    def get_input(self):
        return self.input_data

    def create_timer(self, expiry_time):
        self.timer_expiry = expiry_time
        return ("timer", expiry_time)

    def call_activity_with_retry(self, name, retry_options, input_data):
        task = ("activity", name, input_data)
        self.activity_calls.append((name, retry_options, input_data))
        return task

    def call_entity(self, entity_id, operation_name, operation_input):
        task = ("entity", operation_name, operation_input, entity_id)
        self.entity_calls.append((entity_id, operation_name, operation_input))
        return task

    def task_all(self, tasks):
        task = ("all", tasks)
        self.task_all_calls.append(tasks)
        return task

    def set_custom_status(self, value):
        self.custom_statuses.append(value)


class FakeEntityContext:
    def __init__(self, holder, operation_name, payload):
        self.holder = holder
        self.operation_name = operation_name
        self.payload = payload
        self.result = None

    def get_input(self):
        return self.payload

    def get_state(self, initializer=None):
        if "state" not in self.holder and initializer is not None:
            self.holder["state"] = initializer()
        return self.holder.get("state")

    def set_state(self, value):
        self.holder["state"] = value

    def set_result(self, value):
        self.result = value

    def destruct_on_exit(self):
        self.holder.pop("state", None)


class AdminOwnershipEntityTests(unittest.TestCase):
    def _payload(self, owner):
        return {
            "orchestration_instance_id": owner,
            "user_id": USER_ID,
            "group_id": GROUP_ID,
        }

    def _operate(self, holder, operation, owner):
        context = FakeEntityContext(holder, operation, self._payload(owner))
        function_app.admin_entitlement_owner(context)
        return context.result

    def test_concurrent_owner_cannot_claim_or_release_membership(self):
        holder = {}

        first = self._operate(holder, "claim", "instance-one")
        second = self._operate(holder, "claim", "instance-two")
        foreign_release = self._operate(holder, "release", "instance-two")
        owner_verify = self._operate(holder, "verify", "instance-one")

        self.assertTrue(first["claimed"])
        self.assertFalse(second["claimed"])
        self.assertEqual(second["owner"], "instance-one")
        self.assertFalse(foreign_release["released"])
        self.assertTrue(owner_verify["owned"])

        owner_release = self._operate(holder, "release", "instance-one")
        self.assertTrue(owner_release["released"])
        self.assertNotIn("state", holder)

    def test_same_lifecycle_claim_replay_is_idempotent(self):
        holder = {}
        self._operate(holder, "claim", "instance-one")
        replay = self._operate(holder, "claim", "instance-one")

        self.assertTrue(replay["claimed"])
        self.assertTrue(replay["replayed"])


class ActivityFailureAuditTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        env = patch.dict(os.environ, {
            'WEBSITE_HOSTNAME': 'zsp-test.azurewebsites.net',
            'ALLOWED_ADMIN_USER_IDS': USER_ID, 'ALLOWED_ADMIN_GROUP_IDS': GROUP_ID,
            'ALLOWED_NHI_SP_OBJECT_IDS': SP_ID, 'ALLOWED_SCOPE_IDS': SCOPE,
            'MAX_ACCESS_DURATION_MINUTES': '480',
        })
        env.start()
        self.addCleanup(env.stop)

    async def test_grant_activity_checks_audit_readiness_before_side_effect(self):
        grant = AsyncMock()
        with (
            patch.object(
                function_app,
                "require_audit_configuration",
                side_effect=RuntimeError("audit not ready"),
            ),
            patch.object(function_app, "grant_admin_access", new=grant),
        ):
            with self.assertRaisesRegex(RuntimeError, "audit not ready"):
                await function_app.grant_admin_access_activity(
                    {
                        "user_id": USER_ID,
                        "group_id": GROUP_ID,
                        "duration_minutes": 60,
                        "justification": "Incident response",
                        "expires_at": "2026-07-10T19:00:00+00:00",
                    }
                )

        grant.assert_not_awaited()

    async def test_successful_admin_grant_audits_exact_ids(self):
        audit = AsyncMock()
        grant = AsyncMock(return_value={"status": "granted", "created": True})
        with (
            patch.object(function_app, "grant_admin_access", new=grant),
            patch.object(function_app, "log_access_event", new=audit),
        ):
            await function_app.grant_admin_access_activity(
                {
                    "user_id": USER_ID,
                    "group_id": GROUP_ID,
                    "duration_minutes": 60,
                    "justification": "Incident response",
                    "expires_at": "2026-07-10T19:00:00+00:00",
                    "lifecycle_id": "admin-lifecycle",
                    "entitlement_id": "admin-membership",
                }
            )

        fields = audit.await_args.kwargs
        self.assertEqual(fields["result"], "Success")
        self.assertEqual(fields["lifecycle_id"], "admin-lifecycle")
        self.assertEqual(fields["entitlement_id"], "admin-membership")

    async def test_grant_and_revoke_failures_are_audited_and_reraised(self):
        expires_at = "2026-07-10T19:00:00+00:00"
        assignment_id = (
            f"{SCOPE}/providers/Microsoft.Authorization/roleAssignments/"
            "55555555-5555-4555-8555-555555555555"
        )
        cases = (
            (
                "admin grant",
                function_app.grant_admin_access_activity,
                "grant_admin_access",
                {
                    "user_id": USER_ID,
                    "group_id": GROUP_ID,
                    "duration_minutes": 60,
                    "justification": "Incident response",
                    "ticket_id": "INC-1234",
                    "expires_at": expires_at,
                    "lifecycle_id": "admin-lifecycle",
                    "entitlement_id": "admin-membership",
                },
                "AccessGrant",
                "human",
                USER_ID,
                GROUP_ID,
            ),
            (
                "nhi grant",
                function_app.grant_nhi_access_activity,
                "grant_nhi_access",
                {
                    "sp_object_id": SP_ID,
                    "scope": SCOPE,
                    "role": "Key Vault Secrets User",
                    "duration_minutes": 30,
                    "workflow_id": "nightly-backup",
                    "assignment_name": "55555555-5555-4555-8555-555555555555",
                    "assignment_id": assignment_id,
                    "expires_at": expires_at,
                    "lifecycle_id": "nhi-lifecycle",
                    "entitlement_id": assignment_id,
                },
                "AccessGrant",
                "nhi",
                SP_ID,
                SCOPE,
            ),
            (
                "admin revoke",
                function_app.revoke_group_membership_activity,
                "revoke_admin_access",
                {
                    "user_id": USER_ID,
                    "group_id": GROUP_ID,
                    "lifecycle_id": "admin-lifecycle",
                    "entitlement_id": "admin-membership",
                },
                "AccessRevoke",
                "human",
                USER_ID,
                GROUP_ID,
            ),
            (
                "nhi revoke",
                function_app.revoke_role_assignment_activity,
                "revoke_nhi_access",
                {
                    "assignment_id": assignment_id,
                    "sp_object_id": SP_ID,
                    "scope": SCOPE,
                    "role": "Key Vault Secrets User",
                    "lifecycle_id": "nhi-lifecycle",
                    "entitlement_id": assignment_id,
                },
                "AccessRevoke",
                "nhi",
                SP_ID,
                SCOPE,
            ),
        )

        for (
            label,
            activity,
            dependency_name,
            payload,
            event_type,
            identity_type,
            principal_id,
            target,
        ) in cases:
            with self.subTest(activity=label):
                operation_error = RuntimeError(f"{label} failed")
                audit = AsyncMock()
                with (
                    patch.object(
                        function_app,
                        dependency_name,
                        new=AsyncMock(side_effect=operation_error),
                    ),
                    patch.object(function_app, "log_access_event", new=audit),
                ):
                    with self.assertRaises(RuntimeError) as caught:
                        await activity(payload)

                self.assertIs(caught.exception, operation_error)
                audit.assert_awaited_once()
                audit_fields = audit.await_args.kwargs
                self.assertEqual(audit_fields["event_type"], event_type)
                self.assertEqual(audit_fields["identity_type"], identity_type)
                self.assertEqual(audit_fields["principal_id"], principal_id)
                self.assertEqual(audit_fields["target"], target)
                self.assertEqual(audit_fields["result"], "Failed")
                self.assertEqual(audit_fields["error_message"], type(operation_error).__name__)
                self.assertEqual(
                    audit_fields["lifecycle_id"], payload["lifecycle_id"]
                )
                self.assertEqual(
                    audit_fields["entitlement_id"], payload["entitlement_id"]
                )

    async def test_audit_transport_failure_does_not_mask_activity_failure(self):
        operation_error = RuntimeError("revocation failed")
        with (
            patch.object(
                function_app,
                "revoke_admin_access",
                new=AsyncMock(side_effect=operation_error),
            ),
            patch.object(
                function_app,
                "log_access_event",
                new=AsyncMock(side_effect=RuntimeError("audit unavailable")),
            ),
            patch.object(function_app.logging, "exception"),
        ):
            with self.assertRaises(RuntimeError) as caught:
                await function_app.revoke_group_membership_activity(
                    {"user_id": USER_ID, "group_id": GROUP_ID}
                )

        self.assertIs(caught.exception, operation_error)

    async def test_ownership_unverified_activity_records_exact_ids(self):
        audit = AsyncMock()
        with patch.object(function_app, "log_access_event", new=audit):
            result = await function_app.record_ownership_unverified_activity(
                {
                    "user_id": USER_ID,
                    "group_id": GROUP_ID,
                    "lifecycle_id": "admin-lifecycle",
                    "entitlement_id": "admin-membership",
                    "phase": "expiry",
                    "verification_error": "entity storage unavailable",
                }
            )

        self.assertEqual(result["status"], "ownership_unverified_recorded")
        fields = audit.await_args.kwargs
        self.assertEqual(fields["lifecycle_id"], "admin-lifecycle")
        self.assertEqual(fields["entitlement_id"], "admin-membership")
        self.assertIn("ownership_unverified during expiry", fields["error_message"])
        self.assertNotIn("entity storage unavailable", fields["error_message"])

    async def test_ownership_lost_activity_records_exact_ids(self):
        audit = AsyncMock()
        with patch.object(function_app, "log_access_event", new=audit):
            result = await function_app.record_ownership_lost_activity(
                {
                    "user_id": USER_ID,
                    "group_id": GROUP_ID,
                    "lifecycle_id": "admin-lifecycle",
                    "entitlement_id": "admin-membership",
                    "phase": "compensation",
                }
            )

        self.assertEqual(result["status"], "ownership_lost_recorded")
        fields = audit.await_args.kwargs
        self.assertEqual(fields["lifecycle_id"], "admin-lifecycle")
        self.assertEqual(fields["entitlement_id"], "admin-membership")
        self.assertIn("ownership_lost during compensation", fields["error_message"])


class OrchestratorTests(unittest.TestCase):
    def _admin_input(self):
        return {
            "access_type": "admin",
            "user_id": USER_ID,
            "group_id": GROUP_ID,
            "duration_minutes": 60,
            "justification": "Incident response investigation",
        }

    def _nhi_input(self):
        return {
            "access_type": "nhi",
            "sp_object_id": SP_ID,
            "scope": SCOPE,
            "role": "Key Vault Secrets User",
            "duration_minutes": 30,
            "workflow_id": "nightly-backup",
        }

    def test_lifecycle_preflights_then_grants_then_revokes(self):
        context = FakeOrchestrationContext(self._nhi_input())
        generator = function_app._access_lifecycle_saga(context, context.get_input())

        preflight_task = next(generator)
        self.assertEqual(preflight_task[1], "check_nhi_entitlement_activity")
        grant_task = generator.send({"status": "absent"})
        self.assertEqual(grant_task[1], "grant_nhi_access_activity")

        grant_payload = grant_task[2]
        expected_name = build_nhi_assignment_name(
            context.instance_id, 0, SP_ID, SCOPE, "Key Vault Secrets User"
        )
        self.assertEqual(grant_payload["assignment_name"], expected_name)
        self.assertEqual(
            grant_payload["assignment_id"],
            build_nhi_assignment_id(SCOPE, expected_name),
        )
        self.assertEqual(grant_payload["lifecycle_id"], context.instance_id)
        self.assertEqual(grant_payload["entitlement_id"], grant_payload["assignment_id"])

        grant_result = {
            "status": "granted",
            "assignment_id": grant_payload["assignment_id"],
            "expires_at": grant_payload["expires_at"],
        }
        timer_task = generator.send(grant_result)
        self.assertEqual(timer_task[0], "timer")
        self.assertEqual(context.timer_expiry.hour, 18)
        self.assertEqual(context.timer_expiry.minute, 30)

        revoke_all = generator.send(None)
        self.assertEqual(revoke_all[0], "all")
        self.assertEqual(revoke_all[1][0][1], "revoke_role_assignment_activity")
        self.assertEqual(revoke_all[1][0][2]["lifecycle_id"], context.instance_id)
        self.assertEqual(
            revoke_all[1][0][2]["entitlement_id"], grant_payload["assignment_id"]
        )
        with self.assertRaises(StopIteration) as completed:
            generator.send([{"status": "revoked"}])

        self.assertEqual(completed.exception.value["status"], "revoked")
        self.assertEqual(context.custom_statuses[0]["status"], "granting")
        self.assertEqual(context.custom_statuses[1]["status"], "active")
        retry_options = context.activity_calls[0][1]
        self.assertEqual(retry_options.first_interval, 5000)
        self.assertEqual(retry_options.max_attempts, 5)

    def test_grant_failure_compensates_deterministic_entitlement(self):
        context = FakeOrchestrationContext(self._nhi_input())
        generator = function_app._access_lifecycle_saga(context, context.get_input())

        next(generator)
        grant_task = generator.send({"status": "absent"})
        cleanup_all = generator.throw(RuntimeError("activity completion was lost"))
        self.assertEqual(cleanup_all[0], "all")
        cleanup_task = cleanup_all[1][0]
        self.assertEqual(cleanup_task[1], "revoke_role_assignment_activity")
        self.assertEqual(cleanup_task[2]["assignment_id"], grant_task[2]["assignment_id"])
        with self.assertRaisesRegex(RuntimeError, "completion was lost"):
            generator.send([{"status": "already_revoked"}])

    def test_preexisting_entitlement_is_never_compensated(self):
        context = FakeOrchestrationContext(self._nhi_input())
        generator = function_app._access_lifecycle_saga(context, context.get_input())

        next(generator)
        with self.assertRaises(PreexistingEntitlementError):
            generator.throw(PreexistingEntitlementError("already exists"))
        self.assertEqual(context.task_all_calls, [])

    def test_admin_lifecycle_claims_verifies_and_releases_serialized_owner(self):
        context = FakeOrchestrationContext(self._admin_input())
        generator = function_app._access_lifecycle_saga(context, context.get_input())

        claim = next(generator)
        self.assertEqual(claim[0:2], ("entity", "claim"))
        self.assertEqual(claim[2]["orchestration_instance_id"], context.instance_id)

        preflight = generator.send({"claimed": True, "owner": context.instance_id})
        self.assertEqual(preflight[1], "check_admin_entitlement_activity")
        grant = generator.send({"status": "absent"})
        self.assertEqual(grant[1], "grant_admin_access_activity")

        timer = generator.send({"status": "granted", "created": True})
        self.assertEqual(timer[0], "timer")
        verify = generator.send(None)
        self.assertEqual(verify[0:2], ("entity", "verify"))
        revoke_all = generator.send({"owned": True, "owner": context.instance_id})
        self.assertEqual(revoke_all[0], "all")
        self.assertEqual(revoke_all[1][0][1], "revoke_group_membership_activity")
        release = generator.send([{"status": "revoked"}])
        self.assertEqual(release[0:2], ("entity", "release"))

        with self.assertRaises(StopIteration) as completed:
            generator.send({"released": True, "owner": context.instance_id})
        self.assertEqual(completed.exception.value["status"], "revoked")

    def _run_admin_to_expiry_ownership_loss(self, context):
        """Drive an admin lifecycle to the expiry ownership-loss branch."""

        generator = function_app._access_lifecycle_saga(context, context.get_input())
        next(generator)
        generator.send({"claimed": True, "owner": context.instance_id})
        generator.send({"status": "absent"})
        generator.send({"status": "granted", "created": True})
        generator.send(None)
        audit = generator.send({"owned": False, "owner": "other-instance"})
        return generator, audit

    def test_expiry_ownership_loss_audits_and_never_deletes(self):
        context = FakeOrchestrationContext(self._admin_input())
        generator, audit = self._run_admin_to_expiry_ownership_loss(context)

        # The stranded entitlement must reach ZSPAudit_CL, not just Durable history.
        self.assertEqual(audit[0], "activity")
        self.assertEqual(audit[1], "record_ownership_lost_activity")
        self.assertEqual(audit[2]["phase"], "expiry")
        self.assertEqual(audit[2]["user_id"], USER_ID)
        self.assertEqual(audit[2]["group_id"], GROUP_ID)
        self.assertEqual(audit[2]["lifecycle_id"], context.instance_id)
        self.assertTrue(audit[2]["entitlement_id"])

        with self.assertRaisesRegex(RuntimeError, "membership was not revoked"):
            generator.send({"status": "ownership_lost_recorded"})

        scheduled = [name for name, _, _ in context.activity_calls]
        self.assertIn("record_ownership_lost_activity", scheduled)
        # No unsafe deletion: revocation must never be scheduled once ownership
        # cannot be proven.
        self.assertNotIn("revoke_group_membership_activity", scheduled)
        self.assertEqual(context.task_all_calls, [])
        # The owner lock is retained so a later lifecycle cannot silently adopt
        # and then delete this membership.
        self.assertNotIn("release", [op for _, op, _ in context.entity_calls])
        self.assertEqual(context.custom_statuses[-1]["status"], "ownership_lost")

    def test_expiry_audit_failure_does_not_mask_error_or_cause_deletion(self):
        context = FakeOrchestrationContext(self._admin_input())
        generator, _ = self._run_admin_to_expiry_ownership_loss(context)

        # Even if the audit transport is down, the ownership error is what
        # surfaces, and nothing gets deleted.
        with self.assertRaisesRegex(RuntimeError, "membership was not revoked"):
            generator.throw(RuntimeError("audit unavailable"))

        scheduled = [name for name, _, _ in context.activity_calls]
        self.assertNotIn("revoke_group_membership_activity", scheduled)
        self.assertNotIn("release", [op for _, op, _ in context.entity_calls])

    def test_compensation_ownership_loss_audits_with_its_own_phase(self):
        context = FakeOrchestrationContext(self._admin_input())
        generator = function_app._access_lifecycle_saga(context, context.get_input())

        next(generator)
        generator.send({"claimed": True, "owner": context.instance_id})
        generator.send({"status": "absent"})
        generator.throw(RuntimeError("grant result lost"))
        audit = generator.send({"owned": False, "owner": "other-instance"})

        self.assertEqual(audit[1], "record_ownership_lost_activity")
        self.assertEqual(audit[2]["phase"], "compensation")

        with self.assertRaisesRegex(RuntimeError, "membership was not revoked"):
            generator.send({"status": "ownership_lost_recorded"})

        scheduled = [name for name, _, _ in context.activity_calls]
        self.assertNotIn("revoke_group_membership_activity", scheduled)
        self.assertNotIn("release", [op for _, op, _ in context.entity_calls])

    def test_compensation_verification_exception_is_audited_without_delete(self):
        context = FakeOrchestrationContext(self._admin_input())
        generator = function_app._access_lifecycle_saga(context, context.get_input())

        next(generator)
        generator.send({"claimed": True, "owner": context.instance_id})
        generator.send({"status": "absent"})
        verify = generator.throw(RuntimeError("grant completion was lost"))
        self.assertEqual(verify[0:2], ("entity", "verify"))

        audit = generator.throw(RuntimeError("entity storage unavailable"))
        self.assertEqual(audit[1], "record_ownership_unverified_activity")
        self.assertEqual(audit[2]["phase"], "compensation")
        self.assertEqual(audit[2]["lifecycle_id"], context.instance_id)

        with self.assertRaisesRegex(RuntimeError, "verification failed"):
            generator.send({"status": "ownership_unverified_recorded"})

        scheduled = [name for name, _, _ in context.activity_calls]
        self.assertNotIn("revoke_group_membership_activity", scheduled)
        self.assertNotIn("release", [op for _, op, _ in context.entity_calls])
        self.assertEqual(context.custom_statuses[-1]["status"], "ownership_unverified")

    def test_expiry_verification_exception_is_audited_without_delete(self):
        context = FakeOrchestrationContext(self._admin_input())
        generator = function_app._access_lifecycle_saga(context, context.get_input())

        next(generator)
        generator.send({"claimed": True, "owner": context.instance_id})
        generator.send({"status": "absent"})
        generator.send({"status": "granted", "created": True})
        verify = generator.send(None)
        self.assertEqual(verify[0:2], ("entity", "verify"))

        audit = generator.throw(RuntimeError("entity storage unavailable"))
        self.assertEqual(audit[1], "record_ownership_unverified_activity")
        self.assertEqual(audit[2]["phase"], "expiry")
        self.assertEqual(audit[2]["lifecycle_id"], context.instance_id)

        with self.assertRaisesRegex(RuntimeError, "verification failed"):
            generator.send({"status": "ownership_unverified_recorded"})

        scheduled = [name for name, _, _ in context.activity_calls]
        self.assertNotIn("revoke_group_membership_activity", scheduled)
        self.assertNotIn("release", [op for _, op, _ in context.entity_calls])
        self.assertEqual(context.custom_statuses[-1]["status"], "ownership_unverified")

    def test_concurrent_admin_claim_is_rejected_before_preflight(self):
        context = FakeOrchestrationContext(self._admin_input())
        generator = function_app._access_lifecycle_saga(context, context.get_input())

        next(generator)
        with self.assertRaises(PreexistingEntitlementError):
            generator.send({"claimed": False, "owner": "other-instance"})
        self.assertEqual(context.activity_calls, [])
        self.assertEqual(context.task_all_calls, [])

    def test_admin_preflight_failure_releases_claim_without_revoking(self):
        context = FakeOrchestrationContext(self._admin_input())
        generator = function_app._access_lifecycle_saga(context, context.get_input())

        next(generator)
        generator.send({"claimed": True, "owner": context.instance_id})
        failure = PreexistingEntitlementError("membership already exists")
        release = generator.throw(failure)
        self.assertEqual(release[0:2], ("entity", "release"))
        self.assertEqual(context.task_all_calls, [])

        with self.assertRaises(PreexistingEntitlementError):
            generator.send({"released": True, "owner": context.instance_id})

    def test_admin_grant_failure_verifies_compensates_then_releases(self):
        context = FakeOrchestrationContext(self._admin_input())
        generator = function_app._access_lifecycle_saga(context, context.get_input())

        next(generator)
        generator.send({"claimed": True, "owner": context.instance_id})
        generator.send({"status": "absent"})
        failure = RuntimeError("activity completion was lost")
        verify = generator.throw(failure)
        self.assertEqual(verify[0:2], ("entity", "verify"))
        cleanup = generator.send({"owned": True, "owner": context.instance_id})
        self.assertEqual(cleanup[0], "all")
        self.assertEqual(cleanup[1][0][1], "revoke_group_membership_activity")
        release = generator.send([{"status": "already_revoked"}])
        self.assertEqual(release[0:2], ("entity", "release"))

        with self.assertRaisesRegex(RuntimeError, "completion was lost"):
            generator.send({"released": True, "owner": context.instance_id})

    def test_admin_cleanup_failure_retains_owner_lock(self):
        context = FakeOrchestrationContext(self._admin_input())
        generator = function_app._access_lifecycle_saga(context, context.get_input())

        next(generator)
        generator.send({"claimed": True, "owner": context.instance_id})
        generator.send({"status": "absent"})
        generator.throw(RuntimeError("grant result lost"))
        generator.send({"owned": True, "owner": context.instance_id})
        with self.assertRaisesRegex(RuntimeError, "cleanup failed"):
            generator.throw(RuntimeError("cleanup failed"))

        operations = [operation for _, operation, _ in context.entity_calls]
        self.assertNotIn("release", operations)

    def test_legacy_revocation_still_services_pending_instances(self):
        context = FakeOrchestrationContext(
            {
                "revocation_type": "role_assignment",
                "expiry_time": "2026-07-10T13:00:00-05:00",
            }
        )
        generator = function_app._legacy_revocation_orchestrator_for_review(context)

        self.assertEqual(next(generator)[0], "timer")
        self.assertEqual(
            generator.send(None)[1],
            "revoke_role_assignment_activity",
        )
        with self.assertRaises(StopIteration):
            generator.send(None)


class PrivateLifecycleSecurityTests(unittest.IsolatedAsyncioTestCase):
    setUp = EndpointSafetyTests.setUp
    """Exercise direct Durable admission and the public projection without Azure."""

    def nhi_input(self, **changes):
        return {"api_version": 2, "access_type": "nhi", "sp_object_id": SP_ID,
                "scope": SCOPE, "role": "Key Vault Secrets User", "duration_minutes": 2,
                "workflow_id": "manual-test", **changes}

    async def test_admission_overwrites_caller_times_and_counts_queue_delay(self):
        client = FakeDurableClient()
        response = await function_app._start_access_lifecycle(
            FakeRequest({}), client, self.nhi_input(admitted_at="invalid", expires_at="2099-01-01"))
        self.assertEqual(response.status_code, 202)
        name, data = client.calls[0]
        self.assertEqual(name, 'access_lifecycle_orchestrator_v3')
        start = datetime.fromisoformat(data['admitted_at'])
        end = datetime.fromisoformat(data['expires_at'])
        self.assertEqual(end - start, timedelta(minutes=2))
        context = FakeOrchestrationContext(data)
        context.current_utc_datetime = start + timedelta(seconds=80)
        run = function_app.access_lifecycle_orchestrator_v3(context)
        authorization = next(run)
        policy = await function_app.authorize_access_lifecycle_activity(authorization[2])
        self.assertEqual(run.send(policy)[1], 'check_nhi_entitlement_activity')
        grant = run.send({'status': 'absent'})
        self.assertEqual(grant[2]['expires_at'], end.isoformat())
        context.current_utc_datetime = end + timedelta(seconds=1)
        self.assertEqual(run.send({'status': 'granted'})[0], "all")
        self.assertNotIn("active", [status['status'] for status in context.custom_statuses])

    async def test_v3_rejects_expired_or_inconsistent_windows_before_grant(self):
        data = function_app._stamp_admission(self.nhi_input())
        start = datetime.fromisoformat(data['admitted_at'])
        for change, delay in [({}, 120), ({'expires_at': 'invalid'}, 1),
                              ({'expires_at': (start + timedelta(hours=3)).isoformat()}, 1),
                              ({'admitted_at': None}, 1), ({}, -1)]:
            context = FakeOrchestrationContext({**data, **change})
            context.current_utc_datetime = start + timedelta(seconds=delay)
            run = function_app.access_lifecycle_orchestrator_v3(context)
            policy = await function_app.authorize_access_lifecycle_activity(next(run)[2])
            with self.assertRaises(function_app.GrantDeadlineError):
                run.send(policy)
            self.assertEqual(len(context.activity_calls), 1)

    async def test_v3_expiry_during_preflight_does_not_compensate_an_unattempted_grant(self):
        data = function_app._stamp_admission(self.nhi_input())
        context = FakeOrchestrationContext(data)
        context.current_utc_datetime = datetime.fromisoformat(data['admitted_at'])
        run = function_app.access_lifecycle_orchestrator_v3(context)
        policy = await function_app.authorize_access_lifecycle_activity(next(run)[2])
        self.assertEqual(run.send(policy)[1], 'check_nhi_entitlement_activity')
        context.current_utc_datetime = datetime.fromisoformat(data['expires_at'])
        with self.assertRaises(function_app.GrantDeadlineError):
            run.send({'status': 'absent'})
        self.assertEqual(context.task_all_calls, [])
        self.assertEqual(len(context.activity_calls), 2)

    def test_v3_revocation_retries_are_bounded_and_keep_the_same_entitlement(self):
        context = FakeOrchestrationContext({})
        payload = {"assignment_id": "exact"}
        run = function_app._revoke_with_backoff(context, [('revoke_role_assignment_activity', payload)],
                                                None, 'expiry', None, None)
        first = next(run)
        for delay in (60, 300, 900):
            timer = run.throw(RuntimeError('temporary'))
            self.assertEqual(timer, ('timer', context.current_utc_datetime + timedelta(seconds=delay)))
            context.current_utc_datetime = timer[1]
            self.assertEqual(run.send(None), first)
        with self.assertRaisesRegex(RuntimeError, 'retries exhausted'):
            run.throw(RuntimeError('private error'))
        self.assertEqual(context.custom_statuses[-1]['status'], 'revocation_failed')

    def test_v3_delayed_retry_stops_on_owner_loss(self):
        context = FakeOrchestrationContext({})
        run = function_app._revoke_with_backoff(context, [('revoke_group_membership_activity', {})],
                                                None, 'expiry', 'entity', {})
        next(run)
        self.assertEqual(run.throw(RuntimeError('temporary'))[0], 'timer')
        self.assertEqual(run.send(None)[1], 'verify')
        with self.assertRaisesRegex(RuntimeError, 'ownership changed'):
            run.send({'owned': True, 'owner': 'other'})
        self.assertEqual(len(context.task_all_calls), 1)
        self.assertEqual(context.custom_statuses[-1]['status'], 'ownership_lost')

    async def test_response_contains_no_reusable_durable_management_capabilities(self):
        client = FakeDurableClient()
        response = await function_app._start_access_lifecycle(FakeRequest({}), client, self.nhi_input())
        body = json.loads(response.body)
        self.assertEqual(response.status_code, 202)
        self.assertEqual(set(body), {"id", "status", "statusQueryGetUri"})
        self.assertEqual(body["statusQueryGetUri"], "https://zsp-test.azurewebsites.net/api/access-status/instance-123")
        self.assertEqual(response.headers["Cache-Control"], "no-store")

    async def test_direct_durable_start_cannot_bypass_policy(self):
        for changes in ({"sp_object_id": OTHER_SP_ID}, {"scope": OTHER_SCOPE},
                        {"role": "Owner"}, {"duration_minutes": 481},
                        {"workflow_id": "anything"}, {"api_version": 1}):
            with self.subTest(changes=changes):
                context = FakeOrchestrationContext(self.nhi_input(**changes))
                generator = function_app.access_lifecycle_orchestrator_v2(context)
                first = next(generator)
                self.assertEqual(first[1], "authorize_access_lifecycle_activity")
                self.assertEqual(len(context.activity_calls), 1)
                with self.assertRaises((PermissionError, ValueError)):
                    await function_app.authorize_access_lifecycle_activity(first[2])
                with self.assertRaises(PermissionError):
                    generator.throw(PermissionError("denied"))
                self.assertEqual(len(context.activity_calls), 1)

    async def test_authorized_v2_history_advances_to_owned_saga_preflight(self):
        context = FakeOrchestrationContext(self.nhi_input())
        generator = function_app.access_lifecycle_orchestrator_v2(context)
        authorization_task = next(generator)
        admitted = await function_app.authorize_access_lifecycle_activity(authorization_task[2])
        preflight = generator.send(admitted)
        self.assertEqual(preflight[1], 'check_nhi_entitlement_activity')
        self.assertEqual(preflight[2]['sp_object_id'], SP_ID)
        self.assertEqual(preflight[2]['requested_by'], function_app.NHI_REQUEST_SOURCE)

    async def test_grant_activities_recheck_policy_after_history_admission(self):
        grant = AsyncMock()
        with patch.object(function_app, "grant_nhi_access", grant):
            with patch.dict(os.environ, {"ALLOWED_NHI_SP_OBJECT_IDS": OTHER_SP_ID}):
                with self.assertRaises(PermissionError):
                    await function_app.grant_nhi_access_activity(self.nhi_input())
        grant.assert_not_awaited()
        admin_grant = AsyncMock()
        with patch.object(function_app, "grant_admin_access", admin_grant):
            with self.assertRaises(PermissionError):
                await function_app.grant_admin_access_activity({"user_id": OTHER_USER_ID,
                    "group_id": GROUP_ID, "duration_minutes": 2, "justification": "Incident investigation"})
        admin_grant.assert_not_awaited()

    async def test_direct_authorization_normalizes_requester_and_discards_extra_fields(self):
        admitted = await function_app.authorize_access_lifecycle_activity(
            self.nhi_input(requested_by="administrator", secret="must disappear"))
        self.assertEqual(admitted["requested_by"], function_app.NHI_REQUEST_SOURCE)
        self.assertNotIn("secret", admitted)
        self.assertNotIn("access_lifecycle_orchestrator", vars(function_app))
        self.assertNotIn("revocation_orchestrator", vars(function_app))

    async def test_status_projects_only_admitted_fields_and_exact_assignment(self):
        instance_id = "instance-123"
        assignment = build_nhi_assignment_id(SCOPE, build_nhi_assignment_name(instance_id, 0, SP_ID, SCOPE, "Key Vault Secrets User"))
        record = {"name": function_app.LIFECYCLE_ORCHESTRATOR, "instanceId": instance_id,
                  "runtimeStatus": "Running", "input": self.nhi_input(secret="input-secret"),
                  "output": "output-secret", "history": ["history-secret"],
                  "customStatus": {"status": "active", "expires_at": "2026-09-05T02:00:00+00:00",
                    "error": "error-secret", "grants": [{"assignment_id": assignment, "secret": "grant-secret"},
                                                           {"assignment_id": "https://external.example/?code=secret"}]}}
        client = types.SimpleNamespace(get_status=AsyncMock(return_value=types.SimpleNamespace(to_json=lambda: record)))
        response = await function_app.access_status(FakeRequest({}), client)
        self.assertEqual(response.status_code, 200)
        body = json.loads(response.body)
        self.assertEqual(set(body), {"id", "runtimeStatus", "customStatus"})
        self.assertEqual(body["customStatus"]["grants"], [{"assignment_id": assignment}])
        self.assertNotIn("secret", response.body)
        client.get_status.assert_awaited_once_with(instance_id, show_history=False, show_history_output=False, show_input=True)

    async def test_status_rejects_query_keys_bad_ids_and_out_of_policy_histories(self):
        client = types.SimpleNamespace(get_status=AsyncMock())
        for request, expected in ((FakeRequest({}, headers={}), 401),
                (FakeRequest({}, params={"code": "secret"}), 401),
                (FakeRequest({}, instance_id="../other"), 400)):
            response = await function_app.access_status(request, client)
            self.assertEqual(response.status_code, expected)
        client.get_status.assert_not_awaited()
        for name, body in (("revocation_orchestrator", self.nhi_input()),
                           (function_app.LIFECYCLE_ORCHESTRATOR, self.nhi_input(sp_object_id=OTHER_SP_ID))):
            record = {"name": name, "instanceId": "instance-123", "runtimeStatus": "Running", "input": body}
            client.get_status.return_value = types.SimpleNamespace(to_json=lambda: record)
            response = await function_app.access_status(FakeRequest({}), client)
            self.assertEqual(response.status_code, 403)
        client.get_status.return_value = None
        self.assertEqual((await function_app.access_status(FakeRequest({}), client)).status_code, 404)
        client.get_status.side_effect = Exception("token-secret")
        response = await function_app.access_status(FakeRequest({}), client)
        self.assertEqual(response.status_code, 503)
        self.assertNotIn("token-secret", response.body)

    async def test_full_backup_bundle_is_validated_before_any_grant(self):
        storage = SCOPE.replace("Microsoft.KeyVault/vaults/example", "Microsoft.Storage/storageAccounts/example")
        with patch.dict(os.environ, {"BACKUP_SP_OBJECT_ID": SP_ID, "KEYVAULT_RESOURCE_ID": SCOPE, "STORAGE_RESOURCE_ID": storage}):
            bundle = {"api_version": 2, "access_type": "nhi_bundle", "duration_minutes": 2,
                      "grants": [self.nhi_input(workflow_id="nightly-backup"), self.nhi_input(scope=storage, role="Storage Blob Data Contributor", workflow_id="nightly-backup")]}
            admitted = await function_app.authorize_access_lifecycle_activity(bundle)
            self.assertEqual(len(admitted["grants"]), 2)
            bundle["grants"][1]["scope"] = OTHER_SCOPE
            with self.assertRaises(PermissionError):
                await function_app.authorize_access_lifecycle_activity(bundle)

if __name__ == "__main__":
    unittest.main()
