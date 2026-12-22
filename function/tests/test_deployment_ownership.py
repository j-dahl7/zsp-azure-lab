"""Runtime and static contracts for provenance-safe ZSP deployment and cleanup."""

from __future__ import annotations

import http.server
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import threading
import unittest
from pathlib import Path


LAB_ROOT = Path(__file__).resolve().parents[2]
DEPLOY_AZURE = LAB_ROOT / "scripts" / "Deploy-Azure.ps1"
DEPLOY_LAB = LAB_ROOT / "scripts" / "Deploy-Lab.ps1"
CLEANUP = LAB_ROOT / "scripts" / "Cleanup-Lab.ps1"
TEST_LAB = LAB_ROOT / "scripts" / "Test-Lab.ps1"
BICEP = LAB_ROOT / "bicep" / "main.bicep"
REQUIREMENTS = LAB_ROOT / "function" / "requirements.txt"
PINS = LAB_ROOT / "function" / "pins.txt"
PYTHON_VERSION = LAB_ROOT / "function" / ".python-version"
FUNCIGNORE = LAB_ROOT / "function" / ".funcignore"
WORKFLOW = LAB_ROOT / ".github" / "workflows" / "validate.yml"

SUBSCRIPTION_ID = "11111111-1111-4111-8111-111111111111"
TENANT_ID = "22222222-2222-4222-8222-222222222222"
DEPLOYER_ID = "33333333-3333-4333-8333-333333333333"
PROJECT = "zsp-lab"
RESOURCE_GROUP = f"{PROJECT}-rg"
RESOURCE_GROUP_ID = f"/subscriptions/{SUBSCRIPTION_ID}/resourceGroups/{RESOURCE_GROUP}"
OWNER_MARKER = "nine-lives-zsp:azure:v1"
STUB_FUNCTION_APP = "zsp-lab-gw-mock"
STUB_BACKUP_SP = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
STUB_KEY_VAULT_ID = f"{RESOURCE_GROUP_ID}/providers/Microsoft.KeyVault/vaults/zsp-lab-kv"
ANSI_CONTROL_SEQUENCE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


def plain_process_output(result: subprocess.CompletedProcess) -> str:
    """Remove terminal styling and renderer-inserted line wrapping."""
    unstyled = ANSI_CONTROL_SEQUENCE.sub("", result.stderr + result.stdout)
    return " ".join(token for token in unstyled.split() if token != "|")


class GatewayStandIn(http.server.BaseHTTPRequestHandler):
    """Loopback copy of the admission and status responses in function_app.py."""

    instance_id = "b10a200905204d0bb10d54fc4e1a73e0"

    def log_message(self, *args) -> None:
        pass

    def _record(self, body=None) -> bool:
        key = self.headers.get("x-functions-key")
        self.server.requests.append(
            {"method": self.command, "path": self.path, "key": key, "body": body}
        )
        return key == self.server.function_key

    def _reply(self, status: int, payload: dict) -> None:
        content = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        authorized = self._record(json.loads(self.rfile.read(length) or b"null"))
        if self.path != "/api/nhi-access" or not authorized:
            self._reply(401, {"error": "unauthorized"})
            return
        origin = f"http://127.0.0.1:{self.server.server_address[1]}"
        status_uri = self.server.status_uri or f"{origin}/api/access-status/{self.instance_id}"
        self._reply(202, {
            "id": self.instance_id,
            "status": "accepted",
            "statusQueryGetUri": status_uri,
        })

    def do_GET(self) -> None:
        # Like the real status route, a query string or a missing key is refused.
        authorized = self._record()
        if self.path != f"/api/access-status/{self.instance_id}" or not authorized:
            self._reply(401, {"error": "unauthorized"})
            return
        self._reply(200, {
            "id": self.instance_id,
            "runtimeStatus": "Running",
            "customStatus": {"status": "active", "grant_count": 1},
        })


class ZspStaticSafetyTests(unittest.TestCase):
    def test_powershell_error_normalizer_preserves_wrapped_message(self) -> None:
        result = subprocess.CompletedProcess(
            args=["pwsh"],
            returncode=1,
            stdout="",
            stderr="\x1b[31mRefusing to\n | adopt it.\x1b[0m",
        )
        self.assertIn("Refusing to adopt it.", plain_process_output(result))

    def test_bicep_has_non_overridable_ownership_tags(self) -> None:
        source = BICEP.read_text(encoding="utf-8")
        self.assertIn("param ownerMarker string", source)
        self.assertIn("param deploymentId string", source)
        self.assertIn("'nlzt-owner': ownerMarker", source)
        self.assertIn("'nlzt-deployment': deploymentId", source)
        self.assertIn("var effectiveTags = union(tags, ownershipTags)", source)
        self.assertEqual(source.count("tags: effectiveTags"), 3)

    def test_deploy_and_cleanup_are_manifest_and_live_tag_bound(self) -> None:
        deploy = DEPLOY_AZURE.read_text(encoding="utf-8-sig")
        cleanup = CLEANUP.read_text(encoding="utf-8-sig")
        for marker in (
            "Refusing to adopt it",
            "Get-VerifiedResourceGroup",
            "nlzt-owner",
            "nlzt-deployment",
            "Write-DeploymentManifest -Status 'planned'",
        ):
            self.assertIn(marker, deploy)
        for marker in (
            "Check Azure group identity before any Graph deletion",
            "Get-GraphObjectByExactId",
            "nlzt-owner",
            "nlzt-deployment",
            "manifest was retained",
        ):
            self.assertIn(marker, cleanup)
        self.assertNotIn("2>$null", cleanup)
        self.assertNotIn("--display-name", cleanup)
        self.assertNotRegex(cleanup, r"(?i)\bgroup\s+delete\b")

    def test_failure_paths_cannot_claim_a_validated_deployment(self) -> None:
        deploy = DEPLOY_LAB.read_text(encoding="utf-8-sig")
        smoke = TEST_LAB.read_text(encoding="utf-8-sig")
        failure_check = deploy.index("$smokeTestExitCode -ne 0")
        validated_status = deploy.index("Save-DeploymentManifest -Status $finalManifestStatus")
        success_heading = deploy.index("Deployment Complete and Smoke-Tested")
        self.assertLess(failure_check, validated_status)
        self.assertLess(validated_status, success_heading)
        self.assertIn("Could not retrieve the Function key required for the smoke test", deploy)
        self.assertIn("-WaitForRevocation", deploy)
        self.assertIn("deployed_unvalidated", deploy)
        self.assertNotIn("=== Deployment Complete ===", deploy)
        self.assertLess(
            smoke.index("Health validation failed; no temporary privilege was requested."),
            smoke.index('$nhiUrl = "$FunctionAppUrl/api/nhi-access"'),
        )
        self.assertIn("Exact lifecycle-owned role assignment", smoke)
        self.assertIn("Normalize-ResourceId ([string]$_.id)", smoke)
        self.assertNotIn("[string]$_.name, [string]$assignmentId", smoke)
        self.assertIn("customStatus.status -ne 'revoked'", smoke)

    def test_function_remote_build_and_ci_enforce_hash_lock(self) -> None:
        entrypoint = REQUIREMENTS.read_text(encoding="utf-8").splitlines()
        self.assertIn("--require-hashes", entrypoint)
        self.assertIn("-r pins.txt", entrypoint)
        self.assertEqual(PYTHON_VERSION.read_text(encoding="utf-8").strip(), "3.12")
        lock = PINS.read_text(encoding="utf-8")
        for package in (
            "azure-functions==",
            "azure-functions-durable==",
            "azure-identity==",
            "msgraph-sdk==",
            "azure-mgmt-authorization==",
            "azure-monitor-ingestion==",
            "python-dateutil==",
        ):
            self.assertIn(package, lock)
        self.assertGreaterEqual(lock.count("--hash=sha256:"), 100)

        workflow = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("--require-hashes -r function/requirements.txt", workflow)
        self.assertIn("permissions:\n  contents: read", workflow)
        action_refs = re.findall(r"^\s*uses:\s*\S+@([^\s#]+)", workflow, re.MULTILINE)
        self.assertTrue(action_refs)
        self.assertTrue(all(re.fullmatch(r"[0-9a-f]{40}", ref) for ref in action_refs))

    def test_function_publish_cannot_package_local_secrets_or_environments(self) -> None:
        deploy = DEPLOY_LAB.read_text(encoding="utf-8-sig")
        self.assertNotIn('Compress-Archive -Path "$functionDir/*"', deploy)
        self.assertIn("$deploymentFiles = @(", deploy)
        self.assertIn("Copy-Item -LiteralPath $sourcePath -Destination $packageRoot", deploy)
        for runtime_file in (
            "access_safety.py",
            "admin_access.py",
            "audit.py",
            "function_app.py",
            "nhi_access.py",
            "host.json",
            "requirements.txt",
            "pins.txt",
        ):
            self.assertIn(f"'{runtime_file}'", deploy)

        ignored = set(FUNCIGNORE.read_text(encoding="utf-8").splitlines())
        for sensitive_path in ("local.settings.json", ".venv/", "venv/", "tests/", "*.pem", "*.key"):
            self.assertIn(sensitive_path, ignored)

    def test_function_fallback_package_lists_every_runtime_module(self) -> None:
        # The fallback used without Azure Functions Core Tools copies only the
        # listed files. A module left out builds a package that cannot import.
        deploy = DEPLOY_LAB.read_text(encoding="utf-8-sig")
        block = re.search(r"\$deploymentFiles = @\((.*?)\)", deploy, re.DOTALL)
        self.assertIsNotNone(block)
        packaged = set(re.findall(r"'([^']+)'", block.group(1)))

        function_dir = LAB_ROOT / "function"
        runtime_modules = {path.name for path in function_dir.glob("*.py")}
        self.assertIn("function_app.py", runtime_modules)
        self.assertEqual(runtime_modules - packaged, set())
        for name in sorted(packaged):
            self.assertTrue((function_dir / name).is_file(), name)

    def test_deployed_audit_table_and_dcr_include_exact_correlation_columns(self) -> None:
        deploy = DEPLOY_LAB.read_text(encoding="utf-8-sig")

        # Each column appears once in the Log Analytics table schema and once in
        # the DCR stream declaration. Updating only one side breaks ingestion.
        self.assertEqual(deploy.count('@{ name = "LifecycleId"; type = "string" }'), 2)
        self.assertEqual(deploy.count('@{ name = "EntitlementId"; type = "string" }'), 2)


@unittest.skipUnless(shutil.which("pwsh"), "PowerShell 7 is required")
class ZspStandingPrivilegeCoverageTests(unittest.TestCase):
    """The ownership guard is safe only if the privilege it leaves is findable."""

    def test_readme_documents_the_ownership_lost_recovery_runbook(self) -> None:
        readme = (LAB_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("ownership_lost", readme)
        self.assertIn("ownership_unverified", readme)
        self.assertIn("Admin Lifecycle Ownership and Recovery", readme)
        self.assertIn("Recovery runbook:", readme)
        self.assertIn("only after", readme)
        self.assertIn("Never clear the owner lock first", readme)

    def test_readme_documents_the_standing_privilege_hunt_and_alert(self) -> None:
        readme = (LAB_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("build_kql_query_unrevoked_expired_grants", readme)
        self.assertIn("AccessRevoke", readme)
        self.assertIn("Recommended alert", readme)

    def test_orchestrator_audits_before_failing_on_ownership_loss(self) -> None:
        source = (LAB_ROOT / "function" / "function_app.py").read_text(encoding="utf-8")
        self.assertIn("record_ownership_lost_activity", source)
        self.assertIn("record_ownership_unverified_activity", source)
        # Each phase audits both a confirmed owner mismatch and an exception
        # that made ownership impossible to verify.
        self.assertEqual(source.count('"phase": "compensation"'), 2)
        self.assertEqual(source.count('"phase": "expiry"'), 2)
        # The audit must be emitted before the raise, never instead of it.
        for phase in ("compensation", "expiry"):
            marker = f'"phase": "{phase}"'
            self.assertLess(
                source.index(marker),
                source.index("membership was not revoked", source.index(marker)),
            )


class ZspPowerShellRuntimeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.bin_dir = self.root / "bin"
        self.bin_dir.mkdir()
        self.state_path = self.root / "azure-state.json"
        self.log_path = self.root / "az-calls.jsonl"
        self.manifest_path = self.root / ".zsp-deployment.json"
        self._write_state(rg_exists=False)
        self._write_fake_az()
        self.env = os.environ.copy()
        self.env.update(
            {
                "PATH": f"{self.bin_dir}{os.pathsep}{self.env.get('PATH', '')}",
                "MOCK_AZ_STATE": str(self.state_path),
                "MOCK_AZ_LOG": str(self.log_path),
                "MOCK_SUBSCRIPTION_ID": SUBSCRIPTION_ID,
                "MOCK_TENANT_ID": TENANT_ID,
            }
        )

    def _write_state(
        self,
        *,
        rg_exists: bool,
        owner: str | None = None,
        deployment: str | None = None,
        failed_once: bool = False,
    ) -> None:
        self.state_path.write_text(
            json.dumps(
                {
                    "rg_exists": rg_exists,
                    "rg_owner": owner,
                    "rg_deployment": deployment,
                    "failed_once": failed_once,
                }
            ),
            encoding="utf-8",
        )

    def _state(self) -> dict:
        return json.loads(self.state_path.read_text(encoding="utf-8"))

    def _calls(self) -> list[list[str]]:
        if not self.log_path.exists():
            return []
        return [
            json.loads(line)
            for line in self.log_path.read_text(encoding="utf-8").splitlines()
            if line
        ]

    def _write_fake_az(self) -> None:
        implementation = self.bin_dir / "az_impl.py"
        implementation.write_text(
            textwrap.dedent(
                r'''
                import json
                import os
                import sys
                from pathlib import Path

                args = sys.argv[1:]
                state_path = Path(os.environ["MOCK_AZ_STATE"])
                log_path = Path(os.environ["MOCK_AZ_LOG"])
                subscription = os.environ["MOCK_SUBSCRIPTION_ID"]
                tenant = os.environ["MOCK_TENANT_ID"]
                state = json.loads(state_path.read_text(encoding="utf-8"))

                with log_path.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(args) + "\n")

                def save():
                    state_path.write_text(json.dumps(state), encoding="utf-8")

                def option(name, default=None):
                    if name not in args:
                        return default
                    index = args.index(name)
                    return args[index + 1] if index + 1 < len(args) else default

                def parameter(name, default=None):
                    prefix = name + "="
                    for value in args:
                        if value.startswith(prefix):
                            return value[len(prefix):]
                    return default

                def value(item):
                    return {"value": item}

                if args[:1] == ["version"]:
                    print(json.dumps({"azure-cli": "mock"}))
                elif args[:2] == ["account", "show"]:
                    account = {"id": subscription, "tenantId": tenant, "name": "Mock Subscription"}
                    print(account[option("--query")] if "--query" in args else json.dumps(account))
                elif args[:1] == ["ad"] and args[2:3] == ["list"]:
                    print("[]")
                elif args[:3] == ["ad", "group", "show"]:
                    sys.exit(3)  # the new group has not replicated yet
                elif args[:3] == ["ad", "signed-in-user", "show"]:
                    print("33333333-3333-4333-8333-333333333333")
                elif args[:2] == ["resource", "show"]:
                    print(json.dumps({"id": option("--ids"), "identity": {"principalId": "44444444-4444-4444-8444-444444444444"}, "properties": {"defaultHostName": "zsp-lab-gw-mock.azurewebsites.net"}}))
                elif args[:2] == ["group", "exists"]:
                    print("true" if state["rg_exists"] else "false")
                elif args[:2] == ["group", "show"]:
                    if not state["rg_exists"]:
                        sys.exit(3)
                    project = option("--name", "zsp-lab-rg")[:-3]
                    resource_group = option("--name", f"{project}-rg")
                    print(json.dumps({
                        "id": f"/subscriptions/{subscription}/resourceGroups/{resource_group}",
                        "name": resource_group,
                        "tags": {
                            "nlzt-owner": state.get("rg_owner"),
                            "nlzt-deployment": state.get("rg_deployment"),
                        },
                    }))
                elif args[:2] == ["group", "delete"]:
                    if os.environ.get("MOCK_FAIL_GROUP_DELETE") == "true":
                        sys.exit(44)
                    state["rg_exists"] = False
                    save()
                elif args[:3] == ["deployment", "sub", "create"]:
                    project = parameter("projectName", "zsp-lab")
                    resource_group = f"{project}-rg"
                    deployment_id = parameter("deploymentId")
                    owner = parameter("ownerMarker")
                    state["rg_exists"] = True
                    state["rg_owner"] = owner
                    state["rg_deployment"] = deployment_id
                    if os.environ.get("MOCK_FAIL_DEPLOYMENT_ONCE") == "true" and not state.get("failed_once"):
                        state["failed_once"] = True
                        save()
                        sys.exit(41)
                    save()
                    rg_id = f"/subscriptions/{subscription}/resourceGroups/{resource_group}"
                    unique = "abc123"
                    outputs = {
                        "resourceGroupName": value(resource_group),
                        "resourceGroupId": value(rg_id),
                        "functionAppName": value(f"{project}-gw-{unique}"),
                        "functionAppUrl": value(f"https://{project}-gw-{unique}.azurewebsites.net"),
                        "functionAppId": value(f"{rg_id}/providers/Microsoft.Web/sites/{project}-gw-{unique}"),
                        "functionAppPrincipalId": value("44444444-4444-4444-8444-444444444444"),
                        "hostStorageId": value(f"{rg_id}/providers/Microsoft.Storage/storageAccounts/zsphost"),
                        "hostRoleAssignments": value([
                            {"role": role, "id": f"{rg_id}/providers/Microsoft.Storage/storageAccounts/zsphost/providers/Microsoft.Authorization/roleAssignments/{role}"}
                            for role in ("b7e6dc6d-f1e8-4753-8033-0f276bb0955b", "974c5e8b-45b9-4653-ba55-5f855dd0fb88",
                                         "0a9a7e1f-b9d0-4cc4-a60d-0319b160aaa3")
                        ]),
                        "keyVaultId": value(f"{rg_id}/providers/Microsoft.KeyVault/vaults/{project}-kv"),
                        "keyVaultName": value(f"{project}-kv"),
                        "storageAccountId": value(f"{rg_id}/providers/Microsoft.Storage/storageAccounts/zsptest"),
                        "storageAccountName": value("zsptest"),
                        "logAnalyticsWorkspaceId": value(f"{rg_id}/providers/Microsoft.OperationalInsights/workspaces/{project}-logs"),
                        "logAnalyticsWorkspaceCustomerId": value("55555555-5555-4555-8555-555555555555"),
                        "dataCollectionEndpointUrl": value(f"https://{project}-dce.example"),
                        "tenantId": value(tenant),
                        "subscriptionId": value(subscription),
                        "maxAccessDurationMinutes": value(480),
                    }
                    print(json.dumps({"properties": {"provisioningState": "Succeeded", "outputs": outputs}}))
                elif args and args[0] == "rest":
                    method = (option("--method", "GET") or "GET").upper()
                    url = option("--url", option("--uri", ""))
                    if method == "PUT" and "dataCollectionRules" in url:
                        print(json.dumps({"properties": {"immutableId": "dcr-mock"}}))
                    elif method == "PUT":
                        pass
                    elif method == "POST" and url == "https://graph.microsoft.com/v1.0/groups":
                        failure = os.environ.get("MOCK_GROUP_WRITE_ERROR")
                        if failure:
                            print(failure, file=sys.stderr)
                            sys.exit(1)
                        body = json.loads(Path(option("--body")[1:]).read_text(encoding="utf-8-sig"))
                        state["entra_group"] = {"id": "77777777-7777-4777-8777-777777777777",
                                                "displayName": body["displayName"], "description": body["description"]}
                        save()
                        print(json.dumps(state["entra_group"]))
                    elif method == "GET" and url.startswith("https://management.azure.com/"):
                        rid = url.split("management.azure.com", 1)[1].split("?")[0]
                        workspace = f"/subscriptions/{subscription}/resourceGroups/zsp-lab-rg/providers/Microsoft.OperationalInsights/workspaces/zsp-lab-logs"
                        props = {"retentionInDays": int(os.environ.get("MOCK_RETENTION", "90"))}
                        if "/vaults/" in rid:
                            props = {"softDeleteRetentionInDays": 7, "enablePurgeProtection": True}
                        if "/locks/" in rid:
                            props = {"level": "CanNotDelete"}
                        if "/diagnosticSettings/" in rid:
                            categories = {"zsp-vault-audit": ["AuditEvent"], "zsp-function-audit": ["FunctionAppLogs"],
                                          "zsp-blob-audit": ["StorageRead", "StorageWrite", "StorageDelete"]}[rid.split("/")[-1]]
                            props = {"workspaceId": workspace, "logs": [{"category": c, "enabled": True} for c in categories]}
                        if os.environ.get("MOCK_BREAK") in props:
                            props[os.environ["MOCK_BREAK"]] = None
                        print(json.dumps({"id": rid, "properties": props}))
                    elif method == "GET":
                        group = state.get("entra_group")
                        print(json.dumps({"value": [group] if group and "/groups?" in url else []}))
                    elif method == "DELETE":
                        group = state.get("entra_group")
                        if not group or url != "https://graph.microsoft.com/v1.0/groups/" + group["id"]:
                            sys.exit(97)
                        del state["entra_group"]
                        save()
                    else:
                        sys.exit(98)
                elif args[:3] == ["role", "assignment", "list"]:
                    assignment_id = os.environ.get("MOCK_ASSIGNMENT_ID")
                    if not assignment_id:
                        sys.exit(97)
                    print(json.dumps([{
                        "id": assignment_id,
                        "name": assignment_id.rstrip("/").rsplit("/", 1)[-1],
                        "principalId": option("--assignee"),
                        "roleDefinitionName": "Key Vault Secrets User",
                        "scope": option("--scope"),
                    }]))
                elif args[:3] == ["functionapp", "keys", "list"]:
                    key = os.environ.get("MOCK_FUNCTION_KEY", "mock-function-key")
                    if key:
                        print(key)
                else:
                    print(f"Unexpected mocked az call: {args}", file=sys.stderr)
                    sys.exit(99)
                '''
            ).lstrip(),
            encoding="utf-8",
        )

        if os.name == "nt":
            wrapper = self.bin_dir / "az.cmd"
            wrapper.write_text(
                f'@echo off\r\n"{sys.executable}" "%~dp0az_impl.py" %*\r\n',
                encoding="utf-8",
            )
        else:
            wrapper = self.bin_dir / "az"
            wrapper.write_text(
                f"#!{sys.executable}\n"
                "import runpy\n"
                f"runpy.run_path({str(implementation)!r}, run_name='__main__')\n",
                encoding="utf-8",
            )
            wrapper.chmod(wrapper.stat().st_mode | stat.S_IXUSR)

    def _run_pwsh(self, script: Path, *arguments: str, **extra_env: str) -> subprocess.CompletedProcess:
        def quote(value):
            return "'" + str(value).replace("'", "''") + "'"
        tokens = []
        for arg in arguments:
            if re.fullmatch(r"-[A-Za-z][A-Za-z0-9]*(?::\$(?:true|false))?", arg, re.IGNORECASE):
                tokens.append(arg)
            else:
                tokens.append(quote(arg))
        harness = self.bin_dir / 'invoke-fixture.ps1'
        harness.write_text(
            "$ErrorActionPreference = 'Stop'\n"
            "function global:az { & $env:ZSP_FIXTURE_PYTHON $env:ZSP_FIXTURE_AZ @args }\n"
            "& $env:ZSP_FIXTURE_SCRIPT " + ' '.join(tokens) + "\nexit $LASTEXITCODE\n",
            encoding='utf-8',
        )
        return subprocess.run(
            ['pwsh', '-NoLogo', '-NoProfile', '-NonInteractive', '-File', str(harness)],
            env={**self.env, **extra_env, 'ZSP_FIXTURE_PYTHON': sys.executable,
                 'ZSP_FIXTURE_AZ': str(self.bin_dir / 'az_impl.py'), 'ZSP_FIXTURE_SCRIPT': str(script)},
            capture_output=True, text=True, timeout=60, check=False,
        )

    def _deploy_azure(self, **extra_env: str) -> subprocess.CompletedProcess:
        return self._run_pwsh(
            DEPLOY_AZURE,
            "-AcceptEvidenceProtection",
            "-ProjectName",
            PROJECT,
            "-Location",
            "eastus",
            "-MaxAccessDurationMinutes",
            "480",
            "-DeployerPrincipalId",
            DEPLOYER_ID,
            "-ManifestPath",
            str(self.manifest_path),
            **extra_env,
        )

    def test_existing_unowned_resource_group_is_refused_before_mutation(self) -> None:
        self._write_state(rg_exists=True, owner="foreign", deployment="foreign")
        result = self._deploy_azure()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Refusing to adopt", plain_process_output(result))
        self.assertFalse(self.manifest_path.exists())
        self.assertFalse(any(call[:3] == ["deployment", "sub", "create"] for call in self._calls()))

    def test_new_deploy_rerun_and_tag_collision_use_one_manifest_identity(self) -> None:
        first = self._deploy_azure()
        self.assertEqual(first.returncode, 0, first.stderr + first.stdout)
        manifest = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema_version"], 2)
        self.assertEqual(manifest["status"], "azure_deployed")
        self.assertEqual(manifest["resource_group_id"].lower(), RESOURCE_GROUP_ID.lower())
        deployment_id = manifest["deployment_id"]
        self.assertEqual(self._state()["rg_owner"], OWNER_MARKER)
        self.assertEqual(self._state()["rg_deployment"], deployment_id)

        rerun = self._deploy_azure()
        self.assertEqual(rerun.returncode, 0, rerun.stderr + rerun.stdout)
        self.assertIn("Verified owned resource-group rerun", rerun.stdout)
        self.assertEqual(
            json.loads(self.manifest_path.read_text(encoding="utf-8"))["deployment_id"],
            deployment_id,
        )

        calls_before_collision = len(self._calls())
        state = self._state()
        state["rg_owner"] = "foreign"
        self.state_path.write_text(json.dumps(state), encoding="utf-8")
        collision = self._deploy_azure()
        self.assertNotEqual(collision.returncode, 0)
        self.assertIn("ownership tag", collision.stderr + collision.stdout)
        self.assertFalse(
            any(
                call[:3] == ["deployment", "sub", "create"]
                for call in self._calls()[calls_before_collision:]
            )
        )

    def test_partial_azure_failure_retains_planned_manifest_for_exact_retry(self) -> None:
        failed = self._deploy_azure(MOCK_FAIL_DEPLOYMENT_ONCE="true")
        self.assertNotEqual(failed.returncode, 0)
        manifest = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["status"], "planned")
        deployment_id = manifest["deployment_id"]
        self.assertEqual(self._state()["rg_deployment"], deployment_id)

        retry = self._deploy_azure(MOCK_FAIL_DEPLOYMENT_ONCE="true")
        self.assertEqual(retry.returncode, 0, retry.stderr + retry.stdout)
        retried_manifest = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(retried_manifest["deployment_id"], deployment_id)
        self.assertEqual(retried_manifest["status"], "azure_deployed")

    def test_azure_cleanup_is_preview_only_and_independent_entra_cleanup_still_works(self) -> None:
        deployed = self._deploy_azure()
        self.assertEqual(deployed.returncode, 0, deployed.stderr + deployed.stdout)

        state = self._state()
        state["rg_owner"] = "foreign"
        self.state_path.write_text(json.dumps(state), encoding="utf-8")
        calls_before_collision = len(self._calls())
        collision = self._run_pwsh(
            CLEANUP,
            "-ConfirmProject",
            PROJECT,
            "-ManifestPath",
            str(self.manifest_path),
            "-DestroyAzureResources",
            "-WhatIf",
        )
        self.assertNotEqual(collision.returncode, 0)
        self.assertIn("No resources were deleted", plain_process_output(collision))
        self.assertFalse(
            any(call[:2] == ["group", "delete"] for call in self._calls()[calls_before_collision:])
        )

        state["rg_owner"] = OWNER_MARKER
        manifest = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        group_id = "77777777-7777-4777-8777-777777777777"
        manifest.update(entra_partial=True, intune_admin_group_id=group_id)
        self.manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        receipt = self.manifest_path.read_bytes()
        state["entra_group"] = {
            "id": group_id, "displayName": "SG-Intune-Admins-ZSP",
            "description": "[" + manifest["provenance_marker"] + "]",
        }
        self.state_path.write_text(json.dumps(state), encoding="utf-8")
        arguments = ["-ConfirmProject", PROJECT, "-ManifestPath", str(self.manifest_path)]
        self.log_path.write_text("", encoding="utf-8")
        preview = self._run_pwsh(CLEANUP, *arguments, "-DestroyAzureResources", "-WhatIf")
        self.assertEqual(preview.returncode, 0, preview.stderr + preview.stdout)
        self.assertIn("Child ownership is unverified", plain_process_output(preview))
        self.assertIn(group_id, preview.stdout)
        self.assertTrue(any(call[:2] == ["group", "show"] for call in self._calls()))
        self.assertTrue(all(call[:2] in (["account", "show"], ["group", "exists"], ["group", "show"])
                            or call[:3] == ["rest", "--method", "GET"] for call in self._calls()))
        self.assertEqual(self._state(), state)
        self.assertEqual(self.manifest_path.read_bytes(), receipt)

        for exists in (True, False):
            with self.subTest(exists=exists):
                state["rg_exists"] = exists
                self.state_path.write_text(json.dumps(state), encoding="utf-8")
                self.log_path.write_text("", encoding="utf-8")
                switches = ["-Confirm:$false"] if exists else ["-Confirm:$false", "-WhatIf:$false"]
                rejected = self._run_pwsh(CLEANUP, *arguments, "-DestroyAzureResources", *switches)
                self.assertNotEqual(rejected.returncode, 0)
                self.assertIn("preview only", plain_process_output(rejected))
                self.assertEqual(self._calls(), [])
                self.assertEqual(self._state(), state)
                self.assertEqual(self.manifest_path.read_bytes(), receipt)

        state["rg_exists"] = True
        self.state_path.write_text(json.dumps(state), encoding="utf-8")
        cleanup = self._run_pwsh(CLEANUP, *arguments, "-Confirm:$false")
        self.assertEqual(cleanup.returncode, 0, cleanup.stderr + cleanup.stdout)
        self.assertNotIn("entra_group", self._state())
        self.assertTrue(self._state()["rg_exists"])
        # The finished journal is archived unchanged, then cleared for a rerun.
        archives = list(self.root.glob(".zsp-deployment.json.retired.*"))
        self.assertEqual([path.read_bytes() for path in archives], [receipt])
        cleared = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        self.assertNotIn("entra_partial", cleared)
        self.assertNotIn("intune_admin_group_id", cleared)
        rerun = self._deploy_azure()
        self.assertEqual(rerun.returncode, 0, rerun.stderr + rerun.stdout)
        receipt = self.manifest_path.read_bytes()
        self.assertIn("billable resources remain", plain_process_output(cleanup))
        self.assertFalse(any(call[:2] == ["group", "delete"] for call in self._calls()))

        # With the Azure group independently removed, a preview keeps the
        # receipt. The existing exact-ID cleanup can still retire it.
        self._write_state(rg_exists=False)
        preview = self._run_pwsh(CLEANUP, *arguments, "-DestroyAzureResources", "-WhatIf")
        self.assertEqual(preview.returncode, 0, preview.stderr + preview.stdout)
        self.assertEqual(self.manifest_path.read_bytes(), receipt)
        verify = self._run_pwsh(CLEANUP, *arguments, "-Confirm:$false")
        self.assertEqual(verify.returncode, 0, verify.stderr + verify.stdout)
        self.assertFalse(self.manifest_path.exists())
        self.assertFalse(any(call[:2] == ["group", "delete"] for call in self._calls()))

    def _manifest(self) -> dict:
        return json.loads(self.manifest_path.read_text(encoding="utf-8"))

    def _interrupt_entra_setup(self, **extra_env: str) -> None:
        deployed = self._deploy_azure()
        self.assertEqual(deployed.returncode, 0, deployed.stderr + deployed.stdout)
        setup = self._run_pwsh(
            LAB_ROOT / "scripts" / "Setup-EntraID.ps1", "-ProjectName", PROJECT,
            "-ManifestPath", str(self.manifest_path), "-MaxRetries", "1", "-RetryDelaySeconds", "0", **extra_env,
        )
        self.assertNotEqual(setup.returncode, 0)
        self.assertTrue(self._manifest()["entra_partial"])
        refused = self._deploy_azure()
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("Unfinished Entra setup", plain_process_output(refused))

    def _clean_entra(self) -> subprocess.CompletedProcess:
        return self._run_pwsh(
            CLEANUP, "-ConfirmProject", PROJECT, "-ManifestPath", str(self.manifest_path), "-Confirm:$false",
        )

    def test_interrupted_entra_setup_can_be_cleaned_up_and_rerun(self) -> None:
        rejected = 'Forbidden({"error":{"code":"Authorization_RequestDenied","message":"private-body"}})'
        for label, extra_env in (("slow replication", {}), ("rejected write", {"MOCK_GROUP_WRITE_ERROR": rejected})):
            with self.subTest(label):
                self._write_state(rg_exists=False)
                self.manifest_path.unlink(missing_ok=True)
                self._interrupt_entra_setup(**extra_env)
                self.assertNotIn("entra_pending", self._manifest())
                self.assertEqual("intune_admin_group_id" in self._manifest(), not extra_env)
                cleanup = self._clean_entra()
                self.assertEqual(cleanup.returncode, 0, cleanup.stderr + cleanup.stdout)
                self.assertNotIn("entra_group", self._state())
                self.assertNotIn("entra_partial", self._manifest())
                rerun = self._deploy_azure()
                self.assertEqual(rerun.returncode, 0, rerun.stderr + rerun.stdout)

    def test_cleanup_reports_a_recorded_group_that_the_lookup_does_not_show_yet(self) -> None:
        self._interrupt_entra_setup()
        state = self._state()
        hidden = state.pop("entra_group")
        self.state_path.write_text(json.dumps(state), encoding="utf-8")
        cleanup = self._clean_entra()
        self.assertEqual(cleanup.returncode, 0, cleanup.stderr + cleanup.stdout)
        self.assertIn("1 recorded object(s) were not found and not deleted", plain_process_output(cleanup))
        # The archived receipt still names the group, so a second cleanup can delete it.
        self.state_path.write_text(json.dumps({**self._state(), "entra_group": hidden}), encoding="utf-8")
        archive, = self.root.glob(".zsp-deployment.json.retired.*")
        again = self._run_pwsh(CLEANUP, "-ConfirmProject", PROJECT, "-ManifestPath", str(archive), "-Confirm:$false")
        self.assertEqual(again.returncode, 0, again.stderr + again.stdout)
        self.assertNotIn("entra_group", self._state())
        self.assertNotIn("were not found", plain_process_output(again))

    def test_unknown_entra_write_outcome_stays_pending(self) -> None:
        self._interrupt_entra_setup(MOCK_GROUP_WRITE_ERROR="connection timeout")
        self.assertEqual(self._manifest()["entra_pending"], "intune_group")
        receipt = self.manifest_path.read_bytes()
        cleanup = self._clean_entra()
        self.assertNotEqual(cleanup.returncode, 0)
        self.assertIn("Entra write outcome unknown", plain_process_output(cleanup))
        self.assertEqual(self.manifest_path.read_bytes(), receipt)

    def test_smoke_matches_the_full_role_assignment_resource_id(self) -> None:
        assignment_name = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
        key_vault_id = f"{RESOURCE_GROUP_ID}/providers/Microsoft.KeyVault/vaults/zsp-lab-kv"
        assignment_id = (
            f"{key_vault_id}/providers/Microsoft.Authorization/"
            f"roleAssignments/{assignment_name}"
        )
        self.manifest_path.write_text(json.dumps({
            "function_app_id": f"{RESOURCE_GROUP_ID}/providers/Microsoft.Web/sites/{STUB_FUNCTION_APP}",
            "function_app_principal_id": "44444444-4444-4444-8444-444444444444",
            "schema_version": 2, "status": "validated", "azure_owner_marker": OWNER_MARKER,
            "deployment_id": "66666666-6666-4666-8666-666666666666", "tenant_id": TENANT_ID,
            "subscription_id": SUBSCRIPTION_ID, "resource_group_name": RESOURCE_GROUP,
            "resource_group_id": RESOURCE_GROUP_ID, "project_name": PROJECT,
            "provenance_marker": f"nine-lives-zsp:v1;tenant={TENANT_ID};project={PROJECT}",
        }), encoding="utf-8")
        self._write_state(rg_exists=True, owner=OWNER_MARKER, deployment="66666666-6666-4666-8666-666666666666")
        harness = self.root / "run-test-lab.ps1"
        harness.write_text(
            textwrap.dedent(
                f'''
                function global:Invoke-RestMethod {{
                    param($Uri, $Method = 'GET', $Headers, $Body, $ContentType, $TimeoutSec, $MaximumRedirection)
                    if ($Headers['x-functions-key'] -cne 'test-key' -or $MaximumRedirection -ne 0) {{ throw 'Missing safe key transport contract' }}
                    if ($Uri -like '*/api/health') {{
                        return [pscustomobject]@{{ status = 'healthy' }}
                    }}
                    if ($Method -eq 'POST') {{
                        return [pscustomobject]@{{
                            id = 'mock-instance'
                            statusQueryGetUri = 'https://zsp-lab-gw-mock.azurewebsites.net/api/access-status/mock-instance'
                        }}
                    }}
                    if ($Uri -eq 'https://zsp-lab-gw-mock.azurewebsites.net/api/access-status/mock-instance') {{
                        return [pscustomobject]@{{
                            runtimeStatus = 'Running'
                            customStatus = [pscustomobject]@{{
                                status = 'active'
                                expires_at = '2026-07-25T23:59:59Z'
                                grants = @([pscustomobject]@{{ assignment_id = $env:MOCK_ASSIGNMENT_ID }})
                            }}
                        }}
                    }}
                    throw "Unexpected Invoke-RestMethod call: $Method $Uri"
                }}

                & '{TEST_LAB}' `
                    -FunctionAppUrl 'https://zsp-lab-gw-mock.azurewebsites.net' `
                    -FunctionAppResourceId '{RESOURCE_GROUP_ID}/providers/Microsoft.Web/sites/zsp-lab-gw-mock' `
                    -ManifestPath '{self.manifest_path}' `
                    -FunctionKey 'test-key' `
                    -BackupSpObjectId '{DEPLOYER_ID}' `
                    -KeyVaultResourceId '{key_vault_id}' `
                    -TestDurationMinutes 1
                '''
            ).lstrip(),
            encoding="utf-8",
        )

        result = self._run_pwsh(
            harness,
            MOCK_ASSIGNMENT_ID=assignment_id,
        )
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("PASSED: Exact lifecycle-owned role assignment found", result.stdout)
        self.assertIn("Failed: 0", result.stdout)

    def _write_stubbed_lab(self, *, function_app_url: str, smoke_test: str) -> Path:
        """Put the real Deploy-Lab.ps1 beside offline stand-ins for its child scripts."""
        lab = self.root / "smoke-lab"
        scripts = lab / "scripts"
        scripts.mkdir(parents=True)
        shutil.copy2(DEPLOY_LAB, scripts / "Deploy-Lab.ps1")
        shutil.copy2(LAB_ROOT / 'scripts' / 'Azure-Cli.ps1', scripts / 'Azure-Cli.ps1')

        deployment_id = "66666666-6666-4666-8666-666666666666"
        intune_group = "77777777-7777-4777-8777-777777777777"
        security_group = "88888888-8888-4888-8888-888888888888"
        backup_app = "99999999-9999-4999-8999-999999999999"
        backup_sp = STUB_BACKUP_SP
        backup_client = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        rg_id = RESOURCE_GROUP_ID

        (scripts / "Deploy-Azure.ps1").write_text(
            textwrap.dedent(
                f'''
                param($ProjectName,$Location,$MaxAccessDurationMinutes,$DeployerPrincipalId,$ManifestPath)
                $manifest = [ordered]@{{
                    schema_version = 2
                    status = 'azure_deployed'
                    project_name = $ProjectName
                    location = $Location
                    provenance_marker = 'nine-lives-zsp:v1;tenant={TENANT_ID};project=' + $ProjectName
                    azure_owner_marker = '{OWNER_MARKER}'
                    deployment_id = '{deployment_id}'
                    tenant_id = '{TENANT_ID}'
                    subscription_id = '{SUBSCRIPTION_ID}'
                    resource_group_name = '{RESOURCE_GROUP}'
                    resource_group_id = '{rg_id}'
                }}
                [IO.File]::WriteAllText($ManifestPath, ($manifest | ConvertTo-Json))
                @(
                  'RESOURCE_GROUP_NAME={RESOURCE_GROUP}'
                  'RESOURCE_GROUP_ID={rg_id}'
                  'FUNCTION_APP_NAME={STUB_FUNCTION_APP}'
                  'FUNCTION_APP_ID={rg_id}/providers/Microsoft.Web/sites/{STUB_FUNCTION_APP}'
                  'FUNCTION_APP_URL={function_app_url}'
                  'FUNCTION_APP_PRINCIPAL_ID=44444444-4444-4444-8444-444444444444'
                  'KEYVAULT_ID={STUB_KEY_VAULT_ID}'
                  'KEYVAULT_NAME=zsp-lab-kv'
                  'STORAGE_ACCOUNT_ID={rg_id}/providers/Microsoft.Storage/storageAccounts/zsptest'
                  'STORAGE_ACCOUNT_NAME=zsptest'
                  'LOG_ANALYTICS_WORKSPACE_ID={rg_id}/providers/Microsoft.OperationalInsights/workspaces/zsp-lab-logs'
                  'LOG_ANALYTICS_WORKSPACE_CUSTOMER_ID=55555555-5555-4555-8555-555555555555'
                  'DCR_ENDPOINT_URL=https://zsp-lab-dce.example'
                  'TENANT_ID={TENANT_ID}'
                  'SUBSCRIPTION_ID={SUBSCRIPTION_ID}'
                  'DEPLOYMENT_ID={deployment_id}'
                  'AZURE_OWNER_MARKER={OWNER_MARKER}'
                  "DEPLOYMENT_MANIFEST_PATH=$ManifestPath"
                )
                exit 0
                '''
            ).lstrip(),
            encoding="utf-8",
        )
        (scripts / "Setup-EntraID.ps1").write_text(
            textwrap.dedent(
                f'''
                param($ProjectName,$ExpectedIntuneAdminGroupId,$ExpectedSecurityReaderGroupId,$ExpectedBackupAppObjectId,$ExpectedBackupSpObjectId)
                @(
                  'ENTRA_TENANT_ID={TENANT_ID}'
                  'INTUNE_ADMIN_GROUP_ID={intune_group}'
                  'SECURITY_READER_GROUP_ID={security_group}'
                  'BACKUP_APP_OBJECT_ID={backup_app}'
                  'BACKUP_SP_OBJECT_ID={backup_sp}'
                  'BACKUP_SP_CLIENT_ID={backup_client}'
                )
                exit 0
                '''
            ).lstrip(),
            encoding="utf-8",
        )
        (scripts / "Grant-Permissions.ps1").write_text(
            "param($FunctionAppPrincipalId,$ResourceGroupId,$DcrScope)\nexit 0\n",
            encoding="utf-8",
        )
        (scripts / "Configure-Function.ps1").write_text(
            "param($FunctionAppName,$ResourceGroupName,$IntuneAdminGroupId,$SecurityReaderGroupId,$BackupSpObjectId,$AllowedAdminUserIds,$KeyVaultResourceId,$StorageResourceId,$LogAnalyticsWorkspaceId,$DcrEndpoint,$DceResourceId,$DcrRuleId,$MaxAccessDurationMinutes)\nexit 0\n",
            encoding="utf-8",
        )
        (scripts / "Test-Lab.ps1").write_text(
            "param($FunctionAppUrl,$FunctionKey,$FunctionAppResourceId,$ManifestPath,$BackupSpObjectId,$KeyVaultResourceId,[switch]$WaitForRevocation)\n"
            + smoke_test,
            encoding="utf-8",
        )
        return lab

    def _deploy_stubbed_lab(self, lab: Path, **extra_env: str) -> subprocess.CompletedProcess:
        return self._run_pwsh(
            lab / "scripts" / "Deploy-Lab.ps1",
            "-ProjectName",
            PROJECT,
            "-Location",
            "eastus",
            "-SkipFunctionDeploy",
            "-ConfirmLifecycleMigration",
            "-AcceptTenantWideRoleManagement",
            "-AcceptEvidenceProtection",
            "-ManifestPath",
            str(lab / ".zsp-deployment.json"),
            **extra_env,
        )

    def test_reject_unverified_protection_readback(self):
        for change in ('level', 'retentionInDays', 'logs', 'enablePurgeProtection', 'workspaceId'):
            with self.subTest(change=change):
                self._write_state(rg_exists=False)
                self.manifest_path.unlink(missing_ok=True)
                result = self._deploy_azure(MOCK_BREAK=change)
                self.assertNotEqual(result.returncode, 0)
                self.assertTrue(self.manifest_path.exists())
                self.assertNotIn('deployed with verified provenance', result.stdout)

    def test_legacy_naming_and_retention_are_preserved(self):
        deployed = self._deploy_azure()
        self.assertEqual(deployed.returncode, 0, deployed.stderr)
        receipt = json.loads(self.manifest_path.read_text())
        self.assertEqual(receipt.pop('naming_version'), 2)
        self.assertEqual(receipt['audit_retention_days'], 90)
        self.assertEqual(len(receipt['host_role_assignments']), 3)
        self.manifest_path.write_text(json.dumps(receipt))
        rerun = self._deploy_azure()
        self.assertEqual(rerun.returncode, 0, rerun.stderr)
        self.assertEqual(json.loads(self.manifest_path.read_text())['naming_version'], 1)
        calls = [call for call in self._calls() if call[:3] == ['deployment', 'sub', 'create']]
        self.assertIn('legacyNames=false', calls[0])
        self.assertIn('legacyNames=true', calls[1])

    def test_existing_longer_retention_refuses_deployment_before_any_mutation(self):
        deployed = self._deploy_azure()
        self.assertEqual(deployed.returncode, 0, deployed.stderr)
        previous = self.manifest_path.read_bytes()
        rerun = self._deploy_azure(MOCK_RETENTION="365")
        self.assertNotEqual(rerun.returncode, 0)
        self.assertIn('Existing audit retention', plain_process_output(rerun))
        self.assertEqual(previous, self.manifest_path.read_bytes())
        self.assertEqual(sum(call[:3] == ['deployment', 'sub', 'create'] for call in self._calls()), 1)

    def test_permission_consent_and_effective_duration_precede_all_provider_calls(self):
        result = self._run_pwsh(DEPLOY_LAB, "-ConfirmLifecycleMigration", "-AcceptTenantWideRoleManagement")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("AcceptEvidenceProtection", plain_process_output(result))
        self.assertEqual(self._calls(), [])
        result = self._run_pwsh(DEPLOY_LAB, "-ConfirmLifecycleMigration")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("AcceptTenantWideRoleManagement", plain_process_output(result))
        self.assertEqual(self._calls(), [])
        self.manifest_path.write_text(json.dumps({"max_access_duration_minutes": 10,
                                                  "backup_job_duration_minutes": 35}))
        result = self._run_pwsh(DEPLOY_LAB, "-ConfirmLifecycleMigration",
                                "-AcceptTenantWideRoleManagement", "-ManifestPath", str(self.manifest_path))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("BackupJobDurationMinutes", plain_process_output(result))
        self.assertEqual(self._calls(), [])

    def test_smoke_failure_never_emits_or_records_validated_completion(self) -> None:
        lab = self._write_stubbed_lab(
            function_app_url="https://zsp-lab-gw-mock.azurewebsites.net",
            smoke_test="Write-Host 'SMOKE FAILED'\nexit 9\n",
        )
        result = self._deploy_stubbed_lab(lab)
        self.assertNotEqual(result.returncode, 0)
        combined = result.stdout + result.stderr
        self.assertIn("SMOKE FAILED", combined)
        self.assertNotIn("Deployment Complete", combined)
        manifest = json.loads((lab / ".zsp-deployment.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["status"], "identities_configured")

    def test_closing_hint_runs_as_printed_and_never_exposes_the_function_key(self) -> None:
        # Deploy-Lab.ps1 holds the Function key for its smoke test. Its closing
        # hint must not print that key, and the commands it prints must work
        # against the admission and status contract the Function implements.
        # Low-entropy on purpose: a distinctive marker, not something a secret
        # scanner of the mirrored lab should mistake for a credential.
        function_key = "fixture-key-fixture-key"
        gateway = http.server.ThreadingHTTPServer(("127.0.0.1", 0), GatewayStandIn)
        gateway.function_key = function_key
        gateway.status_uri = None
        gateway.requests = []
        self.addCleanup(gateway.server_close)
        self.addCleanup(gateway.shutdown)
        threading.Thread(target=gateway.serve_forever, daemon=True).start()
        origin = f"http://127.0.0.1:{gateway.server_address[1]}"

        lab = self._write_stubbed_lab(
            function_app_url=origin,
            smoke_test="Write-Host 'SMOKE PASSED'\nexit 0\n",
        )
        deployed = self._deploy_stubbed_lab(lab, MOCK_FUNCTION_KEY=function_key)
        printed = ANSI_CONTROL_SEQUENCE.sub("", deployed.stdout + deployed.stderr)
        self.assertEqual(deployed.returncode, 0, printed)
        self.assertIn("SMOKE PASSED", printed)
        self.assertIn("Deployment Complete and Smoke-Tested", printed)
        manifest = json.loads((lab / ".zsp-deployment.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["status"], "validated")
        self.assertNotIn(function_key, printed)
        self.assertNotIn("management payload", printed)
        self.assertIn(
            "The POST returns HTTP 202 with id, status 'accepted' and statusQueryGetUri",
            printed,
        )
        self.assertIn("Remove-Variable functionKey, headers", printed)

        lines = printed.splitlines()
        first = next(
            index for index, line in enumerate(lines)
            if line.startswith("$functionKey = az functionapp keys list")
        )
        last = next(index for index in range(first, len(lines)) if not lines[index].strip())
        hint = self.root / "printed-hint.ps1"
        hint.write_text("\n".join(lines[first:last]) + "\n", encoding="utf-8")

        calls_before_hint = len(self._calls())
        polled = self._run_pwsh(
            hint,
            MOCK_FUNCTION_KEY=function_key,
            NO_PROXY="127.0.0.1",
            no_proxy="127.0.0.1",
        )
        hint_output = ANSI_CONTROL_SEQUENCE.sub("", polled.stdout + polled.stderr)
        self.assertEqual(polled.returncode, 0, hint_output)
        self.assertNotIn(function_key, hint_output)
        lifecycle = json.loads(polled.stdout)
        self.assertEqual(lifecycle["runtimeStatus"], "Running", hint_output)
        self.assertEqual(lifecycle["customStatus"]["status"], "active", hint_output)

        # The only process the hint starts is the Azure CLI, and the key is its
        # output, never one of its arguments.
        self.assertEqual(
            self._calls()[calls_before_hint:],
            [[
                "functionapp", "keys", "list", "--name", STUB_FUNCTION_APP,
                "--resource-group", RESOURCE_GROUP,
                "--query", "functionKeys.default", "--output", "tsv",
            ]],
        )
        self.assertFalse(
            any(function_key in argument for call in self._calls() for argument in call)
        )

        self.assertEqual(len(gateway.requests), 2, gateway.requests)
        admission, poll = gateway.requests
        self.assertEqual((admission["method"], admission["path"]), ("POST", "/api/nhi-access"))
        self.assertEqual(admission["key"], function_key)
        self.assertEqual(
            admission["body"],
            {
                "sp_object_id": STUB_BACKUP_SP,
                "scope": STUB_KEY_VAULT_ID,
                "role": "Key Vault Secrets User",
                "duration_minutes": 5,
                "workflow_id": "manual-test",
            },
        )
        self.assertEqual(
            (poll["method"], poll["path"]),
            ("GET", f"/api/access-status/{GatewayStandIn.instance_id}"),
        )
        self.assertEqual(poll["key"], function_key)

        # A status URL other than this app's read-only route, such as a Durable
        # management URL, is refused before the key is sent anywhere else.
        gateway.status_uri = (
            f"{origin}/runtime/webhooks/durabletask/instances/"
            f"{GatewayStandIn.instance_id}?code=management-key"
        )
        gateway.requests.clear()
        refused = self._run_pwsh(
            hint,
            MOCK_FUNCTION_KEY=function_key,
            NO_PROXY="127.0.0.1",
            no_proxy="127.0.0.1",
        )
        refused_output = ANSI_CONTROL_SEQUENCE.sub("", refused.stdout + refused.stderr)
        self.assertNotEqual(refused.returncode, 0, refused_output)
        self.assertIn("Unexpected status URL", plain_process_output(refused))
        self.assertNotIn(function_key, refused_output)
        self.assertEqual(
            [(request["method"], request["path"]) for request in gateway.requests],
            [("POST", "/api/nhi-access")],
        )


if __name__ == "__main__":
    unittest.main()
