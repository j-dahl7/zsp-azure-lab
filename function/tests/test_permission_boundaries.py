"""Exercise the real permission helper with a local, in-memory CLI only."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


@unittest.skipUnless(shutil.which("pwsh"), "PowerShell is required")
class PermissionBoundaries(unittest.TestCase):
    def run_case(self, case):
        with tempfile.TemporaryDirectory() as folder:
            fixture = Path(folder) / 'fixture.ps1'
            fixture.write_text(r'''
$ErrorActionPreference = 'Stop'
$global:writes = @()
$global:assignments = @{}
$global:reads = 0
$sub = '11111111-1111-4111-8111-111111111111'
$tenant = '22222222-2222-4222-8222-222222222222'
$principal = '33333333-3333-4333-8333-333333333333'
$group = "/subscriptions/$sub/resourceGroups/zsp-test-rg"
$manifest = @{
    schema_version=2;status='identities_configured';project_name='zsp-test'
    tenant_id=$tenant;subscription_id=$sub;deployment_id='44444444-4444-4444-8444-444444444444'
    azure_owner_marker='nine-lives-zsp:azure:v1'
    provenance_marker="nine-lives-zsp:v1;tenant=$tenant;project=zsp-test"
    resource_group_name='zsp-test-rg';resource_group_id=$group
    function_app_id="$group/providers/Microsoft.Web/sites/zsp-test-gw-mock"
    function_app_principal_id=$principal
    backup_service_principal_id='55555555-5555-4555-8555-555555555555'
    key_vault_resource_id="$group/providers/Microsoft.KeyVault/vaults/zsp-test-kv"
    storage_resource_id="$group/providers/Microsoft.Storage/storageAccounts/mockstorage"
}
$path = Join-Path $PSScriptRoot 'receipt.json'
$manifest | ConvertTo-Json | Set-Content -LiteralPath $path
$global:fixtureReceipt = $manifest
function global:az {
    $global:LASTEXITCODE = 0
    $a = @($args)
    $r = $global:fixtureReceipt
    $caseName = $env:ZSP_CASE
    $global:reads++
    if ($a[0] -eq 'account') { return (@{id=$r.subscription_id;tenantId=$r.tenant_id} | ConvertTo-Json -Compress) }
    if ($a[0] -in @('group','resource')) {
        $id = if ($a[0] -eq 'group') { $r.resource_group_id } else { $a[[array]::IndexOf($a,'--ids')+1] }
        $tags = @{'nlzt-owner'=$r.azure_owner_marker;'nlzt-deployment'=$r.deployment_id}
        $identity = $r.function_app_principal_id
        if ($caseName -eq 'foreign') { $identity = $r.tenant_id }
        if ($caseName -eq 'wrong-tags') { $tags['nlzt-deployment'] = 'wrong' }
        return (@{id=$id;tags=$tags;identity=@{principalId=$identity}} | ConvertTo-Json -Compress)
    }
    if ($a[0] -eq 'ad') {
        return (@{id=$r.tenant_id;appId='00000003-0000-0000-c000-000000000000'} | ConvertTo-Json -Compress)
    }
    if ($a[0] -eq 'rest') {
        if ($a -contains 'GET') {
            if ($caseName -eq 'bad-page') { return '{"value":[],"@odata.nextLink":"https://example.invalid/page"}' }
            return '{"value":[]}'
        }
        if ($a -notcontains 'POST') { throw 'Unexpected operation' }
        $global:writes += 'Graph'
        return
    }
    if ($a[0] -ne 'role') { throw 'Unexpected command' }
    $scope = $a[[array]::IndexOf($a,'--scope')+1]
    if ($a[2] -eq 'list') {
        if ($scope -eq $r.resource_group_id -and $caseName -eq 'legacy') {
            return ConvertTo-Json -InputObject @(@{scope=$scope;principalId=$r.function_app_principal_id;
                roleDefinitionId='18d7d88d-d35e-4fb5-a5c3-7773c20a72d9'}) -Compress
        }
        if ($global:assignments.ContainsKey($scope)) {
            return ConvertTo-Json -InputObject @($global:assignments[$scope]) -Compress
        }
        return '[]'
    }
    if ($a[2] -ne 'create') { throw 'Unexpected role operation' }
    $global:writes += $scope
    $global:assignments[$scope] = @{
        scope=$scope;principalId=$r.function_app_principal_id
        roleDefinitionId=$a[[array]::IndexOf($a,'--role')+1]
        conditionVersion=$a[[array]::IndexOf($a,'--condition-version')+1]
        condition=$(if ($caseName -eq 'condition-drift') { 'other' } else { $a[[array]::IndexOf($a,'--condition')+1] })
    }
}
$options = @{FunctionAppPrincipalId=$principal;ResourceGroupId=$group;ManifestPath=$path;Confirm=$false}
if ($env:ZSP_CASE -eq 'preview') { $options.WhatIf = $true }
elseif ($env:ZSP_CASE -ne 'missing-consent') { $options.AcceptTenantWideRoleManagement = $true }
if ($env:ZSP_CASE -eq 'zero') { $options.MaxRetries = 0 }
$failure = $null
try { & $env:ZSP_GRANT @options *> $null } catch { $failure = $_.Exception.Message }
$out = @{failure=$failure;writes=$global:writes;roles=$global:assignments;reads=$global:reads}
[Console]::WriteLine('RESULT:' + ($out | ConvertTo-Json -Depth 6 -Compress))
''', encoding='utf8')
            env = dict(os.environ, ZSP_CASE=case, ZSP_GRANT=str(ROOT / 'scripts' / 'Grant-Permissions.ps1'))
            result = subprocess.run(['pwsh', '-NoProfile', '-NonInteractive', '-File', str(fixture)],
                                    env=env, check=True, capture_output=True, text=True, timeout=30)
            return json.loads(result.stdout.rsplit('RESULT:', 1)[-1])

    def test_no_writes_before_provenance_consent_and_complete_inventory(self):
        for scenario in ('zero', 'missing-consent', 'foreign', 'wrong-tags', 'legacy', 'bad-page', 'preview'):
            with self.subTest(scenario=scenario):
                result = self.run_case(scenario)
                self.assertEqual(result['writes'], [])
                self.assertEqual(result['failure'] is None, scenario == 'preview', result)
                if scenario in ('zero', 'missing-consent'):
                    self.assertEqual(result['reads'], 0)

    def test_only_the_two_owned_data_resources_receive_conditional_delegation(self):
        result = self.run_case('valid')
        self.assertIsNone(result['failure'], result)
        self.assertEqual(result['writes'][:2], ['Graph', 'Graph'])
        self.assertEqual(len(result['roles']), 2)
        for scope, grant in result['roles'].items():
            self.assertRegex(scope, r'/providers/Microsoft\.(KeyVault/vaults/zsp-test-kv|Storage/storageAccounts/mockstorage)$')
            self.assertEqual(grant['roleDefinitionId'], 'f58310d9-a9f6-439a-9e8d-f62e7b41a168')
            self.assertEqual(grant['conditionVersion'], '2.0')
            condition = grant['condition']
            for kind in ('Request', 'Resource'):
                for field in ('RoleDefinitionId', 'PrincipalId', 'PrincipalType'):
                    self.assertIn(f'@{kind}[Microsoft.Authorization/roleAssignments:{field}]', condition)
            self.assertEqual(condition.count('55555555-5555-4555-8555-555555555555'), 2)
            self.assertEqual(condition.count("'ServicePrincipal'"), 2)
            self.assertEqual('4633458b-17de-408a-b874-0445c86b69e6' in condition, '/vaults/' in scope)
            self.assertEqual('ba92f5b4-2d11-453d-a403-e96b0029c9fe' in condition, '/storageAccounts/' in scope)

    def test_readback_drift_stops_before_second_scope(self):
        result = self.run_case('condition-drift')
        self.assertIn('delegation is ambiguous', result['failure'])
        self.assertEqual(len(result['roles']), 1)
