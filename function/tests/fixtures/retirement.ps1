#Requires -Version 7.6
$ErrorActionPreference = 'Stop'
$dir = Join-Path $PSScriptRoot '../../../scripts'
$scriptPath = Join-Path $dir 'Retire-GatewayPermissions.ps1'
. (Join-Path $dir 'Azure-Cli.ps1')
function New-Id { [guid]::NewGuid().ToString() }
$sub = New-Id
$tenant = New-Id
$gateway = New-Id
$graphId = New-Id
$rg = "/subscriptions/$sub/resourceGroups/zsp-lab-rg"
$hostId = "$rg/providers/Microsoft.Storage/storageAccounts/zsphost"
$record = @{
    tenant_id = $tenant; deployment_id = New-Id; subscription_id = $sub
    schema_version = 2; status = 'validated'; project_name = 'zsp-lab'; location = 'eastus'
    function_app_principal_id = $gateway; backup_service_principal_id = New-Id
    intune_admin_group_id = New-Id; security_reader_group_id = New-Id
    backup_app_object_id = New-Id; backup_service_principal_app_id = New-Id
    resource_group_id = $rg; resource_group_name = 'zsp-lab-rg'
    function_app_id = "$rg/providers/Microsoft.Web/sites/zsp-lab-gw-demo"
    key_vault_resource_id = "$rg/providers/Microsoft.KeyVault/vaults/zsp-lab-kv"
    storage_resource_id = "$rg/providers/Microsoft.Storage/storageAccounts/zspbackup"
    host_storage_id = $hostId; host_role_assignments = @()
    azure_owner_marker = 'nine-lives-zsp:azure:v1'
    provenance_marker = "nine-lives-zsp:v1;tenant=$tenant;project=zsp-lab"
}
function New-MockedRole($scope,$role) {
    return @{
        id = "$scope/providers/Microsoft.Authorization/roleAssignments/$(New-Id)"
        scope = $scope; roleDefinitionId = "/subscriptions/$sub/providers/Microsoft.Authorization/roleDefinitions/$role"
        principalId = $gateway
    }
}
$global:roles = @()
foreach ($target in Get-ZspDelegations $record) {
    $grant = New-MockedRole $target.scope 'f58310d9-a9f6-439a-9e8d-f62e7b41a168'
    $grant.condition = $target.condition
    $grant.conditionVersion = '2.0'
    $global:roles += $grant
}
$global:roles += New-MockedRole "$rg/providers/Microsoft.Insights/dataCollectionRules/zsp-lab-dcr" '3913510d-42f4-4e42-8a64-420c390055eb'
foreach ($role in @('b7e6dc6d-f1e8-4753-8033-0f276bb0955b','974c5e8b-45b9-4653-ba55-5f855dd0fb88','0a9a7e1f-b9d0-4cc4-a60d-0319b160aaa3')) {
    $grant = New-MockedRole $hostId $role
    $record.host_role_assignments += @{id=$grant.id;role=$role}
    $global:roles += $grant
}
$global:apps = @(foreach ($role in @('9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8','dbaae8cf-10b5-4b86-a4a1-f871c94c6695')) {
    @{principalId=$gateway;resourceId=$graphId;appRoleId=$role;id="grant-$(New-Id)"}
})
$global:deletes = @()
$global:scenario = ''
$global:checks = 0
function az {
    $global:LASTEXITCODE = 0
    $a = @($args)
    $cmd = $a[0..1] -join ' '
    if ($cmd -eq 'account show') {
        $global:checks++
        if ($scenario -eq 'drift' -and $checks -eq 2) { $global:apps[0].id = 'replacement' }
        return @{id=$sub;tenantId=$tenant} | ConvertTo-Json
    }
    if ($cmd -eq 'group exists') { return 'true' }
    if ($cmd -in @('group show','resource show')) {
        $rid = if ($cmd -eq 'group show') { $rg } else { $a[$a.IndexOf('--ids')+1] }
        $live = @{id=$rid;tags=@{'nlzt-owner'=$record.azure_owner_marker;'nlzt-deployment'=$record.deployment_id}
            properties=@{state='Stopped'};identity=@{principalId=$gateway;type='SystemAssigned'}}
        if ($scenario -eq 'owner') { $live.tags.'nlzt-owner' = 'foreign' }
        if ($scenario -eq 'principal') { $live.identity.principalId = New-Id }
        if ($scenario -eq 'running') { $live.properties.state = 'Running' }
        return $live | ConvertTo-Json
    }
    if ($cmd -eq 'ad sp') { return @{id=$graphId;appId='00000003-0000-0000-c000-000000000000'} | ConvertTo-Json }
    if ($cmd -eq 'role assignment' -and $a[2] -eq 'list' -and $a -contains '--all') {
        if ($a[$a.IndexOf('--assignee-object-id')+1] -eq $record.backup_service_principal_id) {
            if ($scenario -eq 'active') { return ConvertTo-Json -InputObject @(@{principalId=$record.backup_service_principal_id}) }
            return '[]'
        }
        $list = @($global:roles | ForEach-Object { $_ | ConvertTo-Json | ConvertFrom-Json })
        switch ($scenario) {
            'malformed' { return '{}' }
            'condition' { $list[0].condition = 'changed' }
            'assignment' { $list[3].id = "$hostId/providers/Microsoft.Authorization/roleAssignments/$(New-Id)" }
            'scope' { $list[0].scope = $rg }
            'duplicate' { $list += $list[0] }
            'other' { $list[0].principalId = New-Id }
        }
        return ConvertTo-Json -InputObject $list -Depth 5
    }
    if ($a[0] -ne 'rest') { throw "Unexpected operation $cmd" }
    $url = $a[$a.IndexOf('--uri')+1]
    if ($a -contains '--url') { $url = $a[$a.IndexOf('--url')+1] }
    if ($a -contains 'GET') {
        if ($url -like "*/servicePrincipals/$gateway/appRoleAssignments*") {
            if ($scenario -eq 'legacy') { return @{value=@(@{principalId=$gateway;resourceId=$graphId;id='legacy';appRoleId=New-Id})} | ConvertTo-Json }
            if ($scenario -eq 'badPage') { return '{"value":[],"@odata.nextLink":"https://invalid.example/"}' }
            return @{value=$global:apps} | ConvertTo-Json -Depth 4
        }
        if ($scenario -eq 'member' -and $url -like '*/members') { return '{"value":[{"id":"member"}]}' }
        return '{"value":[]}'
    }
    if ($a -notcontains 'DELETE') { throw 'Unexpected write' }
    $global:deletes += $url
    if ($scenario -eq 'lost') { $global:LASTEXITCODE = 9; return }
    if ($scenario -eq 'lag') { return }
    $global:apps = @($global:apps | Where-Object { $url -cne "https://graph.microsoft.com/v1.0/servicePrincipals/$graphId/appRoleAssignedTo/$($_.id)" })
    $global:roles = @($global:roles | Where-Object { $url -cne "https://management.azure.com$($_.id)?api-version=2022-04-01" })
}
function Assert-Blocked([scriptblock]$Action) {
    try { & $Action *> $null } catch { return }
    throw "Expected refusal: $scenario"
}
$file = New-TemporaryFile
try {
    $record | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $file
    $hash = (Get-FileHash -LiteralPath $file).Hash
    $options = @{ConfirmProject='zsp-lab';ManifestPath=$file.FullName;Confirm=$false}
    $preview = & $scriptPath @options
    if ($preview.Assignments.Count -ne 8) { throw 'Expected two Graph and six Azure roles.' }
    $run = @{Execute=$true;ConfirmDrained=$true;ReviewedSha256=$preview.ReviewedSha256}
    & $scriptPath @options @run -WhatIf
    Assert-Blocked { & $scriptPath @options -VerifyOnly }
    Assert-Blocked { & (Join-Path $dir 'Cleanup-Lab.ps1') @options }
    Assert-Blocked { & $scriptPath @options -Execute -ConfirmDrained -ReviewedSha256 ('a'*64) }
    Assert-Blocked { & $scriptPath @options -Execute -ConfirmDrained:$false -ReviewedSha256 $preview.ReviewedSha256 }
    foreach ($case in @('owner','principal','running','member','active','badPage','legacy','condition','duplicate',
                        'malformed','other','assignment','scope','drift')) {
        $global:scenario = $case
        $global:checks = 0
        Assert-Blocked { & $scriptPath @options @run }
    }
    if ($deletes.Count) { throw 'A refused request made a change.' }
    foreach ($case in @('lag','lost')) {
        $global:scenario = $case
        $global:deletes = @()
        $run.ReviewedSha256 = (& $scriptPath @options).ReviewedSha256
        Assert-Blocked { & $scriptPath @options @run }
        if ($deletes.Count -ne 1) { throw 'A failed assignment removal must stop immediately.' }
    }
    $global:scenario = ''
    $global:deletes = @()
    & $scriptPath @options @run
    & $scriptPath @options -VerifyOnly
    if ($deletes.Count -ne 8 -or $global:roles.Count -or $global:apps.Count) { throw 'Incorrect assignment removals.' }
    if ((Get-FileHash -LiteralPath $file).Hash -cne $hash) { throw 'Receipt was modified.' }
    Write-Output 'retirement cases passed'
}
finally { Remove-Item -LiteralPath $file -Force }
