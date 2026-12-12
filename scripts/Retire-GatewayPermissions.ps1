#Requires -Version 7.6
<#
.SYNOPSIS
    Previews the reviewed, direct assignments of a stopped lab Function.
.DESCRIPTION
    First block admission, drain all work, verify revocations independently,
    save evidence and stop the Function. Review each returned assignment
    against deployment records. Execution requires the unchanged plan hash,
    -Execute and -ConfirmDrained. Never edits or removes the private receipt.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact='High', DefaultParameterSetName='Preview')]
param(
    [Parameter(Mandatory)][string]$ConfirmProject,
    [string]$ManifestPath = (Join-Path (Split-Path -Parent $PSScriptRoot) '.zsp-deployment.json'),
    [Parameter(ParameterSetName='Verify', Mandatory)][switch]$VerifyOnly,
    [Parameter(ParameterSetName='Retire', Mandatory)][switch]$Execute,
    [Parameter(ParameterSetName='Retire', Mandatory)][switch]$ConfirmDrained,
    [Parameter(ParameterSetName='Retire', Mandatory)][ValidatePattern('^[a-f0-9]{64}\z')][string]$ReviewedSha256
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Azure-Cli.ps1')
$receiptText = Get-Content -LiteralPath $ManifestPath -Raw
$receipt = $receiptText | ConvertFrom-Json -NoEnumerate
$uuid = '[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}'
foreach ($name in @('tenant_id','subscription_id','deployment_id','function_app_principal_id',
        'intune_admin_group_id','security_reader_group_id','backup_service_principal_id')) {
    if ($receipt.$name -isnot [string] -or $receipt.$name -notmatch "^$uuid\z") {
        throw 'Incomplete identity receipt. Review partial or legacy deployments independently.'
    }
}
$subscription = $receipt.subscription_id
$principal = $receipt.function_app_principal_id
$project = $receipt.project_name
$group = "/subscriptions/$subscription/resourceGroups/$project-rg"
$owner = 'nine-lives-zsp:azure:v1'
$graphApp = '00000003-0000-0000-c000-000000000000'
$graphRoles = @('9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8','dbaae8cf-10b5-4b86-a4a1-f871c94c6695')
foreach ($name in @('project_name','resource_group_name','resource_group_id','function_app_id',
        'key_vault_resource_id','storage_resource_id','azure_owner_marker','provenance_marker','status')) {
    if ($receipt.$name -isnot [string]) { throw 'Incomplete deployment receipt.' }
}
if ($receipt -isnot [pscustomobject] -or $receipt.schema_version -ne 2 -or
    $receipt.status -notin @('azure_deployed','identities_configured','deployed_unvalidated','validated') -or
    $receipt.entra_pending -or $receipt.entra_partial -or $project -cne $ConfirmProject -or
    $project -cnotmatch '^[a-z][a-z0-9-]{2,19}\z' -or $receipt.resource_group_name -cne "$project-rg" -or
    $receipt.resource_group_id -ine $group -or $receipt.azure_owner_marker -cne $owner -or
    $receipt.provenance_marker -cne "nine-lives-zsp:v1;tenant=$($receipt.tenant_id);project=$project" -or
    $receipt.backup_service_principal_id -eq $principal -or
    $receipt.intune_admin_group_id -eq $receipt.security_reader_group_id) {
    throw 'Receipt does not identify an eligible deployment.'
}
$prefix = [regex]::Escape("$group/providers/")
if ($receipt.function_app_id -notmatch "^${prefix}Microsoft\.Web/sites/$project-gw-[a-z0-9]+\z" -or
    $receipt.key_vault_resource_id -notmatch "^${prefix}Microsoft\.KeyVault/vaults/[a-z0-9-]+\z" -or
    $receipt.storage_resource_id -notmatch "^${prefix}Microsoft\.Storage/storageAccounts/[a-z0-9]+\z") {
    throw 'Receipt contains invalid resource scopes.'
}

# Only these six direct Azure grants are supported. A legacy deployment
# without the three host grant IDs cannot auto-retire host permissions.
$expected = @{}
foreach ($target in Get-ZspDelegations $receipt) {
    $expected["$($target.scope)/f58310d9-a9f6-439a-9e8d-f62e7b41a168"] = $target
}
$dcr = "$group/providers/Microsoft.Insights/dataCollectionRules/$project-dcr"
$expected["$dcr/3913510d-42f4-4e42-8a64-420c390055eb"] = @{}
if ($receipt.host_storage_id -or $receipt.host_role_assignments) {
    $storage = $receipt.host_storage_id
    if ($storage -isnot [string] -or $storage -notmatch "^${prefix}Microsoft\.Storage/storageAccounts/[a-z0-9]+\z" -or
        $storage -ieq $receipt.storage_resource_id -or $receipt.host_role_assignments -isnot [array] -or
        $receipt.host_role_assignments.Count -ne 3) { throw 'Invalid host storage receipt.' }
    Assert-ZspHostAssignments $storage $receipt.host_role_assignments
    foreach ($entry in $receipt.host_role_assignments) {
        $expected["$storage/$($entry.role)"] = @{id=$entry.id}
    }
}

function Assert-OwnedResource([string]$Id) {
    $arguments = if ($Id -eq $group) { @('group','show','--name',$receipt.resource_group_name) }
                 else { @('resource','show','--ids',$Id) }
    $live = Invoke-ZspAzJson -Arguments ($arguments + @('--subscription',$subscription,'--output','json'))
    if ($live.id -isnot [string] -or $live.id -ine $Id -or
        $live.tags.'nlzt-owner' -isnot [string] -or $live.tags.'nlzt-owner' -cne $owner -or
        $live.tags.'nlzt-deployment' -isnot [string] -or $live.tags.'nlzt-deployment' -cne $receipt.deployment_id) {
        throw 'Resource identity or ownership has changed.'
    }
    if ($Id -eq $receipt.function_app_id -and
        ($live.identity.principalId -isnot [string] -or $live.identity.principalId -ine $principal -or
         $live.identity.type -ine 'SystemAssigned' -or $live.properties.state -isnot [string] -or
         $live.properties.state -ine 'Stopped')) {
        throw 'Verify the exact system-assigned identity and stop the drained gateway before retirement.'
    }
}

function Read-Assignments([string]$ObjectId) {
    $raw = Invoke-ZspAzText -Arguments @('role','assignment','list','--all','--assignee-object-id',$ObjectId,
        '--fill-principal-name','false','--subscription',$subscription,'--output','json')
    $rows = $raw | ConvertFrom-Json -NoEnumerate
    if ($rows -isnot [array]) { throw 'Incomplete Azure role inventory.' }
    foreach ($row in $rows) {
        if ($row -isnot [pscustomobject] -or $row.principalId -isnot [string] -or $row.principalId -ine $ObjectId) {
            throw 'Unexpected assignment principal.'
        }
        $row
    }
}

function Read-RetirementPlan {
    if ((Get-Content -LiteralPath $ManifestPath -Raw) -cne $receiptText) { throw 'Receipt changed during retirement.' }
    $active = Invoke-ZspAzJson -Arguments @('account','show','--output','json')
    if ($active.id -isnot [string] -or $active.tenantId -isnot [string] -or
        $active.id -ine $subscription -or $active.tenantId -ine $receipt.tenant_id) { throw 'Wrong tenant or subscription.' }
    Assert-OwnedResource $group
    Assert-OwnedResource $receipt.function_app_id
    if (@(Read-Assignments $receipt.backup_service_principal_id).Count) {
        throw 'Backup access remains. Resolve temporary assignments before stopping revocation.'
    }
    if (-not $VerifyOnly) {
        foreach ($id in @($receipt.intune_admin_group_id,$receipt.security_reader_group_id)) {
            $members = Read-ZspGraphCollection "https://graph.microsoft.com/v1.0/groups/$id/members"
            if ($members.value.Count) { throw 'Direct group members remain. Resolve active access first.' }
        }
    }
    $graph = Invoke-ZspAzJson -Arguments @('ad','sp','show','--id',$graphApp,'--output','json')
    if ($graph.appId -isnot [string] -or $graph.appId -ine $graphApp -or
        $graph.id -isnot [string] -or $graph.id -notmatch "^$uuid\z") { throw 'Unexpected Graph resource.' }
    $grants = Read-ZspGraphCollection "https://graph.microsoft.com/v1.0/servicePrincipals/$principal/appRoleAssignments"
    $seen = @{}
    $plan = @()
    foreach ($grant in $grants.value) {
        if ($grant.principalId -isnot [string] -or $grant.principalId -ine $principal -or
            $grant.resourceId -isnot [string] -or $grant.resourceId -ine $graph.id -or
            $grant.appRoleId -isnot [string] -or $grant.appRoleId -notin $graphRoles -or
            $grant.id -cnotmatch '^[A-Za-z0-9_-]{1,128}\z' -or
            $seen.ContainsKey($grant.appRoleId) -or $seen.ContainsKey($grant.id)) {
            throw 'Unknown, legacy or duplicate app role. Reconcile independently.'
        }
        $seen[$grant.appRoleId] = $seen[$grant.id] = $true
        $plan += [pscustomobject][ordered]@{kind='Graph';id=$grant.id;scope=$graph.id;role=$grant.appRoleId}
    }
    foreach ($row in Read-Assignments $principal) {
        if ($row.roleDefinitionId -isnot [string] -or
            $row.roleDefinitionId -notmatch "^/subscriptions/$subscription/providers/Microsoft\.Authorization/roleDefinitions/($uuid)\z") {
            throw 'Unexpected Azure role definition.'
        }
        $role = $Matches[1]
        $key = "$($row.scope)/$role"
        $target = $expected[$key]
        if ($null -eq $target -or $seen.ContainsKey($key) -or $row.scope -isnot [string] -or
            $row.id -isnot [string] -or $seen.ContainsKey($row.id) -or
            $row.id -notmatch "^$([regex]::Escape($row.scope))/providers/Microsoft\.Authorization/roleAssignments/$uuid\z" -or
            ($target.id -and $target.id -ine $row.id) -or
            ($target.condition -and ($row.condition -isnot [string] -or $row.condition -cne $target.condition -or
                $row.conditionVersion -isnot [string] -or $row.conditionVersion -ne '2.0')) -or
            (-not $target.condition -and ($null -ne $row.condition -or $null -ne $row.conditionVersion))) {
            throw 'Unknown, changed or duplicate Azure grant. Reconcile independently.'
        }
        if (-not $seen.ContainsKey($row.scope)) { Assert-OwnedResource $row.scope }
        $seen[$key] = $seen[$row.id] = $seen[$row.scope] = $true
        $plan += [pscustomobject][ordered]@{kind='Azure';id=$row.id;scope=$row.scope;role=$role;condition=$row.condition}
    }
    $plan | Sort-Object -Property @{Expression={ $_.kind -eq 'Azure' }},role,id
}

function Get-PlanDigest([array]$Plan) {
    $bytes = [Text.Encoding]::UTF8.GetBytes($receiptText + (ConvertTo-Json -InputObject $Plan -Depth 5 -Compress))
    return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes))
}

$plan = @(Read-RetirementPlan)
if ($VerifyOnly) {
    if ($plan.Count) { throw 'Gateway grants remain. Preview Retire-GatewayPermissions.ps1 before Entra cleanup.' }
    Write-Host 'No direct app roles or subscription RBAC assignments returned for the stopped gateway.'
    return
}
$digest = Get-PlanDigest $plan
if (-not $Execute) {
    return [pscustomobject]@{PrincipalId=$principal;Assignments=$plan;ReviewedSha256=$digest}
}
if (-not $ConfirmDrained -or $ReviewedSha256 -ine $digest) {
    throw 'Confirm all revocations have drained and review a fresh plan before executing.'
}
if (-not $plan.Count) { Write-Host 'No direct assignments remain in the checked inventory.'; return }
if (-not $PSCmdlet.ShouldProcess($principal, "Remove $($plan.Count) reviewed direct assignments")) {
    if ($WhatIfPreference) { return }
    throw 'Retirement declined.'
}

# Demand the exact reviewed remainder before each operation and check the final
# empty inventory. Interruptions and replication delays require a fresh preview.
$remaining = $plan
foreach ($entry in $plan) {
    if ((Get-PlanDigest @(Read-RetirementPlan)) -cne (Get-PlanDigest $remaining)) {
        throw 'Assignments changed or retirement has not propagated. Preserve the receipt and review again.'
    }
    $url = if ($entry.kind -eq 'Graph') {
        "https://graph.microsoft.com/v1.0/servicePrincipals/$($entry.scope)/appRoleAssignedTo/$($entry.id)"
    } else {
        "https://management.azure.com$($entry.id)?api-version=2022-04-01"
    }
    $null = Invoke-ZspAzText -Arguments @('rest','--method','DELETE','--subscription',$subscription,
        '--url',$url,'--output','none')
    $remaining = @($remaining | Where-Object { $_.id -cne $entry.id })
}
if (@(Read-RetirementPlan).Count) { throw 'Retirement is unverified. Preserve the receipt and review remaining assignments.' }
Write-Host 'No direct app roles or subscription RBAC assignments returned for the stopped gateway. Receipt retained.'
