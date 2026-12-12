#Requires -Version 7.6

<#
.SYNOPSIS
    Grants Graph API and Azure RBAC permissions to the Function App managed identity.

.DESCRIPTION
    Grants the following permissions with admin consent:
    - GroupMember.ReadWrite.All (Graph API): Add/remove group members
    - RoleManagement.ReadWrite.Directory (Graph API): Manage membership of role-assignable groups
    - Conditional RBAC delegation at the two exact target resources for the recorded backup principal
    - Monitoring Metrics Publisher (Azure RBAC): Send audit logs to DCR

.PARAMETER FunctionAppPrincipalId
    Object ID of the Function App's managed identity.

.PARAMETER ResourceGroupId
    Resource ID of the resource group for RBAC assignment.

.PARAMETER DcrScope
    Resource ID of the Data Collection Rule for Monitoring Metrics Publisher role.

.PARAMETER ManifestPath
    Private deployment receipt used to verify the live Function principal and target resources.

.PARAMETER AcceptTenantWideRoleManagement
    Required acknowledgement of the standing tenant-wide Graph permissions before a live grant.

.PARAMETER MaxRetries
    Maximum retry attempts for propagation delays. Default: 5

.PARAMETER RetryDelaySeconds
    Seconds to wait between retries. Default: 10
#>

[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)]
    [string]$FunctionAppPrincipalId,

    [Parameter(Mandatory)]
    [string]$ResourceGroupId,

    [Parameter()]
    [string]$DcrScope,

    [Parameter()]
    [string]$ManifestPath = (Join-Path (Split-Path -Parent $PSScriptRoot) '.zsp-deployment.json'),

    [switch]$AcceptTenantWideRoleManagement,

    [ValidateRange(1,10)]
    [int]$MaxRetries = 5,

    [Parameter()]
    [ValidateRange(1,120)]
    [int]$RetryDelaySeconds = 10
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Azure-Cli.ps1')

# Helper: Write JSON to temp file for cross-platform az rest compatibility
# Avoids PS 7.0-7.2 Windows bug where double quotes are stripped from native command args
$script:_jsonTempFiles = @()
function New-JsonBodyFile {
    param([Parameter(Mandatory)][string]$Json)
    $f = (New-TemporaryFile).FullName
    [System.IO.File]::WriteAllText($f, $Json, [System.Text.Encoding]::UTF8)
    $script:_jsonTempFiles += $f
    return "@$f"
}

function Assert-AzCommandSucceeded {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Operation
    )

    $exitCode = $LASTEXITCODE
    if ($exitCode -ne 0) {
        if ($script:ZspLastCliError) { throw $script:ZspLastCliError }
        throw "Azure CLI failed to $Operation (exit code $exitCode)."
    }
}

# Well-known IDs
$MsGraphAppId = '00000003-0000-0000-c000-000000000000'
$GroupMemberReadWriteAllId = 'dbaae8cf-10b5-4b86-a4a1-f871c94c6695'
$RoleManagementReadWriteDirectoryId = '9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8'
$UserAccessAdminRoleId = '18d7d88d-d35e-4fb5-a5c3-7773c20a72d9'

$rbacAdminId = 'f58310d9-a9f6-439a-9e8d-f62e7b41a168'
if (-not $WhatIfPreference -and -not $AcceptTenantWideRoleManagement) {
    throw 'Review standing Graph rights and pass -AcceptTenantWideRoleManagement before a live grant.'
}
$uuidPattern = '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
$receipt = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json -NoEnumerate
$subscription = $receipt.subscription_id
$project = $receipt.project_name
foreach ($field in @('resource_group_id','resource_group_name','function_app_id','function_app_principal_id',
                     'key_vault_resource_id','storage_resource_id','azure_owner_marker','provenance_marker','status')) {
    if ($receipt.$field -isnot [string]) { throw 'Incomplete permission receipt.' }
}
if ($receipt -isnot [pscustomobject] -or $receipt.schema_version -ne 2 -or
    $receipt.status -notin @('identities_configured','deployed_unvalidated','validated') -or
    $receipt.entra_partial -or $receipt.entra_pending -or
    $receipt.azure_owner_marker -cne 'nine-lives-zsp:azure:v1' -or
    $receipt.provenance_marker -cne "nine-lives-zsp:v1;tenant=$($receipt.tenant_id);project=$project" -or
    $project -isnot [string] -or $project -cnotmatch '^[a-z][a-z0-9-]{2,19}$' -or
    $receipt.resource_group_name -cne "$project-rg" -or
    $ResourceGroupId -ine "/subscriptions/$subscription/resourceGroups/$project-rg" -or
    $receipt.resource_group_id -ine $ResourceGroupId -or
    $receipt.function_app_principal_id -ine $FunctionAppPrincipalId -or
    ($DcrScope -and $DcrScope -ine "$ResourceGroupId/providers/Microsoft.Insights/dataCollectionRules/$project-dcr")) {
    throw 'Permission request does not match the deployment receipt.'
}
foreach ($id in @($subscription,$receipt.tenant_id,$receipt.deployment_id,$FunctionAppPrincipalId,$receipt.backup_service_principal_id)) {
    if ($id -isnot [string] -or $id -notmatch $uuidPattern) { throw 'Invalid permission target identity.' }
}
$backup = $receipt.backup_service_principal_id
$prefix = [regex]::Escape("$ResourceGroupId/providers/")
if ($receipt.function_app_id -notmatch "^${prefix}Microsoft\.Web/sites/$project-gw-[a-z0-9]+$" -or
    $receipt.key_vault_resource_id -notmatch "^${prefix}Microsoft\.KeyVault/vaults/[a-z0-9-]+$" -or
    $receipt.storage_resource_id -notmatch "^${prefix}Microsoft\.Storage/storageAccounts/[a-z0-9]+$") {
    throw 'Grant targets must be exact resource IDs under the recorded group.'
}

function Assert-LiveGrantTargets {
    $active = Invoke-ZspAzJson -Arguments @('account','show','--output','json')
    if ($active.id -isnot [string] -or $active.tenantId -isnot [string] -or
        $active.id -ine $subscription -or $active.tenantId -ine $receipt.tenant_id) {
        throw 'Tenant or subscription changed before permission grant.'
    }
    foreach ($id in @($ResourceGroupId,$receipt.function_app_id,$receipt.key_vault_resource_id,$receipt.storage_resource_id)) {
        $live = if ($id -eq $ResourceGroupId) {
            Invoke-ZspAzJson -Arguments @('group','show','--subscription',$subscription,'--name',$receipt.resource_group_name,'--output','json')
        } else {
            Invoke-ZspAzJson -Arguments @('resource','show','--subscription',$subscription,'--ids',$id,'--output','json')
        }
        if ($live.id -isnot [string] -or $live.id -ine $id -or
            $live.tags.'nlzt-owner' -isnot [string] -or $live.tags.'nlzt-owner' -cne $receipt.azure_owner_marker -or
            $live.tags.'nlzt-deployment' -isnot [string] -or $live.tags.'nlzt-deployment' -cne $receipt.deployment_id -or
            ($id -eq $receipt.function_app_id -and ($live.identity.principalId -isnot [string] -or
                $live.identity.principalId -ine $FunctionAppPrincipalId))) {
            throw 'Live grant target or Function identity does not match the private deployment receipt.'
        }
    }
}
Assert-LiveGrantTargets

# Get Microsoft Graph service principal
Write-Host "  Looking up Microsoft Graph service principal..." -ForegroundColor Cyan
$msgraph = Invoke-ZspAzJson -Arguments @('ad','sp','show','--id',$MsGraphAppId,'--output','json')
if ($msgraph.appId -ine $MsGraphAppId -or [string]$msgraph.id -notmatch $uuidPattern -or
    $FunctionAppPrincipalId -notmatch $uuidPattern) { throw 'Invalid Graph or Function identity.' }
$msgraphObjectId = $msgraph.id

function Read-ExactRbac([string]$Scope,[string]$Role,[string]$RoleId) {
    $raw = Invoke-ZspAzText -Arguments @('role','assignment','list','--assignee',$FunctionAppPrincipalId,
        '--scope',$Scope,'--role',$Role,'--subscription',$subscription,'--include-inherited','--output','json')
    $rows = $raw | ConvertFrom-Json -NoEnumerate -ErrorAction Stop
    if ($rows -isnot [array]) { throw 'Expected a complete Azure role list.' }
    foreach ($row in $rows) {
        if ($row.principalId -isnot [string] -or $row.scope -isnot [string] -or
            $row.principalId -ine $FunctionAppPrincipalId -or $row.scope -ine $Scope -or
            ([string]$row.roleDefinitionId).Split('/')[-1] -ine $RoleId) {
            throw 'Unexpected principal, scope or role in Azure assignment list.'
        }
    }
    return $rows
}

# Resolve every inventory before the first grant. An unresolved lookup is fatal.
$existingGroupPerm = Read-ZspGraphCollection "https://graph.microsoft.com/v1.0/servicePrincipals/$FunctionAppPrincipalId/appRoleAssignments"
foreach ($grant in $existingGroupPerm.value) {
    if ($grant.principalId -ine $FunctionAppPrincipalId -or [string]$grant.resourceId -notmatch $uuidPattern -or
        [string]$grant.appRoleId -notmatch $uuidPattern) { throw 'Malformed app role assignment.' }
}
if (@(Read-ExactRbac $ResourceGroupId 'User Access Administrator' $UserAccessAdminRoleId).Count) {
    throw 'Legacy group-wide User Access Administrator remains. Drain active access and review its exact assignment independently.'
}

# Each target is limited to the backup identity and its own supported roles.
# Write conditions inspect the request. Delete conditions inspect the assignment.
function Get-GrantCondition([string]$roles) {
    $checks = foreach ($action in @('write','delete')) {
        $source = if ($action -eq 'write') { '@Request' } else { '@Resource' }
        $field = "$source[Microsoft.Authorization/roleAssignments"
        "((!(ActionMatches{'Microsoft.Authorization/roleAssignments/$action'})) OR (" +
            "$($field):RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {$roles} AND " +
            "$($field):PrincipalType] ForAnyOfAnyValues:StringEqualsIgnoreCase {'ServicePrincipal'} AND " +
            "$($field):PrincipalId] ForAnyOfAnyValues:GuidEquals {$backup}))"
    }
    return $checks -join ' AND '
}
function Read-Delegation($target) {
    $rows = @(Read-ExactRbac $target.scope 'Role Based Access Control Administrator' $rbacAdminId)
    if ($rows.Count -gt 1 -or ($rows.Count -eq 1 -and
        ($rows[0].conditionVersion -ne '2.0' -or $rows[0].condition -isnot [string] -or
         $rows[0].condition -cne $target.condition))) {
        throw 'Existing Azure delegation is ambiguous or differs from the expected condition.'
    }
    return ($rows.Count -eq 1)
}
$reader = 'acdd72a7-3385-48ef-bd42-f606fba81ae7'
$targets = @(
    @{scope=$receipt.key_vault_resource_id;condition=Get-GrantCondition "4633458b-17de-408a-b874-0445c86b69e6, 21090545-7ca7-4776-b22c-e363652d74d2, $reader"},
    @{scope=$receipt.storage_resource_id;condition=Get-GrantCondition "ba92f5b4-2d11-453d-a403-e96b0029c9fe, 2a2b9908-6ea1-4ae2-8e65-a410df84e7d1, $reader"}
)
foreach ($target in $targets) { $target.present = Read-Delegation $target }
if ($DcrScope) {
    $existingMonitor = @(Read-ExactRbac $DcrScope 'Monitoring Metrics Publisher' '3913510d-42f4-4e42-8a64-420c390055eb')
}
$hasGroupPerm = $existingGroupPerm.value | Where-Object {
    $_.principalId -eq $FunctionAppPrincipalId -and $_.resourceId -eq $msgraphObjectId -and $_.appRoleId -eq $GroupMemberReadWriteAllId
}

if (-not $PSCmdlet.ShouldProcess($FunctionAppPrincipalId, 'Grant tenant-wide Graph membership and role management plus scoped Azure permissions')) {
    if ($WhatIfPreference) { return }
    throw 'Permission grants declined. No permissions were changed.'
}
Assert-LiveGrantTargets
try {
    if ($hasGroupPerm) {
        Write-Host "    Already granted" -ForegroundColor Green
    }
    else {
        $body = @{
            principalId = $FunctionAppPrincipalId
            resourceId = $msgraphObjectId
            appRoleId = $GroupMemberReadWriteAllId
        } | ConvertTo-Json -Compress

        for ($i = 1; $i -le $MaxRetries; $i++) {
            try {
                Assert-LiveGrantTargets
                Invoke-ZspAz rest --method POST `
                    --uri "https://graph.microsoft.com/v1.0/servicePrincipals/$FunctionAppPrincipalId/appRoleAssignments" `
                    --headers "Content-Type=application/json" `
                    --body (New-JsonBodyFile $body) `
                    --output none 2>$null
                Assert-AzCommandSucceeded -Operation 'grant GroupMember.ReadWrite.All'
                Write-Host "    Granted" -ForegroundColor Green
                break
            }
            catch {
                if ($i -eq $MaxRetries -or $_.Exception.Data['AzureCliRetryable'] -ne $true) {
                    throw "Failed to grant GroupMember.ReadWrite.All after $MaxRetries attempts"
                }
                Write-Host "    Retry $i/$MaxRetries..." -ForegroundColor Yellow
                Start-Sleep -Seconds $RetryDelaySeconds
            }
        }
    }

    # Older revisions also granted Directory.Read.All and accidentally used the
    # Group.ReadWrite.All GUID. New deployments need neither. Existing assignments
    # are not silently removed: inspect their exact IDs and use the dedicated
    # migration helper after reviewing this managed identity's other consumers.
    $legacyBroadRoles = @('62a82d76-70ea-41e2-9197-370581804d09', '7ab1d382-f21e-4acd-a863-ba3e13f7da61')
    $legacyAssignments = @($existingGroupPerm.value | Where-Object {
        $_.resourceId -eq $msgraphObjectId -and $_.appRoleId -in $legacyBroadRoles
    })
    if ($legacyAssignments.Count) {
        Write-Warning 'Legacy broad Graph grants remain. Review exact assignment IDs and use Remove-LegacyGraphGrants.ps1 -WhatIf before migration.'
        $legacyAssignments | Select-Object id, appRoleId, principalId, resourceId | Format-Table | Out-Host
    }

    # Grant RoleManagement.ReadWrite.Directory (required for role-assignable group membership)
    #
    # Trade-off, stated plainly: this is standing, tenant-wide privilege, and it is the
    # one piece of standing privilege this lab does not eliminate. Graph requires it to
    # change the membership of a role-assignable group - GroupMember.ReadWrite.All is
    # not sufficient - so the gateway cannot do its job without it.
    #
    # What it means: this permission can assign any directory role, including Global
    # Administrator. The lab moves standing privilege off *people* and into *one
    # audited workload*; it does not make it disappear. Treat the Function App as a
    # Tier 0 asset - its identity is as powerful as a standing Global Admin.
    #
    # In production, prefer PIM for Groups or Entra Entitlement Management, which
    # provide the same just-in-time membership without a standing grant of this scope.
    Write-Host "  Granting RoleManagement.ReadWrite.Directory..." -ForegroundColor Cyan
    $hasRoleMgmtPerm = $existingGroupPerm.value | Where-Object { $_.principalId -eq $FunctionAppPrincipalId -and $_.resourceId -eq $msgraphObjectId -and $_.appRoleId -eq $RoleManagementReadWriteDirectoryId }

    if ($hasRoleMgmtPerm) {
        Write-Host "    Already granted" -ForegroundColor Green
    }
    else {
        $body = @{
            principalId = $FunctionAppPrincipalId
            resourceId = $msgraphObjectId
            appRoleId = $RoleManagementReadWriteDirectoryId
        } | ConvertTo-Json -Compress

        for ($i = 1; $i -le $MaxRetries; $i++) {
            try {
                Assert-LiveGrantTargets
                Invoke-ZspAz rest --method POST `
                    --uri "https://graph.microsoft.com/v1.0/servicePrincipals/$FunctionAppPrincipalId/appRoleAssignments" `
                    --headers "Content-Type=application/json" `
                    --body (New-JsonBodyFile $body) `
                    --output none 2>$null
                Assert-AzCommandSucceeded -Operation 'grant RoleManagement.ReadWrite.Directory'
                Write-Host "    Granted" -ForegroundColor Green
                break
            }
            catch {
                if ($i -eq $MaxRetries -or $_.Exception.Data['AzureCliRetryable'] -ne $true) {
                    throw "Failed to grant RoleManagement.ReadWrite.Directory after $MaxRetries attempts"
                }
                Write-Host "    Retry $i/$MaxRetries..." -ForegroundColor Yellow
                Start-Sleep -Seconds $RetryDelaySeconds
            }
        }
    }

    foreach ($target in $targets) {
        if ($target.present) { continue }
        Assert-LiveGrantTargets
        # A write with an uncertain response is reconciled on the next run.
        Invoke-ZspAz role assignment create `
            --subscription $subscription `
            --assignee-object-id $FunctionAppPrincipalId `
            --assignee-principal-type ServicePrincipal `
            --role $rbacAdminId --scope $target.scope `
            --condition-version 2.0 --condition $target.condition `
            --output none
        Assert-AzCommandSucceeded -Operation 'grant conditional RBAC delegation'
        if (-not (Read-Delegation $target)) {
            throw 'Conditional RBAC write could not be verified. Reconcile before retrying.'
        }
    }

    # Grant Monitoring Metrics Publisher on DCR (for audit log ingestion)
    if ($DcrScope) {
        Write-Host "  Granting Monitoring Metrics Publisher on DCR..." -ForegroundColor Cyan
        if ($existingMonitor -and $existingMonitor.Count -gt 0) {
            Write-Host "    Already granted" -ForegroundColor Green
        }
        else {
            for ($i = 1; $i -le $MaxRetries; $i++) {
                try {
                    Assert-LiveGrantTargets
                    Invoke-ZspAz role assignment create `
                        --assignee-object-id $FunctionAppPrincipalId `
                        --assignee-principal-type ServicePrincipal `
                        --role "Monitoring Metrics Publisher" `
                        --subscription $subscription --scope $DcrScope `
                        --output none 2>$null
                    Assert-AzCommandSucceeded -Operation 'grant Monitoring Metrics Publisher'
                    Write-Host "    Granted" -ForegroundColor Green
                    break
                }
                catch {
                    if ($i -eq $MaxRetries -or $_.Exception.Data['AzureCliRetryable'] -ne $true) {
                        throw "Failed to grant Monitoring Metrics Publisher after $MaxRetries attempts"
                    }
                    Write-Host "    Retry $i/$MaxRetries..." -ForegroundColor Yellow
                    Start-Sleep -Seconds $RetryDelaySeconds
                }
            }
        }
    }
}
finally {
    $script:_jsonTempFiles | ForEach-Object { Remove-Item -LiteralPath $_ -Force -ErrorAction SilentlyContinue }
}

Write-Host "Permissions granted successfully" -ForegroundColor Green
exit 0
