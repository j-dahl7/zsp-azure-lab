#Requires -Version 7.6

<#
.SYNOPSIS
    Configures the Function App with Entra ID and Azure resource settings.

.DESCRIPTION
    Updates Function App settings with:
    - ZSP group IDs
    - Backup service principal object ID
    - Key Vault and Storage resource IDs
    - Log Analytics configuration
    - Max access duration

.PARAMETER FunctionAppName
    Name of the Function App.

.PARAMETER ResourceGroupName
    Name of the resource group containing the Function App.

.PARAMETER IntuneAdminGroupId
    Object ID of the Intune Admins ZSP group.

.PARAMETER SecurityReaderGroupId
    Object ID of the Security Reader ZSP group.

.PARAMETER BackupSpObjectId
    Object ID of the backup service principal.

.PARAMETER AllowedAdminUserIds
    Comma-separated Entra user object IDs allowed to request human admin access.

.PARAMETER KeyVaultResourceId
    Resource ID of the Key Vault.

.PARAMETER StorageResourceId
    Resource ID of the Storage Account.

.PARAMETER LogAnalyticsWorkspaceId
    Customer ID of the Log Analytics workspace.

.PARAMETER DcrEndpoint
    Data Collection Endpoint URL.

.PARAMETER DceResourceId
    Exact deployed Data Collection Endpoint ARM resource ID for endpoint verification.

.PARAMETER DcrRuleId
    Data Collection Rule immutable ID (dcr-...).

.PARAMETER MaxAccessDurationMinutes
    Maximum access duration in minutes.

.PARAMETER BackupJobSchedule
    NCRONTAB schedule for backup job timer trigger. Default: '0 55 1 * * *' (01:55 UTC daily; Flex Consumption does not support WEBSITE_TIME_ZONE/TZ).

.PARAMETER BackupJobDurationMinutes
    Duration in minutes for backup job access grants. Default: 35.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$FunctionAppUrl,

    [Parameter(Mandatory)]
    [string]$FunctionAppResourceId,

    [Parameter(Mandatory)]
    [string]$ManifestPath,

    [Parameter(Mandatory)]
    [string]$FunctionAppName,

    [Parameter(Mandatory)]
    [string]$ResourceGroupName,

    [Parameter(Mandatory)]
    [string]$IntuneAdminGroupId,

    [Parameter(Mandatory)]
    [string]$SecurityReaderGroupId,

    [Parameter(Mandatory)]
    [string]$BackupSpObjectId,

    [Parameter(Mandatory)]
    [string]$AllowedAdminUserIds,

    [Parameter(Mandatory)]
    [string]$KeyVaultResourceId,

    [Parameter(Mandatory)]
    [string]$StorageResourceId,

    [Parameter(Mandatory)]
    [string]$LogAnalyticsWorkspaceId,

    [Parameter(Mandatory)]
    [string]$DcrEndpoint,

    [Parameter(Mandatory)]
    [string]$DceResourceId,

    [Parameter(Mandatory)]
    [string]$DcrRuleId,

    [Parameter(Mandatory)]
    [int]$MaxAccessDurationMinutes,

    [Parameter()]
    [string]$BackupJobSchedule = '0 55 1 * * *',

    [Parameter()]
    [int]$BackupJobDurationMinutes = 35
)

if ($BackupJobDurationMinutes -lt 1 -or $BackupJobDurationMinutes -gt $MaxAccessDurationMinutes) {
    throw 'BackupJobDurationMinutes must be positive and fit within MaxAccessDurationMinutes.'
}
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Azure-Cli.ps1')
$PSNativeCommandUseErrorActionPreference = $false
. "$PSScriptRoot/Credential-Destinations.ps1"
$receipt = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json -NoEnumerate
if ($receipt.status -notin @('identities_configured', 'deployed_unvalidated', 'validated') -or
    $receipt.resource_group_name -ine $ResourceGroupName -or
    $receipt.function_app_id -ine "$($receipt.resource_group_id)/providers/Microsoft.Web/sites/$FunctionAppName" -or
    $receipt.intune_admin_group_id -ine $IntuneAdminGroupId -or
    $receipt.security_reader_group_id -ine $SecurityReaderGroupId -or
    $receipt.backup_service_principal_id -ine $BackupSpObjectId -or
    $receipt.key_vault_resource_id -ine $KeyVaultResourceId -or $receipt.storage_resource_id -ine $StorageResourceId) {
    throw 'Configuration does not match the deployment receipt.'
}
$null = Get-OwnedFunctionOrigin -FunctionAppUrl $FunctionAppUrl `
    -FunctionAppResourceId $FunctionAppResourceId -ManifestPath $ManifestPath
$DcrEndpoint = Get-VerifiedIngestionEndpoint -Endpoint $DcrEndpoint `
    -DceResourceId $DceResourceId -ResourceGroupName $ResourceGroupName -RuleId $DcrRuleId

Write-Host "Configuring Function App settings..." -ForegroundColor Yellow

# Build settings array
$settings = @(
    "INTUNE_ADMIN_GROUP_ID=$IntuneAdminGroupId"
    "SECURITY_READER_GROUP_ID=$SecurityReaderGroupId"
    "ALLOWED_ADMIN_GROUP_IDS=$IntuneAdminGroupId,$SecurityReaderGroupId"
    "ALLOWED_ADMIN_USER_IDS=$AllowedAdminUserIds"
    "BACKUP_SP_OBJECT_ID=$BackupSpObjectId"
    "KEYVAULT_RESOURCE_ID=$KeyVaultResourceId"
    "STORAGE_RESOURCE_ID=$StorageResourceId"
    "LOG_ANALYTICS_WORKSPACE_ID=$LogAnalyticsWorkspaceId"
    "DCR_ENDPOINT=$DcrEndpoint"
    "DCR_RULE_ID=$DcrRuleId"
    "MAX_ACCESS_DURATION_MINUTES=$MaxAccessDurationMinutes"
    "BACKUP_JOB_SCHEDULE=$BackupJobSchedule"
    "BACKUP_JOB_DURATION_MINUTES=$BackupJobDurationMinutes"
)

# Update Function App settings
Write-Host "  Updating app settings..." -ForegroundColor Cyan
Invoke-ZspAz functionapp config appsettings set `
    --subscription $receipt.subscription_id `
    --name $FunctionAppName `
    --resource-group $ResourceGroupName `
    --settings $settings `
    --output none 2>$null

if ($LASTEXITCODE -ne 0) {
    throw "Failed to update Function App settings"
}

# An exact old connection-string setting takes precedence over an identity
# prefix. Remove only these two known legacy settings after the owned Bicep
# deployment establishes identity endpoints and host-storage role assignments.
Invoke-ZspAz functionapp config appsettings delete `
    --subscription $receipt.subscription_id `
    --name $FunctionAppName `
    --resource-group $ResourceGroupName `
    --setting-names AzureWebJobsStorage DEPLOYMENT_STORAGE_CONNECTION_STRING `
    --output none 2>$null
if ($LASTEXITCODE -ne 0) { throw 'Could not remove legacy host-storage connection settings; deployment remains unvalidated.' }

Write-Host "  Settings configured:" -ForegroundColor Green
foreach ($setting in $settings) {
    $key = ($setting -split '=')[0]
    Write-Host "    - $key" -ForegroundColor Gray
}

Write-Host "Function App configured successfully" -ForegroundColor Green
exit 0
