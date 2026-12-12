// Zero Standing Privilege Lab - Main Orchestrator
// Deploys all Azure infrastructure for ZSP Gateway
//
// Deployment entry point: scripts/Deploy-Azure.ps1
// Do not invoke this template directly. The wrapper performs the manifest and
// live-tag ownership preflight that an ARM upsert cannot enforce by itself.
//
// Note: Entra ID objects (groups, service principals, permissions) are created
// separately via PowerShell scripts due to Azure/Entra timing dependencies.

targetScope = 'subscription'

@description('Project name used for resource naming (lowercase alphanumeric with hyphens)')
@minLength(3)
@maxLength(20)
param projectName string = 'zsp-lab'

@description('Azure region for all resources')
param location string = 'eastus'

@description('Maximum duration for any access grant (minutes)')
@minValue(5)
@maxValue(1440)
param maxAccessDurationMinutes int = 480

@allowed([30, 90, 180, 365])
@description('Analytics retention in days for the workspace and custom audit table.')
param auditRetentionDays int = 90

@description('Only the wrapper may select legacy naming, for an existing deployment receipt.')
param legacyNames bool = false

@description('Legacy deployer input. The template grants no standing Key Vault Administrator access.')
param deployerPrincipalId string

@description('Additional tags for all resources')
param tags object = {}

@description('Stable lab owner marker recorded in the deployment manifest and Azure tags')
@minLength(1)
param ownerMarker string

@description('Unique deployment identifier recorded in the deployment manifest and Azure tags')
@minLength(36)
@maxLength(36)
param deploymentId string

var ownershipTags = {
  'nlzt-owner': ownerMarker
  'nlzt-deployment': deploymentId
}

// Ownership tags are applied last so caller-provided tags cannot replace them.
var effectiveTags = union(tags, ownershipTags)

// Resource Group
resource resourceGroup 'Microsoft.Resources/resourceGroups@2023-07-01' = {
  name: '${projectName}-rg'
  location: location
  tags: union({
    project: projectName
    environment: 'lab'
    purpose: 'zero-standing-privilege-demo'
  }, effectiveTags)
}

// Monitoring Module - Deploy first as other modules depend on Log Analytics
module monitoring 'modules/monitoring.bicep' = {
  name: 'monitoring-deployment'
  scope: resourceGroup
  params: {
    auditRetentionDays: auditRetentionDays
    projectName: projectName
    location: location
    tags: effectiveTags
  }
}

// Core Module - Key Vault, Storage Account
module core 'modules/core.bicep' = {
  name: 'core-deployment'
  scope: resourceGroup
  params: {
    legacyNames: legacyNames
    logAnalyticsWorkspaceId: monitoring.outputs.logAnalyticsWorkspaceId
    projectName: projectName
    location: location
    deployerPrincipalId: deployerPrincipalId
    tags: effectiveTags
  }
}

// Function Module - Function App, App Service Plan, App Insights
module function 'modules/function.bicep' = {
  name: 'function-deployment'
  scope: resourceGroup
  params: {
    legacyNames: legacyNames
    projectName: projectName
    location: location
    logAnalyticsWorkspaceId: monitoring.outputs.logAnalyticsWorkspaceId
    tags: effectiveTags
  }
}

// Outputs for PowerShell scripts
output resourceGroupName string = resourceGroup.name
output resourceGroupId string = resourceGroup.id

// Core outputs
output keyVaultId string = core.outputs.keyVaultId
output keyVaultName string = core.outputs.keyVaultName
output storageAccountId string = core.outputs.storageAccountId
output storageAccountName string = core.outputs.storageAccountName

// Function outputs
output functionAppId string = function.outputs.functionAppId
output functionAppName string = function.outputs.functionAppName
output functionAppUrl string = function.outputs.functionAppUrl
output functionAppPrincipalId string = function.outputs.functionAppPrincipalId
output hostStorageId string = function.outputs.hostStorageId
output hostRoleAssignments array = function.outputs.hostRoleAssignments

// Monitoring outputs
output logAnalyticsWorkspaceId string = monitoring.outputs.logAnalyticsWorkspaceId
output logAnalyticsWorkspaceCustomerId string = monitoring.outputs.logAnalyticsWorkspaceCustomerId
output dataCollectionEndpointUrl string = monitoring.outputs.dataCollectionEndpointUrl

// Configuration values for Function App (set via Configure-Function.ps1)
output maxAccessDurationMinutes int = maxAccessDurationMinutes
output tenantId string = subscription().tenantId
output subscriptionId string = subscription().subscriptionId
