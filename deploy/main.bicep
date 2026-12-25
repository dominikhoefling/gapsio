// Gapsio – infrastructure in the customer's Azure subscription (self-hosted).
// Everything runs with a user-assigned managed identity: no secrets, no storage keys.
targetScope = 'resourceGroup'

@description('Azure region. Flex Consumption must be available in the region (e.g. westeurope, northeurope, swedencentral, germanywestcentral).')
param location string = resourceGroup().location

@description('Short name for all resources (3–10 lowercase letters/digits).')
@minLength(3)
@maxLength(10)
param namePrefix string = 'gapsio'

@description('Optional custom Function App name (instead of <namePrefix>-<suffix>).')
param customFunctionAppName string = ''

@description('Optional custom domain of the portal (e.g. gapsio.contoso.com). Hostname binding and certificate are set up by setup/Install-Gapsio.ps1 -CustomDomain.')
param customDomain string = ''

@description('Optional custom storage account name (3–24 lowercase letters/digits, globally unique).')
param customStorageAccountName string = ''

@description('Optional custom name of the runner managed identity.')
param customRunnerIdentityName string = ''

@description('Optional custom name of the deploy managed identity (Deploy to Azure path).')
param customDeployIdentityName string = ''

@description('Optional custom App Service plan name.')
param customPlanName string = ''

@description('Optional custom Log Analytics workspace name.')
param customLogWorkspaceName string = ''

@description('Optional custom Application Insights name.')
param customAppInsightsName string = ''

@description('Client ID of the portal app registration (set by setup/Install-Gapsio.ps1). Empty = the portal stays locked.')
param ssoClientId string = ''

@description('Retention of snapshots and change history in days (used when the specific values below are 0).')
@minValue(30)
@maxValue(3650)
param retentionDays int = 365

@description('Retention of dated snapshots in days (storage lifecycle and immutability period). 0 = retentionDays.')
@minValue(0)
@maxValue(3650)
param snapshotRetentionDays int = 0

@description('Retention of the change history (drift between runs) in days. 0 = retentionDays.')
@minValue(0)
@maxValue(3650)
param changeRetentionDays int = 0

var snapshotDays = snapshotRetentionDays > 0 ? snapshotRetentionDays : retentionDays
var changeDays = changeRetentionDays > 0 ? changeRetentionDays : retentionDays

@description('Memory per Function instance in MB. 4096 is recommended for large fleets (more than ~50,000 devices); 2048 is enough for small tenants.')
@allowed([2048, 4096])
param instanceMemoryMB int = 4096

@description('Store snapshots immutably (WORM, time-based retention). The policy is not locked initially.')
param enableImmutability bool = false

@description('Optional: public URL of the function package (zip). If set, the code is deployed as well (Deploy to Azure button).')
param packageUri string = ''

@description('Optional device inventory: Gapsio also reads the results of the detection script from Intune Remediations (created by Install-Gapsio.ps1 -DeviceInventory). Off = Advanced Hunting only.')
param deviceInventory bool = false

@description('Module "Agents": inventory of AI agents (Entra Agent ID, Agent 365, local agents) and Conditional Access coverage.')
param enableAgents bool = true

@description('Endpoint features (comma-separated): hunting (Advanced Hunting), indicators (Defender for Endpoint indicators), inventory (Intune Remediations). Only selected features are queried – matching the permissions granted.')
param features string = 'hunting,indicators'

@description('Optional: app ID of a pre-created data-access app registration. The managed identity signs in to it via workload identity federation (no secret). Empty = the managed identity itself holds the permissions.')
param dataAppId string = ''

@description('Module "Access" (PIM, roles, access packages). Optional, off by default.')
param enableAccess bool = false

@description('Module "Licensing" (Defender for Endpoint licence indication: SKUs, licensed users, onboarded devices). Optional, off by default.')
param enableLicensing bool = false

@description('Daily check for a newer Gapsio release (anonymous GET to the GitHub releases API, no tenant data). Gapsio never updates itself.')
param updateCheck bool = true

@description('Optional webhook for notifications about new findings (Teams workflow, Power Automate or any HTTPS endpoint accepting JSON).')
@secure()
param notifyWebhook string = ''

@description('MSP fleet: customer tenants read through the multi-tenant data-access app (dataAppId), separated by semicolons: <tenant-id>=<name>[|<module>,<module>]. Managed by setup/Add-GapsioTenant.ps1.')
param customerTenants string = ''

@description('Display name of the home tenant in the MSP overview and in notifications (optional).')
param tenantName string = ''

@description('Minimum severity of new findings that trigger a notification.')
@allowed(['Critical', 'High', 'Medium', 'Low'])
param notifyMinSeverity string = 'High'

@description('Optional webhook for the weekly report (management summary). Empty = off; "notify" = use the notification webhook.')
@secure()
param reportWebhook string = ''

@description('Language of the weekly report.')
@allowed(['en', 'de'])
param reportLang string = 'en'

@description('Schedule of the weekly report (NCRONTAB, UTC). Default: Monday 06:30.')
param scheduleReport string = '0 30 6 * * 1'

@description('Optional Gapsio licence key (bound to this tenant). It can also be entered later in the portal.')
@secure()
param licenseKey string = ''

@description('Schedule of the agents module (NCRONTAB, UTC).')
param scheduleAgents string = '0 32 2 * * *'

@description('Schedule of the endpoint module (NCRONTAB, UTC).')
param scheduleEndpoint string = '0 17 2 * * *'

@description('Schedule of the access module (NCRONTAB, UTC).')
param scheduleAccess string = '0 47 2 * * *'

@description('Schedule of the licensing module (NCRONTAB, UTC).')
param scheduleLicensing string = '0 17 3 * * *'

@description('Schedule of the tenant baseline module (NCRONTAB, UTC).')
param scheduleTenant string = '0 35 4 * * *'

@description('Optional Gapsio Assistant: a chat helper in the portal that explains findings and navigates. Uses an Azure OpenAI deployment in your own subscription via managed identity (no keys). Off by default.')
param enableAssistant bool = false

@description('Optional: endpoint of an existing Azure OpenAI / AI Foundry resource (https://<name>.openai.azure.com/). Empty = Gapsio creates one in the resource group. With an existing resource, grant the runner identity "Cognitive Services OpenAI User" yourself.')
param assistantEndpoint string = ''

@description('Model deployment name used by the assistant (created when Gapsio creates the resource).')
param assistantDeployment string = 'gpt-4.1-mini'

@description('Model name and version for the created deployment.')
param assistantModel string = 'gpt-4.1-mini'
param assistantModelVersion string = '2025-04-14'

@description('Region for the created Azure OpenAI resource (model availability differs by region). Empty = same as location.')
param assistantLocation string = ''

@description('Capacity of the created deployment in thousands of tokens per minute (GlobalStandard). One question with tool calls needs 6,000 to 12,000 tokens, so 10 is too small; billing is per token, not per capacity.')
param assistantCapacity int = 50

@description('Embedding model deployment used for semantic search in the Gapsio docs / baseline rationale. Empty = keyword search only.')
param assistantEmbeddingDeployment string = 'text-embedding-3-small'
param assistantEmbeddingModel string = 'text-embedding-3-small'
param assistantEmbeddingModelVersion string = '1'

@description('Redundancy of the storage account.')
@allowed([ 'Standard_LRS', 'Standard_ZRS', 'Standard_GRS' ])
param storageSku string = 'Standard_LRS'

param tags object = {
  product: 'Gapsio'
}

var suffix = uniqueString(resourceGroup().id, namePrefix)
var cleanPrefix = toLower(replace(namePrefix, '-', ''))
var storageName = empty(customStorageAccountName) ? take('${cleanPrefix}${suffix}', 24) : toLower(customStorageAccountName)
var functionAppName = empty(customFunctionAppName) ? '${namePrefix}-${suffix}' : customFunctionAppName
var runnerIdentityName = empty(customRunnerIdentityName) ? 'id-${namePrefix}-runner' : customRunnerIdentityName
var deployIdentityName = empty(customDeployIdentityName) ? 'id-${namePrefix}-deploy' : customDeployIdentityName
var planName = empty(customPlanName) ? 'plan-${namePrefix}-${suffix}' : customPlanName
var logWorkspaceName = empty(customLogWorkspaceName) ? 'log-${namePrefix}-${suffix}' : customLogWorkspaceName
var appInsightsName = empty(customAppInsightsName) ? 'appi-${namePrefix}-${suffix}' : customAppInsightsName
var modules = 'endpoint${enableAgents ? ',agents' : ''}${enableAccess ? ',access' : ''}${enableLicensing ? ',licensing' : ''}'
var createAi = enableAssistant && empty(assistantEndpoint)
var aiName = take('oai-${namePrefix}-${suffix}', 64)
var aiLocation = empty(assistantLocation) ? location : assistantLocation
var aiEndpoint = createAi ? 'https://${aiName}.openai.azure.com/' : assistantEndpoint

var roles = {
  storageBlobDataOwner: 'b7e6dc6d-f1e8-4753-8033-0f276bb0955b'
  storageQueueDataContributor: '974c5e8b-45b9-4653-ba55-5f855dd0fb88'
  storageTableDataContributor: '0a9a7e1f-b9d0-4cc4-a60d-0319b160aaa3'
  monitoringMetricsPublisher: '3913510d-42f4-4e42-8a64-420c390055eb'
  websiteContributor: 'de139f84-1756-47ae-9be6-808fbbe84772'
  cognitiveServicesOpenAIUser: '5e0bd9bd-7b93-4f28-af87-19fc36ad61bd'
}

// ---------- Identity ----------
resource runner 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: runnerIdentityName
  location: location
  tags: union(tags, { 'gapsio-component': 'runner' })
}

// ---------- Storage (Entra authentication only) ----------
resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: storageName
  location: location
  tags: union(tags, { 'gapsio-component': 'storage' })
  kind: 'StorageV2'
  sku: {
    name: storageSku
  }
  properties: {
    accessTier: 'Hot'
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
    allowBlobPublicAccess: false
    allowSharedKeyAccess: false
    defaultToOAuthAuthentication: true
    allowCrossTenantReplication: false
    publicNetworkAccess: 'Enabled'
  }
}

resource blobService 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' = {
  parent: storage
  name: 'default'
  properties: {
    deleteRetentionPolicy: {
      enabled: true
      days: 14
    }
    containerDeleteRetentionPolicy: {
      enabled: true
      days: 14
    }
  }
}

resource containers 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = [for c in [ 'deploymentpackage', 'snapshots', 'state', 'config' ]: {
  parent: blobService
  name: c
  properties: {
    publicAccess: 'None'
  }
}]

resource snapshotImmutability 'Microsoft.Storage/storageAccounts/blobServices/containers/immutabilityPolicies@2023-05-01' = if (enableImmutability) {
  name: '${storage.name}/default/snapshots/default'
  properties: {
    immutabilityPeriodSinceCreationInDays: snapshotDays
    allowProtectedAppendWrites: false
  }
  dependsOn: [
    containers
  ]
}

resource queueService 'Microsoft.Storage/storageAccounts/queueServices@2023-05-01' = {
  parent: storage
  name: 'default'
}

resource runQueue 'Microsoft.Storage/storageAccounts/queueServices/queues@2023-05-01' = {
  parent: queueService
  name: 'gapsio-run'
}

resource lifecycle 'Microsoft.Storage/storageAccounts/managementPolicies@2023-05-01' = {
  parent: storage
  name: 'default'
  properties: {
    policy: {
      rules: [
        {
          name: 'snapshots-lifecycle'
          enabled: true
          type: 'Lifecycle'
          definition: {
            filters: {
              blobTypes: [ 'blockBlob' ]
              prefixMatch: [ 'snapshots/' ]
            }
            actions: {
              baseBlob: {
                tierToCool: {
                  daysAfterModificationGreaterThan: 30
                }
                delete: {
                  daysAfterModificationGreaterThan: snapshotDays
                }
              }
            }
          }
        }
      ]
    }
  }
}

// ---------- Monitoring ----------
resource logs 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: logWorkspaceName
  location: location
  tags: union(tags, { 'gapsio-component': 'logs' })
  properties: {
    sku: {
      name: 'PerGB2018'
    }
    retentionInDays: 30
  }
}

resource appInsights 'Microsoft.Insights/components@2020-02-02' = {
  name: appInsightsName
  location: location
  tags: union(tags, { 'gapsio-component': 'appinsights' })
  kind: 'web'
  properties: {
    Application_Type: 'web'
    WorkspaceResourceId: logs.id
    DisableLocalAuth: true
  }
}

// ---------- Permissions of the managed identity ----------
resource raBlob 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: storage
  name: guid(storage.id, runner.id, roles.storageBlobDataOwner)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.storageBlobDataOwner)
    principalId: runner.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource raQueue 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: storage
  name: guid(storage.id, runner.id, roles.storageQueueDataContributor)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.storageQueueDataContributor)
    principalId: runner.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource raTable 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: storage
  name: guid(storage.id, runner.id, roles.storageTableDataContributor)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.storageTableDataContributor)
    principalId: runner.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource raMetrics 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: appInsights
  name: guid(appInsights.id, runner.id, roles.monitoringMetricsPublisher)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.monitoringMetricsPublisher)
    principalId: runner.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

// ---------- Optional: Gapsio Assistant (Azure OpenAI in the customer's subscription, keyless) ----------
resource ai 'Microsoft.CognitiveServices/accounts@2024-10-01' = if (createAi) {
  name: aiName
  location: aiLocation
  tags: union(tags, { 'gapsio-component': 'assistant' })
  kind: 'OpenAI'
  sku: {
    name: 'S0'
  }
  properties: {
    customSubDomainName: aiName
    disableLocalAuth: true
    publicNetworkAccess: 'Enabled'
  }
}

resource aiDeployment 'Microsoft.CognitiveServices/accounts/deployments@2024-10-01' = if (createAi) {
  parent: ai
  name: assistantDeployment
  sku: {
    name: 'GlobalStandard'
    capacity: assistantCapacity
  }
  properties: {
    model: {
      format: 'OpenAI'
      name: assistantModel
      version: assistantModelVersion
    }
    versionUpgradeOption: 'OnceNewDefaultVersionAvailable'
  }
}

resource aiEmbeddingDeployment 'Microsoft.CognitiveServices/accounts/deployments@2024-10-01' = if (createAi && !empty(assistantEmbeddingDeployment)) {
  parent: ai
  name: assistantEmbeddingDeployment
  dependsOn: [aiDeployment]   // deployments on one account must be created sequentially
  sku: {
    name: 'GlobalStandard'
    capacity: assistantCapacity
  }
  properties: {
    model: {
      format: 'OpenAI'
      name: assistantEmbeddingModel
      version: assistantEmbeddingModelVersion
    }
  }
}

resource raAi 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (createAi) {
  scope: ai
  name: guid(aiName, runner.id, roles.cognitiveServicesOpenAIUser)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.cognitiveServicesOpenAIUser)
    principalId: runner.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

// ---------- Function App (Flex Consumption, PowerShell 7.4) ----------
resource plan 'Microsoft.Web/serverfarms@2024-04-01' = {
  name: planName
  location: location
  tags: union(tags, { 'gapsio-component': 'plan' })
  kind: 'functionapp'
  sku: {
    name: 'FC1'
    tier: 'FlexConsumption'
  }
  properties: {
    reserved: true
  }
}

resource functionApp 'Microsoft.Web/sites@2024-04-01' = {
  name: functionAppName
  location: location
  tags: union(tags, { 'gapsio-component': 'functionapp' })
  kind: 'functionapp,linux'
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${runner.id}': {}
    }
  }
  properties: {
    serverFarmId: plan.id
    httpsOnly: true
    siteConfig: {
      minTlsVersion: '1.2'
      ftpsState: 'Disabled'
      http20Enabled: true
      // Browsers send an Origin header with POST requests (e.g. "Collect now") – also to the own site.
      // Without the own address in the list the platform rejects these requests with 403.
      cors: {
        allowedOrigins: concat([
          'https://${functionAppName}.azurewebsites.net'
        ], empty(customDomain) ? [] : [
          'https://${customDomain}'
        ])
        supportCredentials: true
      }
      appSettings: [
        { name: 'AzureWebJobsStorage__accountName', value: storage.name }
        { name: 'AzureWebJobsStorage__credential', value: 'managedidentity' }
        { name: 'AzureWebJobsStorage__clientId', value: runner.properties.clientId }
        { name: 'APPLICATIONINSIGHTS_CONNECTION_STRING', value: appInsights.properties.ConnectionString }
        { name: 'APPLICATIONINSIGHTS_AUTHENTICATION_STRING', value: 'ClientId=${runner.properties.clientId};Authorization=AAD' }
        { name: 'PSWorkerInProcConcurrencyUpperBound', value: '4' }
        { name: 'GAPSIO_CLIENT_ID', value: runner.properties.clientId }
        { name: 'GAPSIO_TENANT_ID', value: tenant().tenantId }
        { name: 'GAPSIO_STORAGE_ACCOUNT', value: storage.name }
        { name: 'GAPSIO_STORAGE_SUFFIX', value: environment().suffixes.storage }
        { name: 'GAPSIO_SCHEDULE_ENDPOINT', value: scheduleEndpoint }
        { name: 'GAPSIO_SCHEDULE_ACCESS', value: scheduleAccess }
        { name: 'GAPSIO_SCHEDULE_LICENSING', value: scheduleLicensing }
        { name: 'GAPSIO_SCHEDULE_TENANT', value: scheduleTenant }
        { name: 'GAPSIO_CHANGE_RETENTION_DAYS', value: string(changeDays) }
        { name: 'GAPSIO_SNAPSHOT_RETENTION_DAYS', value: string(snapshotDays) }
        { name: 'GAPSIO_DEVICE_INVENTORY', value: deviceInventory ? 'true' : 'false' }
        { name: 'GAPSIO_MODULES', value: modules }
        { name: 'GAPSIO_FEATURES', value: features }
        { name: 'GAPSIO_DATA_APP_ID', value: dataAppId }
        { name: 'GAPSIO_TENANTS', value: customerTenants }
        { name: 'GAPSIO_TENANT_NAME', value: tenantName }
        { name: 'GAPSIO_UPDATE_CHECK', value: string(updateCheck) }
        { name: 'GAPSIO_NOTIFY_WEBHOOK', value: notifyWebhook }
        { name: 'GAPSIO_NOTIFY_MIN_SEVERITY', value: notifyMinSeverity }
        { name: 'GAPSIO_REPORT_WEBHOOK', value: reportWebhook }
        { name: 'GAPSIO_REPORT_LANG', value: reportLang }
        { name: 'GAPSIO_REPORT_SCHEDULE', value: scheduleReport }
        { name: 'GAPSIO_LICENSE_KEY', value: licenseKey }
        { name: 'GAPSIO_SCHEDULE_AGENTS', value: scheduleAgents }
        { name: 'GAPSIO_ASSISTANT', value: enableAssistant ? 'true' : 'false' }
        { name: 'GAPSIO_AI_ENDPOINT', value: enableAssistant ? aiEndpoint : '' }
        { name: 'GAPSIO_AI_DEPLOYMENT', value: enableAssistant ? assistantDeployment : '' }
        { name: 'GAPSIO_AI_EMBEDDING_DEPLOYMENT', value: enableAssistant ? assistantEmbeddingDeployment : '' }
      ]
    }
    functionAppConfig: {
      deployment: {
        storage: {
          type: 'blobContainer'
          value: '${storage.properties.primaryEndpoints.blob}deploymentpackage'
          authentication: {
            type: 'UserAssignedIdentity'
            userAssignedIdentityResourceId: runner.id
          }
        }
      }
      scaleAndConcurrency: {
        maximumInstanceCount: 40
        instanceMemoryMB: instanceMemoryMB
      }
      runtime: {
        name: 'powershell'
        version: '7.4'
      }
    }
  }
  dependsOn: [
    raBlob
    raQueue
    raTable
    containers
  ]
}

// Sign-in to the portal: App Service Authentication with the portal app registration (no client secret).
resource auth 'Microsoft.Web/sites/config@2024-04-01' = if (!empty(ssoClientId)) {
  parent: functionApp
  name: 'authsettingsV2'
  properties: {
    platform: {
      enabled: true
    }
    globalValidation: {
      requireAuthentication: true
      unauthenticatedClientAction: 'RedirectToLoginPage'
      redirectToProvider: 'azureactivedirectory'
    }
    identityProviders: {
      azureActiveDirectory: {
        enabled: true
        registration: {
          openIdIssuer: '${environment().authentication.loginEndpoint}${tenant().tenantId}/v2.0'
          clientId: ssoClientId
        }
        validation: {
          allowedAudiences: [
            ssoClientId
            'api://${ssoClientId}'
          ]
        }
      }
    }
    login: {
      tokenStore: {
        enabled: false
      }
    }
    httpSettings: {
      requireHttps: true
    }
  }
}

// ---------- Optional: code deployment for the Deploy to Azure button ----------
resource deployer 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = if (!empty(packageUri)) {
  name: deployIdentityName
  location: location
  tags: union(tags, { 'gapsio-component': 'deployer' })
}

resource raDeploy 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (!empty(packageUri)) {
  scope: functionApp
  name: guid(functionApp.id, deployIdentityName, roles.websiteContributor)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.websiteContributor)
    principalId: deployer!.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource deployCode 'Microsoft.Resources/deploymentScripts@2023-08-01' = if (!empty(packageUri)) {
  name: 'deploy-${namePrefix}-code'
  location: location
  tags: tags
  kind: 'AzureCLI'
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${deployer!.id}': {}
    }
  }
  properties: {
    azCliVersion: '2.63.0'
    retentionInterval: 'PT1H'
    cleanupPreference: 'OnSuccess'
    timeout: 'PT30M'
    environmentVariables: [
      { name: 'PACKAGE_URI', value: packageUri }
      { name: 'RG', value: resourceGroup().name }
      { name: 'APP', value: functionApp.name }
    ]
    scriptContent: '''
set -e
curl -fsSL -o /tmp/gapsio.zip "$PACKAGE_URI"
# Role assignments take a while to take effect – hence several attempts.
for i in 1 2 3 4 5 6 7 8 9 10; do
  if az functionapp deployment source config-zip -g "$RG" -n "$APP" --src /tmp/gapsio.zip; then exit 0; fi
  echo "Attempt $i failed, waiting 30 s ..."; sleep 30
done
exit 1
'''
  }
  dependsOn: [
    raDeploy
  ]
}

output functionAppName string = functionApp.name
output defaultHostName string = functionApp.properties.defaultHostName
output portalUrl string = 'https://${functionApp.properties.defaultHostName}'
output runnerPrincipalId string = runner.properties.principalId
output runnerClientId string = runner.properties.clientId
output modules string = modules
output storageAccountName string = storage.name
output assistantEndpoint string = enableAssistant ? aiEndpoint : ''
