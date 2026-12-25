---
title: Least-Privilege Microsoft Graph & Defender Read-Only Permissions Reference
description: Complete feature-by-feature breakdown of every read-only Microsoft Graph and WindowsDefenderATP permission used by Gapsio, sourced directly from setup/permissions.json.
---

# Features and permissions

Gapsio follows least privilege: every feature adds only the read-only application permissions it needs – nothing
more. The single source of truth is [`setup/permissions.json`](https://github.com/dominikhoefling/gapsio/blob/main/setup/permissions.json);
the install, grant and app registration scripts all read it.

| Feature | Default | What you get | Permissions (read-only, application) |
|---|---|---|---|
| `Core` | always | Intune policies: exclusions, ASR configuration, MDAV baseline (Windows, macOS, Linux), software compliance policies, Multi Admin Approval policies; Entra directory roles of agents; people picker for assignments; portal sign-in fallback for missing roles claim | Graph: `DeviceManagementConfiguration.Read.All`, `DeviceManagementRBAC.Read.All`, `GroupMember.Read.All`, `User.ReadBasic.All`, `RoleManagement.Read.Directory` |
| `Hunting` | on | Device state, local exclusions, effective ASR mode, Linux/macOS drift, local AI agents, sign-in reality of the access module (Advanced Hunting; `EntraIdSignInEvents` needs Entra ID P2) | Graph: `ThreatHunting.Read.All` |
| `Indicators` | on | Allow indicators from Defender for Endpoint | Defender for Endpoint: `Ti.Read.All` |
| `Response` | on | Response readiness: response actions of the last 90 days, investigations waiting for approval, forgotten isolations, untriaged alerts | Defender for Endpoint: `Machine.Read.All`, `Alert.Read.All` |
| `Coverage` | on | Intune-managed devices that are not onboarded to Defender for Endpoint (sensor problems and device discovery need only `Hunting`); Intune connector for Defender, device risk in compliance, Conditional Access requiring compliant devices | Graph: `DeviceManagementManagedDevices.Read.All`, `DeviceManagementServiceConfig.Read.All`, `Policy.Read.All` |
| `Detections` | off | Custom detection rules of Defender XDR: rules switched off automatically, disabled rules, rules that act automatically, who changed them ([Endpoint module](modules/endpoint.md#custom-detection-rules)) | Graph: `CustomDetection.Read.All` |
| `Agents` | on | Entra Agent ID, Agent 365 package catalog, Conditional Access coverage, aggregated MCP & Tools inventory | Graph: `AgentIdentityBlueprint.Read.All`, `AgentIdentityBlueprintPrincipal.Read.All`, `AgentIdentity.Read.All`, `User.ReadBasic.All`, `CopilotPackages.Read.All`, `AgentInstance.Read.All` (legacy fallback), `Policy.Read.All` |
| `AgentsDeep` | off | Dynamic agent risk (`riskyAgents`), agent permission blast radius (app role assignments & OAuth grants), custom security attribute evaluation for Conditional Access filters, and agent sign-in activity (inactive agents) | Graph: `IdentityRiskyUser.Read.All`, `Application.Read.All`, `CustomSecAttributeAssignment.Read.All`, `AuditLog.Read.All` |
| `Access` | off | Defender XDR unified RBAC: roles, assignments, data-source scope, PIM eligibility and activations, access packages, portal usage, Entra bypass roles, sign-in reality from the Entra sign-in logs (device code flow, MFA methods of privileged accounts; needs Entra ID P1); API apps with Defender permissions, access reviews, PIM activation rules | Graph: `RoleManagement.Read.Defender`, `RoleManagement.Read.Directory`, `PrivilegedEligibilitySchedule.Read.AzureADGroup`, `PrivilegedAssignmentSchedule.Read.AzureADGroup`, `EntitlementManagement.Read.All`, `AuditLog.Read.All`, `Directory.Read.All`, `AccessReview.Read.All`, `RoleManagementPolicy.Read.AzureADGroup` |
| `Audit` | off | Defender for Endpoint portal activity from the Purview unified audit log: offboarding package downloads, live response, setting changes | Graph: `AuditLogsQuery.Read.All` |
| `Licensing` | off | Defender for Endpoint licence indication: plans owned, entitled users, onboarded client devices and their users ([Licensing module](modules/licensing.md)); needs `Hunting` | Graph: `Organization.Read.All`, `User.Read.All` |
| `Office` (`OfficePreview`) | off | Defender for Office 365 all workloads: Exchange, Teams, SharePoint/OneDrive, risky attachments, outbound compromise, click-to-alert chains, policy changes, quarantine and anti-phish drift ([Office module](modules/office-preview.md)); uses Advanced Hunting data | Graph: `ThreatHunting.Read.All` |
| `PurviewPreview` | off | Purview DLP private preview: licences, Purview roles, sensitivity labels, DLP hunting ([Purview DLP preview module](modules/purview-preview.md)) | Graph: `ThreatHunting.Read.All`, `Organization.Read.All`, `User.Read.All`, `RoleManagement.Read.Directory`, `InformationProtectionPolicy.Read.All` |
| `Digest` | off | Change digest: message center posts about Defender, Intune, Entra, Purview and Agent 365 with deadlines and what Microsoft asks to do ([Change digest module](modules/digest.md)) | Graph: `ServiceMessage.Read.All` |
| `Tenant` | off | Tenant baseline: Entra ID checks from CIS Microsoft 365 Foundations v5 and CISA SCuBA – Conditional Access (legacy authentication, MFA, phishing-resistant MFA for admins, risk policies, device code flow), security defaults, user consent and admin consent workflow, app registration, tenant and security group creation, guest access and invitations, number of Global Administrators, authentication methods – plus Microsoft Secure Score with controls claimed as resolved through a third party ([Tenant baseline module](modules/tenant.md)) | Graph: `Policy.Read.All`, `RoleManagement.Read.Directory`, `SecurityEvents.Read.All` |
| `Inventory` | off | Device inventory via Intune Remediations (use `-DeviceInventory`) | Graph: `DeviceManagementScripts.Read.All`, `DeviceManagementManagedDevices.Read.All` |

```powershell
# Show exactly what would be granted – changes nothing
./setup/Install-Gapsio.ps1 -ShowPermissions -Features Hunting,Agents

# Endpoint only, without agents and indicators
./setup/Install-Gapsio.ps1 -ResourceGroup rg-gapsio -Features Hunting

# Add the optional access module later
./setup/Install-Gapsio.ps1 -ResourceGroup rg-gapsio -Features Hunting,Indicators,Coverage,Response,Agents,Access

# Add the optional Office (Defender for Office 365) module
./setup/Install-Gapsio.ps1 -ResourceGroup rg-gapsio -Features Hunting,Indicators,Coverage,Response,Agents,Office
```

- **Switching a feature off** and running the script again removes the permissions that are no longer needed.
- A feature that is not selected is **skipped quietly** at runtime – no errors for missing permissions.
- New releases may add permissions only in a new **minor** version; `Update-Gapsio.ps1` reports them before updating
  ([updates](updates.md)).

## Who holds the permissions?

By default the **user-assigned managed identity** of the Function App (`id-<prefix>-runner`). Alternatively a
**data-access app registration** created by the identity team; the managed identity signs in to it via workload
identity federation, so there is still no secret ([separation of duties](separation-of-duties.md)).

## Other identities

- **Portal app registration**: no application permissions, no secret. Delegated `openid profile email User.Read` only
  (admin consent), app role `Gapsio.Admin` for administrators.
- **Azure roles** of the managed identity: Storage Blob/Queue/Table Data roles only on Gapsio's own storage account,
  Monitoring Metrics Publisher on its Application Insights.
