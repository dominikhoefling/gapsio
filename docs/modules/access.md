---
title: Defender XDR Unified RBAC Audit – Effective Permissions, PIM & Unused Roles
description: Audit Microsoft Defender XDR Unified RBAC role assignments across direct users, groups, PIM eligibility, and Entra Access Packages, detect unused active permissions, and give users a self-service My Access view.
---

# Access (optional)

Off by default. Enable with the feature `Access`:

```powershell
./setup/Install-Gapsio.ps1 -ResourceGroup rg-gapsio -Features Hunting,Indicators,Coverage,Response,Agents,Access
```

The module looks at **one thing only: Microsoft Defender XDR unified RBAC** – the roles and assignments under *Permissions → Roles* in the Defender portal (Graph: `roleManagement/defender`).

It also checks whether **Conditional Access holds up in practice**: the *sign-in reality* section lists successful Entra sign-ins that a policy should have stopped (see below).

## What it shows

- **Who holds which Defender role** – and how: *direct*, *via group* (transitive members), *eligible via PIM for groups*, or *via access package* (requestable, or already assigned when the package grants a role-holding group)
- **For which data sources** – the assignment's `appScopeIds`: *All data sources* (`/`) or specific ones such as Defender for Endpoint, Defender for Identity, Defender for Office 365
- **Permission groups** of the role (`secops`, `securityposture`, `configuration`) and whether the role carries **response or configuration permissions** (response actions, live response, file collection, security/system settings, authorization). Those are tagged *response/config* and drive the findings.
- **Last used** – the person's last interactive sign-in to the Defender portal (Entra sign-in logs, app `security.microsoft.com`) or their last recorded action (response action, alert triage, audit log – see below), whichever is later. Sign-in logs reach back 30 days; Gapsio carries the last-seen date forward across runs, so the observation window grows with every day the module is active. For PIM-eligible people the **last activation** of the group membership is shown as well.
- **Full access outside unified RBAC** – a separate table of people with Entra roles that bypass unified RBAC entirely: Global Administrator, Security Administrator, Security Operator (full access), Security Reader, Global Reader (read everything). They do not appear in the role list in the portal and are easy to forget.
- **Who can do what?** – search by role or permission (e.g. `liveresponse`, `microsoft.xdr/configuration/security/manage`)
- **My access** for every employee – their own Defender roles with links to PIM and My Access

## Held but not used

For every person and every unified RBAC permission they hold (active or eligible – not *requestable*), Gapsio sets
the permission against what the person actually did in the last 30 days. Each row has one of three states:

| State | Meaning |
|---|---|
| Used | Activity was recorded, or – for read permissions – the person signed in to the Defender portal |
| Not used | Every source that can reveal the use was read successfully and shows nothing |
| Not measurable | No source can show the use, or a needed source was not read (feature off, query still running, error). Gapsio never claims *not used* in this case |

Which source proves which permission (names as in [Microsoft's permission reference](https://learn.microsoft.com/defender-xdr/custom-permissions-details); actions are assigned via Microsoft's [legacy-to-unified mapping](https://learn.microsoft.com/defender-xdr/compare-rbac-roles)):

| Permission | Proven by | Feature |
|---|---|---|
| Alerts (manage) | Alert comments, alerts in progress/resolved by their assignee, antivirus scans, investigation packages | `Response` |
| Response (manage) | Isolate, restrict app execution, stop and quarantine (machine actions) | `Response` |
| Basic / Advanced live response | Live response sessions; *advanced* when `RunScript` or `PutFile` was used | `Response` |
| Core security settings (manage) | Device offboarding (machine action, feature `Response`) and settings changes in the unified audit log – Microsoft maps “onboard and offboard devices” to this permission | `Response`, `Audit` |
| Authorization, Detection tuning (manage) | Unified audit log (`mdatpAudit`): role and device-group changes, indicators and custom detections | `Audit` |
| Read permissions | Defender portal sign-in or any recorded action | – |
| File collection, System settings, Vulnerability management (manage), Email & collaboration actions | No Microsoft API exposes their use | *not measurable* |

An alert that is only *assigned* (status New) does not count – someone else may have assigned it. Actions by
automation (requestors without a UPN) are ignored. Unknown permissions that Microsoft adds later appear under their
action name as *not measurable*.

The page shows which sources were read in the last run. Typical reasons for *not measurable*: the feature `Audit` is
not enabled, or its query was only started in this run (results arrive with the next run).

## Sign-in reality (Conditional Access versus successful sign-ins)

A Conditional Access policy that looks right in the portal can still let sign-ins through – because of exclusions,
trusted locations, app exclusions or report-only mode. Gapsio therefore reads the **successful** sign-ins of the last
30 days from the Advanced Hunting table [`EntraIdSignInEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-entraidsigninevents-table)
(feature `Hunting`, `ThreatHunting.Read.All`, **requires Entra ID P2**) and groups them by account. A sign-in counts for
the first matching pattern only:

| Pattern | Rule (`ErrorCode == 0`) |
|---|---|
| Legacy authentication | `ClientAppUsed` is neither *Browser* nor *Mobile Apps and Desktop clients* (IMAP4, POP3, Authenticated SMTP, Exchange ActiveSync, Other clients …) – these protocols cannot do MFA |
| Risky sign-in | `RiskLevelAggregated` medium or high (Entra ID Protection) |
| No Conditional Access | interactive member sign-in with `ConditionalAccessStatus == 2` (no policy applied) |
| No MFA, unmanaged device | interactive member sign-in with `AuthenticationRequirement == singleFactorAuthentication` from a device that is not compliant |

Accounts with a highly privileged Entra role (see below) are marked *privileged* and listed first, with their roles.
The section shows one row per account and pattern with the number of sign-ins, apps, clients, countries and the last
sign-in. Guests are excluded from the last two patterns; non-interactive sign-ins (token refresh) only count for
legacy authentication and risk. The query returns at most 5,000 accounts.

### Stage 2: device code flow and phishing-resistant MFA (Entra sign-in logs)

`EntraIdSignInEvents` has neither the authentication protocol nor the MFA method that was actually used (only
`AuthenticationRequirement`). Both exist only in the Microsoft Graph sign-in logs
([`auditLogs/signIns`](https://learn.microsoft.com/en-us/graph/api/signin-list?view=graph-rest-beta), **beta** –
`authenticationProtocol` and `authenticationDetails` are not part of v1.0). Gapsio reads them with the existing
permission `AuditLog.Read.All`; the sign-in logs **require Entra ID P1** (without it Graph answers 403).

**Privileged accounts.** For sign-in reality, an account is privileged when it holds an **active, tenant-wide**
assignment (`roleManagement/directory/roleAssignments`, `RoleManagement.Read.Directory`) of one of these roles –
directly or as a member of a role-assignable group (transitive members, `GroupMember.Read.All`):

| Role | Template ID |
|---|---|
| Global Administrator | `62e90394-69f5-4237-9190-012177145e10` |
| Privileged Role Administrator | `e8611ab8-c189-46e8-94e1-60213ab1f814` |
| Privileged Authentication Administrator | `7be44c8a-adaf-4e2a-84d6-ab2649e08a13` |
| Security Administrator | `194ae4cb-b126-40b2-bd5b-6091b380977d` |
| Security Operator | `5f2222b1-57c3-48ba-8ad5-d4759f1fde6f` |
| Conditional Access Administrator | `b1be1c3e-b65d-4f19-8427-f6fa0d97feb9` |
| Application Administrator | `9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3` |
| Cloud Application Administrator | `158c047a-c907-4556-b7ef-446551a6b5f7` |
| Exchange Administrator | `29232cdf-9323-42fd-ade2-1d097af3e4de` |
| SharePoint Administrator | `f28a1f50-f6e7-4571-818b-6a12f2af6b6c` |
| Intune Administrator | `3a2c62db-5318-420d-8d74-23affee5d9d5` |
| User Administrator | `fe930be7-5e62-47db-91af-98c3a49a38b1` |
| Authentication Administrator | `c4e39bd9-1100-46d3-8c65-fb160da0071f` |
| Hybrid Identity Administrator | `8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2` |
| Helpdesk Administrator | `729827e3-9c14-49f7-bb1b-9608f156bbb8` |

IDs from [Microsoft Entra built-in roles](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/permissions-reference).
Assignments scoped to an administrative unit or a single application and PIM-eligible (not activated) assignments do
not count. This wider set is used for sign-in reality only – the unified RBAC bypass list below is unchanged.

**Device code flow.** Successful sign-ins with `authenticationProtocol eq 'deviceCode'` in the last 30 days, one row
per account (pattern *Device code flow*) with apps and countries. Device code phishing is one of the most common current
attacks: the attacker sends a device code, the victim enters it on the real Microsoft sign-in page and the attacker
receives the tokens – MFA included (see Microsoft Threat Intelligence on
[Storm-2372](https://www.microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign/)).
Microsoft recommends [blocking the device code flow](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-authentication-flows)
with Conditional Access wherever possible.

**Privileged accounts: how they really sign in.** For each privileged account, Gapsio reads its successful interactive
sign-ins of the last 30 days (`userId eq '…' and createdDateTime ge … and status/errorCode eq 0`) and the succeeded
steps of `authenticationDetails[].authenticationMethod` (fallback `authenticationMethodsUsed`). A sign-in is
*phishing-resistant* when it used a method of the built-in
[authentication strength *Phishing-resistant MFA*](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strengths):
passkey (FIDO2 security key, device-bound or synced passkey), Windows Hello for Business, platform credential for macOS
or certificate-based authentication (multifactor – a certificate plus another second factor counts as not
phishing-resistant). Push notifications, one-time codes, SMS, voice and password only are **not** phishing-resistant.
Sign-ins whose MFA came from an earlier sign-in (*Previously satisfied*) are not classified. Per account the table
shows roles, methods used, *Phishing-resistant* (Yes, No – at least one weak sign-in, No sign-in, Unknown) and the last
sign-in.

Graph allows 5 sign-in log requests per 10 seconds per tenant
([throttling limits](https://learn.microsoft.com/en-us/graph/throttling-limits#identity-and-access-reports-service-limits));
Gapsio paces its requests accordingly, reads at most 5 pages (5,000 sign-ins) for the device code flow and 2 pages per
account, and evaluates at most 200 privileged accounts. Without Entra ID P1 (403) the run shows one notice, device code
flow and methods become *unknown* – the run does not fail.

**Licences:** stage 1 needs Entra ID P2 (`EntraIdSignInEvents`) and the feature `Hunting`; stage 2 needs Entra ID P1
(sign-in logs). Each stage works without the other.

## Findings (category *Sign-in*)

| Severity | Finding |
|---|---|
| High | Privileged account signs in without MFA – one finding per privileged account with successful interactive sign-ins without any Conditional Access policy or without an MFA requirement |
| High | Privileged account signed in with the device code flow – one finding per privileged account, with roles and apps |
| High | Privileged account signs in without phishing-resistant MFA – one finding per privileged account with at least one successful interactive sign-in using a method that is not phishing-resistant, listing the methods, roles and apps |
| High | Legacy authentication succeeded – one finding with the clients and the accounts with the most sign-ins |
| High | Risky sign-ins succeeded – sign-ins rated medium or high risk that were let through |
| Medium | Device code flow used – one finding for all other accounts with apps and accounts |
| Medium | Accounts signed in without any Conditional Access policy |
| Medium | Accounts signed in without MFA from devices that are not compliant |

The aggregated findings and the device code and phishing-resistant findings per account keep their key when the
numbers or methods change, so a risk acceptance or an assignment stays attached. Changes of the privileged accounts'
methods appear in the change history (collection `privilegedMethods`).
In the [compliance mapping](../compliance.md) they count for ISO/IEC 27001:2022 A.5.15 and A.8.5 and NIS2 Art. 21(2)(j).

## Findings (category *Least privilege*)

| Severity | Finding |
|---|---|
| Medium | Standing permission never used – a person holds a role with response/config permissions permanently but has not signed in to the Defender portal for `GAPSIO_ACCESS_UNUSED_DAYS` days (default 30) |
| Low | Eligible role never activated – PIM-eligible, no activation and no portal sign-in in the window |
| High | People with full Defender access through Entra roles (Global/Security Administrator, Security Operator) |
| Low | People reading all Defender data through Entra reader roles |
| Medium | Three or more people with permanent response/config permissions on all data sources (no PIM, no data-source scope) |
| Low | Role assignments made to individual users instead of groups |
| Medium / Low | Permissions held but not used – a person holds active permissions that were provably not used in 30 days (Medium when one of them is a response, live response or settings permission). People with response/config roles who did not use Defender at all get *standing permission never used* instead, not both |
| High / Medium | API app with Defender write permissions – application permissions such as `Machine.Offboard`, `Machine.LiveResponse`, `Machine.Isolate`, `Ti.ReadWrite.All` or Graph `Security…ReadWrite` on the Defender for Endpoint API, the Defender XDR API or Microsoft Graph. High when the app uses a client secret, has a credential valid for more than two years, has no owner or is registered in another tenant (category *Platform*) |
| Low | Read-only Defender integrations that authenticate with a client secret (category *Platform*) |
| Medium / Low | Defender role groups without an active access review (Medium when a group grants response, live response or settings permissions) |
| Medium / Low | Weak PIM activation for a privileged Defender group – no MFA/authentication context, no justification, activation longer than 8 hours |
| Medium | Offboarding package downloaded (feature `Audit`, unified audit log, 30 days) |
| Low | Live response actions and portal setting changes in 30 days (feature `Audit`) |

A person who has not used a permission in the observation window is reported as *never used*; while the window is still shorter than `GAPSIO_ACCESS_UNUSED_DAYS` (first runs), the verdict is *no data yet* and no finding is raised.

## Limitations

- **Device-group scoping** for Defender for Endpoint (which device groups a role assignment applies to) is configured on the *Device groups* page and is not part of the role assignment object. Microsoft does not expose it through a public API, so Gapsio cannot show it. The data-source scope (`Mde`, `/` …) is shown instead.
- *Last used* combines portal sign-ins with recorded actions. Use that leaves no trace in these sources – viewing data, hunting, actions in other Defender workloads – only shows up as a portal sign-in.
- Large groups are capped at 10,000 members when resolving (`GAPSIO_MAX_GROUP_MEMBERS`).
- **Sign-in reality** needs Entra ID P2 for the table `EntraIdSignInEvents` (without it the run records a notice and
  the section stays empty). `AuthenticationRequirement` shows what Conditional Access *required*, not which method
  was used: a sign-in that satisfied MFA from an earlier token still counts as MFA. Sign-ins from compliant devices are
  not reported as *no MFA*. Privileged means the Entra roles Global Administrator, Security Administrator and Security
  Operator – other admin roles are not marked.

- **Audit log** (feature `Audit`): the Graph audit log query API runs asynchronously. Each run reads the query the
  previous run started, so results appear from the second run on. Operation names are classified by keyword
  (offboard, live response, settings); Microsoft does not publish a fixed list for record type `mdatpAudit`.

## Permissions

`RoleManagement.Read.Defender`, `RoleManagement.Read.Directory`, `PrivilegedEligibilitySchedule.Read.AzureADGroup`, `PrivilegedAssignmentSchedule.Read.AzureADGroup`, `EntitlementManagement.Read.All`, `AuditLog.Read.All`, `Directory.Read.All`, `AccessReview.Read.All`, `RoleManagementPolicy.Read.AzureADGroup`; sign-in reality: `ThreatHunting.Read.All` (feature `Hunting`); feature `Audit`: `AuditLogsQuery.Read.All` – all read-only; see [Permissions](../permissions.md).
