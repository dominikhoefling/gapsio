---
title: Entra ID Tenant Baseline – CIS Microsoft 365 v5, CISA SCuBA and Microsoft Secure Score
description: Check Entra ID against CIS Microsoft 365 Foundations Benchmark v5 and CISA SCuBA controls read-only via Microsoft Graph, track Microsoft Secure Score and flag points claimed through third parties.
---

# Tenant baseline

Feature `Tenant` (off by default). Entra ID controls from the **CIS Microsoft 365 Foundations Benchmark v5.0.0**
and the **CISA SCuBA** Microsoft Entra ID baseline, checked read-only through Microsoft Graph, plus
**Microsoft Secure Score** with its trend.

Every check has a stable ID, the CIS and SCuBA references it implements, a rationale, the evidence Gapsio found
and how to fix it, with a link to Microsoft Learn – in English and German. Failed checks become findings
(category *Baseline*) that can be assigned or accepted like any other finding; the key of a finding is built from
the check ID, so an acceptance survives later runs.

## Results

| Result | Meaning |
|---|---|
| **Pass** | The data was read and meets the control. |
| **Fail** | The data was read and does not meet the control – a finding is created. |
| **Unknown** | The data source could not be read (missing permission, missing licence, API error). The evidence names the source and the error. A check never passes on data that could not be read. |

Conditional Access policies count only when their state is **enabled**. Report-only and disabled policies that
would meet a control are named in the evidence, but the check fails. Policies count when they target *All users*
and *All cloud apps*; excluded users, groups and roles are counted in the evidence, because the exclusions are what
auditors ask about. MFA that is one alternative among other grant controls (operator *OR*, for example *MFA or
compliant device*) does not count as requiring MFA.

## Checks

| Check ID | Control | Severity if failed | CIS v5.0.0 | CISA SCuBA |
|---|---|---|---|---|
| `tenant.legacy-auth-blocked` | Legacy authentication is blocked | High | 5.2.2.3 | MS.AAD.1.1v1 |
| `tenant.mfa-all-users` | MFA is required for all users | High | 5.2.2.2 | MS.AAD.3.2v2 |
| `tenant.mfa-admins` | MFA is required for administrative roles | High | 5.2.2.1 | – |
| `tenant.phishing-resistant-admins` | Phishing-resistant MFA is required for administrators | Medium | 5.2.2.5 | MS.AAD.3.6v1 |
| `tenant.security-defaults` | Security defaults or Conditional Access protect the tenant | Medium | – | – |
| `tenant.user-risk-policy` | High user risk is remediated or blocked | Medium | 5.2.2.6 | MS.AAD.2.1v2 |
| `tenant.signin-risk-policy` | High sign-in risk requires MFA or is blocked | Medium | 5.2.2.7 | MS.AAD.2.3v2 |
| `tenant.device-code-blocked` | Device code flow is blocked | Medium | 5.2.2.12 | MS.AAD.3.9v1 |
| `tenant.user-consent-restricted` | Users cannot consent to applications | Medium | 5.1.5.1 | MS.AAD.5.2v1 |
| `tenant.admin-consent-workflow` | Admin consent workflow is enabled | Low | 5.1.5.2 | MS.AAD.5.3v1 |
| `tenant.users-cannot-register-apps` | Users cannot register applications | Medium | 5.1.2.2 | MS.AAD.5.1v1 |
| `tenant.users-cannot-create-tenants` | Non-admin users cannot create tenants | Low | 5.1.2.3 | – |
| `tenant.users-cannot-create-security-groups` | Users cannot create security groups | Low | – | – |
| `tenant.guest-access-restricted` | Guest user access is restricted | Medium | 5.1.6.2 | MS.AAD.8.1v1 |
| `tenant.guest-invites-restricted` | Only admins and Guest Inviters can invite guests | Low | 5.1.6.3 | MS.AAD.8.2v1 |
| `tenant.global-admin-count` | Between two and four Global Administrators | High | 1.1.3 | MS.AAD.7.1v1 |
| `tenant.authenticator-context` | Microsoft Authenticator protects against MFA fatigue | Medium | 5.2.3.1 | MS.AAD.3.3v2 |
| `tenant.weak-methods-disabled` | SMS and voice call are disabled as authentication methods | Medium | 5.2.3.5 | MS.AAD.3.5v2 |
| `tenant.report-suspicious-activity` | Users can report suspicious MFA prompts | Low | – | – |

A dash means the control is good practice without a matching recommendation in that benchmark version. Notes:

- **MFA for all users / administrators** also pass when security defaults are enabled. Administrators are the 13
  privileged directory roles CIS lists (Global, Privileged Role, Security, Conditional Access, Exchange, SharePoint,
  User, Application, Cloud Application, Authentication, Privileged Authentication, Billing and Helpdesk
  Administrator); every role has to be covered by an enabled policy, through *All users* or the role itself.
- **Phishing-resistant MFA** needs the built-in authentication strength *Phishing-resistant MFA* or a custom strength
  that only allows Windows Hello for Business, FIDO2 security keys and certificate-based MFA.
- **Risk policies** (user risk *high*: block or secure password change; sign-in risk *high*: MFA or block) need
  Entra ID P2. The sign-in risk check notes when *medium* is not included (CIS asks for both).
- **Device code flow**: a policy with the authentication flows condition *Device code flow* and *Block access*.
- **Global Administrators**: active assignments of the role plus PIM-eligible ones. PIM needs Entra ID P2 – without
  it only active assignments are counted and the evidence says so. Groups assigned to the role are counted as one
  principal and noted. SCuBA allows two to eight; Gapsio uses the stricter two to four from CIS.
- **Microsoft Authenticator**: number matching is enforced by Microsoft for every tenant and cannot be switched off;
  the check reads whether the application name and the geographic location are shown to all users.
- **SMS and voice**: when the legacy MFA and SSPR policies have not been migrated (`policyMigrationState`), the evidence
  says they may still allow these methods.

## Microsoft Secure Score

The view shows the current score (points and percent), the daily history of the last 30 days, the comparison
averages Microsoft returns (all tenants, tenants of similar size, same industry) and the open improvement actions
with the most points, with their implementation cost, user impact and a link to the action.

**Points claimed through a third party.** An improvement action can be marked *Resolved through third party* in
Secure Score; Microsoft then awards all its points without checking anything. Gapsio reads the latest state update of
every control (`controlStateUpdates`) and creates one **Medium** finding that lists the controls marked as third
party, who marked them and the points claimed. Controls marked *Risk accepted* (`ignored`) give one **Low** finding,
so the accepted risks are reviewed. Both kinds are left out of the open-actions list.

## Source and permissions

Microsoft Graph v1.0, application permissions, read-only:

| Data | Endpoint | Permission |
|---|---|---|
| Conditional Access policies | `identity/conditionalAccess/policies` | `Policy.Read.All` |
| Security defaults | `policies/identitySecurityDefaultsEnforcementPolicy` | `Policy.Read.All` |
| User and guest settings, user consent | `policies/authorizationPolicy` | `Policy.Read.All` |
| Admin consent workflow | `policies/adminConsentRequestPolicy` | `Policy.Read.All` |
| Authentication methods | `policies/authenticationMethodsPolicy` | `Policy.Read.All` |
| Global Administrator assignments | `roleManagement/directory/roleAssignments` | `RoleManagement.Read.Directory` |
| PIM-eligible Global Administrators | `roleManagement/directory/roleEligibilityScheduleInstances` | `RoleManagement.Read.Directory` |
| Secure Score and history | `security/secureScores` | `SecurityEvents.Read.All` |
| Improvement actions | `security/secureScoreControlProfiles` | `SecurityEvents.Read.All` |

`Policy.Read.AuthenticationMethod` would be enough for the authentication methods policy, but `Policy.Read.All` is
needed for the other policies anyway and also covers it, so no extra permission is requested.

The collection runs daily at 04:35 UTC (app setting `GAPSIO_SCHEDULE_TENANT`) and on demand (**Collect now**).
Enable it with the feature `Tenant` during setup or update (see [Installation](../installation.md)).

## Compliance mapping

Tenant baseline findings map to ISO/IEC 27001:2022 A.5.15 (access control), A.5.17 (authentication information) and
A.8.5 (secure authentication), and to NIS2 Art. 21(2)(i) and (j) in the [audit evidence](../compliance.md).

## Sources

- CIS Microsoft 365 Foundations Benchmark v5.0.0 (Center for Internet Security) – recommendation numbers.
- CISA Secure Cloud Business Applications (SCuBA), Microsoft Entra ID baseline (`MS.AAD.*` policy IDs).
- Microsoft Learn: Microsoft Graph API reference and Microsoft Secure Score documentation.
