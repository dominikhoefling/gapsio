---
title: Gapsio Community (MIT) & Enterprise Licensing – Offline Key Verification
description: Compare the free MIT Community Edition and the per-tenant Enterprise Edition of Gapsio. Offline ECDSA P-256 licence verification with zero vendor telemetry.
---

# Licence

Gapsio is licensed **per Entra tenant**. A licence key is bound to the tenant ID and checked **offline** with a
public key that is built into Gapsio – nothing is sent to the vendor to check it.

## Without a licence key: Community edition

Gapsio collects, checks and stores **everything** – but the portal and the API serve lists in the **Community
edition**: every list (devices, findings, exclusions, agents, policies, entitlements, changes …) shows its **first 10
entries in clear**; all further entries are **masked on the server** before they leave the Function App. Masked entries
keep their classification (severity, category, state, platform, numbers, dates) so counts, filters and charts stay
correct, but names, identifiers, users, paths and free text are replaced by `••••••••`. Masked rows are blurred in the
portal, cannot be opened and are left out of CSV exports. Summaries, statistics, charts, warnings and the history of
runs are complete.

The device search and single device pages follow the device list: only the devices among its first 10 entries are
shown in clear, whatever is searched for or linked. The optional [portal assistant](installation.md#optional-portal-assistant)
needs a licence – it summarises the whole tenant and cannot be limited to the first entries; without a key the portal
shows a note under **Settings › Licence** instead of the assistant.

Administrators see "No licence (Community edition)" in the sidebar and under **Settings › Licence**. Entering a valid key
switches to the full view immediately – nothing has to be collected again, because the stored data is always complete.

!!! note "Public demo"
    The hosted demo is built from pseudonymised data and shows everything; the Community limit applies to installations
    without a valid key.

## Getting a licence key

Enterprise costs **€99 per month or €990 per year per tenant, excl. VAT** – €117.81 or €1,178.10 including 19% German
VAT (Partner/MSP plans for several tenants are listed on [gapsio.cloud](https://gapsio.cloud/#pricing); with the [MSP fleet](msp.md) each customer tenant's key is stored in the portal while that tenant is open). Customers in
other EU countries pay their local VAT rate, EU businesses with a valid VAT ID are charged reverse charge; the final
amount is shown at checkout before you pay.

1. Find your tenant ID: Entra admin center › **Overview › Tenant ID**, or `az account show --query tenantId -o tsv`.
2. Open [gapsio.cloud/#pricing](https://gapsio.cloud/#pricing), click **Buy now** under Enterprise, enter the tenant ID
   and pay monthly or yearly. Payment is handled by Polar (merchant of record).
3. The signed key (`GP1.…`) is issued automatically after payment and sent to your email. Enter it as described below – the full view is unlocked
   immediately, without reinstalling or collecting again.

Prefer to pay by invoice or need a quote first? Use the [request form](https://gapsio.cloud/#start). Lost the key?
Use **Lost your licence key?** under [pricing](https://gapsio.cloud/#pricing) – it is sent again to the email address
you bought with. First purchases come with a [14-day money-back guarantee](https://gapsio.cloud/refunds).

### Free 14-day trial key

Want to see every list in full before you buy? Request a **trial key** on [gapsio.cloud/#start](https://gapsio.cloud/#start):

- enter your **tenant ID**, your **work email** and your company name;
- the email domain must be verified in that tenant (Gapsio checks this with Microsoft's public sign-in metadata) – the
  key is sent only to that address, never shown on the page;
- one trial per tenant; tenants that already have a licence get no trial key.

The key is a normal Enterprise key with plan **Trial**, valid for 14 days. Enter it as described below. No card is
needed and nothing renews: when it expires, Gapsio falls back to the Community edition. Buying a key later simply
replaces it. Partners/MSPs testing in a customer tenant, or anyone who needs a longer pilot, use the
[request form](https://gapsio.cloud/#start) instead.

## Entering the key

=== "Portal"

    **Settings › Licence › Enter licence key** (Gapsio administrators only). The key is validated before it is saved:
    it must be signed by the vendor and belong to this tenant.

=== "Installation"

    ```powershell
    ./setup/Install-Gapsio.ps1 -ResourceGroup rg-gapsio -LicenseKey 'GP1.…'
    ```

    The key is stored as the app setting `GAPSIO_LICENSE_KEY`; re-runs keep it. A key entered in the portal takes precedence.

## When the licence expires

Gapsio **does not stop**. Before the expiry date administrators see a notice; after it the notice says the
licence has expired. Collection, history and notifications keep working; the full view stays available for a **grace
period** after the expiry date, then Gapsio falls back to the Community edition until a renewed key is
entered – it simply replaces the old one.

| Plan | Notice before expiry | Grace period after expiry |
|---|---|---|
| Monthly | 7 days | 7 days |
| Trial | 7 days | none |
| Annual and all other plans | 30 days | 30 days |

!!! note "Trial keys on Gapsio 0.14.0 and earlier"
    These versions do not know the Trial plan yet and treat a trial key like the other plans, i.e. with the 30-day
    notice and grace period after its 14 days.

| Status | Meaning | View |
|---|---|---|
| Valid | Signed for this tenant and not expired | Full |
| Expires soon | Expires within 30 days (Monthly and Trial: 7) | Full |
| Expired | Past the expiry date | Full for 30 days (Monthly: 7, Trial: none), then Community |
| Invalid | Not a Gapsio key or the signature does not match | Community |
| Wrong tenant | Signed for a different tenant ID | Community |
| None | No key entered | Community |

## What the key contains

A key looks like `GP1.<data>.<signature>`. The data is readable (base64url JSON): licence ID, customer name, tenant ID,
plan, issue and expiry date. It contains no secret and grants no access to anything – it only confirms the licence.
