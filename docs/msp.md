---
title: MSP fleet – many tenants, one installation
description: Run one Gapsio installation for several Microsoft 365 customer tenants. Read-only admin consent per customer, separate storage per tenant, a fleet overview with open findings, stale data and licences, and no secrets.
---

# MSP fleet – many tenants, one installation

Partners and MSPs can run **one** Gapsio installation for several customer tenants. Each customer tenant gives admin
consent to the same read-only permissions, Gapsio collects every tenant on the normal schedule, and the portal gets a
**Fleet** view and a tenant switcher.

| | |
|---|---|
| **Identity** | The installation's [data-access app](separation-of-duties.md) becomes multi-tenant. The managed identity still signs in to it with a federated credential – there is no client secret, also not for customer tenants. |
| **Permissions** | Each customer consents to exactly the permissions of the selected features ([least privilege](permissions.md)). Gapsio stays read-only in every tenant. |
| **Data** | Stored separately per tenant in the installation's storage account: `state/tenants/<tenant-id>/…` and `snapshots/tenants/<tenant-id>/…`. The home tenant keeps its existing paths. |
| **Portal access** | Only `Gapsio.Admin` users of the home (MSP) tenant can open customer tenants. Customer users do not sign in to the MSP's portal. |
| **Licence** | Licences are per tenant: store each customer's licence key in the portal while that tenant is open (**Licence** view). Without a key a customer tenant runs as Community edition. |

## Prerequisites

- Gapsio installed with a **data-access app** (`-DataAppId`, or `GAPSIO_DATA_APP_ID` is set). Customer tenants cannot be
  read with the managed identity alone, because a managed identity only exists in the home tenant.
- MSP side: Contributor on the resource group and owner of the data-access app (or Application Administrator).
- Customer side: a Global Administrator or Privileged Role Administrator of the customer tenant for the admin consent.
- The licences that the modules need also in the customer tenant (e.g. Defender for Endpoint P2 for Advanced Hunting,
  Entra ID P2 for PIM and sign-in reality), see [known limitations](limitations.md).

## Add a customer tenant

1. **MSP tenant** (`az login` into the MSP tenant):

    ```powershell
    ./setup/Add-GapsioTenant.ps1 -ResourceGroup rg-gapsio -TenantId <customer-tenant-id> -Name 'Contoso Ltd'
    # only some modules for this customer
    ./setup/Add-GapsioTenant.ps1 -ResourceGroup rg-gapsio -TenantId <customer-tenant-id> -Name 'Fabrikam' -Modules endpoint,agents
    ```

    The script makes the data-access app multi-tenant (`AzureADMultipleOrgs`), adds the portal address as redirect URI
    for the consent page, writes the tenant to the app setting `GAPSIO_TENANTS` (the Function App restarts) and prints
    the **admin consent link**.

2. **Customer tenant** – one of the two:

    - The customer's administrator opens the admin consent link and accepts. This grants the permissions configured on
      the data-access app.
    - Or, for exactly the features you use, the customer's administrator runs in the customer tenant:

        ```powershell
        ./setup/Add-GapsioTenant.ps1 -ConsentOnly -DataAppId <appId> -Features Hunting,Indicators,Coverage,Response,Agents
        ```

        This creates the service principal of the data-access app and grants the permissions of these features only –
        the same as `Grant-GapsioPermissions.ps1` does in the home tenant. With the feature `OfficePolicies` it also
        assigns the read-only Entra role **Global Reader** to the app in the customer tenant; the admin consent link
        cannot assign roles, so for the Office policy baseline the customer has to use this script (or assign the role
        to *Gapsio Data Access* by hand). Review the list in
        [features and permissions](permissions.md) with the customer first.

3. **Portal**: open **Fleet**, select **Run all tenants** (or wait for the next schedule) and open the tenant.

Remove a tenant with `./setup/Add-GapsioTenant.ps1 -ResourceGroup rg-gapsio -TenantId <id> -Remove`. Its data stays in
the storage account until the lifecycle rule removes the snapshots; delete `state/tenants/<id>/` to remove it at once.
The customer removes the enterprise application of the data-access app (default name *Gapsio Data Access*) in their tenant to revoke the consent.

## Settings

| App setting | Default | Meaning |
|---|---|---|
| `GAPSIO_TENANTS` | – | Customer tenants, separated by `;` or line breaks: `<tenant-id>=<display name>[|<module>,<module>]`. The optional module list limits the tenant to a subset of `GAPSIO_MODULES`. Invalid tenant IDs, the home tenant and duplicates are ignored with a warning in the log. Maintained by `Add-GapsioTenant.ps1`. |
| `GAPSIO_TENANT_NAME` | – | Display name of the home tenant in the tenant switcher, the fleet view and notifications. |
| `GAPSIO_FLEET_STALE_HOURS` | `48` | A module counts as *stale* in the fleet view when it has no run within this many hours. |

`Install-Gapsio.ps1` keeps `GAPSIO_TENANTS`, `GAPSIO_TENANT_NAME` and `GAPSIO_DATA_APP_ID` when it runs again, and
`Update-Gapsio.ps1` only deploys code.

## How it works

- **Schedules**: every collection timer queues one run per customer tenant that has the module enabled and then
  collects the home tenant. The queued runs are processed one after another by the existing queue function, each in its
  own tenant context (tokens for the customer's authority, storage under `tenants/<tenant-id>/`).
- **Run now**: in a customer tenant, *Run now* queues the run for that tenant. **Run all tenants** in the fleet view queues
  the home tenant and every customer tenant.
- **Fleet view** (`GET /api/fleet`, `Gapsio.Admin`): one row per tenant with open findings by severity from the latest
  run of each module, the last run, stale modules, warnings and the licence status.
- **Tenant switcher**: the portal sends the selected tenant in the header `X-Gapsio-Tenant`. The API checks it against
  `GAPSIO_TENANTS` on every request (unknown tenant → `400`) and only for administrators. Personal views (*My access*) and
  the people picker always use the home tenant. A link `https://<portal>/?tenant=<tenant-id>#/findings` opens a tenant
  directly – notifications use it.
- **Notifications**: the title names the tenant (`Gapsio · Contoso Ltd: 3 new findings (endpoint)`) and the payload
  contains `tenantId` and `tenantName`. All tenants use the installation's webhook.
- **Weekly report**: the `SendReport` timer sends one report for the home tenant and one per customer tenant to the
  same report webhook (`GAPSIO_REPORT_WEBHOOK`), each with the tenant name in the title and the field `tenant` in
  `gapsioReport`. The 20-hour lock is kept per tenant. *Send test report* in the portal sends the selected tenant only.
- **Shared**: the update check (`state/release.json`) and the custom baseline (`config/`) apply to all tenants.

## Limits

- One installation scales to dozens of tenants, not hundreds: runs are processed sequentially by the queue function
  (Flex Consumption, up to the function timeout per run). For very large fleets use several installations.
- Exceptions (risk acceptances), assignments and the audit log are per tenant. A baseline change applies to all tenants.
- Customer administrators have no access to the MSP portal. If a customer needs its own portal, install Gapsio in the
  customer's subscription instead.
- Resources other than Microsoft Graph (Defender for Endpoint API) need their service principal in the customer tenant;
  the admin consent creates it when the customer has the matching licence.
- Modules and features that need more than an application permission apply per customer as well: the tenant baseline
  and Secure Score (feature `Tenant`) need the customer's consent to `Policy.Read.All`, `RoleManagement.Read.Directory`
  and `SecurityEvents.Read.All`; the Office policy baseline (feature `OfficePolicies`) needs `Exchange.ManageAsApp` and
  the role Global Reader in the customer tenant; sign-in analysis needs Entra ID P1 in the customer tenant. Without them
  the section shows *unavailable* with the reason for that tenant only.
