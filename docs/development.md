---
title: Development, Local Testing & Release Verification
description: Repository structure, offline PowerShell test suite (Test-Gapsio.ps1), pseudonymised demo builder, Bicep compilation, and reproducible signed releases.
---

# Development and releases

## Repository layout

```
deploy/              main.bicep (source), azuredeploy.json (compiled – keep in sync, CI checks it)
setup/               Install-, Update-, Uninstall-Gapsio, Grant-GapsioPermissions, New-GapsioAppRegistrations,
                     permissions.json (permission model), GapsioSetup.ps1 (shared helpers)
src/functionapp/
  Modules/Gapsio/    Core.ps1, Endpoint.ps1, Posture.ps1, Agents.ps1, Access.ps1, Licensing.ps1,
                     OfficePreview.ps1, OfficeAntiPhish.ps1, PurviewPreview.ps1, Digest.ps1, Tenant.ps1,
                     Assistant.ps1, Report.ps1, License.ps1, Gapsio.psd1 (version)
  CollectEndpoint, CollectAgents, CollectAccess, CollectLicensing,
  CollectOfficePreview, CollectPurviewPreview, CollectDigest, CollectTenant, RunOnDemand, SendReport, Api, Portal (functions)
  www/               portal (HTML/CSS/JS, no dependencies, English/German)
  config/            mdav-baseline.json, control-mapping.json, knowledge/*.md (assistant corpus)
build/               New-GapsioPackage.ps1, New-GapsioRelease.ps1, New-GapsioDemo.ps1, Sync-GapsioKnowledge.ps1
tests/               Test-Gapsio.ps1 (logic and end-to-end tests with sample data, no Azure needed)
                     tenant/ test data in a test tenant · vm/ test VM and local exclusions
docs/                this documentation (MkDocs Material) · overrides/ SEO & JSON-LD templates
.github/workflows/   ci.yml, release.yml, docs.yml
```

## Local commands

```powershell
pwsh ./tests/Test-Gapsio.ps1              # tests
node --test ./tests/Test-GapsioOverview.cjs # portal Overview regression tests (Node.js, no dependencies)
pwsh ./build/New-GapsioDemo.ps1           # portal offline with sample data: open dist/demo/index.html
pwsh ./build/New-GapsioRelease.ps1        # release assets in dist/release
az bicep build -f deploy/main.bicep --outfile deploy/azuredeploy.json
```

Documentation preview:

```bash
pip install -r docs/requirements.txt
mkdocs serve        # http://127.0.0.1:8000
```

## Continuous integration

Every push and pull request runs the tests, parses every PowerShell file, checks that `azuredeploy.json` matches
`main.bicep`, builds the release assets and builds the documentation with `--strict`.
The dependency-free Node.js tests exercise Overview snapshot failures, partial counts and localization.
The documentation sitemap is advertised by the root site's `https://gapsio.cloud/robots.txt`, not a
`/docs/robots.txt` file.

## News agent

`tools/Get-GapsioNews.ps1` collects what is new around the products Gapsio audits – Defender for Endpoint and XDR,
Defender for Office 365, Intune, Entra, Purview and Microsoft Agent 365 – from public, unauthenticated sources: the
Microsoft Learn *What's new* pages, the Tech Community blogs (Microsoft Defender, Intune, Entra, Agent 365, Security
Community), the Microsoft Security blog and the Microsoft 365 roadmap API. It writes a Markdown digest with a hint
per item which module it may concern, at most twelve items per source (the rest follows with the next digest), and
names every source that returned nothing – Microsoft retires feeds without notice. The maintainer runs it weekly
from a private tracker and decides per item whether it becomes a check, a baseline setting or documentation; nothing is
implemented automatically (rules in `AGENTS.md` › *News digest*). Locally: `./tools/Get-GapsioNews.ps1 -NoState -Days 14`
prints the digest without touching the state.

## Publishing a release

1. Set `ModuleVersion` in `src/functionapp/Modules/Gapsio/Gapsio.psd1` (the single source of the version).
2. Add a section `## [x.y.z] – YYYY-MM-DD` to `CHANGELOG.md`.
3. Commit, then tag and push:

    ```bash
    git tag v0.4.0
    git push origin v0.4.0
    ```

The release workflow checks that the tag matches the module version, runs the tests, builds the assets, attests them
(public repositories) and publishes the GitHub release with the changelog section as release notes. Tags with a suffix
(`v0.5.0-rc.1`) become pre-releases, which "latest" and the update check ignore.

## Issuing licence keys (vendor)

Licence keys are signed with the vendor's private key (ECDSA P-256). The **private key is never part of this
repository** – keep it offline with a backup (password manager). The matching public key is built into
`src/functionapp/Modules/Gapsio/License.ps1`.

```powershell
# Issue a key (appends it to licenses.csv next to the private key – your ledger)
./build/New-GapsioLicense.ps1 -PrivateKeyPath ~/gapsio-licensing/gapsio-license-private.pem `
    -TenantId <customer tenant id> -Customer 'Contoso GmbH' -Plan Annual -Months 12

# Show what a key contains
./build/New-GapsioLicense.ps1 -Inspect 'GP1.…'
```

Losing the private key means no new keys can be issued for existing installations until a release with a new public
key is installed. A leaked private key means anyone can issue keys – rotate it the same way.

## Public demo

`./build/New-GapsioDemo.ps1` builds `dist/demo` – the portal with demo data, ready to publish as a static site. Every
value that could identify a tenant is pseudonymised (device names, users, groups, policies, agents, domains, GUIDs,
Defender device IDs, IP addresses, profile paths, SIDs) and the result is scanned; the build fails if anything is left.
CI builds the demo on every commit.

- Default source: the fictitious test tenant of `tests/Test-Gapsio.ps1`.
- Richer demo from real data: `-StateDir <folder with the files of the "state" container>`.
- Company names, people or tenant IDs that must never appear: one per line in `build/demo-denylist.txt` (git-ignored)
  or `-DenyTerms`.

Always look through the demo before publishing it – the scanner catches patterns, not meaning.
