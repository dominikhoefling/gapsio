# Gapsio tenant baseline: Entra ID controls from the CIS Microsoft 365 Foundations Benchmark v5.0.0 and the CISA
# SCuBA Microsoft Entra ID baseline (MS.AAD), plus Microsoft Secure Score.
#
# Read-only, Microsoft Graph v1.0, application permissions:
#   Policy.Read.All                – Conditional Access policies, security defaults, authorization policy,
#                                    admin consent request policy, authentication methods policy
#   RoleManagement.Read.Directory  – Global Administrator assignments (active and, with PIM, eligible)
#   SecurityEvents.Read.All        – Secure Score and Secure Score control profiles
#
# Every check reports Pass, Fail or Unknown. Unknown means the data source could not be read (missing permission,
# licence or API error) – a check never passes on data Gapsio could not see. Failed checks become findings
# (category Baseline) with a stable key per check, so an accepted risk survives changes of the evidence.
# Reference IDs are only given where they were verified against the CIS v5.0.0 benchmark and the CISA ScubaGear
# MS.AAD baseline; checks without such an ID carry none.

$script:GapsioTenantGlobalAdmin = '62e90394-69f5-4237-9190-012177145e10'
$script:GapsioTenantPhishingResistantStrength = '00000000-0000-0000-0000-000000000004'
$script:GapsioTenantPhishingResistantModes = @('fido2', 'windowsHelloForBusiness', 'x509CertificateMultiFactor')
# Privileged directory roles that need MFA (CIS 5.2.2.1 / 5.2.2.5 list); role template IDs from the Entra built-in roles reference.
$script:GapsioTenantPrivilegedRoles = [ordered]@{
    '62e90394-69f5-4237-9190-012177145e10' = 'Global Administrator'
    'e8611ab8-c189-46e8-94e1-60213ab1f814' = 'Privileged Role Administrator'
    '7be44c8a-adaf-4e2a-84d6-ab2649e08a13' = 'Privileged Authentication Administrator'
    '194ae4cb-b126-40b2-bd5b-6091b380977d' = 'Security Administrator'
    'b1be1c3e-b65d-4f19-8427-f6fa0d97feb9' = 'Conditional Access Administrator'
    '29232cdf-9323-42fd-ade2-1d097af3e4de' = 'Exchange Administrator'
    'f28a1f50-f6e7-4571-818b-6a12f2af6b6c' = 'SharePoint Administrator'
    'fe930be7-5e62-47db-91af-98c3a49a38b1' = 'User Administrator'
    '729827e3-9c14-49f7-bb1b-9608f156bbb8' = 'Helpdesk Administrator'
    'b0f54661-2d74-4c50-afa3-1ec803f12efe' = 'Billing Administrator'
    '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3' = 'Application Administrator'
    'c4e39bd9-1100-46d3-8c65-fb160da0071f' = 'Authentication Administrator'
    '158c047a-c907-4556-b7ef-446551a6b5f7' = 'Cloud Application Administrator'
}
$script:GapsioTenantGuestRoles = @{
    '2af84b1e-32c8-42b7-82bc-daa82404023b' = 'Restricted Guest User'
    '10dae51f-b6af-4016-8d66-8c2a99b929b3' = 'Guest User'
    'a0b1b346-4d3e-4e8b-98f8-753987be4970' = 'User'
}
$script:GapsioTenantLearn = 'https://learn.microsoft.com/entra'

# Check catalogue. cis = CIS Microsoft 365 Foundations Benchmark v5.0.0, scuba = CISA SCuBA MS.AAD policy ID.
$script:GapsioTenantCatalog = @(
    @{ id = 'tenant.legacy-auth-blocked'; area = 'ConditionalAccess'; severity = 'High'; cis = '5.2.2.3'; scuba = 'MS.AAD.1.1v1'
        learnUrl = "$script:GapsioTenantLearn/identity/conditional-access/policy-block-legacy-authentication"
        title = @('Legacy authentication is blocked', 'Legacy-Authentifizierung ist blockiert')
        rationale = @('Legacy protocols (Exchange ActiveSync, IMAP, POP, SMTP AUTH and other older clients) cannot do MFA – password spray and credential stuffing go through them.', 'Legacy-Protokolle (Exchange ActiveSync, IMAP, POP, SMTP AUTH und andere ältere Clients) können kein MFA – Password Spraying und Credential Stuffing laufen über sie.')
        fix = @('Create an enabled Conditional Access policy for all users and all resources with the client apps Exchange ActiveSync and Other clients and the grant control Block access.', 'Eine aktive Conditional-Access-Richtlinie für alle Benutzer und alle Ressourcen mit den Client-Apps Exchange ActiveSync und Andere Clients und der Gewährung Zugriff blockieren anlegen.') }
    @{ id = 'tenant.mfa-all-users'; area = 'ConditionalAccess'; severity = 'High'; cis = '5.2.2.2'; scuba = 'MS.AAD.3.2v2'
        learnUrl = "$script:GapsioTenantLearn/identity/conditional-access/policy-all-users-mfa-strength"
        title = @('MFA is required for all users', 'MFA ist für alle Benutzer erforderlich')
        rationale = @('Without MFA a stolen or guessed password is enough to sign in.', 'Ohne MFA genügt ein gestohlenes oder erratenes Passwort für die Anmeldung.')
        fix = @('Create an enabled Conditional Access policy for all users and all resources that requires multifactor authentication (or an authentication strength), without risk or location conditions; keep exclusions to emergency access accounts. Without Entra ID P1, enable security defaults.', 'Eine aktive Conditional-Access-Richtlinie für alle Benutzer und alle Ressourcen anlegen, die Multifaktor-Authentifizierung (oder eine Authentifizierungsstärke) verlangt, ohne Risiko- oder Standortbedingung; Ausnahmen nur für Notfallzugriffskonten. Ohne Entra ID P1 die Sicherheitsstandards aktivieren.') }
    @{ id = 'tenant.mfa-admins'; area = 'ConditionalAccess'; severity = 'High'; cis = '5.2.2.1'; scuba = $null
        learnUrl = "$script:GapsioTenantLearn/identity/conditional-access/policy-old-require-mfa-admin"
        title = @('MFA is required for administrative roles', 'MFA ist für administrative Rollen erforderlich')
        rationale = @('Privileged accounts are the most valuable target; every privileged directory role must be covered by an MFA policy.', 'Privilegierte Konten sind das wertvollste Ziel; jede privilegierte Verzeichnisrolle muss von einer MFA-Richtlinie erfasst sein.')
        fix = @('Require MFA in an enabled Conditional Access policy that targets all users or the privileged directory roles (Global, Privileged Role, Security, Exchange, SharePoint, User, Helpdesk, Billing, Application, Authentication, Conditional Access administrators).', 'MFA in einer aktiven Conditional-Access-Richtlinie verlangen, die alle Benutzer oder die privilegierten Verzeichnisrollen erfasst (Global-, Privilegierter-Rollen-, Sicherheits-, Exchange-, SharePoint-, Benutzer-, Helpdesk-, Abrechnungs-, Anwendungs-, Authentifizierungs- und Conditional-Access-Administratoren).') }
    @{ id = 'tenant.phishing-resistant-admins'; area = 'ConditionalAccess'; severity = 'Medium'; cis = '5.2.2.5'; scuba = 'MS.AAD.3.6v1'
        learnUrl = "$script:GapsioTenantLearn/identity/conditional-access/policy-admin-phish-resistant-mfa"
        title = @('Phishing-resistant MFA is required for administrators', 'Phishing-resistente MFA ist für Administratoren erforderlich')
        rationale = @('Push, OTP and SMS can be phished by adversary-in-the-middle kits; FIDO2 keys, passkeys, Windows Hello for Business and certificates cannot.', 'Push, OTP und SMS lassen sich mit Adversary-in-the-Middle-Kits abphishen; FIDO2-Schlüssel, Passkeys, Windows Hello for Business und Zertifikate nicht.')
        fix = @('Require the authentication strength Phishing-resistant MFA in an enabled Conditional Access policy for the privileged directory roles.', 'In einer aktiven Conditional-Access-Richtlinie für die privilegierten Verzeichnisrollen die Authentifizierungsstärke Phishing-resistente MFA verlangen.') }
    @{ id = 'tenant.security-defaults'; area = 'ConditionalAccess'; severity = 'Medium'; cis = $null; scuba = $null
        learnUrl = "$script:GapsioTenantLearn/fundamentals/security-defaults"
        title = @('Security defaults or Conditional Access protect the tenant', 'Sicherheitsstandards oder Conditional Access schützen den Mandanten')
        rationale = @('A tenant needs one of the two: security defaults (free, all or nothing) or enabled Conditional Access policies (Entra ID P1). With neither, nothing enforces MFA or blocks legacy authentication.', 'Ein Mandant braucht eins von beiden: Sicherheitsstandards (kostenlos, alles oder nichts) oder aktive Conditional-Access-Richtlinien (Entra ID P1). Ohne beides erzwingt nichts MFA oder blockiert Legacy-Authentifizierung.')
        fix = @('With Entra ID P1: configure Conditional Access (the checks on this page). Without P1: enable security defaults.', 'Mit Entra ID P1: Conditional Access einrichten (die Prüfungen auf dieser Seite). Ohne P1: Sicherheitsstandards aktivieren.') }
    @{ id = 'tenant.user-risk-policy'; area = 'ConditionalAccess'; severity = 'Medium'; cis = '5.2.2.6'; scuba = 'MS.AAD.2.1v2'
        learnUrl = "$script:GapsioTenantLearn/identity/conditional-access/policy-risk-based-user"
        title = @('High user risk is remediated or blocked', 'Hohes Benutzerrisiko wird behoben oder blockiert')
        rationale = @('Entra ID Protection rates users with leaked credentials or attacker behaviour as high risk; without a policy that risk has no consequence. Needs Entra ID P2.', 'Entra ID Protection stuft Benutzer mit geleakten Anmeldedaten oder Angreiferverhalten als hohes Risiko ein; ohne Richtlinie bleibt das folgenlos. Erfordert Entra ID P2.')
        fix = @('Create an enabled Conditional Access policy for all users with user risk High that requires a secure password change (or risk remediation) or blocks access.', 'Eine aktive Conditional-Access-Richtlinie für alle Benutzer mit Benutzerrisiko Hoch anlegen, die eine sichere Passwortänderung (oder Risikobehebung) verlangt oder den Zugriff blockiert.') }
    @{ id = 'tenant.signin-risk-policy'; area = 'ConditionalAccess'; severity = 'Medium'; cis = '5.2.2.7'; scuba = 'MS.AAD.2.3v2'
        learnUrl = "$script:GapsioTenantLearn/identity/conditional-access/policy-risk-based-sign-in"
        title = @('High sign-in risk requires MFA or is blocked', 'Hohes Anmelderisiko verlangt MFA oder wird blockiert')
        rationale = @('Sign-ins from anonymising networks, unfamiliar locations or token replay are rated risky; a policy turns that rating into a challenge or a block. Needs Entra ID P2.', 'Anmeldungen aus Anonymisierungsnetzen, von unbekannten Orten oder mit wiederverwendeten Tokens werden als riskant bewertet; erst eine Richtlinie macht daraus eine Abfrage oder Sperre. Erfordert Entra ID P2.')
        fix = @('Create an enabled Conditional Access policy for all users with sign-in risk High (CIS: High and Medium) that requires MFA or blocks access.', 'Eine aktive Conditional-Access-Richtlinie für alle Benutzer mit Anmelderisiko Hoch (CIS: Hoch und Mittel) anlegen, die MFA verlangt oder den Zugriff blockiert.') }
    @{ id = 'tenant.device-code-blocked'; area = 'ConditionalAccess'; severity = 'Medium'; cis = '5.2.2.12'; scuba = 'MS.AAD.3.9v1'
        learnUrl = "$script:GapsioTenantLearn/identity/conditional-access/policy-block-authentication-flows"
        title = @('Device code flow is blocked', 'Gerätecode-Flow ist blockiert')
        rationale = @('Device code phishing lets an attacker obtain tokens when a user enters a code on microsoft.com/devicelogin; most organisations never need the flow.', 'Beim Gerätecode-Phishing erhält ein Angreifer Tokens, sobald ein Benutzer einen Code auf microsoft.com/devicelogin eingibt; die meisten Organisationen brauchen den Flow nie.')
        fix = @('Create an enabled Conditional Access policy for all users and all resources with the condition Authentication flows = Device code flow and the grant control Block access; exclude only the accounts that need it.', 'Eine aktive Conditional-Access-Richtlinie für alle Benutzer und alle Ressourcen mit der Bedingung Authentifizierungsflüsse = Gerätecode-Flow und der Gewährung Zugriff blockieren anlegen; nur Konten ausnehmen, die ihn brauchen.') }
    @{ id = 'tenant.user-consent-restricted'; area = 'Authorization'; severity = 'Medium'; cis = '5.1.5.1'; scuba = 'MS.AAD.5.2v1'
        learnUrl = "$script:GapsioTenantLearn/identity/enterprise-apps/configure-user-consent"
        title = @('Users cannot consent to applications', 'Benutzer können Anwendungen nicht zustimmen')
        rationale = @('Consent phishing gets malicious apps delegated access to mail and files; only administrators should grant consent.', 'Über Consent-Phishing erhalten bösartige Apps delegierten Zugriff auf E-Mails und Dateien; nur Administratoren sollten zustimmen.')
        fix = @('Set Enterprise applications > Consent and permissions > User consent settings to Do not allow user consent.', 'Unter Unternehmensanwendungen > Zustimmung und Berechtigungen > Benutzereinwilligungseinstellungen die Option Benutzereinwilligung nicht zulassen wählen.') }
    @{ id = 'tenant.admin-consent-workflow'; area = 'Authorization'; severity = 'Low'; cis = '5.1.5.2'; scuba = 'MS.AAD.5.3v1'
        learnUrl = "$script:GapsioTenantLearn/identity/enterprise-apps/configure-admin-consent-workflow"
        title = @('Admin consent workflow is enabled', 'Workflow für Administratoreinwilligung ist aktiviert')
        rationale = @('When users cannot consent, they need a way to request apps – otherwise they look for workarounds.', 'Wenn Benutzer nicht zustimmen dürfen, brauchen sie einen Weg, Apps anzufordern – sonst suchen sie Umwege.')
        fix = @('Enable Enterprise applications > Admin consent settings > Users can request admin consent to apps they are unable to consent to, and name reviewers.', 'Unter Unternehmensanwendungen > Einstellungen für die Administratoreinwilligung die Option Benutzer können Administratoreinwilligung anfordern aktivieren und Prüfer benennen.') }
    @{ id = 'tenant.users-cannot-register-apps'; area = 'Authorization'; severity = 'Medium'; cis = '5.1.2.2'; scuba = 'MS.AAD.5.1v1'
        learnUrl = "$script:GapsioTenantLearn/fundamentals/users-default-permissions"
        title = @('Users cannot register applications', 'Benutzer können keine Anwendungen registrieren')
        rationale = @('App registrations owned by ordinary users become unmanaged identities with secrets and permissions.', 'App-Registrierungen normaler Benutzer werden zu unverwalteten Identitäten mit Geheimnissen und Berechtigungen.')
        fix = @('Set Users > User settings > Users can register applications to No; delegate with the Application Developer role.', 'Unter Benutzer > Benutzereinstellungen die Option Benutzer können Anwendungen registrieren auf Nein setzen; per Rolle Anwendungsentwickler delegieren.') }
    @{ id = 'tenant.users-cannot-create-tenants'; area = 'Authorization'; severity = 'Low'; cis = '5.1.2.3'; scuba = $null
        learnUrl = "$script:GapsioTenantLearn/fundamentals/users-default-permissions"
        title = @('Non-admin users cannot create tenants', 'Benutzer ohne Adminrolle können keine Mandanten erstellen')
        rationale = @('Tenants created by users are outside your governance, but the users become their Global Administrators.', 'Von Benutzern erstellte Mandanten liegen außerhalb Ihrer Governance, die Benutzer werden aber deren Globale Administratoren.')
        fix = @('Set Users > User settings > Restrict non-admin users from creating tenants to Yes.', 'Unter Benutzer > Benutzereinstellungen die Option Erstellen von Mandanten durch Benutzer ohne Administratorrechte einschränken auf Ja setzen.') }
    @{ id = 'tenant.users-cannot-create-security-groups'; area = 'Authorization'; severity = 'Low'; cis = $null; scuba = $null
        learnUrl = "$script:GapsioTenantLearn/fundamentals/users-default-permissions"
        title = @('Users cannot create security groups', 'Benutzer können keine Sicherheitsgruppen erstellen')
        rationale = @('Security groups grant access to apps, policies and data; groups created by users are hard to govern.', 'Sicherheitsgruppen steuern Zugriff auf Apps, Richtlinien und Daten; von Benutzern erstellte Gruppen sind schwer zu steuern.')
        fix = @('Set Groups > General > Users can create security groups in Azure portals, API or PowerShell to No.', 'Unter Gruppen > Allgemein die Option Benutzer können Sicherheitsgruppen erstellen auf Nein setzen.') }
    @{ id = 'tenant.guest-access-restricted'; area = 'Authorization'; severity = 'Medium'; cis = '5.1.6.2'; scuba = 'MS.AAD.8.1v1'
        learnUrl = "$script:GapsioTenantLearn/identity/users/users-restrict-guest-permissions"
        title = @('Guest user access is restricted', 'Gastbenutzerzugriff ist eingeschränkt')
        rationale = @('With the same access as members, guests can enumerate users, groups and the directory.', 'Mit denselben Rechten wie Mitglieder können Gäste Benutzer, Gruppen und das Verzeichnis auslesen.')
        fix = @('Set External Identities > External collaboration settings > Guest user access to limited access or most restrictive.', 'Unter Externe Identitäten > Einstellungen für externe Zusammenarbeit den Gastbenutzerzugriff auf eingeschränkt oder am stärksten eingeschränkt setzen.') }
    @{ id = 'tenant.guest-invites-restricted'; area = 'Authorization'; severity = 'Low'; cis = '5.1.6.3'; scuba = 'MS.AAD.8.2v1'
        learnUrl = "$script:GapsioTenantLearn/external-id/external-collaboration-settings-configure"
        title = @('Only admins and Guest Inviters can invite guests', 'Nur Admins und Gasteinladende können Gäste einladen')
        rationale = @('When every user (or every guest) can invite, external accounts enter the tenant without review.', 'Wenn jeder Benutzer (oder jeder Gast) einladen darf, kommen externe Konten ungeprüft in den Mandanten.')
        fix = @('Set External collaboration settings > Guest invite settings to Only users assigned to specific admin roles can invite guest users.', 'Unter Einstellungen für externe Zusammenarbeit > Einstellungen für Gasteinladungen die Option Nur Benutzer mit bestimmten Administratorrollen können Gäste einladen wählen.') }
    @{ id = 'tenant.global-admin-count'; area = 'Roles'; severity = 'High'; cis = '1.1.3'; scuba = 'MS.AAD.7.1v1'
        learnUrl = "$script:GapsioTenantLearn/identity/role-based-access-control/best-practices"
        title = @('Between two and four Global Administrators', 'Zwischen zwei und vier Globale Administratoren')
        rationale = @('One Global Administrator is a single point of failure, many are a large attack surface. CIS asks for 2–4 (SCuBA allows up to 8); PIM-eligible assignments count.', 'Ein Globaler Administrator ist ein Single Point of Failure, viele sind eine große Angriffsfläche. CIS verlangt 2–4 (SCuBA erlaubt bis 8); PIM-berechtigte Zuweisungen zählen mit.')
        fix = @('Reduce Global Administrators to two to four (including emergency access accounts) and use less privileged roles for daily work.', 'Globale Administratoren auf zwei bis vier reduzieren (einschließlich Notfallzugriffskonten) und für die tägliche Arbeit weniger privilegierte Rollen nutzen.') }
    @{ id = 'tenant.authenticator-context'; area = 'AuthenticationMethods'; severity = 'Medium'; cis = '5.2.3.1'; scuba = 'MS.AAD.3.3v2'
        learnUrl = "$script:GapsioTenantLearn/identity/authentication/how-to-mfa-number-match"
        title = @('Microsoft Authenticator protects against MFA fatigue', 'Microsoft Authenticator schützt vor MFA-Fatigue')
        rationale = @('Showing the requesting application and the sign-in location (number matching is enforced by Microsoft) lets users spot prompts they did not start.', 'Die Anzeige der anfragenden Anwendung und des Anmeldeorts (Nummernabgleich erzwingt Microsoft) lässt Benutzer Anfragen erkennen, die sie nicht ausgelöst haben.')
        fix = @('In Authentication methods > Microsoft Authenticator > Configure, enable Show application name and Show geographic location for all users.', 'Unter Authentifizierungsmethoden > Microsoft Authenticator > Konfigurieren die Optionen Anwendungsname anzeigen und Geografischen Standort anzeigen für alle Benutzer aktivieren.') }
    @{ id = 'tenant.weak-methods-disabled'; area = 'AuthenticationMethods'; severity = 'Medium'; cis = '5.2.3.5'; scuba = 'MS.AAD.3.5v2'
        learnUrl = "$script:GapsioTenantLearn/identity/authentication/concept-authentication-methods-manage"
        title = @('SMS and voice call are disabled as authentication methods', 'SMS und Sprachanruf sind als Authentifizierungsmethoden deaktiviert')
        rationale = @('SMS and voice codes can be intercepted (SIM swap, SS7) and phished.', 'SMS- und Sprachcodes lassen sich abfangen (SIM-Swap, SS7) und abphishen.')
        fix = @('Disable SMS and Voice call in the authentication methods policy (and migrate the legacy MFA/SSPR settings).', 'SMS und Sprachanruf in der Richtlinie für Authentifizierungsmethoden deaktivieren (und die Legacy-MFA/SSPR-Einstellungen migrieren).') }
    @{ id = 'tenant.report-suspicious-activity'; area = 'AuthenticationMethods'; severity = 'Low'; cis = $null; scuba = $null
        learnUrl = "$script:GapsioTenantLearn/identity/authentication/howto-mfa-mfasettings"
        title = @('Users can report suspicious MFA prompts', 'Benutzer können verdächtige MFA-Anfragen melden')
        rationale = @('A reported prompt raises the user risk and tells the security team about an attack in progress.', 'Eine gemeldete Anfrage erhöht das Benutzerrisiko und zeigt dem Sicherheitsteam einen laufenden Angriff.')
        fix = @('Enable Authentication methods > Settings > Report suspicious activity for all users.', 'Unter Authentifizierungsmethoden > Einstellungen die Option Verdächtige Aktivitäten melden für alle Benutzer aktivieren.') }
)

function Get-GapsioTenantCatalog { $script:GapsioTenantCatalog }

function Get-GapsioTenantSource {
    <#
    .SYNOPSIS
    Reads one Graph source. Returns @{ ok; data; error } – error is the reason shown with Unknown results.
    -Quiet: no run warning (for sources that are optional by licence, e.g. PIM).
    #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Context, [switch]$All, [switch]$Quiet)
    try { [pscustomobject]@{ ok = $true; data = (Invoke-GapsioGraph -Path $Path -All:$All); error = $null } }
    catch {
        $msg = Get-GapsioErrorText -Exception $_.Exception -Context $Context
        if (-not $Quiet) { Add-GapsioWarning "${Context}: $msg" }
        [pscustomobject]@{ ok = $false; data = $null; error = $msg }
    }
}

function Get-GapsioTenantList {
    # Property as a string array (empty when missing); also splits comma-separated enum flags like transferMethods.
    param($Object, [string]$Name)
    @(@(Get-GapsioProp $Object $Name) | Where-Object { $null -ne $_ -and "$_" -ne '' } | ForEach-Object { "$_" -split '\s*,\s*' } | Where-Object { $_ })
}

function Get-GapsioTenantCaFacts {
    <#
    .SYNOPSIS
    Normalises a Conditional Access policy into the facts the checks need.
    #>
    param($Policy)
    $c = Get-GapsioProp $Policy 'conditions'
    $u = Get-GapsioProp $c 'users'
    $a = Get-GapsioProp $c 'applications'
    $g = Get-GapsioProp $Policy 'grantControls'
    $strength = Get-GapsioProp $g 'authenticationStrength'
    $controls = @(Get-GapsioTenantList $g 'builtInControls')
    $strengthId = [string](Get-GapsioProp $strength 'id')
    $modes = @(Get-GapsioTenantList $strength 'allowedCombinations')
    $phish = $strengthId -eq $script:GapsioTenantPhishingResistantStrength -or ($modes.Count -gt 0 -and @($modes | Where-Object { $_ -notin $script:GapsioTenantPhishingResistantModes }).Count -eq 0)
    $operator = [string](Get-GapsioProp $g 'operator')
    $nGrant = $controls.Count + [int][bool]$strengthId
    $locations = Get-GapsioProp $c 'locations'
    $inclLoc = @(Get-GapsioTenantList $locations 'includeLocations')
    [pscustomobject]@{
        name            = [string](Get-GapsioProp $Policy 'displayName')
        state           = [string](Get-GapsioProp $Policy 'state')
        enabled         = [string](Get-GapsioProp $Policy 'state') -eq 'enabled'
        allUsers        = @(Get-GapsioTenantList $u 'includeUsers') -contains 'All'
        includeRoles    = @(Get-GapsioTenantList $u 'includeRoles')
        excludeRoles    = @(Get-GapsioTenantList $u 'excludeRoles')
        excludeUsers    = @(Get-GapsioTenantList $u 'excludeUsers').Count + [int][bool](Get-GapsioProp $u 'excludeGuestsOrExternalUsers')
        excludeGroups   = @(Get-GapsioTenantList $u 'excludeGroups').Count
        allApps         = @(Get-GapsioTenantList $a 'includeApplications') -contains 'All'
        clientAppTypes  = @(Get-GapsioTenantList $c 'clientAppTypes')
        transferMethods = @(Get-GapsioTenantList (Get-GapsioProp $c 'authenticationFlows') 'transferMethods')
        userRisk        = @(Get-GapsioTenantList $c 'userRiskLevels')
        signInRisk      = @(Get-GapsioTenantList $c 'signInRiskLevels')
        anyLocation     = $null -eq $locations -or $inclLoc.Count -eq 0 -or $inclLoc -contains 'All'
        anyPlatform     = $null -eq (Get-GapsioProp $c 'platforms')
        block           = $controls -contains 'block'
        # MFA counts only when it is not one alternative among others (operator OR with e.g. compliant device)
        mfa             = ($controls -contains 'mfa' -or [bool]$strengthId) -and ($operator -ne 'OR' -or $nGrant -le 1)
        phishResistant  = $phish -and ($operator -ne 'OR' -or $nGrant -le 1)
        passwordChange  = $controls -contains 'passwordChange' -or $controls -contains 'riskRemediation'
    }
}

function Format-GapsioTenantPolicies {
    # "Name (excludes 2 user(s), 1 group(s))" for a list of CA facts – the exclusions are what auditors ask about.
    param([object[]]$Facts, [ValidateSet('en', 'de')][string]$Lang = 'en')
    (@($Facts | Where-Object { $_ } | ForEach-Object {
                $ex = @()
                if ($_.excludeUsers) { $ex += $(if ($Lang -eq 'de') { "$($_.excludeUsers) Benutzer" } else { "$($_.excludeUsers) user(s)" }) }
                if ($_.excludeGroups) { $ex += $(if ($Lang -eq 'de') { "$($_.excludeGroups) Gruppe(n)" } else { "$($_.excludeGroups) group(s)" }) }
                if ($_.excludeRoles.Count) { $ex += $(if ($Lang -eq 'de') { "$($_.excludeRoles.Count) Rolle(n)" } else { "$($_.excludeRoles.Count) role(s)" }) }
                if ($ex) { "'$($_.name)' ($(if ($Lang -eq 'de') { 'nimmt aus' } else { 'excludes' }) $($ex -join ', '))" } else { "'$($_.name)'" }
            }) -join '; ')
}

function New-GapsioTenantCheck {
    param([Parameter(Mandatory)][string]$Id, [Parameter(Mandatory)][ValidateSet('Pass', 'Fail', 'Unknown')][string]$Result, [string]$En, [string]$De)
    $c = $script:GapsioTenantCatalog | Where-Object { $_.id -eq $Id } | Select-Object -First 1
    if (-not $c) { throw "Unknown tenant check '$Id'." }
    $title = New-GapsioText -En $c.title[0] -De $c.title[1]
    [pscustomobject][ordered]@{
        key        = Get-GapsioHash "tenant|check|$Id"
        fp         = Get-GapsioHash "$Result|$En"
        label      = $title
        state      = $Result
        checkId    = $Id
        result     = $Result
        severity   = $c.severity
        area       = $c.area
        title      = $title
        rationale  = New-GapsioText -En $c.rationale[0] -De $c.rationale[1]
        fix        = New-GapsioText -En $c.fix[0] -De $c.fix[1]
        evidence   = New-GapsioText -En $En -De $De
        references = [ordered]@{ cis = $c.cis; scuba = $c.scuba }
        learnUrl   = $c.learnUrl
    }
}

function Get-GapsioTenantChecks {
    <#
    .SYNOPSIS
    Evaluates the baseline checks on the sources read by Get-GapsioTenantSources. Pure function (no Graph calls), so
    the evaluation can be tested with fixtures. Returns one object per catalogue entry, in catalogue order.
    #>
    param([Parameter(Mandatory)]$Sources)
    $out = [System.Collections.Generic.List[object]]::new()
    $add = { param($id, $res, $en, $de) $out.Add((New-GapsioTenantCheck -Id $id -Result $res -En $en -De $de)) }
    $unknown = { param($id, $src, $what) $out.Add((New-GapsioTenantCheck -Id $id -Result 'Unknown' -En "Could not read $($what[0]): $($src.error)" -De "$($what[1]) konnte nicht gelesen werden: $($src.error)")) }

    $ca = $Sources.ca; $sd = $Sources.securityDefaults; $az = $Sources.authorization; $acr = $Sources.adminConsent
    $am = $Sources.authMethods; $gaA = $Sources.globalAdmins; $gaE = $Sources.globalAdminsEligible
    $caWhat = @('the Conditional Access policies (Policy.Read.All)', 'Die Conditional-Access-Richtlinien (Policy.Read.All)')
    $policies = @(if ($ca.ok) { @($ca.data) | Where-Object { $_ } | ForEach-Object { Get-GapsioTenantCaFacts $_ } })
    $sdOn = if ($sd.ok) { [bool](Get-GapsioProp $sd.data 'isEnabled') } else { $null }
    $base = { param($p) $p.allUsers -and $p.allApps }
    # Evidence for a CA requirement: the enabled policies that meet it, or the report-only/disabled ones that would.
    $caEvidence = {
        param([object[]]$Match)
        $on = @($Match | Where-Object { $_.enabled }); $off = @($Match | Where-Object { -not $_.enabled })
        if ($on) { return @("Enforced by $(Format-GapsioTenantPolicies $on).", "Erzwungen durch $(Format-GapsioTenantPolicies $on -Lang de).") }
        $en = "No enabled Conditional Access policy meets the requirement ($($policies.Count) policies read)."
        $de = "Keine aktive Conditional-Access-Richtlinie erfüllt die Anforderung ($($policies.Count) Richtlinien gelesen)."
        if ($off) {
            $en += " Report-only or disabled policies do not count: $((@($off | ForEach-Object { "'$($_.name)' ($($_.state))" })) -join '; ')."
            $de += " Nur-Bericht- oder deaktivierte Richtlinien zählen nicht: $((@($off | ForEach-Object { "'$($_.name)' ($($_.state))" })) -join '; ')."
        }
        @($en, $de)
    }

    # Legacy authentication: Exchange ActiveSync and other clients blocked (in one policy or two)
    if (-not $ca.ok) { & $unknown 'tenant.legacy-auth-blocked' $ca $caWhat }
    else {
        $eas = @($policies | Where-Object { (& $base $_) -and $_.block -and ($_.clientAppTypes -contains 'exchangeActiveSync' -or $_.clientAppTypes -contains 'easSupported') })
        $oth = @($policies | Where-Object { (& $base $_) -and $_.block -and $_.clientAppTypes -contains 'other' })
        $ok = @($eas | Where-Object enabled).Count -gt 0 -and @($oth | Where-Object enabled).Count -gt 0
        $ev = & $caEvidence @(@($eas) + @($oth) | Sort-Object name -Unique)
        if (-not $ok -and (@($eas | Where-Object enabled).Count -or @($oth | Where-Object enabled).Count)) {
            $ev = @("$($ev[0]) Only $(if (@($eas | Where-Object enabled).Count) { 'Exchange ActiveSync' } else { 'other clients' }) is blocked.", "$($ev[1]) Blockiert ist nur $(if (@($eas | Where-Object enabled).Count) { 'Exchange ActiveSync' } else { 'Andere Clients' }).")
        }
        & $add 'tenant.legacy-auth-blocked' $(if ($ok) { 'Pass' } else { 'Fail' }) $ev[0] $ev[1]
    }

    # MFA for all users
    $mfaAll = @($policies | Where-Object { (& $base $_) -and $_.mfa -and -not $_.userRisk -and -not $_.signInRisk -and $_.anyLocation -and $_.anyPlatform })
    if ($sdOn) { & $add 'tenant.mfa-all-users' 'Pass' 'Security defaults are enabled: every user has to register for and use MFA.' 'Die Sicherheitsstandards sind aktiviert: Jeder Benutzer muss MFA registrieren und verwenden.' }
    elseif (-not $ca.ok) { & $unknown 'tenant.mfa-all-users' $ca $caWhat }
    else { $ev = & $caEvidence $mfaAll; & $add 'tenant.mfa-all-users' $(if (@($mfaAll | Where-Object enabled).Count) { 'Pass' } else { 'Fail' }) $ev[0] $ev[1] }

    # MFA / phishing-resistant MFA for privileged roles
    $roleCheck = {
        param([string]$id, [scriptblock]$grant)
        $covering = @{}; $missing = @()
        foreach ($r in $script:GapsioTenantPrivilegedRoles.Keys) {
            $hit = @($policies | Where-Object { $_.enabled -and $_.allApps -and ($_.allUsers -or $_.includeRoles -contains $r) -and $_.excludeRoles -notcontains $r -and -not $_.userRisk -and -not $_.signInRisk -and (& $grant $_) })
            if ($hit) { foreach ($p in $hit) { $covering[$p.name] = $p } } else { $missing += $script:GapsioTenantPrivilegedRoles[$r] }
        }
        if (-not $missing) { & $add $id 'Pass' "All $($script:GapsioTenantPrivilegedRoles.Count) privileged roles are covered by $(Format-GapsioTenantPolicies @($covering.Values))." "Alle $($script:GapsioTenantPrivilegedRoles.Count) privilegierten Rollen sind erfasst durch $(Format-GapsioTenantPolicies @($covering.Values) -Lang de)." }
        else { & $add $id 'Fail' "Not covered by an enabled policy: $($missing -join ', ')." "Von keiner aktiven Richtlinie erfasst: $($missing -join ', ')." }
    }
    if ($sdOn) { & $add 'tenant.mfa-admins' 'Pass' 'Security defaults are enabled: administrators have to use MFA at every sign-in.' 'Die Sicherheitsstandards sind aktiviert: Administratoren müssen bei jeder Anmeldung MFA verwenden.' }
    elseif (-not $ca.ok) { & $unknown 'tenant.mfa-admins' $ca $caWhat }
    else { & $roleCheck 'tenant.mfa-admins' { param($p) $p.mfa } }
    if (-not $ca.ok) { & $unknown 'tenant.phishing-resistant-admins' $ca $caWhat }
    else { & $roleCheck 'tenant.phishing-resistant-admins' { param($p) $p.phishResistant } }

    # Security defaults vs Conditional Access
    if (-not $sd.ok) { & $unknown 'tenant.security-defaults' $sd @('the security defaults policy (Policy.Read.All)', 'Die Richtlinie der Sicherheitsstandards (Policy.Read.All)') }
    elseif ($sdOn) { & $add 'tenant.security-defaults' 'Pass' 'Security defaults are enabled (Conditional Access cannot be used at the same time).' 'Die Sicherheitsstandards sind aktiviert (Conditional Access ist gleichzeitig nicht nutzbar).' }
    elseif (-not $ca.ok) { & $unknown 'tenant.security-defaults' $ca $caWhat }
    else {
        $n = @($policies | Where-Object enabled).Count
        if ($n) { & $add 'tenant.security-defaults' 'Pass' "Security defaults are off; $n Conditional Access policies are enabled." "Die Sicherheitsstandards sind aus; $n Conditional-Access-Richtlinien sind aktiv." }
        else { & $add 'tenant.security-defaults' 'Fail' "Security defaults are off and no Conditional Access policy is enabled ($($policies.Count) report-only or disabled)." "Die Sicherheitsstandards sind aus und keine Conditional-Access-Richtlinie ist aktiv ($($policies.Count) nur Bericht oder deaktiviert)." }
    }

    # Risk policies (Entra ID P2)
    $p2 = @(' Risk-based policies need Entra ID P2.', ' Risikobasierte Richtlinien erfordern Entra ID P2.')
    if (-not $ca.ok) { & $unknown 'tenant.user-risk-policy' $ca $caWhat; & $unknown 'tenant.signin-risk-policy' $ca $caWhat }
    else {
        $ur = @($policies | Where-Object { (& $base $_) -and $_.userRisk -contains 'high' -and ($_.block -or $_.passwordChange) })
        $ev = & $caEvidence $ur; $pass = @($ur | Where-Object enabled).Count -gt 0
        & $add 'tenant.user-risk-policy' $(if ($pass) { 'Pass' } else { 'Fail' }) "$($ev[0])$(if (-not $pass) { $p2[0] })" "$($ev[1])$(if (-not $pass) { $p2[1] })"
        $sr = @($policies | Where-Object { (& $base $_) -and $_.signInRisk -contains 'high' -and ($_.block -or $_.mfa) })
        $ev = & $caEvidence $sr; $pass = @($sr | Where-Object enabled).Count -gt 0
        if ($pass -and -not @($sr | Where-Object { $_.enabled -and $_.signInRisk -contains 'medium' })) { $ev = @("$($ev[0]) Medium sign-in risk is not included (CIS asks for High and Medium).", "$($ev[1]) Mittleres Anmelderisiko ist nicht enthalten (CIS verlangt Hoch und Mittel).") }
        & $add 'tenant.signin-risk-policy' $(if ($pass) { 'Pass' } else { 'Fail' }) "$($ev[0])$(if (-not $pass) { $p2[0] })" "$($ev[1])$(if (-not $pass) { $p2[1] })"
    }

    # Device code flow
    if (-not $ca.ok) { & $unknown 'tenant.device-code-blocked' $ca $caWhat }
    else {
        $dc = @($policies | Where-Object { (& $base $_) -and $_.block -and $_.transferMethods -contains 'deviceCodeFlow' })
        $ev = & $caEvidence $dc
        & $add 'tenant.device-code-blocked' $(if (@($dc | Where-Object enabled).Count) { 'Pass' } else { 'Fail' }) $ev[0] $ev[1]
    }

    # Authorization policy (v1.0 returns the object; tolerate a collection)
    $azWhat = @('the authorization policy (Policy.Read.All)', 'Die Autorisierungsrichtlinie (Policy.Read.All)')
    $authz = if ($az.ok) { $v = Get-GapsioProp $az.data 'value'; if ($null -ne $v) { @($v)[0] } else { $az.data } } else { $null }
    $perm = Get-GapsioProp $authz 'defaultUserRolePermissions'
    if (-not $az.ok) { & $unknown 'tenant.user-consent-restricted' $az $azWhat }
    else {
        $grants = @(Get-GapsioTenantList $perm 'permissionGrantPoliciesAssigned' | Where-Object { $_ -match '^ManagePermissionGrantsForSelf\.' })
        if ($grants) { & $add 'tenant.user-consent-restricted' 'Fail' "Users can consent under: $($grants -join ', ')." "Benutzer können zustimmen über: $($grants -join ', ')." }
        else { & $add 'tenant.user-consent-restricted' 'Pass' 'No user consent policy is assigned to the default user role.' 'Der Standardbenutzerrolle ist keine Richtlinie für Benutzereinwilligung zugewiesen.' }
    }
    if (-not $acr.ok) { & $unknown 'tenant.admin-consent-workflow' $acr @('the admin consent request policy (Policy.Read.All)', 'Die Richtlinie für Administratoreinwilligungsanfragen (Policy.Read.All)') }
    elseif (Get-GapsioProp $acr.data 'isEnabled') { & $add 'tenant.admin-consent-workflow' 'Pass' "The admin consent workflow is enabled with $(@(Get-GapsioProp $acr.data 'reviewers' | Where-Object { $_ }).Count) reviewer scope(s)." "Der Workflow für Administratoreinwilligung ist mit $(@(Get-GapsioProp $acr.data 'reviewers' | Where-Object { $_ }).Count) Prüferbereich(en) aktiviert." }
    else { & $add 'tenant.admin-consent-workflow' 'Fail' 'The admin consent workflow is disabled.' 'Der Workflow für Administratoreinwilligung ist deaktiviert.' }
    foreach ($flag in @(
            @{ id = 'tenant.users-cannot-register-apps'; prop = 'allowedToCreateApps'; en = 'Users can register applications'; de = 'Benutzer können Anwendungen registrieren' }
            @{ id = 'tenant.users-cannot-create-tenants'; prop = 'allowedToCreateTenants'; en = 'Non-admin users can create tenants'; de = 'Benutzer ohne Adminrolle können Mandanten erstellen' }
            @{ id = 'tenant.users-cannot-create-security-groups'; prop = 'allowedToCreateSecurityGroups'; en = 'Users can create security groups'; de = 'Benutzer können Sicherheitsgruppen erstellen' })) {
        $v = Get-GapsioProp $perm $flag.prop
        if (-not $az.ok) { & $unknown $flag.id $az $azWhat }
        elseif ($null -eq $v) { & $add $flag.id 'Unknown' "The authorization policy did not return $($flag.prop)." "Die Autorisierungsrichtlinie lieferte $($flag.prop) nicht." }
        else { & $add $flag.id $(if ([bool]$v) { 'Fail' } else { 'Pass' }) "$($flag.en): $(if ([bool]$v) { 'yes' } else { 'no' }) ($($flag.prop) = $(([bool]$v).ToString().ToLowerInvariant()))." "$($flag.de): $(if ([bool]$v) { 'ja' } else { 'nein' }) ($($flag.prop) = $(([bool]$v).ToString().ToLowerInvariant()))." }
    }
    if (-not $az.ok) { & $unknown 'tenant.guest-access-restricted' $az $azWhat; & $unknown 'tenant.guest-invites-restricted' $az $azWhat }
    else {
        $gr = ([string](Get-GapsioProp $authz 'guestUserRoleId')).ToLowerInvariant()
        $grName = if ($script:GapsioTenantGuestRoles.ContainsKey($gr)) { $script:GapsioTenantGuestRoles[$gr] } else { $gr }
        if (-not $gr) { & $add 'tenant.guest-access-restricted' 'Unknown' 'The authorization policy did not return guestUserRoleId.' 'Die Autorisierungsrichtlinie lieferte guestUserRoleId nicht.' }
        else { & $add 'tenant.guest-access-restricted' $(if ($gr -in '2af84b1e-32c8-42b7-82bc-daa82404023b', '10dae51f-b6af-4016-8d66-8c2a99b929b3') { 'Pass' } else { 'Fail' }) "Guests get the role $grName." "Gäste erhalten die Rolle $grName." }
        $inv = [string](Get-GapsioProp $authz 'allowInvitesFrom')
        if (-not $inv) { & $add 'tenant.guest-invites-restricted' 'Unknown' 'The authorization policy did not return allowInvitesFrom.' 'Die Autorisierungsrichtlinie lieferte allowInvitesFrom nicht.' }
        else { & $add 'tenant.guest-invites-restricted' $(if ($inv -in 'adminsAndGuestInviters', 'none') { 'Pass' } else { 'Fail' }) "Guest invitations allowed from: $inv." "Gasteinladungen erlaubt von: $inv." }
    }

    # Global Administrators: active assignments plus PIM-eligible ones (when readable)
    if (-not $gaA.ok) { & $unknown 'tenant.global-admin-count' $gaA @('the Global Administrator assignments (RoleManagement.Read.Directory)', 'Die Zuweisungen der Rolle Globaler Administrator (RoleManagement.Read.Directory)') }
    else {
        $ids = @{}; $groups = 0
        foreach ($x in @(@($gaA.data) + @(if ($gaE.ok) { @($gaE.data) }) | Where-Object { $_ })) {
            $pid_ = [string](Get-GapsioProp $x 'principalId'); if (-not $pid_) { continue }
            if (-not $ids.ContainsKey($pid_) -and [string](Get-GapsioProp (Get-GapsioProp $x 'principal') '@odata.type') -match 'group$') { $groups++ }
            $ids[$pid_] = $true
        }
        $n = $ids.Count
        $act = @(@($gaA.data) | Where-Object { $_ }).Count
        $elig = if ($gaE.ok) { @(@($gaE.data) | Where-Object { $_ }).Count } else { $null }
        $en = "$n Global Administrator principal(s): $act active assignment(s)$(if ($null -ne $elig) { ", $elig PIM-eligible" })."
        $de = "$n Globale(r) Administrator(en): $act aktive Zuweisung(en)$(if ($null -ne $elig) { ", $elig PIM-berechtigt" })."
        if ($groups) { $en += " $groups of them are groups – their members count too."; $de += " Davon $groups Gruppe(n) – deren Mitglieder zählen ebenfalls." }
        if (-not $gaE.ok) { $en += ' PIM-eligible assignments could not be read (Entra ID P2 or permission) – only active assignments counted.'; $de += ' PIM-berechtigte Zuweisungen konnten nicht gelesen werden (Entra ID P2 oder Berechtigung) – nur aktive Zuweisungen gezählt.' }
        & $add 'tenant.global-admin-count' $(if ($n -ge 2 -and $n -le 4) { 'Pass' } else { 'Fail' }) $en $de
    }

    # Authentication methods policy
    $amWhat = @('the authentication methods policy (Policy.Read.All)', 'Die Richtlinie für Authentifizierungsmethoden (Policy.Read.All)')
    if (-not $am.ok) { foreach ($id in 'tenant.authenticator-context', 'tenant.weak-methods-disabled', 'tenant.report-suspicious-activity') { & $unknown $id $am $amWhat } }
    else {
        $cfg = @{}; foreach ($m in @(Get-GapsioProp $am.data 'authenticationMethodConfigurations' | Where-Object { $_ })) { $cfg[([string](Get-GapsioProp $m 'id')).ToLowerInvariant()] = $m }
        $auth = $cfg['microsoftauthenticator']
        if (-not $auth) { & $add 'tenant.authenticator-context' 'Unknown' 'The policy did not return the Microsoft Authenticator configuration.' 'Die Richtlinie lieferte die Konfiguration von Microsoft Authenticator nicht.' }
        elseif ([string](Get-GapsioProp $auth 'state') -ne 'enabled') { & $add 'tenant.authenticator-context' 'Pass' 'Microsoft Authenticator is disabled as a method, so no push prompts can be sent.' 'Microsoft Authenticator ist als Methode deaktiviert, es gibt also keine Push-Anfragen.' }
        else {
            $fs = Get-GapsioProp $auth 'featureSettings'
            $bad = @(foreach ($f in @(@{ p = 'displayAppInformationRequiredState'; en = 'application name'; de = 'Anwendungsname' }, @{ p = 'displayLocationInformationRequiredState'; en = 'geographic location'; de = 'geografischer Standort' })) {
                    $s = Get-GapsioProp $fs $f.p
                    $st = [string](Get-GapsioProp $s 'state'); if (-not $st) { $st = 'default' }
                    $tgt = [string](Get-GapsioProp (Get-GapsioProp $s 'includeTarget') 'id')
                    if ($st -ne 'enabled') { [pscustomobject]@{ en = "$($f.en): $st"; de = "$($f.de): $st" } }
                    elseif ($tgt -and $tgt -ne 'all_users') { [pscustomobject]@{ en = "$($f.en): only for group $tgt"; de = "$($f.de): nur für Gruppe $tgt" } }
                })
            if ($bad) { & $add 'tenant.authenticator-context' 'Fail' "Not enabled for all users – $(($bad.en) -join '; ')." "Nicht für alle Benutzer aktiviert – $(($bad.de) -join '; ')." }
            else { & $add 'tenant.authenticator-context' 'Pass' 'Application name and geographic location are shown for all users; number matching is enforced by Microsoft.' 'Anwendungsname und geografischer Standort werden allen Benutzern angezeigt; den Nummernabgleich erzwingt Microsoft.' }
        }
        $weak = @(foreach ($m in 'Sms', 'Voice') { $c = $cfg[$m.ToLowerInvariant()]; if ($c -and [string](Get-GapsioProp $c 'state') -eq 'enabled') { $m } })
        $mig = [string](Get-GapsioProp $am.data 'policyMigrationState')
        $migNote = if ($mig -and $mig -ne 'migrationComplete') { @(" The legacy MFA and SSPR policies are still in use (policyMigrationState = $mig) and can allow these methods too.", " Die Legacy-MFA- und SSPR-Richtlinien sind noch in Gebrauch (policyMigrationState = $mig) und können diese Methoden ebenfalls erlauben.") } else { @('', '') }
        if ($weak) { & $add 'tenant.weak-methods-disabled' 'Fail' "Enabled: $($weak -join ', ').$($migNote[0])" "Aktiviert: $($weak -join ', ').$($migNote[1])" }
        else { & $add 'tenant.weak-methods-disabled' 'Pass' "SMS and voice call are disabled in the authentication methods policy.$($migNote[0])" "SMS und Sprachanruf sind in der Richtlinie für Authentifizierungsmethoden deaktiviert.$($migNote[1])" }
        $rs = Get-GapsioProp $am.data 'reportSuspiciousActivitySettings'
        $rsState = [string](Get-GapsioProp $rs 'state'); if (-not $rsState) { $rsState = 'default' }
        $rsTgt = [string](Get-GapsioProp (Get-GapsioProp $rs 'includeTarget') 'id')
        if ($rsState -eq 'enabled' -and (-not $rsTgt -or $rsTgt -eq 'all_users')) { & $add 'tenant.report-suspicious-activity' 'Pass' 'Report suspicious activity is enabled for all users.' 'Verdächtige Aktivitäten melden ist für alle Benutzer aktiviert.' }
        elseif ($rsState -eq 'enabled') { & $add 'tenant.report-suspicious-activity' 'Fail' "Report suspicious activity is enabled only for group $rsTgt." "Verdächtige Aktivitäten melden ist nur für Gruppe $rsTgt aktiviert." }
        else { & $add 'tenant.report-suspicious-activity' 'Fail' "Report suspicious activity is $rsState (default means disabled)." "Verdächtige Aktivitäten melden ist $rsState (default bedeutet deaktiviert)." }
    }
    $out.ToArray()
}

function Get-GapsioTenantSecureScore {
    <#
    .SYNOPSIS
    Secure Score summary: current/max/percent, trend of the last 30 daily scores, comparison averages, the
    not-implemented controls with the most points open, and the controls whose latest state update is thirdParty
    (points granted without verification) or ignored (risk accepted).
    #>
    param($Scores, $Profiles)
    if (-not $Scores.ok) { return [ordered]@{ status = 'unavailable'; error = $Scores.error } }
    # One page of up to 30 daily scores (newest first); tolerate an already unwrapped array
    $raw = $Scores.data
    $items = if ($raw -and $raw -isnot [array] -and $raw.PSObject.Properties['value']) { @($raw.value) } else { @($raw) }
    $list = @($items | Where-Object { $_ } | Sort-Object { ConvertTo-GapsioUtc (Get-GapsioProp $_ 'createdDateTime') } -Descending)
    if (-not $list) { return [ordered]@{ status = 'empty'; error = $null } }
    $cur = $list[0]
    $pct = { param($s, $m) if ([double]$m -gt 0) { [math]::Round(100 * [double]$s / [double]$m, 1) } else { $null } }
    $history = @($list | Sort-Object { ConvertTo-GapsioUtc (Get-GapsioProp $_ 'createdDateTime') } | ForEach-Object {
            [ordered]@{ date = (ConvertTo-GapsioUtc (Get-GapsioProp $_ 'createdDateTime')).ToString('yyyy-MM-dd'); score = [math]::Round([double](Get-GapsioProp $_ 'currentScore'), 2); maxScore = [math]::Round([double](Get-GapsioProp $_ 'maxScore'), 2); percent = & $pct (Get-GapsioProp $_ 'currentScore') (Get-GapsioProp $_ 'maxScore') }
        })
    $byProfile = @{}
    if ($Profiles.ok) { foreach ($p in @($Profiles.data | Where-Object { $_ })) { $byProfile[[string](Get-GapsioProp $p 'id')] = $p } }
    $latestState = {
        param($p)
        $u = @(Get-GapsioProp $p 'controlStateUpdates' | Where-Object { $_ } | Sort-Object { $d = Get-GapsioProp $_ 'updatedDateTime'; if ($d) { ConvertTo-GapsioUtc $d } else { [datetime]::MinValue } } -Descending | Select-Object -First 1)
        if ($u) { $u[0] } else { $null }
    }
    $controls = [System.Collections.Generic.List[object]]::new()
    foreach ($cs in @(Get-GapsioProp $cur 'controlScores' | Where-Object { $_ })) {
        $name = [string](Get-GapsioProp $cs 'controlName')
        $p = $byProfile[$name]
        $upd = if ($p) { & $latestState $p } else { $null }
        $max = if ($p) { [double](Get-GapsioProp $p 'maxScore') } else { $null }
        $score = [double](Get-GapsioProp $cs 'score')
        $controls.Add([pscustomobject][ordered]@{
                controlName        = $name
                title              = $(if ($p -and (Get-GapsioProp $p 'title')) { [string](Get-GapsioProp $p 'title') } else { $name })
                category           = [string](Get-GapsioProp $cs 'controlCategory')
                service            = [string](Get-GapsioProp $p 'service')
                score              = [math]::Round($score, 2)
                maxScore           = $(if ($null -ne $max) { [math]::Round($max, 2) } else { $null })
                implementationCost = [string](Get-GapsioProp $p 'implementationCost')
                userImpact         = [string](Get-GapsioProp $p 'userImpact')
                actionUrl          = [string](Get-GapsioProp $p 'actionUrl')
                deprecated         = [bool](Get-GapsioProp $p 'deprecated')
                controlState       = $(if ($upd) { [string](Get-GapsioProp $upd 'state') } else { 'Default' })
                stateBy            = $(if ($upd) { [string](Get-GapsioProp $upd 'updatedBy') } else { $null })
                stateAt            = $(if ($upd -and (Get-GapsioProp $upd 'updatedDateTime')) { (ConvertTo-GapsioUtc (Get-GapsioProp $upd 'updatedDateTime')).ToString('o') } else { $null })
                stateComment       = $(if ($upd) { [string](Get-GapsioProp $upd 'comment') } else { $null })
            })
    }
    $thirdParty = @($controls | Where-Object { $_.controlState -ieq 'thirdParty' } | Sort-Object score -Descending)
    $ignored = @($controls | Where-Object { $_.controlState -ieq 'ignored' } | Sort-Object maxScore -Descending)
    $open = @($controls | Where-Object { $null -ne $_.maxScore -and $_.score -lt $_.maxScore -and -not $_.deprecated -and $_.controlState -inotin 'thirdParty', 'ignored' } |
            Sort-Object @{ Expression = { $_.maxScore - $_.score }; Descending = $true }, title | Select-Object -First 15)
    $first = $history[0]; $last = $history[-1]
    [ordered]@{
        status           = 'ok'
        error            = $null
        profilesError    = $(if (-not $Profiles.ok) { $Profiles.error } else { $null })
        date             = $last.date
        currentScore     = $last.score
        maxScore         = $last.maxScore
        percent          = $last.percent
        trendDays        = $history.Count
        trendDelta       = $(if ($history.Count -gt 1) { [math]::Round($last.score - $first.score, 2) } else { $null })
        activeUserCount  = Get-GapsioProp $cur 'activeUserCount'
        averages         = @(@(Get-GapsioProp $cur 'averageComparativeScores' | Where-Object { $_ }) | ForEach-Object { [ordered]@{ basis = [string](Get-GapsioProp $_ 'basis'); averageScore = [math]::Round([double](Get-GapsioProp $_ 'averageScore'), 2) } })
        history          = $history
        topControls      = $open
        thirdParty       = $thirdParty
        thirdPartyPoints = [math]::Round(($thirdParty | Measure-Object score -Sum).Sum, 2)
        ignored          = $ignored
        ignoredPoints    = [math]::Round(($ignored | Measure-Object maxScore -Sum).Sum, 2)
        controls         = $controls.Count
    }
}

function Get-GapsioTenantFindings {
    <#
    .SYNOPSIS
    Findings: one per failed check (stable key per check ID) and the Secure Score controls marked as resolved through
    a third party (Medium) or ignored (Low).
    #>
    param([object[]]$Checks, $SecureScore)
    $f = [System.Collections.Generic.List[object]]::new()
    $T = { param($en, $de) New-GapsioText -En $en -De $de }
    foreach ($c in @($Checks | Where-Object { $_ -and $_.result -eq 'Fail' })) {
        $refs = @(if ($c.references.cis) { "CIS $($c.references.cis)" }; if ($c.references.scuba) { $c.references.scuba }) -join ', '
        $x = New-GapsioFinding -Severity $c.severity -Category 'Baseline' -Title $c.title `
            -Detail (& $T "$($c.rationale.en) Evidence: $($c.evidence.en)$(if ($refs) { " ($refs)" })" "$($c.rationale.de) Befund: $($c.evidence.de)$(if ($refs) { " ($refs)" })") `
            -Recommendation (& $T "$($c.fix.en) $($c.learnUrl)" "$($c.fix.de) $($c.learnUrl)") -Subject "tenant|$($c.checkId)" -StableKey
        $x | Add-Member -NotePropertyName checkId -NotePropertyValue $c.checkId
        $x | Add-Member -NotePropertyName learnUrl -NotePropertyValue $c.learnUrl
        $f.Add($x)
    }
    if ($SecureScore -and $SecureScore.status -eq 'ok') {
        $tp = @($SecureScore.thirdParty)
        if ($tp) {
            $listEn = (@($tp | Select-Object -First 15 | ForEach-Object { "$($_.title) ($($_.score) pts$(if ($_.stateBy) { ", by $($_.stateBy)" }))" }) -join '; ')
            $listDe = (@($tp | Select-Object -First 15 | ForEach-Object { "$($_.title) ($($_.score) Pkt.$(if ($_.stateBy) { ", durch $($_.stateBy)" }))" }) -join '; ')
            $x = New-GapsioFinding -Severity 'Medium' -Category 'Baseline' `
                -Title (& $T "Secure Score: $($tp.Count) control(s) claimed as resolved through a third party ($($SecureScore.thirdPartyPoints) points)" "Secure Score: $($tp.Count) Maßnahme(n) als durch Drittanbieter erledigt markiert ($($SecureScore.thirdPartyPoints) Punkte)") `
                -Detail (& $T "Secure Score awards the points of a control marked as resolved through a third party without checking anything. Verify that the third-party product really covers each control: $listEn" "Secure Score vergibt die Punkte einer als durch Drittanbieter erledigt markierten Maßnahme ohne jede Prüfung. Prüfen Sie, ob das Drittprodukt jede Maßnahme wirklich abdeckt: $listDe") `
                -Recommendation (& $T 'Document the third-party product and its configuration for every control, or set the control back to To address in Microsoft Defender > Exposure management > Secure Score.' 'Für jede Maßnahme Drittprodukt und Konfiguration dokumentieren oder die Maßnahme in Microsoft Defender > Exposure Management > Secure Score wieder auf Zu bearbeiten setzen.') `
                -Subject 'tenant|securescore-thirdparty' -StableKey
            $x | Add-Member -NotePropertyName checkId -NotePropertyValue 'tenant.securescore-thirdparty'
            $x | Add-Member -NotePropertyName learnUrl -NotePropertyValue 'https://learn.microsoft.com/defender-xdr/microsoft-secure-score-improvement-actions'
            $f.Add($x)
        }
        $ig = @($SecureScore.ignored)
        if ($ig) {
            $x = New-GapsioFinding -Severity 'Low' -Category 'Baseline' `
                -Title (& $T "Secure Score: $($ig.Count) control(s) set to risk accepted ($($SecureScore.ignoredPoints) points)" "Secure Score: $($ig.Count) Maßnahme(n) als Risiko akzeptiert markiert ($($SecureScore.ignoredPoints) Punkte)") `
                -Detail (& $T "These controls are marked as risk accepted (ignored) in Secure Score: $((@($ig | Select-Object -First 15 | ForEach-Object { $_.title })) -join '; ')" "Diese Maßnahmen sind in Secure Score als Risiko akzeptiert (ignored) markiert: $((@($ig | Select-Object -First 15 | ForEach-Object { $_.title })) -join '; ')") `
                -Recommendation (& $T 'Review the accepted risks regularly and record the reason in the control comment.' 'Die akzeptierten Risiken regelmäßig überprüfen und die Begründung im Kommentar der Maßnahme festhalten.') `
                -Subject 'tenant|securescore-ignored' -StableKey
            $x | Add-Member -NotePropertyName checkId -NotePropertyValue 'tenant.securescore-ignored'
            $x | Add-Member -NotePropertyName learnUrl -NotePropertyValue 'https://learn.microsoft.com/defender-xdr/microsoft-secure-score-improvement-actions'
            $f.Add($x)
        }
    }
    @($f | Sort-Object { $script:GapsioSeverityOrder[$_.severity] }, { Get-GapsioProp $_.title 'en' })
}

function Get-GapsioTenantSources {
    <# .SYNOPSIS Reads every source of the tenant baseline (Microsoft Graph v1.0, read-only). #>
    $ga = $script:GapsioTenantGlobalAdmin
    [pscustomobject]@{
        ca                   = Get-GapsioTenantSource -Path 'identity/conditionalAccess/policies' -All -Context 'Tenant baseline: Conditional Access policies (Policy.Read.All)'
        securityDefaults     = Get-GapsioTenantSource -Path 'policies/identitySecurityDefaultsEnforcementPolicy' -Context 'Tenant baseline: security defaults (Policy.Read.All)'
        authorization        = Get-GapsioTenantSource -Path 'policies/authorizationPolicy' -Context 'Tenant baseline: authorization policy (Policy.Read.All)'
        adminConsent         = Get-GapsioTenantSource -Path 'policies/adminConsentRequestPolicy' -Context 'Tenant baseline: admin consent request policy (Policy.Read.All)'
        authMethods          = Get-GapsioTenantSource -Path 'policies/authenticationMethodsPolicy' -Context 'Tenant baseline: authentication methods policy (Policy.Read.All)'
        globalAdmins         = Get-GapsioTenantSource -Path "roleManagement/directory/roleAssignments?`$filter=roleDefinitionId eq '$ga'&`$expand=principal" -All -Context 'Tenant baseline: Global Administrator assignments (RoleManagement.Read.Directory)'
        # PIM needs Entra ID P2 – without it the call fails; the check says so in its evidence instead of a run warning
        globalAdminsEligible = Get-GapsioTenantSource -Path "roleManagement/directory/roleEligibilityScheduleInstances?`$filter=roleDefinitionId eq '$ga'" -All -Quiet -Context 'Tenant baseline: PIM-eligible Global Administrators (RoleManagement.Read.Directory)'
        secureScores         = Get-GapsioTenantSource -Path 'security/secureScores?$top=30' -Context 'Tenant baseline: Secure Score (SecurityEvents.Read.All)'
        controlProfiles      = Get-GapsioTenantSource -Path 'security/secureScoreControlProfiles' -All -Context 'Tenant baseline: Secure Score control profiles (SecurityEvents.Read.All)'
    }
}

function Invoke-GapsioTenantCollection {
    <#
    .SYNOPSIS
    Run of the tenant baseline: reads the Entra ID policies and Secure Score, evaluates the checks, writes the snapshot
    (state/tenant-latest.json) with drift and run history.
    #>
    Reset-GapsioWarnings
    $started = [DateTime]::UtcNow
    Write-Information "Gapsio tenant: start $($started.ToString('o'))" -InformationAction Continue
    $src = Get-GapsioTenantSources
    $checks = @(Get-GapsioTenantChecks -Sources $src)
    $score = Get-GapsioTenantSecureScore -Scores $src.secureScores -Profiles $src.controlProfiles
    $findings = @(Get-GapsioTenantFindings -Checks $checks -SecureScore $score)
    $sevCount = [ordered]@{}; foreach ($s in 'Critical', 'High', 'Medium', 'Low') { $sevCount[$s] = @($findings | Where-Object { $_.severity -eq $s }).Count }
    $sources = [ordered]@{}; foreach ($p in $src.PSObject.Properties) { $sources[$p.Name] = [bool]$p.Value.ok }

    $snapshot = [ordered]@{
        module      = 'tenant'
        version     = (Get-GapsioVersion)
        generatedAt = [DateTime]::UtcNow.ToString('o')
        tenantId    = Get-GapsioSetting -Name 'GAPSIO_TENANT_ID'
        summary     = [ordered]@{
            checks             = $checks.Count
            pass               = @($checks | Where-Object { $_.result -eq 'Pass' }).Count
            fail               = @($checks | Where-Object { $_.result -eq 'Fail' }).Count
            unknown            = @($checks | Where-Object { $_.result -eq 'Unknown' }).Count
            secureScorePercent = $(if ($score.status -eq 'ok') { $score.percent } else { $null })
            sources            = $sources
            findings           = $sevCount
        }
        checks      = @($checks)
        findings    = @($findings)
        secureScore = $score
        warnings    = @(Get-GapsioWarnings)
    }
    $r = Save-GapsioSnapshot -Module 'tenant' -Snapshot $snapshot -Collections @('checks', 'findings') -Started $started
    Write-Information "Gapsio tenant: done, $($checks.Count) check(s), $($snapshot.summary.fail) failed, $($r.changes) change(s), $($r.warnings) warning(s)." -InformationAction Continue
    $r
}
