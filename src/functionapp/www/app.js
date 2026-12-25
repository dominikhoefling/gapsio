/* Gapsio portal. Deliberately without a framework and without external dependencies.
   Security rule: data is only ever written to the DOM as text (never innerHTML), because exclusion paths,
   command lines and names can come from attackers.
   Languages: English and German. The back end delivers codes (status, severity, type …) and bilingual
   texts ({ en, de }); this file translates the codes and picks the text in the selected language. */
(() => {
  'use strict';

  // ---------- Language ----------
  const LANGS = { en: 'English', de: 'Deutsch' };
  function storedLang() { try { return localStorage.getItem('gapsio-lang'); } catch { return null; } }
  function urlLang() { try { return (new URLSearchParams(location.search).get('lang') || '').toLowerCase(); } catch { return null; } }
  const qLang = urlLang();
  let lang = LANGS[qLang] ? qLang : (storedLang() || ((navigator.language || '').toLowerCase().startsWith('de') ? 'de' : 'en'));
  if (!LANGS[lang]) lang = 'en';
  const locale = () => (lang === 'de' ? 'de-DE' : 'en-GB');

  /* Dictionary: key -> [English, German]. {0}, {1} … are placeholders. */
  const L = {
    // general
    'loading': ['Loading …', 'Lade …'], 'office.collected': ['Collected', 'Erfasst'], 'data.as.of': ['Data as of {0}', 'Datenstand {0}'], 'reload': ['Reload', 'Neu laden'],
    'version': ['Version {0}', 'Version {0}'], 'update.available': ['Update available: {0}', 'Update verfügbar: {0}'],
    'run.now': ['Collect now', 'Jetzt erfassen'], 'reloaded': ['Data reloaded.', 'Daten neu geladen.'], 'signout': ['Sign out', 'Abmelden'],
    'role.admin': ['Gapsio administrator', 'Gapsio-Administrator'], 'role.user': ['User', 'Benutzer'], 'signed.in': ['Signed in', 'Angemeldet'],
    'language': ['Language', 'Sprache'], 'search': ['Search …', 'Suchen …'], 'search.aria': ['Search table', 'Tabelle durchsuchen'],
    'export.csv': ['Export as CSV', 'Als CSV exportieren'], 'all': ['all', 'alle'], 'entries': ['{0} entries', '{0} Einträge'], 'entry': ['1 entry', '1 Eintrag'],
    'entries.capped': ['{0} entries, showing the first {1} (the export contains all).', '{0} Einträge, die ersten {1} werden angezeigt (Export enthält alle).'],
    'no.match': ['No matches for these filters.', 'Keine Treffer für diese Filter.'], 'no.entries': ['No entries.', 'Keine Einträge.'],
    'none': ['none', 'keine'], 'never': ['never', 'nie'], 'unlimited': ['permanent', 'unbefristet'], 'error': ['Error: {0}', 'Fehler: {0}'],
    'run.started': ['Run started.', 'Lauf gestartet.'], 'run.failed': ['Start failed: {0}', 'Start fehlgeschlagen: {0}'],
    'run.403': ['Start failed (403 from Azure): sign-in rejected the request. Reload the page (Ctrl+F5) and try again.', 'Start fehlgeschlagen (403 von Azure): Die Anmeldung hat die Anfrage abgelehnt. Seite neu laden (Strg+F5) und erneut versuchen.'],
    'demo.run': ['Demo: runs are not possible here.', 'Demo: Läufe sind hier nicht möglich.'],
    'demo.tenant': ['Demo: in an installation this opens the customer tenant – all views, reports and the licence then apply to it.', 'Demo: In einer Installation öffnet das den Kunden-Tenant – alle Ansichten, Berichte und die Lizenz gelten dann für ihn.'],
    'nodata.admin': ['There is no data for this area yet.', 'Für diesen Bereich liegen noch keine Daten vor.'],
    'nodata.user': ['There is no data for this area yet. Data is updated daily.', 'Für diesen Bereich liegen noch keine Daten vor. Die Daten werden täglich aktualisiert.'],
    'load.failed': ['Data could not be loaded: {0}', 'Daten konnten nicht geladen werden: {0}'], 'unknown.error': ['unknown error', 'unbekannter Fehler'],
    'signin.failed': ['Sign-in failed: {0}', 'Anmeldung fehlgeschlagen: {0}'], 'not.signed.in': ['Not signed in', 'Nicht angemeldet'],
    'warnings': ['{0} notice(s) from the last run (e.g. missing permissions or licences)', '{0} Hinweis(e) aus dem letzten Lauf (z. B. fehlende Rechte oder Lizenzen)'],
    'noaccess': ['Gapsio is only available to administrators (app role “Gapsio Administrator”). Please contact your security team.', 'Gapsio steht nur Administratoren zur Verfügung (App-Rolle „Gapsio Administrator“). Bitte wenden Sie sich an Ihr Security-Team.'],
    'ok': ['OK', 'OK'], 'problem': ['Problem', 'Problem'], 'na': ['n/a', 'n. a.'], 'yes': ['yes', 'ja'], 'no': ['no', 'nein'],
    // navigation
    'nav.endpoint': ['Endpoint', 'Endpoint'], 'nav.office': ['Office 365 (MDO)', 'Office 365 (MDO)'], 'nav.purview': ['Purview DLP (private preview)', 'Purview DLP (Private Preview)'], 'nav.agents': ['AI agents (beta)', 'KI-Agents (Beta)'], 'nav.access': ['Permissions (unified RBAC)', 'Berechtigungen (Unified RBAC)'], 'nav.everyone': ['For everyone', 'Für alle'], 'nav.history': ['History', 'Verlauf'], 'nav.settings': ['Settings', 'Einstellungen'],
    'nav.menu': ['Menu', 'Menü'], 'nav.close': ['Close menu', 'Menü schließen'],
    'v.overview': ['Overview', 'Übersicht'], 'v.findings': ['Findings', 'Befunde'], 'v.exclusions': ['Exclusions', 'Exclusions'], 'v.asr': ['ASR rules', 'ASR-Regeln'],
    'v.devices': ['Devices', 'Geräte'], 'v.baseline': ['Baseline', 'Baseline'], 'v.officepreview': ['MDO all-workloads', 'MDO All-Workloads'], 'v.officeantiphish': ['Anti-phish drift', 'Anti-Phishing-Drift'], 'v.officepolicymap': ['Policy map', 'Policy-Map'], 'v.officechanges': ['Policy changes', 'Richtlinienänderungen'], 'v.officebaseline': ['Policy baseline', 'Richtlinien-Baseline'], 'v.officequarantine': ['Quarantine', 'Quarantäne'], 'v.officeteams': ['Teams protection', 'Teams-Schutz'], 'v.officeworkloads': ['SharePoint & cross-workload', 'SharePoint & Cross-Workload'], 'v.agents': ['Agents', 'Agents'], 'v.agentca': ['Conditional Access', 'Conditional Access'],
    'v.access': ['Roles and paths', 'Rollen und Wege'], 'v.whocan': ['Who can do what?', 'Wer kann was?'], 'v.mine': ['My permissions', 'Meine Rechte'], 'v.changes': ['Changes', 'Änderungen'], 'v.report': ['Executive report', 'Management-Bericht'],
    'nav.licensing': ['Licences', 'Lizenzen'], 'v.licensing': ['Licence indication', 'Lizenz-Indikation'],
    'nav.digest': ['Microsoft changes', 'Microsoft-Änderungen'], 'v.digest': ['Change digest', 'Change-Digest'], 'mod.digest': ['Change digest', 'Change-Digest'], 'cat.ServiceChange': ['Microsoft change', 'Microsoft-Änderung'],
    'dg.lede': ['What Microsoft announces for Defender, Intune, Entra, Purview and Agent 365 in your tenant\'s message center – sorted by what needs action first. Posts with a deadline and major changes also appear under Findings, where you can assign them and document them as handled.', 'Was Microsoft im Nachrichtencenter Ihres Tenants zu Defender, Intune, Entra, Purview und Agent 365 ankündigt – sortiert nach dem, was zuerst zu tun ist. Beiträge mit Frist und größere Änderungen erscheinen auch unter Befunde; dort lassen sie sich zuweisen und als erledigt dokumentieren.'],
    'nav.tenant': ['Tenant baseline', 'Mandanten-Baseline'], 'v.tenant': ['Tenant baseline', 'Mandanten-Baseline'], 'mod.tenant': ['Tenant baseline', 'Mandanten-Baseline'],
    'tb.lede': ['Entra ID controls from the CIS Microsoft 365 Foundations Benchmark v5 and the CISA SCuBA baseline, read-only from Microsoft Graph, plus Microsoft Secure Score. Failed checks also appear under Findings, where you can assign them or accept the risk.', 'Entra-ID-Kontrollen aus dem CIS Microsoft 365 Foundations Benchmark v5 und der CISA-SCuBA-Baseline, nur lesend aus Microsoft Graph, dazu Microsoft Secure Score. Nicht bestandene Prüfungen erscheinen auch unter Befunde, wo Sie sie zuweisen oder das Risiko akzeptieren können.'],
    'tb.source': ['Unknown means Gapsio could not read the data source (permission, licence or API error) – a check never passes on data that could not be read. Report-only and disabled Conditional Access policies do not count.', 'Unbekannt heißt: Gapsio konnte die Datenquelle nicht lesen (Berechtigung, Lizenz oder API-Fehler) – eine Prüfung gilt nie als bestanden, wenn die Daten nicht lesbar waren. Nur-Bericht- und deaktivierte Conditional-Access-Richtlinien zählen nicht.'],
    'tb.f.pass': ['checks passed', 'Prüfungen bestanden'], 'tb.f.fail': ['checks failed', 'Prüfungen nicht bestanden'], 'tb.f.unknown': ['checks unknown', 'Prüfungen unbekannt'],
    'tb.f.score': ['Secure Score', 'Secure Score'], 'tb.f.points': ['{0} of {1} points', '{0} von {1} Punkten'], 'tb.f.delta': ['change over {0} days', 'Veränderung über {0} Tage'],
    'tb.f.thirdParty': ['points claimed through third parties', 'Punkte über Drittanbieter beansprucht'],
    'tb.checks': ['Baseline checks', 'Baseline-Prüfungen'], 'tb.none': ['No checks in the snapshot.', 'Keine Prüfungen im Snapshot.'],
    'tb.filter.result': ['Result', 'Ergebnis'], 'tb.filter.area': ['Area', 'Bereich'],
    'tbr.Pass': ['Pass', 'Bestanden'], 'tbr.Fail': ['Fail', 'Nicht bestanden'], 'tbr.Unknown': ['Unknown', 'Unbekannt'],
    'tba.ConditionalAccess': ['Conditional Access', 'Conditional Access'], 'tba.Authorization': ['User and guest settings', 'Benutzer- und Gasteinstellungen'], 'tba.Roles': ['Roles', 'Rollen'], 'tba.AuthenticationMethods': ['Authentication methods', 'Authentifizierungsmethoden'],
    'tb.col.result': ['Result', 'Ergebnis'], 'tb.col.check': ['Check', 'Prüfung'], 'tb.col.area': ['Area', 'Bereich'], 'tb.col.refs': ['CIS / SCuBA', 'CIS / SCuBA'], 'tb.col.severity': ['Severity if failed', 'Schweregrad bei Fehlschlag'],
    'tb.d.evidence': ['Evidence', 'Befund'], 'tb.d.rationale': ['Why it matters', 'Warum es wichtig ist'], 'tb.d.fix': ['How to fix', 'Behebung'], 'tb.d.learn': ['Microsoft Learn', 'Microsoft Learn'], 'tb.d.id': ['Check ID', 'Prüfungs-ID'],
    'tb.ss': ['Microsoft Secure Score', 'Microsoft Secure Score'], 'tb.ss.unavailable': ['Secure Score could not be read: {0}', 'Secure Score konnte nicht gelesen werden: {0}'], 'tb.ss.empty': ['Microsoft returned no Secure Score yet.', 'Microsoft hat noch keinen Secure Score geliefert.'],
    'tb.ss.trend': ['Secure Score, last {0} days (%)', 'Secure Score, letzte {0} Tage (%)'], 'tb.ss.percent': ['Score in %', 'Punktzahl in %'],
    'tb.ss.averages': ['Comparison: {0}', 'Vergleich: {0}'], 'tbb.AllTenants': ['all tenants', 'alle Mandanten'], 'tbb.TotalSeats': ['tenants of similar size', 'Mandanten ähnlicher Größe'], 'tbb.IndustryTypes': ['same industry', 'gleiche Branche'],
    'tb.ss.top': ['Open controls with the most points', 'Offene Maßnahmen mit den meisten Punkten'], 'tb.ss.thirdParty': ['Controls claimed as resolved through a third party', 'Als durch Drittanbieter erledigt markierte Maßnahmen'],
    'tb.ss.thirdParty.note': ['Secure Score grants these points without checking anything. Verify each claim.', 'Secure Score vergibt diese Punkte ohne jede Prüfung. Jede Angabe prüfen.'],
    'tb.ss.ignored': ['Controls with risk accepted', 'Maßnahmen mit akzeptiertem Risiko'],
    'tb.ss.col.control': ['Control', 'Maßnahme'], 'tb.ss.col.points': ['Points', 'Punkte'], 'tb.ss.col.open': ['Open', 'Offen'], 'tb.ss.col.cost': ['Cost', 'Aufwand'], 'tb.ss.col.impact': ['User impact', 'Benutzerauswirkung'], 'tb.ss.col.by': ['Set by', 'Gesetzt von'], 'tb.ss.col.action': ['Action', 'Aktion'],
    'tb.ss.open': ['Open', 'Öffnen'], 'tb.ss.none': ['No open controls.', 'Keine offenen Maßnahmen.'],
    'dg.source': ['Classification from the fields and sections Microsoft provides – no AI. Texts from Microsoft are in English.', 'Einordnung aus den Feldern und Abschnitten, die Microsoft liefert – ohne KI. Texte von Microsoft sind auf Englisch.'],
    'dg.unavailable': ['The message center could not be read in the last run – see the notices below. The list shows the state of {0}.', 'Das Nachrichtencenter konnte im letzten Lauf nicht gelesen werden – siehe Hinweise unten. Die Liste zeigt den Stand vom {0}.'],
    'dg.unavailable.never': ['The message center could not be read yet – see the notices below. The feature needs the permission ServiceMessage.Read.All.', 'Das Nachrichtencenter konnte noch nicht gelesen werden – siehe Hinweise unten. Die Funktion benötigt das Recht ServiceMessage.Read.All.'],
    'dg.f.items': ['posts about security products', 'Beiträge zu Sicherheitsprodukten'], 'dg.f.new': ['new in the last 7 days', 'neu in den letzten 7 Tagen'], 'dg.f.deadlines': ['with a deadline', 'mit Frist'],
    'dg.f.next': ['next deadline', 'nächste Frist'], 'dg.f.overdue': ['deadline passed', 'Frist abgelaufen'], 'dg.f.major': ['major changes and retirements', 'größere Änderungen und Abkündigungen'],
    'dg.col.priority': ['Priority', 'Priorität'], 'dg.col.action': ['To do', 'Zu tun'], 'dg.col.post': ['Post', 'Beitrag'], 'dg.col.product': ['Product', 'Produkt'], 'dg.col.published': ['Published', 'Veröffentlicht'],
    'dgp.High': ['High', 'Hoch'], 'dgp.Medium': ['Medium', 'Mittel'], 'dgp.Low': ['Low', 'Niedrig'], 'dgp.Info': ['Info', 'Info'],
    'dga.ActBy': ['Act by {0}', 'Handeln bis {0}'], 'dga.Overdue': ['Deadline passed ({0})', 'Frist abgelaufen ({0})'], 'dga.Plan': ['Plan for the change', 'Änderung einplanen'], 'dga.Check': ['Check: prevent or fix an issue', 'Prüfen: Problem vermeiden oder beheben'], 'dga.Info': ['For information', 'Zur Information'],
    'dga.f.ActBy': ['Act by a deadline', 'Handeln bis Frist'], 'dga.f.Overdue': ['Deadline passed', 'Frist abgelaufen'], 'dga.f.Plan': ['Plan for the change', 'Änderung einplanen'], 'dga.f.Check': ['Check', 'Prüfen'], 'dga.f.Info': ['For information', 'Zur Information'],
    'dg.days': ['in {0} day(s)', 'in {0} Tag(en)'], 'dg.today': ['today', 'heute'],
    'dg.tag.new': ['New', 'Neu'], 'dg.tag.updated': ['Updated', 'Aktualisiert'], 'dg.tag.major': ['Major change', 'Größere Änderung'], 'dg.tag.retirement': ['Retirement', 'Abkündigung'],
    'dg.filter.action': ['To do', 'Zu tun'], 'dg.filter.area': ['Product', 'Produkt'], 'dg.filter.recent': ['Only new or updated (7 days)', 'Nur neu oder aktualisiert (7 Tage)'],
    'dg.d.todo': ['What Microsoft asks you to do', 'Was Microsoft von Ihnen verlangt'], 'dg.d.when': ['When', 'Wann'], 'dg.d.impact': ['Effect on your organisation', 'Auswirkung auf Ihre Organisation'], 'dg.d.summary': ['Summary', 'Zusammenfassung'],
    'dg.d.services': ['Services', 'Dienste'], 'dg.d.tags': ['Tags', 'Tags'], 'dg.d.roadmap': ['Microsoft 365 roadmap', 'Microsoft-365-Roadmap'], 'dg.d.open': ['Open in the message center', 'Im Nachrichtencenter öffnen'], 'dg.d.updated': ['Last updated', 'Zuletzt aktualisiert'],
    'dg.none': ['No posts about security products in the message center.', 'Keine Beiträge zu Sicherheitsprodukten im Nachrichtencenter.'],
    'ov.dg.new': ['new posts (7 days)', 'neue Beiträge (7 Tage)'], 'ov.dg.deadlines': ['posts with a deadline', 'Beiträge mit Frist'], 'ov.dg.next': ['next deadline', 'nächste Frist'], 'ov.dg.due': ['due within 14 days', 'fällig in 14 Tagen'],
    'li.product': ['Product', 'Produkt'], 'lp.MDE': ['Defender for Endpoint', 'Defender for Endpoint'], 'lp.MDO': ['Defender for Office 365', 'Defender for Office 365'],
    'li.sec.mde': ['Defender for Endpoint', 'Defender for Endpoint'], 'li.sec.mdo': ['Defender for Office 365', 'Defender for Office 365'],
    'li.mdo.lede': ['Licensed per user (mailbox). Purchased vs. assigned units and the users holding a plan. Plan 2 adds Threat Explorer, automated investigation, attack simulation and campaign views – these work tenant-wide, which is why Microsoft expects Plan 2 for every user who benefits.', 'Lizenziert pro Benutzer (Postfach). Gekaufte vs. zugewiesene Einheiten und die Benutzer mit Plan. Plan 2 ergänzt Threat Explorer, automatische Untersuchung, Angriffssimulation und Kampagnenansicht – diese wirken mandantenweit, weshalb Microsoft Plan 2 für jeden Benutzer erwartet, der davon profitiert.'],
    'li.mdo.none': ['No Defender for Office 365 plan found in this tenant.', 'Kein Defender-for-Office-365-Plan in diesem Mandanten gefunden.'],
    'li.mdoUsers': ['users with an MDO plan', 'Benutzer mit MDO-Plan'], 'li.mdoUsersP2': ['on Plan 2', 'mit Plan 2'], 'li.mdoUsersP1': ['on Plan 1', 'mit Plan 1'], 'li.mdoDisabled': ['disabled accounts with a plan', 'deaktivierte Konten mit Plan'],
    'li.mdoWithoutMde': ['MDO users without an MDE plan', 'MDO-Benutzer ohne MDE-Plan'], 'li.mdeWithoutMdo': ['MDE users without an MDO plan', 'MDE-Benutzer ohne MDO-Plan'],
    'li.mdoUserTable': ['Users with a Defender for Office 365 plan', 'Benutzer mit Defender-for-Office-365-Plan'], 'li.mdeTier': ['MDE plan', 'MDE-Plan'],
    'li.tab.overview': ['Overview', 'Übersicht'], 'li.skus.lede': ['Every subscription that contains a Defender plan, with purchased and assigned units. Suites such as Microsoft 365 E5 appear once per product.', 'Jedes Abonnement mit einem Defender-Plan, mit gekauften und zugewiesenen Einheiten. Suiten wie Microsoft 365 E5 erscheinen einmal pro Produkt.'],
    'li.ov.mde.note': ['Per user, up to five devices each. Devices are mapped to users – open for details.', 'Pro Benutzer, bis zu fünf Geräte. Geräte werden Benutzern zugeordnet – für Details öffnen.'],
    'li.ov.mdo.note': ['Per user (mailbox). Plan holders and plan mix – open for details.', 'Pro Benutzer (Postfach). Planinhaber und Plan-Mix – für Details öffnen.'],
    'mod.endpoint': ['Endpoint', 'Endpoint'], 'mod.agents': ['Agents (beta)', 'Agents (Beta)'], 'mod.access': ['Access', 'Zugriffe'], 'mod.licensing': ['Licensing', 'Lizenzen'],
    'cat.Licensing': ['Licensing', 'Lizenzen'], 'coll.skus': ['SKU', 'SKU'], 'coll.users': ['Licensed user', 'Lizenzierter Benutzer'],
    // severities and categories
    'sev.Critical': ['Critical', 'Kritisch'], 'sev.High': ['High', 'Hoch'], 'sev.Medium': ['Medium', 'Mittel'], 'sev.Low': ['Low', 'Niedrig'], 'sev.Info': ['Info', 'Info'],
    'cat.Combined': ['Combined', 'Kombiniert'], 'cat.Device': ['Device', 'Gerät'], 'cat.Exclusion': ['Exclusion', 'Exclusion'], 'cat.Indicator': ['Indicator', 'Indikator'],
    'cat.Baseline': ['Baseline', 'Baseline'], 'cat.ASR': ['ASR', 'ASR'], 'cat.ConditionalAccess': ['Conditional Access', 'Conditional Access'], 'cat.Accountability': ['Accountability', 'Verantwortung'],
    'cat.Agent': ['Agent', 'Agent'], 'cat.LocalAgent': ['Local agent', 'Lokaler Agent'],
    // overview
    'ov.title': ['Overview', 'Übersicht'], 'ov.aria': ['Findings by severity: {0}', 'Befunde nach Schweregrad: {0}'],
    'ov.clean': ['No open findings. The ward line is closed.', 'Keine offenen Befunde. Die Verteidigungslinie ist geschlossen.'],
    'ov.partial': ['Incomplete assessment: data unavailable for {0}. Counts cover only loaded modules.', 'Unvollständige Bewertung: Daten für {0} nicht verfügbar. Die Zähler berücksichtigen nur geladene Module.'],
    'ov.open': ['{0} open finding(s)', '{0} offene(r) Befund(e)'], 'ov.crit': [', {0} of them critical', ', davon {0} kritisch'],
    'ov.combined': [' {0} finding(s) only arise from a combination of several weaknesses.', ' {0} Befund(e) entstehen erst aus der Kombination mehrerer Schwächen.'],
    'ov.devices': ['devices in Defender', 'Geräte in Defender'], 'ov.policyExcl': ['exclusions in policies', 'Exclusions in Richtlinien'], 'ov.localExcl': ['local exclusions on devices', 'lokale Exclusions auf Geräten'],
    'ov.edr': ['exclusions that also affect EDR', 'Ausnahmen, die auch EDR betreffen'], 'ov.asr': ['ASR rules on target', 'ASR-Regeln im Soll'], 'ov.of': ['{0} of {1}', '{0} von {1}'],
    'ov.baseline': ['baseline checks met', 'Baseline-Prüfungen erfüllt'],
    'ov.cloud': ['cloud agents, {0} with Entra Agent ID', 'Cloud-Agents, davon {0} mit Entra Agent ID'], 'ov.local': ['local agents on {0} device(s)', 'lokale Agents auf {0} Gerät(en)'],
    'ov.caId': ['agent identities protected by Conditional Access', 'Agent-Identitäten mit Conditional Access'], 'ov.caUser': ['agent users protected by Conditional Access', 'Agent-User mit Conditional Access'],
    'ov.autoApprove': ['local agents with auto-approve', 'lokale Agents mit Auto-Approve'],
    'ov.priv': ['people with permanent response/config permissions', 'Personen mit dauerhaften Response-/Konfigurationsrechten'], 'ov.elig': ['eligible permissions (PIM for groups)', 'eligible Berechtigungen (PIM für Gruppen)'],
    'ov.unusedAcc': ['people whose permissions were never used', 'Personen, deren Berechtigungen nie genutzt wurden'], 'ov.bypass': ['people bypassing unified RBAC via Entra roles', 'Personen umgehen Unified RBAC über Entra-Rollen'],
    'ov.openPkg': ['packages requestable by all users', 'Pakete für alle Benutzer beantragbar'], 'ov.runs': ['Recent runs', 'Letzte Läufe'],
    'col.time': ['Time', 'Zeitpunkt'], 'col.title': ['Title', 'Titel'], 'col.users': ['Users', 'Benutzer'], 'col.module': ['Module', 'Modul'], 'col.changes': ['Changes', 'Änderungen'], 'col.notices': ['Notices', 'Hinweise'], 'col.duration': ['Duration', 'Dauer'],
    // findings
    'f.lede': ['Everything that weakens protection – individually and in combination. Check combined findings first: they show where several small gaps add up to a big one.', 'Alles, was den Schutz schwächt – einzeln und in Kombination. Kombinierte Befunde zuerst prüfen: Sie zeigen, wo mehrere kleine Lücken zusammen eine große ergeben.'],
    'f.severity': ['Severity', 'Schweregrad'], 'f.category': ['Category', 'Kategorie'], 'f.finding': ['Finding', 'Befund'], 'f.device': ['Device', 'Gerät'],
    'f.description': ['Description', 'Beschreibung'], 'f.recommendation': ['Recommendation', 'Empfehlung'], 'f.none': ['No open findings.', 'Keine offenen Befunde.'],
    // exclusions
    'x.title': ['Exclusions and allow indicators', 'Exclusions und Allow-Indikatoren'],
    'x.lede': ['Every exclusion is a deliberate blind spot. The rating follows simple rules: the broader, the more writable and the less centrally managed, the riskier. Contextual exclusions and SHA256 indicators count as good practice.', 'Jede Ausnahme ist ein bewusster blinder Fleck. Die Bewertung folgt einfachen Regeln: Je breiter, je beschreibbarer und je weniger zentral verwaltet, desto riskanter. Kontextuelle Exclusions und SHA256-Indikatoren gelten als gute Praxis.'],
    'x.tab.policy': ['In policies', 'In Richtlinien'], 'x.tab.local': ['Local on devices', 'Lokal auf Geräten'], 'x.tab.indicators': ['Allow indicators', 'Allow-Indikatoren'], 'x.tab.edr': ['Affects EDR', 'Wirkt auf EDR'],
    'x.risk': ['Risk', 'Risiko'], 'x.type': ['Type', 'Typ'], 'x.value': ['Value', 'Wert'], 'x.effect': ['Effect', 'Wirkung'], 'x.policy': ['Policy', 'Richtlinie'], 'x.assignment': ['Assignment', 'Zuweisung'],
    'x.platform': ['Platform', 'Plattform'], 'x.onlyGlobal': ['Global (AV+EDR) only', 'Nur Global (AV+EDR)'], 'x.notEffective': ['not effective', 'wirkt nicht'], 'x.unassigned': ['not assigned', 'nicht zugewiesen'],
    'x.rating': ['Rating', 'Bewertung'], 'x.source': ['Source', 'Quelle'], 'x.setting': ['Setting', 'Einstellung'], 'x.modified': ['Last modified', 'Zuletzt geändert'],
    'x.none.policy': ['No exclusions are configured in policies.', 'In den Richtlinien sind keine Exclusions konfiguriert.'],
    'x.local.inv': ['Detected via Advanced Hunting (Windows: registry changes, macOS/Linux: mdatp commands) and the daily device inventory via Intune Remediations. The inventory also captures exclusions older than 30 days.', 'Erkannt über Advanced Hunting (Windows: Registry-Änderungen, macOS/Linux: mdatp-Befehle) und die tägliche Geräte-Inventur über Intune Remediations. Die Inventur erfasst auch Exclusions, die älter als 30 Tage sind.'],
    'x.local.ah': ['Detected via Advanced Hunting: on Windows from registry changes, on macOS and Linux from mdatp commands. Visible are changes from the last 30 days before installation and everything after – older exclusions are only captured by the optional device inventory. Exclusions deployed through a third-party MDM profile (e.g. Jamf) are not visible.', 'Erkannt über Advanced Hunting: unter Windows aus Registry-Änderungen, unter macOS und Linux aus mdatp-Befehlen. Sichtbar sind Änderungen der letzten 30 Tage vor der Installation und alles danach – ältere Exclusions erfasst nur die optionale Geräte-Inventur. Per fremdem MDM-Profil (z. B. Jamf) verteilte Exclusions sind nicht sichtbar.'],
    'x.origin': ['Origin', 'Herkunft'], 'x.setBy': ['Set by', 'Gesetzt von'], 'x.status': ['Status', 'Status'], 'x.onlyPresent': ['Present only', 'Nur vorhandene'],
    'x.present': ['present', 'vorhanden'], 'x.removed': ['removed {0}', 'entfernt {0}'], 'x.detectedBy': ['Detected by', 'Erkannt durch'], 'x.confirmed': ['Last confirmed', 'Zuletzt bestätigt'],
    'x.firstSeen': ['First seen', 'Erstmals gesehen'], 'x.lastChange': ['Last change', 'Letzte Änderung'], 'x.cmd': ['Command line', 'Befehlszeile'], 'x.account': ['Account', 'Konto'],
    'x.none.local': ['No local exclusions detected.', 'Keine lokalen Exclusions erkannt.'], 'x.title.col': ['Title', 'Titel'], 'x.createdBy': ['Created by', 'Erstellt von'], 'x.expires': ['Expires', 'Läuft ab'],
    'x.created': ['Created', 'Erstellt'], 'x.deviceGroups': ['Device groups', 'Gerätegruppen'], 'x.allDevices': ['all devices', 'alle Geräte'], 'x.none.ind': ['No allow indicators.', 'Keine Allow-Indikatoren vorhanden.'],
    'x.edr.lede': ['These exclusions blind not only antivirus but also detection (EDR): global exclusions on Linux (policy or local via “mdatp … --scope global”) and allow indicators. Windows and macOS exclusions only apply to antivirus – EDR still sees the files. Automation folder exclusions and alert tuning rules are not available through a Microsoft API and are not included.', 'Diese Ausnahmen machen nicht nur den Virenschutz blind, sondern auch die Erkennung (EDR): globale Exclusions unter Linux (Richtlinie oder lokal per „mdatp … --scope global“) und Allow-Indikatoren. Windows- und macOS-Exclusions gelten nur für den Virenschutz – EDR sieht die Dateien weiterhin. Automation-Folder-Exclusions und Alert-Tuning-Regeln stellt Microsoft nicht per API bereit; sie sind hier nicht enthalten.'],
    'x.kind': ['Kind', 'Art'], 'x.where': ['Where', 'Wo'], 'x.kind.global': ['Global exclusion', 'Global-Exclusion'], 'x.kind.globalLocal': ['Global exclusion (local)', 'Global-Exclusion (lokal)'],
    'x.kind.ind': ['Allow indicator ({0})', 'Allow-Indikator ({0})'], 'x.where.policy': ['Policy: {0}', 'Richtlinie: {0}'], 'x.where.local': ['Local: {0}', 'Lokal: {0}'], 'x.where.groups': ['Device groups: {0}', 'Gerätegruppen: {0}'],
    'x.none.edr': ['No exclusions that affect EDR.', 'Keine Ausnahmen, die EDR betreffen.'],
    'type.Path': ['Path', 'Pfad'], 'type.TempPath': ['Path (temporary)', 'Pfad (temporär)'], 'type.Process': ['Process', 'Prozess'], 'type.Extension': ['Extension', 'Erweiterung'], 'type.IP': ['IP', 'IP'],
    'type.ASR': ['ASR', 'ASR'], 'type.CFA': ['CFA', 'CFA'], 'type.TamperException': ['Tamper exception', 'Tamper-Ausnahme'], 'type.AllowedThreat': ['Allowed threat', 'Erlaubte Bedrohung'],
    'scope.AV': ['AV', 'AV'], 'scope.Global': ['Global (AV+EDR)', 'Global (AV+EDR)'], 'scope.ASR': ['ASR (all rules)', 'ASR (alle Regeln)'], 'scope.ASRRule': ['ASR: {0}', 'ASR: {0}'], 'scope.CFA': ['Controlled folder access', 'Überwachter Ordnerzugriff'],
    'origin.Local': ['Local', 'Lokal'], 'origin.GPO': ['GPO', 'GPO'], 'origin.Policy': ['Policy', 'Richtlinie'],
    'src.IntuneSettingsCatalog': ['Intune / Security Settings Management', 'Intune / Security Settings Management'], 'src.IntuneTemplate': ['Intune endpoint security template', 'Intune Endpoint-Security-Vorlage'],
    'src.IntuneLegacy': ['Intune device configuration (legacy)', 'Intune Gerätekonfiguration (klassisch)'], 'src.AdvancedHunting': ['Advanced Hunting', 'Advanced Hunting'], 'src.DeviceInventory': ['Device inventory', 'Geräte-Inventur'],
    // devices
    'd.lede': ['The actual state on the devices – regardless of what the policies say.', 'Der tatsächliche Zustand auf den Geräten – unabhängig davon, was in den Richtlinien steht.'],
    'd.device': ['Device', 'Gerät'], 'd.platform': ['Platform', 'Plattform'], 'd.group': ['Device group', 'Gerätegruppe'], 'd.onlyIssues': ['Devices with issues only', 'Nur Geräte mit Auffälligkeiten'],
    'd.mode': ['Mode', 'Modus'], 'd.tamper': ['Tamper', 'Tamper'], 'd.rtp': ['Real-time', 'Echtzeit'], 'd.cloud': ['Cloud', 'Cloud'], 'd.bm': ['Behavior', 'Verhalten'], 'd.pua': ['PUA', 'PUA'],
    'd.asrBelow': ['ASR below target', 'ASR unter Soll'], 'd.local': ['Local exclusions', 'Lokale Exclusions'], 'd.policyExcl': ['Intune exclusions', 'Intune-Exclusions'], 'd.os': ['Operating system', 'Betriebssystem'], 'd.lastSeen': ['Last seen', 'Zuletzt gesehen'],
    'd.notReporting': ['not reporting', 'meldet nicht'], 'd.notReporting.title': ['This device sent no device information in the lookback period. Everything shown for it is the last known state.', 'Dieses Gerät hat im Betrachtungszeitraum keine Geräteinformationen gesendet. Alles, was zu ihm angezeigt wird, ist der letzte bekannte Stand.'],
    'd.notReporting.box': ['This device is not reporting. Defender still lists its last configuration assessment, so protection state, exclusions and findings on this page show the last known state, not the current one.', 'Dieses Gerät meldet nicht. Defender führt noch seine letzte Konfigurationsbewertung, daher zeigen Schutzstatus, Exclusions und Befunde auf dieser Seite den letzten bekannten Stand, nicht den aktuellen.'],
    'f.stale': ['last known state', 'letzter bekannter Stand'], 'f.stale.label': ['Data age', 'Datenstand'], 'f.stale.text': ['The device is not reporting. This finding describes its last known state.', 'Das Gerät meldet nicht. Dieser Befund beschreibt seinen letzten bekannten Stand.'],
    'd.sig': ['Signatures up to date', 'Signaturen aktuell'], 'd.plat': ['Platform up to date', 'Plattform aktuell'], 'd.alerts': ['Exclusion alerts (30 days)', 'Exclusion-Alerts (30 Tage)'],
    'd.checks': ['All checks', 'Alle Prüfungen'], 'd.asr': ['ASR rules', 'ASR-Regeln'], 'd.none': ['No devices found. Is Defender for Endpoint with Advanced Hunting active?', 'Keine Geräte gefunden. Ist Defender for Endpoint mit Advanced Hunting aktiv?'],
    'mode.Active': ['Active', 'Aktiv'], 'mode.Passive': ['Passive', 'Passiv'], 'mode.SxSPassive': ['SxS passive', 'SxS passiv'], 'mode.EdrBlock': ['EDR in block mode', 'EDR im Blockmodus'], 'mode.Unknown': ['Unknown', 'Unbekannt'],
    // baseline
    'b.title': ['MDAV baseline', 'MDAV-Baseline'],
    'b.lede': ['Three levels per check: what is recommended (target), what is configured in Intune and what actually applies on the devices. Basis: {0} ({1}).', 'Drei Ebenen je Prüfung: was empfohlen ist (Soll), was in Intune konfiguriert ist und was auf den Geräten tatsächlich gilt. Grundlage: {0} ({1}).'],
    'b.src.default': ['Gapsio default', 'Gapsio-Standard'], 'b.src.custom': ['custom baseline (storage)', 'kundeneigene Baseline (Storage)'],
    'b.weight': ['Weight', 'Gewicht'], 'b.check': ['Check', 'Prüfung'], 'b.target': ['Target', 'Soll'], 'b.status': ['Status', 'Status'], 'b.devices': ['Devices', 'Geräte'],
    'b.devCount': ['{0} ok, {1} deviating', '{0} ok, {1} abweichend'], 'b.why': ['Why', 'Warum'], 'b.fix': ['How to fix', 'So beheben'], 'b.configuredIn': ['Configured in', 'Konfiguriert in'],
    'b.noPolicy': ['no policy', 'keiner Richtlinie'], 'b.meets': ['meets target', 'entspricht Soll'], 'b.deviates': ['deviates', 'weicht ab'], 'b.notAssigned': [' (not assigned, not effective)', ' (nicht zugewiesen, wirkt nicht)'],
    'b.setting': ['Setting', 'Einstellung'], 'b.deviceOnly': ['device state only', 'nur Gerätezustand'], 'b.seen': ['{0} Defender settings found in policies (to verify the baseline)', '{0} Defender-Einstellungen in Richtlinien gefunden (zum Abgleich der Baseline)'],
    'st.OK': ['OK', 'OK'], 'st.Deviation': ['Deviation', 'Abweichung'], 'st.NotConfigured': ['Not configured', 'Nicht konfiguriert'], 'st.NotAssigned': ['Not assigned', 'Nicht zugewiesen'],
    'st.Inconsistent': ['Inconsistent', 'Uneinheitlich'], 'st.DeviceDeviation': ['Deviation on devices', 'Abweichung am Gerät'], 'st.NoData': ['No data', 'Keine Daten'], 'st.NotRelevant': ['Not relevant', 'Nicht relevant'], 'st.Default': ['Default (not weakened)', 'Standard (nicht abgeschwächt)'],
    'st.Conflict': ['Conflict', 'Konflikt'], 'st.BelowTarget': ['Configured below target', 'Unter Soll konfiguriert'], 'st.NoDeviceData': ['No device data', 'Keine Gerätedaten'], 'st.BlockRecommended': ['Target met, block recommended', 'Soll erfüllt, Block empfohlen'],
    // ASR
    'a.lede': ['Three levels per rule: target (baseline), what is configured in Intune and which mode actually applies on the devices – overall, per Defender device group and per device.', 'Pro Regel drei Ebenen: Soll (Baseline), was in Intune konfiguriert ist, und welcher Modus auf den Geräten tatsächlich wirkt – gesamt, pro Defender-Gerätegruppe und pro Gerät.'],
    'a.none': ['No ASR data yet. Available after the next run.', 'Noch keine ASR-Daten. Nach dem nächsten Lauf verfügbar.'],
    'a.tab.rules': ['Rules', 'Regeln'], 'a.tab.groups': ['Device groups', 'Gerätegruppen'], 'a.tab.devices': ['Devices', 'Geräte'], 'a.tab.exclusions': ['ASR exclusions', 'ASR-Ausnahmen'],
    'a.rule': ['Rule', 'Regel'], 'a.configured': ['Configured', 'Konfiguriert'], 'a.effective': ['Effective on devices', 'Effektiv auf Geräten'], 'a.target2': ['min. {0}, goal {1}', 'mind. {0}, Ziel {1}'],
    'a.noDeviceData': ['no device data', 'keine Gerätedaten'], 'a.guid': ['Rule GUID', 'Regel-GUID'], 'a.note': ['Note', 'Hinweis'], 'a.policies': ['Policies', 'Richtlinien'],
    'a.belowByGroup': ['Below target by device group', 'Unter Soll nach Gerätegruppe'], 'a.devicesN': ['{0}: {1} device(s)', '{0}: {1} Gerät(e)'], 'a.naUnknown': ['Not applicable / unknown', 'Nicht anwendbar / unbekannt'],
    'a.groups.lede': ['Device groups from Defender for Endpoint (MachineGroup). The assignment of the Intune policies is shown in the rule view.', 'Gerätegruppen aus Defender for Endpoint (MachineGroup). Die Zuweisung der Intune-Richtlinien steht in der Regel-Ansicht.'],
    'a.groupOpt': ['{0} ({1} devices, {2} below target)', '{0} ({1} Geräte, {2} unter Soll)'], 'a.modeInGroup': ['Mode in the group', 'Modus in der Gruppe'], 'a.below': ['Below target', 'Unter Soll'],
    'a.noGroups': ['No Windows devices with ASR data.', 'Keine Windows-Geräte mit ASR-Daten.'], 'a.onlyBelow': ['Devices below target only', 'Nur Geräte unter Soll'], 'a.block': ['Block', 'Block'],
    'a.noWin': ['No Windows devices found.', 'Keine Windows-Geräte gefunden.'], 'a.appliesTo': ['Applies to', 'Gilt für'], 'a.noExcl': ['No ASR exclusions.', 'Keine ASR-Ausnahmen.'], 'a.targetN': ['Target {0}', 'Soll {0}'],
    'a.ownGroup': ['(no group)', '(ohne Gruppe)'],
    'asr.Block': ['Block', 'Block'], 'asr.Warn': ['Warn', 'Warnen'], 'asr.Audit': ['Audit', 'Audit'], 'asr.Off': ['Off', 'Aus'],
    // agents
    'g.title': ['AI agents (beta)', 'KI-Agents (Beta)'],
    'g.beta': ['Beta: Entra Agent ID and Agent 365 are new and their APIs still change. This module is tested against the public API contracts, not yet against a fully licensed tenant – treat the data as indicative and report gaps.', 'Beta: Entra Agent ID und Agent 365 sind neu, ihre APIs ändern sich noch. Dieses Modul ist gegen die öffentlichen API-Verträge getestet, noch nicht gegen einen voll lizenzierten Mandanten – die Daten als Hinweis verstehen und Lücken melden.'],
    'g.lede': ['Cloud agents (Copilot Studio, Foundry, custom) with blueprint, agent identity and agent user – and local agents running on endpoints (coding assistants, IDE extensions). Conditional Access is rated separately for the agent identity and the agent user: a policy for one does not apply to the other, and “All users” does not include agent users.', 'Cloud-Agents (Copilot Studio, Foundry, eigene) mit Blueprint, Agent-Identität und Agent-User – und lokale Agents auf Endgeräten (Coding-Assistenten, IDE-Erweiterungen). Conditional Access wird für Agent-Identität und Agent-User getrennt bewertet: Eine Richtlinie für das eine gilt nicht für das andere, und „Alle Benutzer“ schließt Agent-User nicht ein.'],
    'g.secdef': ['Security defaults are enabled – Conditional Access is not evaluated.', 'Sicherheitsstandards (Security Defaults) sind aktiv – Conditional Access wird nicht ausgewertet.'],
    'g.tab.cloud': ['Cloud agents ({0})', 'Cloud-Agents ({0})'], 'g.tab.local': ['Local agents ({0})', 'Lokale Agents ({0})'],
    'g.agent': ['Agent', 'Agent'], 'g.bpId': ['Blueprint ID', 'Blueprint-ID'], 'g.agentId': ['Agent ID', 'Agent-ID'], 'g.userId': ['Agent user ID', 'Agent-User-ID'],
    'g.caAgent': ['CA agent', 'CA Agent'], 'g.caUser': ['CA agent user', 'CA Agent-User'], 'g.noUser': ['no agent user', 'kein Agent-User'], 'g.disabled': ['disabled', 'deaktiviert'],
    'g.onlyOpen': ['Unprotected only', 'Nur ohne Schutz'], 'g.blueprint': ['Blueprint', 'Blueprint'], 'g.bpInvisible': ['not visible in this tenant', 'im Mandanten nicht sichtbar'],
    'g.bpObj': ['Blueprint object ID / principal', 'Blueprint-Objekt-ID / Principal'], 'g.agentApp': ['Agent app ID', 'Agent-App-ID'], 'g.agentUser': ['Agent user', 'Agent-User'],
    'g.sponsors': ['Sponsors', 'Sponsoren'], 'g.sources': ['Sources', 'Quellen'], 'g.defStatus': ['Status (Defender)', 'Status (Defender)'], 'g.created': ['Created', 'Erstellt'],
    'g.caPolAgent': ['CA policies (agent)', 'CA-Richtlinien Agent'], 'g.caPolUser': ['CA policies (agent user)', 'CA-Richtlinien Agent-User'], 'g.excluded': ['excluded', 'ausgenommen'],
    'g.none.cloud': ['No cloud agents found. Entra Agent ID and Agent 365 require the corresponding licences.', 'Keine Cloud-Agents gefunden. Für Entra Agent ID und Agent 365 sind die entsprechenden Lizenzen nötig.'],
    'g.local.lede': ['Local agents run with the rights of the signed-in user – Conditional Access does not apply to them. What matters is the device and the agent’s configuration: auto-approve, MCP servers and whether the process is trusted.', 'Lokale Agents laufen mit den Rechten des angemeldeten Benutzers – Conditional Access greift für sie nicht. Entscheidend sind das Gerät und die Konfiguration des Agents: Auto-Approve, MCP-Server und ob der Prozess vertrauenswürdig ist.'],
    'g.runtime': ['Runtime protection', 'Laufzeitschutz'], 'g.onlyNoRuntime': ['Only without runtime protection', 'Nur ohne Laufzeitschutz'],
    'g.runtime.i': ['Defender runtime protection for AI agents as set by the policies that reach the device (Windows). A value set locally on the device is not visible.', 'Defender-Laufzeitschutz für KI-Agents laut den Richtlinien, die das Gerät erreichen (Windows). Ein lokal am Gerät gesetzter Wert ist nicht sichtbar.'],
    'rp.Block': ['Block', 'Block'], 'rp.Audit': ['Audit only', 'Nur Audit'], 'rp.Off': ['Off', 'Aus'], 'rp.NotConfigured': ['Not configured', 'Nicht konfiguriert'], 'rp.Conflict': ['Policy conflict', 'Richtlinienkonflikt'],
    'g.tab.mcp': ['MCP & Tools (%s)', 'MCP & Tools (%s)'],
    'g.mcp.lede': ['Aggregated view of all MCP servers across cloud and local agents: where each server is used, whether it runs unpinned from a public registry or uses unencrypted HTTP.', 'Gesamtsicht aller MCP-Server über Cloud- und lokale Agents: wo welcher Server genutzt wird, ob Pakete ohne feste Version geladen werden oder unverschlüsseltes HTTP verwendet wird.'],
    'g.mcp.kind': ['Kind', 'Typ'], 'g.mcp.endpoint': ['Command / Endpoint', 'Befehl / Endpoint'], 'g.mcp.flags': ['Flags', 'Hinweise'],
    'g.mcp.agents': ['Agents', 'Agents'], 'g.mcp.devices': ['Devices', 'Geräte'], 'g.mcp.unencrypted': ['Unencrypted HTTP', 'Unverschlüsseltes HTTP'],
    'g.mcp.onlyRisky': ['Only unencrypted or unpinned', 'Nur unverschlüsselt oder ungepinnt'],
    'g.mcp.none': ['No MCP servers reported by cloud or local agents.', 'Keine MCP-Server von Cloud- oder lokalen Agents gemeldet.'],
    'g.risk': ['Dynamic risk', 'Dynamisches Risiko'], 'g.highRiskPerms': ['High-risk permissions', 'Kritische Berechtigungen'],
    'g.grantedPerms': ['Granted permissions', 'Gewährte Berechtigungen'], 'g.lastActive': ['Last sign-in', 'Letzte Anmeldung'],
    'g.inactiveDays': ['%s days inactive', '%s Tage inaktiv'], 'g.platCat': ['Ecosystem', 'Ökosystem'],
    'g.platCat.Microsoft': ['Microsoft', 'Microsoft'], 'g.platCat.ThirdParty': ['Third-party', 'Drittanbieter'],
    'g.netInsp': ['AI network inspection', 'KI-Netzwerkinspektion'], 'g.mxc': ['Execution container (MXC)', 'Execution Container (MXC)'],
    'g.mxc.Configured': ['Configured', 'Konfiguriert'], 'g.mxc.NotConfigured': ['Not configured', 'Nicht konfiguriert'], 'g.mxc.NotSupported': ['Windows only', 'Nur Windows'],
    'g.entraLocal': ['Entra Agent ID', 'Entra Agent ID'],
    'cat.AgentRisk': ['Agent risk', 'Agent-Risiko'], 'cat.AgentPermissions': ['Agent permissions', 'Agent-Rechte'], 'cat.McpServer': ['MCP server', 'MCP-Server'],
    'coll.mcpServers': ['MCP server', 'MCP-Server'],
    'rp.NotSupported': ['Windows only', 'Nur Windows'], 'rp.Unknown': ['Unknown value', 'Unbekannter Wert'],
    'dv.aiAgent': ['AI agent runtime protection (policy)', 'KI-Agent-Laufzeitschutz (Richtlinie)'],
    'g.vendor': ['Vendor', 'Hersteller'], 'g.device': ['Device', 'Gerät'], 'g.user': ['User', 'Benutzer'], 'g.autoApprove': ['Auto-approve', 'Auto-Approve'], 'g.mcp': ['MCP servers', 'MCP-Server'],
    'g.mcpUnpinned': ['{0} ({1} unpinned)', '{0} ({1} ohne feste Version)'], 'g.deviceState': ['Device state', 'Gerätezustand'], 'g.tamperOff': ['Tamper off', 'Tamper aus'], 'g.localExcl': ['{0} local excl.', '{0} lokale Excl.'],
    'g.deviceOk': ['ok', 'ok'], 'g.onlyAuto': ['Auto-approve only', 'Nur mit Auto-Approve'], 'g.process': ['Process', 'Prozess'], 'g.trusted': ['Trusted process', 'Vertrauenswürdiger Prozess'],
    'g.version': ['Version', 'Version'], 'g.mcpList': ['MCP servers', 'MCP-Server'], 'g.devGroup': ['Device group', 'Gerätegruppe'], 'g.avMode': ['Defender mode', 'Defender-Modus'], 'g.asrBelow': ['ASR rules below target', 'ASR-Regeln unter Soll'],
    'g.model': ['Model', 'Modell'], 'g.owners': ['Owners', 'Besitzer'], 'g.guardrails': ['Guardrails', 'Guardrails'], 'g.tools': ['Tools / data sources', 'Tools / Datenquellen'], 'g.endpoints': ['Endpoints', 'Endpoints'], 'g.external': ['external', 'extern'],
    'g.connected': ['Connected agents', 'Verbundene Agents'], 'g.channels': ['Channels', 'Kanäle'], 'g.sharedWith': ['Shared with (entries)', 'Geteilt mit (Einträge)'], 'g.permissions': ['Permissions (entries)', 'Berechtigungen (Einträge)'], 'g.instances': ['Instances', 'Instanzen'],
    'g.none.local': ['No local agents found. Defender reports them in AgentsInfo (Advanced Hunting).', 'Keine lokalen Agents gefunden. Defender meldet sie in AgentsInfo (Advanced Hunting).'],
    'g.blueprints': ['Blueprints', 'Blueprints'], 'g.bpAppId': ['Blueprint ID (app ID)', 'Blueprint-ID (App-ID)'], 'g.publisher': ['Publisher', 'Herausgeber'], 'g.agents': ['Agents', 'Agents'],
    'g.unpinned': ['unpinned', 'ohne feste Version'],
    'ca.Protected': ['Protected', 'Geschützt'], 'ca.ReportOnly': ['Report-only', 'Nur Report-only'], 'ca.Excluded': ['Excluded', 'Ausgenommen'], 'ca.Unclear': ['Unclear (attribute filter)', 'Unklar (Attributfilter)'],
    'ca.NotCovered': ['Not covered', 'Nicht abgedeckt'], 'ca.SecurityDefaults': ['Security defaults on', 'Sicherheitsstandards aktiv'], 'ca.NoAgentId': ['No Entra Agent ID', 'Keine Entra Agent ID'],
    'ca.IdentityMissing': ['Agent identity missing', 'Agent-Identität fehlt'], 'ca.UserContext': ['User context', 'Benutzerkontext'],
    'via.AllAgentIdentities': ['All agent identities', 'Alle Agent-Identitäten'], 'via.Direct': ['Assigned directly', 'Direkt zugewiesen'], 'via.Blueprint': ['Via blueprint', 'Über Blueprint'],
    'via.AttributeFilter': ['Attribute filter', 'Attributfilter'], 'via.AllAgentUsers': ['All agent users', 'Alle Agent-User'],
    'pst.Enabled': ['On', 'Aktiv'], 'pst.ReportOnly': ['Report-only', 'Report-only'], 'pst.Disabled': ['Off', 'Deaktiviert'],
    'ctl.block': ['Block', 'Blockieren'], 'ctl.mfa': ['MFA', 'MFA'], 'ctl.compliantDevice': ['Compliant device', 'Konformes Gerät'], 'ctl.domainJoinedDevice': ['Hybrid joined device', 'Hybrid-Gerät'],
    'ctl.compliantNetwork': ['Compliant network', 'Konformes Netzwerk'], 'ctl.none': ['No grant control', 'Keine Gewährungssteuerung'], 'ctl.and': [' and ', ' und '], 'ctl.or': [' or ', ' oder '],
    'ctl.risk': [' (only at agent risk: {0})', ' (nur bei Agent-Risiko: {0})'],
    'tg.AllAgentIdentities': ['All agent identities', 'Alle Agent-Identitäten'], 'tg.SomeAgentIdentities': ['{0} agent identit(ies)/blueprint(s)', '{0} Agent-Identität(en)/Blueprint(s)'],
    'tg.AttributeFilter': ['Attribute filter: {0}', 'Attributfilter: {0}'], 'tg.AllAgentUsers': ['All agent users', 'Alle Agent-User'], 'tg.SomeAgentUsers': ['{0} agent user(s)', '{0} Agent-User'],
    'res.All': ['All resources', 'Alle Ressourcen'], 'res.AllAgentResources': ['All agent resources', 'Alle Agent-Ressourcen'], 'res.n': ['{0} resource(s)', '{0} Ressource(n)'],
    'src.EntraAgentId': ['Entra Agent ID', 'Entra Agent ID'], 'src.Agent365Registry': ['Agent 365 registry', 'Agent 365 Registry'], 'src.Agent365Packages': ['Agent 365 (package catalog)', 'Agent 365 (Paketkatalog)'], 'src.DefenderAgentsInfo': ['Defender (AgentsInfo)', 'Defender (AgentsInfo)'],
    'c.title': ['Conditional Access for agents', 'Conditional Access für Agents'], 'c.lede': ['Policies that target agent identities or agent users – and how many agents they actually cover.', 'Richtlinien, die Agent-Identitäten oder Agent-User adressieren – und wie viele Agents sie tatsächlich erfassen.'],
    'c.policy': ['Policy', 'Richtlinie'], 'c.state': ['State', 'Zustand'], 'c.target': ['Target', 'Ziel'], 'c.excludes': [' (− {0} exclusion(s))', ' (− {0} Ausnahme(n))'], 'c.resources': ['Resources', 'Ressourcen'],
    'c.effect': ['Effect', 'Wirkung'], 'c.covers': ['Covers', 'Erfasst'], 'c.coversN': ['{0} agent(s), {1} agent user(s)', '{0} Agent(s), {1} Agent-User'], 'c.none': ['No Conditional Access policy targets agents.', 'Keine Conditional-Access-Richtlinie adressiert Agents.'],
    'c.weak': ['Not effectively protected', 'Nicht wirksam geschützt'], 'c.weak.lede': ['Agent identities and agent users that are not covered by an enabled policy – report-only counts as unprotected here.', 'Agent-Identitäten und Agent-User, die von keiner aktiven Richtlinie erfasst werden – auch Report-only zählt hier als ungeschützt.'],
    'c.allOk': ['All cloud agents with Entra Agent ID are covered by Conditional Access.', 'Alle Cloud-Agents mit Entra Agent ID sind durch Conditional Access erfasst.'],
    // posture checks: policy conflicts, device control, attack disruption, detection rules, audit evidence
    'v.conflicts': ['Policy conflicts', 'Policy-Konflikte'], 'v.devicecontrol': ['Device control', 'Device Control'], 'v.disruption': ['Attack disruption', 'Attack Disruption'], 'v.detections': ['Detection rules', 'Detection-Regeln'], 'v.evidence': ['Audit evidence', 'Audit-Nachweis'],
    'cat.Conflict': ['Policy conflict', 'Policy-Konflikt'], 'cat.DeviceControl': ['Device control', 'Device Control'], 'cat.Detection': ['Detection rules', 'Detection-Regeln'],
    'coll.policyConflicts': ['Policy conflict', 'Policy-Konflikt'], 'coll.detectionRules': ['Detection rule', 'Detection-Regel'],
    'posture.rerun': ['This view needs a newer endpoint run – start one with “Collect now”.', 'Diese Ansicht braucht einen neueren Endpoint-Lauf – mit „Jetzt erfassen“ starten.'],
    'pcf.lede': ['Settings that reach the same devices from two or more Intune policies with different values. Intune treats all policy types as equal: a setting in conflict may not be applied at all, and a conflicting ASR rule is left out of the merged rule set. Microsoft shows this per device – here it is the whole fleet.', 'Einstellungen, die dieselben Geräte aus zwei oder mehr Intune-Richtlinien mit unterschiedlichen Werten erreichen. Intune behandelt alle Richtlinientypen gleichrangig: Eine Einstellung im Konflikt wird möglicherweise gar nicht angewendet, und eine ASR-Regel im Konflikt fehlt im zusammengeführten Regelsatz. Microsoft zeigt das pro Gerät – hier ist es die ganze Flotte.'],
    'pcf.filtered': ['Assignment filter active', 'Zuweisungsfilter aktiv'], 'pcf.filters': ['Assignment filters', 'Zuweisungsfilter'],
    'pcf.fact.settings': ['settings in conflict', 'Einstellungen im Konflikt'], 'pcf.fact.asr': ['of them ASR rules', 'davon ASR-Regeln'], 'pcf.fact.devices': ['devices in the largest conflict', 'Geräte im größten Konflikt'],
    'pcf.onlyAsr': ['ASR rules only', 'Nur ASR-Regeln'], 'pcf.values': ['Values and policies', 'Werte und Richtlinien'], 'pcf.devices': ['Devices', 'Geräte'], 'pcf.byAssignment': ['shared assignment', 'gemeinsame Zuweisung'],
    'pcf.effect': ['Effect', 'Wirkung'], 'pcf.effect.asr': ['The conflicting rule is not added to the merged ASR rule set of these devices – it may not be active at all.', 'Die Regel im Konflikt wird nicht in den zusammengeführten ASR-Regelsatz dieser Geräte übernommen – sie ist möglicherweise gar nicht aktiv.'],
    'pcf.effect.setting': ['Intune flags the setting as conflicted; it may fail to apply. Which value a device ends up with is not defined.', 'Intune markiert die Einstellung als Konflikt; sie wird möglicherweise nicht angewendet. Welcher Wert am Gerät ankommt, ist nicht definiert.'],
    'pcf.policies': ['Policies', 'Richtlinien'], 'pcf.none': ['No setting reaches the same devices with different values.', 'Keine Einstellung erreicht dieselben Geräte mit unterschiedlichen Werten.'],
    'pcf.note': ['Compared are single-value settings (choices, switches, numbers) of assigned Settings Catalog and endpoint security policies. Lists such as exclusions merge and are not conflicts. Without device data (feature Hunting off) the overlap is judged by the assignments.', 'Verglichen werden Einzelwert-Einstellungen (Auswahl, Schalter, Zahlen) zugewiesener Settings-Catalog- und Endpunktsicherheits-Richtlinien. Listen wie Exclusions werden zusammengeführt und sind keine Konflikte. Ohne Gerätedaten (Feature Hunting aus) wird die Überschneidung anhand der Zuweisungen beurteilt.'],
    'dvc.lede': ['Where USB storage is actually used – and whether a device control policy reaches those devices. Defender reports USB mounts for onboarded devices by default; device control decides what a drive may do.', 'Wo USB-Speicher tatsächlich genutzt wird – und ob eine Device-Control-Richtlinie diese Geräte erreicht. Defender meldet USB-Einbindungen onboardeter Geräte standardmäßig; Device Control entscheidet, was ein Laufwerk darf.'],
    'dvc.fact.policies': ['assigned device control policies', 'zugewiesene Device-Control-Richtlinien'], 'dvc.fact.usb': ['devices with USB storage in use (30 days)', 'Geräte mit genutztem USB-Speicher (30 Tage)'], 'dvc.fact.nopolicy': ['of them without a device control policy', 'davon ohne Device-Control-Richtlinie'], 'dvc.fact.denied': ['denied accesses (30 days)', 'verweigerte Zugriffe (30 Tage)'],
    'dvc.usage.off': ['USB usage needs the feature “Hunting” (ThreatHunting.Read.All). Only the policies are shown.', 'Die USB-Nutzung braucht das Feature „Hunting“ (ThreatHunting.Read.All). Es werden nur die Richtlinien gezeigt.'], 'dvc.usage.failed': ['USB usage could not be read in the last run – see the notices of the run.', 'Die USB-Nutzung konnte im letzten Lauf nicht gelesen werden – siehe Hinweise des Laufs.'],
    'dvc.col.mounts': ['USB mounts (30 d)', 'USB-Einbindungen (30 T)'], 'dvc.col.drives': ['Drives', 'Laufwerke'], 'dvc.col.last': ['Last mount', 'Zuletzt eingebunden'], 'dvc.col.policy': ['Device control policy', 'Device-Control-Richtlinie'], 'dvc.col.events': ['Policy events', 'Richtlinien-Ereignisse'], 'dvc.col.settings': ['Settings', 'Einstellungen'],
    'dvc.pol.yes': ['policy applies', 'Richtlinie greift'], 'dvc.pol.no': ['no policy', 'keine Richtlinie'], 'dvc.pol.unsupported': ['not supported (server/Linux)', 'nicht unterstützt (Server/Linux)'], 'dvc.pol.unknown': ['device unknown', 'Gerät unbekannt'],
    'dvc.events': ['{0} events, {1} denied', '{0} Ereignisse, {1} verweigert'], 'dvc.onlyOpen': ['USB in use without policy only', 'Nur USB-Nutzung ohne Richtlinie'],
    'dvc.none': ['No USB storage was mounted on any device in the last 30 days.', 'In den letzten 30 Tagen wurde auf keinem Gerät USB-Speicher eingebunden.'], 'dvc.none.nodata': ['No usage data.', 'Keine Nutzungsdaten.'],
    'dvc.policies': ['Device control policies in Intune', 'Device-Control-Richtlinien in Intune'], 'dvc.policies.none': ['No Intune policy configures device control or removable storage.', 'Keine Intune-Richtlinie konfiguriert Device Control oder Wechseldatenträger.'],
    'dvc.note': ['Device control is supported on Windows 10/11 and macOS, not on servers. Policy events are only written for policies with an audit entry, and Microsoft caps them at 300 per device and day. Device control configured by Group Policy is not visible here.', 'Device Control wird auf Windows 10/11 und macOS unterstützt, nicht auf Servern. Richtlinien-Ereignisse entstehen nur bei Richtlinien mit Audit-Eintrag, und Microsoft begrenzt sie auf 300 pro Gerät und Tag. Per Gruppenrichtlinie konfiguriertes Device Control ist hier nicht sichtbar.'],
    'dis.lede': ['Automatic attack disruption contains compromised users and devices within minutes – if its prerequisites are met. Gapsio checks what can be verified and names what Microsoft only shows in the portal, so nothing is assumed.', 'Automatic Attack Disruption dämmt kompromittierte Benutzer und Geräte binnen Minuten ein – wenn die Voraussetzungen stimmen. Gapsio prüft, was sich prüfen lässt, und benennt, was Microsoft nur im Portal zeigt, damit nichts unterstellt wird.'],
    'dis.fact.gaps': ['gaps found', 'Lücken gefunden'], 'dis.fact.ok': ['checks passed', 'Prüfungen bestanden'], 'dis.fact.manual': ['to check in the portal', 'im Portal zu prüfen'], 'dis.fact.events': ['disruption events (30 days)', 'Disruption-Ereignisse (30 Tage)'],
    'v.vulnerabilities': ['Exploitable vulnerabilities', 'Ausnutzbare Schwachstellen'],
    'vr.lede': ['Defender Vulnerability Management already lists every CVE. This view shows where it matters most: CVEs with a public exploit on devices whose Defender protection Gapsio found weakened, or that are reachable from the internet. Sorted by priority.', 'Defender Vulnerability Management listet bereits jede CVE. Diese Ansicht zeigt, wo es am meisten zählt: CVEs mit öffentlichem Exploit auf Geräten, deren Defender-Schutz Gapsio geschwächt vorgefunden hat oder die aus dem Internet erreichbar sind. Nach Priorität sortiert.'],
    'vr.fact.cves': ['CVEs (CVSS ≥ 7 or exploit)', 'CVEs (CVSS ≥ 7 oder Exploit)'], 'vr.fact.exploitable': ['with public exploit', 'mit öffentlichem Exploit'], 'vr.fact.devices': ['devices affected (listed CVEs)', 'betroffene Geräte (gelistete CVEs)'],
    'vr.fact.weakened': ['of them with weakened protection', 'davon mit geschwächtem Schutz'], 'vr.fact.high': ['High findings', 'High-Befunde'],
    'vr.col.cve': ['CVE', 'CVE'], 'vr.col.cvss': ['CVSS', 'CVSS'], 'vr.col.exploit': ['Exploit', 'Exploit'], 'vr.col.devices': ['Devices', 'Geräte'], 'vr.col.weakened': ['Weakened', 'Geschwächt'],
    'vr.col.inet': ['Internet-facing', 'Aus dem Internet erreichbar'], 'vr.col.update': ['Recommended update', 'Empfohlenes Update'], 'vr.col.priority': ['Priority', 'Priorität'], 'vr.col.finding': ['Finding', 'Befund'],
    'vr.col.software': ['Software', 'Software'], 'vr.col.published': ['Published', 'Veröffentlicht'], 'vr.col.tags': ['Tags', 'Tags'], 'vr.col.reasons': ['Weakened protection', 'Geschwächter Schutz'],
    'vr.noUpdate': ['none listed', 'keins gelistet'], 'vr.onlyExploit': ['Only with exploit', 'Nur mit Exploit'], 'vr.onlyFinding': ['Only with finding', 'Nur mit Befund'],
    'vr.none': ['No exploitable or critical/high vulnerability found.', 'Keine ausnutzbare oder kritische/hohe Schwachstelle gefunden.'],
    'vr.truncated': ['Only the {0} CVEs with the highest risk are listed (GAPSIO_CVE_LIMIT); {1} in total match.', 'Nur die {0} CVEs mit dem höchsten Risiko sind gelistet (GAPSIO_CVE_LIMIT); insgesamt passen {1}.'],
    'vr.uncorrelated': ['The devices per CVE could not be read in this run – the correlation with the device protection state is missing (see warnings).', 'Die Geräte pro CVE konnten in diesem Lauf nicht gelesen werden – der Abgleich mit dem Geräteschutz fehlt (siehe Warnungen).'],
    'vr.state.off': ['Needs the Hunting feature (ThreatHunting.Read.All).', 'Benötigt das Feature Hunting (ThreatHunting.Read.All).'],
    'vr.state.unavailable': ['Not available: the Defender Vulnerability Management tables (DeviceTvmSoftwareVulnerabilities, DeviceTvmSoftwareVulnerabilitiesKB) could not be read. They exist only with Defender Vulnerability Management or Defender for Endpoint P2 – see the warnings of the run.', 'Nicht verfügbar: Die Tabellen von Defender Vulnerability Management (DeviceTvmSoftwareVulnerabilities, DeviceTvmSoftwareVulnerabilitiesKB) konnten nicht gelesen werden. Es gibt sie nur mit Defender Vulnerability Management oder Defender for Endpoint P2 – siehe Warnungen des Laufs.'],
    'vr.note': ['Priority 0–100: exploit available +40; CVSS ≥ 9 +20 (≥ 7 +10); internet-facing device +15; device with weakened protection +15; high asset value +10. Weakened = Tamper Protection off, antivirus or real-time protection off, passive mode, EDR in block mode off, cloud protection off, ASR rules below target, high-risk local exclusions. No external exploit catalogue (e.g. CISA KEV) is used – “exploit available” comes from Microsoft.', 'Priorität 0–100: Exploit verfügbar +40; CVSS ≥ 9 +20 (≥ 7 +10); Gerät aus dem Internet erreichbar +15; Gerät mit geschwächtem Schutz +15; hoher Asset-Wert +10. Geschwächt = Tamper Protection aus, Virenschutz oder Echtzeitschutz aus, passiver Modus, EDR im Blockmodus aus, Cloud-Schutz aus, ASR-Regeln unter Ziel, riskante lokale Ausschlüsse. Es wird kein externer Exploit-Katalog (z. B. CISA KEV) genutzt – „Exploit verfügbar“ stammt von Microsoft.'],
    'vr.dv.title': ['Vulnerabilities on this device', 'Schwachstellen auf diesem Gerät'], 'vr.dv.more': ['Top 20 by priority. All CVEs: Defender portal → device → Discovered vulnerabilities.', 'Top 20 nach Priorität. Alle CVEs: Defender-Portal → Gerät → Erkannte Schwachstellen.'],
    'vr.r.TamperOff': ['Tamper Protection off', 'Tamper Protection aus'], 'vr.r.AvOff': ['antivirus or real-time protection off', 'Virenschutz oder Echtzeitschutz aus'], 'vr.r.Passive': ['passive mode', 'passiver Modus'],
    'vr.r.EdrBlockOff': ['EDR in block mode off', 'EDR im Blockmodus aus'], 'vr.r.CloudOff': ['cloud protection off', 'Cloud-Schutz aus'], 'vr.r.AsrBelow': ['ASR rules below target', 'ASR-Regeln unter Ziel'], 'vr.r.HighRiskExclusions': ['high-risk local exclusions', 'riskante lokale Ausschlüsse'],
    'diss.Gap': ['gap', 'Lücke'], 'diss.OK': ['OK', 'OK'], 'diss.Review': ['review', 'prüfen'], 'diss.NotMeasurable': ['not measurable', 'nicht messbar'],
    'dis.col.check': ['Prerequisite', 'Voraussetzung'], 'dis.col.result': ['Result', 'Ergebnis'], 'dis.col.where': ['Where to check', 'Wo prüfen'], 'dis.col.action': ['Action', 'Aktion'], 'dis.col.report': ['Outcome', 'Ausgang'],
    'dis.events': ['What disruption did (30 days)', 'Was Disruption getan hat (30 Tage)'], 'dis.events.lede': ['Outcomes of containment on the devices: blocked sign-ins, SMB and RPC access of contained users. The actions themselves are in the Action center.', 'Auswirkungen der Eindämmung auf den Geräten: blockierte Anmeldungen, SMB- und RPC-Zugriffe eingedämmter Benutzer. Die Aktionen selbst stehen im Action Center.'],
    'dis.events.none': ['No disruption events in the last 30 days.', 'Keine Disruption-Ereignisse in den letzten 30 Tagen.'], 'dis.events.off': ['Needs the feature “Hunting”.', 'Braucht das Feature „Hunting“.'], 'dis.events.unavailable': ['The table DisruptionAndResponseEvents is not available in this tenant.', 'Die Tabelle DisruptionAndResponseEvents ist in diesem Mandanten nicht verfügbar.'],
    'dis.note': ['Sources: Microsoft Learn “Configure automatic attack disruption” (minimum Sense agent {0} for Contain User), Advanced Hunting (DeviceInfo, IdentityDirectoryEvents, DisruptionAndResponseEvents). Device discovery mode, remediation levels and exclusions have no API.', 'Quellen: Microsoft Learn „Configure automatic attack disruption“ (Sense-Agent mindestens {0} für Contain User), Advanced Hunting (DeviceInfo, IdentityDirectoryEvents, DisruptionAndResponseEvents). Für Gerätesuche-Modus, Automatisierungsstufen und Ausnahmen gibt es keine API.'],
    'det.lede': ['Custom detection rules are your own detections – and nobody tells you when one stops. Defender switches failing rules off automatically; disabled rules stay in the list. This view shows which rules really run, which act on their own and who changed them.', 'Custom-Detection-Regeln sind eure eigenen Erkennungen – und niemand sagt Bescheid, wenn eine aufhört. Defender schaltet fehlschlagende Regeln automatisch ab; deaktivierte Regeln bleiben in der Liste. Diese Ansicht zeigt, welche Regeln wirklich laufen, welche selbst handeln und wer sie geändert hat.'],
    'det.off': ['The feature “Detections” (CustomDetection.Read.All) is not enabled in this installation. Add it to the features and grant the permission:', 'Das Feature „Detections“ (CustomDetection.Read.All) ist in dieser Installation nicht aktiviert. Zu den Features hinzufügen und die Berechtigung erteilen:'], 'det.failed': ['The custom detection rules could not be read in the last run – see the notices of the run (permission CustomDetection.Read.All).', 'Die Custom-Detection-Regeln konnten im letzten Lauf nicht gelesen werden – siehe Hinweise des Laufs (Berechtigung CustomDetection.Read.All).'],
    'det.fact.rules': ['custom detection rules', 'Custom-Detection-Regeln'], 'det.fact.auto': ['switched off automatically', 'automatisch abgeschaltet'], 'det.fact.disabled': ['disabled', 'deaktiviert'], 'det.fact.actions': ['act automatically', 'handeln automatisch'],
    'dets.enabled': ['enabled', 'aktiv'], 'dets.disabled': ['disabled', 'deaktiviert'], 'dets.autoDisabled': ['switched off automatically', 'automatisch abgeschaltet'], 'dets.unknown': ['unknown', 'unbekannt'],
    'det.col.rule': ['Rule', 'Regel'], 'det.col.schedule': ['Runs', 'Läuft'], 'det.col.actions': ['Automatic actions', 'Automatische Aktionen'], 'det.col.alerts': ['Alerts (30 d)', 'Alerts (30 T)'], 'det.col.groups': ['Device groups', 'Gerätegruppen'], 'det.groups.all': ['all devices', 'alle Geräte'],
    'det.nrt': ['continuously', 'fortlaufend'], 'det.every.h': ['every {0} h', 'alle {0} Std.'], 'det.every.min': ['every {0} min', 'alle {0} Min.'], 'det.onlyActions': ['With device/user/mail actions only', 'Nur mit Geräte-/Benutzer-/Mail-Aktionen'],
    'det.lastRun': ['Last run', 'Letzter Lauf'], 'det.lastRun.none': ['not reported by the API', 'von der API nicht geliefert'], 'det.lastRunFailed': ['last run failed', 'letzter Lauf fehlgeschlagen'], 'det.lastAlert': ['Last alert', 'Letzter Alert'],
    'det.alerts.unknown': ['The alert title is dynamic or alerts could not be read – no number.', 'Der Alert-Titel ist dynamisch oder Alerts waren nicht lesbar – keine Zahl.'], 'det.none': ['No custom detection rules.', 'Keine Custom-Detection-Regeln.'],
    'det.note': ['Alerts are matched by the rule’s alert title (AlertInfo, 30 days); rules with a dynamic title show no number. Microsoft no longer returns the run history through the API – a missing “last run” does not mean the rule ran fine.', 'Alerts werden über den Alert-Titel der Regel zugeordnet (AlertInfo, 30 Tage); Regeln mit dynamischem Titel zeigen keine Zahl. Microsoft liefert die Lauf-Historie nicht mehr über die API – ein fehlender „letzter Lauf“ heißt nicht, dass die Regel fehlerfrei lief.'],
    'ev.lede': ['Open findings and accepted risks, sorted by the controls an auditor asks about: ISO/IEC 27001:2022 Annex A and NIS2 Article 21(2). Print the page or export the list as evidence of what is checked continuously – and what is still open.', 'Offene Befunde und akzeptierte Risiken, sortiert nach den Kontrollen, nach denen ein Auditor fragt: ISO/IEC 27001:2022 Anhang A und NIS2 Artikel 21 Abs. 2. Die Seite drucken oder die Liste exportieren – als Nachweis, was laufend geprüft wird und was noch offen ist.'],
    'ev.fact.asof': ['data as of (Gapsio {0})', 'Datenstand (Gapsio {0})'], 'ev.fact.open': ['controls with open findings', 'Kontrollen mit offenen Befunden'], 'ev.fact.clear': ['controls without findings', 'Kontrollen ohne Befunde'], 'ev.fact.accepted': ['controls with accepted risks only', 'Kontrollen nur mit akzeptierten Risiken'], 'ev.fact.na': ['controls not assessed', 'Kontrollen nicht bewertet'],
    'ev.print': ['Print / save as PDF', 'Drucken / als PDF speichern'], 'ev.community': ['Community edition: the lists are cut to the first rows, so the counts here are incomplete.', 'Community-Edition: Die Listen sind auf die ersten Zeilen gekürzt, die Zahlen hier sind deshalb unvollständig.'],
    'evs.Open': ['findings open', 'Befunde offen'], 'evs.Clear': ['no findings', 'keine Befunde'], 'evs.Accepted': ['risks accepted', 'Risiken akzeptiert'], 'evs.NotAssessed': ['not assessed', 'nicht bewertet'],
    'ev.col.framework': ['Framework', 'Rahmenwerk'], 'ev.col.control': ['Control', 'Kontrolle'], 'ev.col.open': ['Open findings', 'Offene Befunde'], 'ev.col.accepted': ['Accepted', 'Akzeptiert'], 'ev.col.areas': ['What Gapsio checks', 'Was Gapsio prüft'], 'ev.col.exception': ['Exception', 'Ausnahme'],
    'ev.na.detail': ['The module that provides evidence for this control is not enabled.', 'Das Modul, das Nachweise für diese Kontrolle liefert, ist nicht aktiviert.'], 'ev.clear.detail': ['No finding in the last run.', 'Kein Befund im letzten Lauf.'],
    'ev.flat': ['Findings per control', 'Befunde pro Kontrolle'], 'ev.flat.lede': ['One row per control and finding – export it as CSV for the audit file.', 'Eine Zeile pro Kontrolle und Befund – als CSV für die Audit-Akte exportieren.'], 'ev.flat.none': ['No findings.', 'Keine Befunde.'],
    // executive report
    'rep.lede': ['Management-ready summary of open security gaps, NIS2 / ISO 27001 readiness and top priority actions – ready to print as PDF or export for governance.', 'Management-taugliche Zusammenfassung offener Sicherheitslücken, NIS2-/ISO-27001-Readiness und der wichtigsten Prioritäten – direkt als PDF druckbar oder als CSV exportierbar.'],
    'rep.print': ['Print / save as PDF', 'Drucken / als PDF speichern'], 'rep.csv': ['Download CSV summary', 'CSV-Zusammenfassung laden'],
    'rep.org': ['Customer / organisation (optional)', 'Kunde / Organisation (optional)'], 'rep.org.ph': ['e.g. Contoso GmbH', 'z. B. Musterfirma GmbH'],
    'rep.by': ['Prepared by (optional)', 'Erstellt von (optional)'], 'rep.by.ph': ['e.g. Security team / partner', 'z. B. Security-Team / Partner'],
    'rep.meta.date': ['Snapshot date', 'Datenstand'], 'rep.meta.ver': ['Gapsio version', 'Gapsio-Version'], 'rep.meta.org': ['Organisation', 'Organisation'], 'rep.meta.by': ['Prepared by', 'Erstellt von'],
    'rep.kpi.crithigh': ['open Critical & High findings', 'offene Befunde Kritisch & Hoch'],
    'rep.kpi.medlow': ['open Medium & Low findings', 'offene Befunde Mittel & Niedrig'],
    'rep.kpi.accepted': ['documented accepted risks', 'dokumentierte akzeptierte Risiken'],
    'rep.kpi.devices': ['devices assessed in Defender', 'in Defender bewertete Geräte'],
    'rep.kpi.modules': ['active assessment modules', 'aktive Prüfmodule'],
    'rep.comp': ['Compliance readiness by control', 'Compliance-Readiness nach Kontrollen'],
    'rep.comp.lede': ['Mapping of continuously collected Defender, Entra, Intune, Purview and change-digest findings against ISO/IEC 27001:2022 Annex A and NIS2 Art. 21(2) / BSIG § 30.', 'Zuordnung der laufend erfassten Defender-, Entra-, Intune-, Purview- und Change-Digest-Befunde zu ISO/IEC 27001:2022 Anhang A und NIS2 Art. 21 Abs. 2 / BSIG § 30.'],
    'rep.comp.ratio': ['{0} of {1} controls clear or risk-accepted ({2} %)', '{0} von {1} Kontrollen ohne Befund oder akzeptiert ({2} %)'],
    'rep.top': ['Top 5 priority actions', 'Top-5-Handlungsempfehlungen'],
    'rep.top.lede': ['Highest-severity open findings ranked by severity and affected scope.', 'Offene Befunde mit höchstem Handlungsbedarf, sortiert nach Schweregrad und betroffenem Umfang.'],
    'rep.top.none': ['No open findings — all assessed controls are currently clear or risk-accepted.', 'Keine offenen Befunde — alle geprüften Kontrollen sind derzeit ohne Befund oder bewusst akzeptiert.'],
    'rep.col.module': ['Module', 'Modul'], 'rep.col.scope': ['Scope', 'Umfang'], 'rep.col.rec': ['Recommended action', 'Empfohlene Maßnahme'],
    'rep.cov': ['Module coverage', 'Modul-Abdeckung'], 'rep.col.asof': ['Last run', 'Letzter Lauf'], 'rep.col.open': ['Open', 'Offen'], 'rep.col.accepted': ['Accepted', 'Akzeptiert'], 'rep.col.total': ['Total', 'Gesamt'],
    'rep.foot': ['Generated from read-only snapshot data inside the customer Azure subscription. Evidence mapping aid, not a formal certification or legal advice.', 'Erstellt aus rein lesenden Snapshot-Daten innerhalb der eigenen Azure-Subscription. Zuordnungshilfe für Nachweise, keine formale Zertifizierung oder Rechtsberatung.'],
    'ov.conflicts': ['settings in a policy conflict', 'Einstellungen im Policy-Konflikt'], 'ov.usb': ['devices using USB storage without device control', 'Geräte mit USB-Speicher ohne Device Control'], 'ov.disruption': ['gaps in attack disruption readiness', 'Lücken bei der Attack-Disruption-Readiness'], 'ov.detections': ['custom detection rules not running', 'Custom-Detection-Regeln laufen nicht'],
    'ov.pv.behaviors': ['DLP behaviors in BehaviorInfo (30d)', 'DLP-Behaviors in BehaviorInfo (30T)'], 'ov.pv.labels': ['sensitivity labels', 'Vertraulichkeitsbezeichnungen'],
    'demo.notice': ['Interactive demo with pseudonymised sample data · Self-hosted in your Azure subscription', 'Interaktive Demo mit pseudonymisierten Beispieldaten · Self-Hosted in Ihrer Azure-Subscription'],
    'demo.docs': ['Documentation', 'Dokumentation'], 'demo.github': ['GitHub (MIT)', 'GitHub (MIT)'], 'demo.site': ['Website & pricing', 'Website & Preise'],
    // office module: all-workloads probes on documented hunting columns (back end: OfficePreview.ps1)
    'mod.officepreview': ['Office 365 (MDO)', 'Office 365 (MDO)'], 'mod.purviewpreview': ['Purview DLP (preview)', 'Purview DLP (Preview)'], 'cat.Office': ['Office 365', 'Office 365'], 'cat.MailPolicy': ['Mail policies', 'E-Mail-Richtlinien'], 'cat.purview': ['Purview DLP', 'Purview DLP'],
    'om.oldData': ['This data is from an older Gapsio version – run the Office module once to see the current checks.', 'Diese Daten stammen aus einer älteren Gapsio-Version – das Office-Modul einmal ausführen, um die aktuellen Prüfungen zu sehen.'],
    'om.kpi.inbox': ['phish/malware still in inboxes', 'Phishing/Malware noch in Posteingängen'], 'om.kpi.allowed': ['threats let through by an allow', 'Bedrohungen durch ein Allow durchgelassen'], 'om.kpi.clicks': ['clicks past the Safe Links warning', 'Klicks an der Safe-Links-Warnung vorbei'],
    'om.kpi.spoof': ['spoofs of your own domains delivered', 'zugestellte Fälschungen eigener Domänen'], 'om.kpi.zap': ['messages removed by ZAP', 'von ZAP entfernte Nachrichten'],
    'om.failed': ['could not be read', 'nicht lesbar'], 'om.failedN': ['{0} check(s) could not be read – their numbers are missing, not zero', '{0} Prüfung(en) nicht lesbar – ihre Zahlen fehlen, sie sind nicht null'], 'om.probeFailed': ['This check could not be read: {0}', 'Diese Prüfung war nicht lesbar: {0}'],
    'om.findings.none': ['No findings in the last 30 days.', 'Keine Befunde in den letzten 30 Tagen.'], 'om.none': ['No data in the last 30 days.', 'Keine Daten in den letzten 30 Tagen.'], 'om.notices': ['Notices of the run ({0})', 'Hinweise des Laufs ({0})'],
    'om.trends': ['Trends (30 days)', 'Trends (30 Tage)'], 'om.other': ['Other', 'Sonstige'], 'om.chart.outcomes': ['Delivery outcomes by day', 'Zustellausgänge pro Tag'],
    'om.out.block': ['Blocked', 'Blockiert'], 'om.out.quarantine': ['Quarantine', 'Quarantäne'], 'om.out.junk': ['Junk', 'Junk'], 'om.out.delivered': ['Delivered', 'Zugestellt'],
    'om.allows': ['Allows that delivered threats', 'Allows, die Bedrohungen zugestellt haben'], 'om.allows.lede': ['Mail with a phishing or malware verdict that an allow let through – by the policy that allowed it. “Mailbox” means the recipient’s own mailbox policy, such as a safe sender entry.', 'Mail mit Phishing- oder Malware-Urteil, die ein Allow durchgelassen hat – nach der Richtlinie, die es erlaubt hat. „Postfach“ meint die eigene Postfachregel des Empfängers, etwa einen Eintrag sicherer Absender.'],
    'om.unnamed': ['(no policy name)', '(kein Richtlinienname)'], 'oml.Organisation': ['Organisation', 'Organisation'], 'oml.Mailbox': ['Mailbox', 'Postfach'],
    'om.safelinks': ['Safe Links clicks by workload', 'Safe-Links-Klicks nach Workload'], 'om.themes': ['Threats by type and classification', 'Bedrohungen nach Typ und Klassifizierung'],
    'om.col.level': ['Level', 'Ebene'], 'om.col.threats': ['Threat messages', 'Nachrichten mit Bedrohung'], 'om.col.delivered': ['Delivered', 'Zugestellt'], 'om.col.recipients': ['Recipients', 'Empfänger'], 'om.col.messages': ['Messages', 'Nachrichten'],
    'om.col.workload': ['Workload', 'Workload'], 'om.col.clicks': ['Clicks', 'Klicks'], 'om.col.threatClicks': ['On URLs with a threat verdict', 'Auf URLs mit Bedrohungsurteil'], 'om.col.clickedThrough': ['Clicked through', 'Durchgeklickt'],
    'om.col.threatType': ['Threat type', 'Bedrohungstyp'], 'om.col.classification': ['Classification', 'Klassifizierung'], 'om.col.protection': ['Protection', 'Schutz'], 'om.col.action': ['Action', 'Aktion'], 'om.col.withThreat': ['With phish/malware verdict', 'Mit Phishing-/Malware-Urteil'],
    'om.pm.actions': ['Which protection acted', 'Welcher Schutz gegriffen hat'], 'om.pm.actions.lede': ['The policy type that determined the final action on inbound mail, and the action it took.', 'Der Richtlinientyp, der die endgültige Aktion bei eingehender Mail bestimmt hat, und die Aktion.'],
    'om.pm.org': ['Organisation-level policies', 'Richtlinien auf Organisationsebene'], 'om.pm.org.lede': ['Policies defined by the organisation (Tenant Allow/Block List, transport rules, connectors …) and what they did. An allow with threat messages is worth a look.', 'Von der Organisation definierte Richtlinien (Tenant Allow/Block List, Transportregeln, Connectors …) und ihre Wirkung. Ein Allow mit Bedrohungs-Nachrichten verdient einen Blick.'],
    'om.pm.mailbox': ['Mailbox policies of the recipients', 'Postfachregeln der Empfänger'], 'om.pm.mailbox.lede': ['Policies the recipients set in their own mailbox, such as safe and blocked senders. These are not admin policies – but a safe sender entry can deliver mail the organisation would have stopped.', 'Regeln, die Empfänger in ihrem eigenen Postfach setzen, etwa sichere und blockierte Absender. Das sind keine Admin-Richtlinien – ein Eintrag sicherer Absender kann aber Mail zustellen, die die Organisation gestoppt hätte.'],
    'om.probes': ['All checks', 'Alle Prüfungen'], 'om.probes.lede': ['Every check with its status. Open a row for what it means, what to do next and a link into Advanced Hunting.', 'Jede Prüfung mit ihrem Status. Eine Zeile öffnen für Bedeutung, nächsten Schritt und einen Link in Advanced Hunting.'],
    'om.note': ['Sources: EmailEvents, EmailPostDeliveryEvents, EmailAttachmentInfo, EmailUrlInfo, UrlClickEvents, CloudAppEvents, MessageEvents, AlertInfo and AlertEvidence in Advanced Hunting (Defender for Office 365 / Defender XDR), last 30 days. Policy settings themselves are not readable through Microsoft Graph; changes to policies come from the audit trail.', 'Quellen: EmailEvents, EmailPostDeliveryEvents, EmailAttachmentInfo, EmailUrlInfo, UrlClickEvents, CloudAppEvents, MessageEvents, AlertInfo und AlertEvidence in Advanced Hunting (Defender for Office 365 / Defender XDR), letzte 30 Tage. Die Richtlinien-Einstellungen selbst sind über Microsoft Graph nicht lesbar; Änderungen an Richtlinien stammen aus dem Audit-Trail.'],
    'om.kpi.spo': ['malicious SharePoint/OneDrive files', 'schädliche SharePoint-/OneDrive-Dateien'], 'om.kpi.attachments': ['high-risk attachments delivered', 'zugestellte Hochrisiko-Anhänge'],
    'om.kpi.outbound': ['outbound threat messages', 'ausgehende Bedrohungs-Mails'], 'om.kpi.chains': ['click-to-alert chains (24h)', 'Click-to-Alert-Ketten (24h)'],
    'op.spo_malware': ['Malware in SharePoint, OneDrive and Teams files', 'Malware in SharePoint-, OneDrive- und Teams-Dateien'], 'op.spo_malware_files': ['Malicious SharePoint, OneDrive and Teams files', 'Schädliche SharePoint-, OneDrive- und Teams-Dateien'],
    'op.email_risky_attachments': ['High-risk file types delivered by email', 'Zugestellte Hochrisiko-Dateitypen per E-Mail'], 'op.email_risky_attachments_top': ['Top risky attachment extensions', 'Häufigste riskante Anhangs-Endungen'],
    'op.outbound_threats': ['Outbound threat mail (compromised accounts)', 'Ausgehende Bedrohungs-Mail (Kompromittierung)'], 'op.outbound_threat_senders': ['Internal senders of outbound threats', 'Interne Absender ausgehender Bedrohungen'],
    'op.click_then_endpoint': ['Click-to-alert chains (UrlClickEvents -> AlertInfo)', 'Click-to-Alert-Ketten (UrlClickEvents -> AlertInfo)'], 'op.click_then_endpoint_list': ['Click-to-alert chain details', 'Click-to-Alert-Ketten (Details)'],
    'op.url_cross_workload': ['Threat domains across email and Teams', 'Bedrohungsdomänen in E-Mail und Teams'],
    'or.spo_malware': ['{0} detection(s) across {1} file(s) (SPO {2}, OneDrive {3}, Teams {4})', '{0} Erkennung(en) in {1} Datei(en) (SPO {2}, OneDrive {3}, Teams {4})'],
    'or.email_risky_attachments': ['{0} executable/lure, {1} macro attachments delivered across {2} mail(s) ({3} threat verdict)', '{0} ausführbare/Köder-, {1} Makro-Anhänge in {2} Mail(s) zugestellt ({3} mit Bedrohungsurteil)'],
    'or.outbound_threats': ['{0} outbound threat mail(s) ({1} phish, {2} malware, {3} spam) from {4} sender(s)', '{0} ausgehende Bedrohungs-Mail(s) ({1} Phish, {2} Malware, {3} Spam) von {4} Absender(n)'],
    'or.click_then_endpoint': ['{0} Defender alert(s) ({1} High) across {2} user(s) and {3} device(s) within 24h', '{0} Defender-Alert(s) ({1} High) bei {2} Benutzer(n) und {3} Gerät(en) innerhalb von 24h'],
    'og.spo_malware.why': ['Malware was detected in files stored in SharePoint Online, OneDrive or Teams. Subsequent download or sharing events mean users or external parties may already hold a copy.', 'In SharePoint Online, OneDrive oder Teams wurde Malware in Dateien erkannt. Nachfolgende Downloads oder Freigaben bedeuten, dass Benutzer oder Externe bereits eine Kopie haben können.'],
    'og.spo_malware.next': ['Confirm Safe Attachments for SharePoint, OneDrive, and Microsoft Teams is enabled, revoke sharing links and investigate affected accounts and devices.', 'Prüfen, dass Safe Attachments für SharePoint, OneDrive und Microsoft Teams aktiv ist, Freigabelinks widerrufen und betroffene Konten sowie Geräte untersuchen.'],
    'og.email_risky_attachments.why': ['High-risk attachment types (HTML/SVG lures, ISO/LNK/OneNote containers, scripts, executables or macro files) reached inboxes cleanly.', 'Hochrisiko-Dateitypen (HTML-/SVG-Köder, ISO-/LNK-/OneNote-Container, Skripte, ausführbare Dateien oder Makro-Dokumente) haben Posteingänge erreicht.'],
    'og.email_risky_attachments.next': ['Block high-risk extensions via the anti-malware Common Attachments Filter and verify Safe Attachments blocks malicious payloads.', 'Riskante Dateiendungen über den Common Attachments Filter in Anti-Malware blockieren und prüfen, dass Safe Attachments Schadcode blockiert.'],
    'og.outbound_threats.why': ['Internal mailboxes sent messages classified as phishing, malware or spam – a classic signal of a compromised account or abused mail relay.', 'Interne Postfächer haben als Phishing, Malware oder Spam bewertete Nachrichten versendet – ein klassisches Signal für ein kompromittiertes Konto.'],
    'og.outbound_threats.next': ['Revoke sessions for the listed senders, check mailbox rules/forwarding and verify outbound spam protection thresholds.', 'Sitzungen der genannten Absender widerrufen, Postfach-/Weiterleitungsregeln prüfen und Outbound-Spam-Schwellenwerte verschärfen.'],
    'og.click_then_endpoint.why': ['A user clicked through or was allowed past a threat URL and triggered a High/Medium Defender alert within 24 hours – strong evidence of an active attack chain.', 'Ein Benutzer hat eine Bedrohungs-URL durchgeklickt oder passiert und innerhalb von 24 Stunden einen High-/Medium-Defender-Alert ausgelöst – starker Hinweis auf eine aktive Angriffskette.'],
    'og.click_then_endpoint.next': ['Correlate the incident in Defender XDR across mail, identity and endpoint, and disable Safe Links click-through.', 'Den Vorfall im Defender XDR über Mail, Identität und Endpoint hinweg bearbeiten und Safe-Links-Durchklick deaktivieren.'],
    'og.url_cross_workload.why': ['The same phishing or malware domain appeared in both Exchange email and Microsoft Teams messages.', 'Dieselbe Phishing- oder Malware-Domäne trat sowohl in Exchange-Mails als auch in Microsoft-Teams-Nachrichten auf.'],
    'og.url_cross_workload.next': ['Add the domain to the Tenant Allow/Block List as blocked and remediate across both Exchange and Teams.', 'Die Domäne in der Tenant Allow/Block List blockieren und verbleibende Nachrichten in Exchange und Teams bereinigen.'],
    'ow.page.title': ['SharePoint, OneDrive & cross-workload', 'SharePoint, OneDrive & Cross-Workload'],
    'ow.lede': ['Malicious files in SharePoint Online, OneDrive and Teams (including downloads and shares), high-risk email attachments delivered, outbound compromise signals, Safe Links click-to-alert chains and campaigns hitting both email and Teams.', 'Schädliche Dateien in SharePoint Online, OneDrive und Teams (inkl. Downloads und Freigaben), zugestellte Hochrisiko-Anhänge, Outbound-Kompromittierungssignale, Click-to-Alert-Ketten sowie Kampagnen über E-Mail und Teams hinweg.'],
    'ow.kpi.spo': ['malware detections in SPO/OneDrive/Teams', 'Malware-Erkennungen in SPO/OneDrive/Teams'],
    'ow.kpi.exposed': ['malicious files downloaded or shared', 'schädliche Dateien heruntergeladen oder geteilt'],
    'ow.kpi.attach': ['executable/lure attachments delivered', 'ausführbare/Köder-Anhänge zugestellt'],
    'ow.kpi.outbound': ['outbound threat messages', 'ausgehende Bedrohungs-Mails'],
    'ow.kpi.chains': ['click-to-alert chains (24h)', 'Click-to-Alert-Ketten (24h)'],
    'ow.kpi.domains': ['threat domains in email + Teams', 'Bedrohungsdomänen in E-Mail + Teams'],
    'ow.spo': ['Malicious SharePoint, OneDrive & Teams files', 'Schädliche SharePoint-, OneDrive- & Teams-Dateien'],
    'ow.spo.lede': ['Files flagged by FileMalwareDetected in CloudAppEvents, joined with subsequent download and sharing activity.', 'Dateien mit FileMalwareDetected in CloudAppEvents, verknüpft mit nachfolgenden Download- und Freigabe-Aktionen.'],
    'ow.spo.none': ['No malicious SharePoint, OneDrive or Teams files recorded in the last 30 days.', 'Keine schädlichen SharePoint-, OneDrive- oder Teams-Dateien in den letzten 30 Tagen.'],
    'ow.chains': ['Click-to-alert chains (MDO -> MDE / Entra)', 'Click-to-Alert-Ketten (MDO -> MDE / Entra)'],
    'ow.chains.lede': ['Risky URL clicks followed within 24 hours by a High or Medium Defender alert for the same user.', 'Riskante URL-Klicks, auf die innerhalb von 24 Stunden ein High- oder Medium-Defender-Alert für denselben Benutzer folgte.'],
    'ow.chains.none': ['No click-to-alert chains recorded in the last 30 days.', 'Keine Click-to-Alert-Ketten in den letzten 30 Tagen.'],
    'ow.campaigns': ['Threat domains across email and Teams', 'Bedrohungsdomänen über E-Mail und Teams'],
    'ow.campaigns.lede': ['Phishing or malware URL domains seen in both inbound email and Teams chats.', 'Phishing- oder Malware-URL-Domänen, die sowohl in eingehenden E-Mails als auch in Teams-Chats auftraten.'],
    'ow.campaigns.none': ['No overlapping email + Teams threat domains in the last 30 days.', 'Keine überlappenden E-Mail- + Teams-Bedrohungsdomänen in den letzten 30 Tagen.'],
    'ow.outbound': ['Outbound threat senders (compromised-account signal)', 'Ausgehende Bedrohungs-Absender (Kompromittierungssignal)'],
    'ow.outbound.lede': ['Internal accounts whose outbound mail carried a phishing, malware or spam verdict.', 'Interne Konten, deren ausgehende Mails ein Phishing-, Malware- oder Spam-Urteil erhielten.'],
    'ow.outbound.none': ['No outbound threat messages recorded in the last 30 days.', 'Keine ausgehenden Bedrohungs-Nachrichten in den letzten 30 Tagen.'],
    'ow.attach': ['High-risk attachment types delivered by email', 'Zugestellte Hochrisiko-Dateitypen per E-Mail'],
    'ow.attach.lede': ['Delivered inbound attachments grouped by risky extension (HTML/SVG, ISO/LNK/OneNote, executables, scripts and macro documents).', 'Zugestellte eingehende Anhänge nach riskanter Dateiendung (HTML/SVG, ISO/LNK/OneNote, ausführbare Dateien, Skripte und Makro-Dokumente).'],
    'ow.attach.none': ['No high-risk attachment types delivered in the last 30 days.', 'Keine Hochrisiko-Dateitypen per E-Mail in den letzten 30 Tagen zugestellt.'],
    'ow.col.file': ['File', 'Datei'], 'ow.col.site': ['Site / URL', 'Website / URL'], 'ow.col.app': ['Workload', 'Workload'], 'ow.col.downloads': ['Downloads', 'Downloads'], 'ow.col.shares': ['Shares', 'Freigaben'],
    'ow.col.user': ['User', 'Benutzer'], 'ow.col.alert': ['Defender alert', 'Defender-Alert'], 'ow.col.source': ['Source', 'Quelle'], 'ow.col.alertTime': ['Alert time', 'Alert-Zeitpunkt'],
    'ow.col.mailMsgs': ['Email messages', 'E-Mail-Nachrichten'], 'ow.col.teamsMsgs': ['Teams messages', 'Teams-Nachrichten'],
    'ow.col.ext': ['Extension', 'Endung'], 'ow.col.attachments': ['Attachments', 'Anhänge'], 'ow.col.spam': ['Spam', 'Spam'],
    'ow.note': ['Sources: CloudAppEvents (FileMalwareDetected, downloads/shares), EmailAttachmentInfo, EmailUrlInfo, MessageUrlInfo, UrlClickEvents, AlertInfo and AlertEvidence. Optional tables that are absent in this tenant are reported as not available.', 'Quellen: CloudAppEvents (FileMalwareDetected, Downloads/Freigaben), EmailAttachmentInfo, EmailUrlInfo, MessageUrlInfo, UrlClickEvents, AlertInfo und AlertEvidence. Optionale Tabellen, die im Tenant fehlen, erscheinen als nicht verfügbar.'],
    'op.threat_in_inbox': ['Phish and malware still in inboxes', 'Phishing und Malware noch in Posteingängen'], 'op.threat_allowed': ['Threats delivered by an allow', 'Durch ein Allow zugestellte Bedrohungen'], 'op.threat_allowed_policies': ['Allows that delivered threats', 'Allows, die Bedrohungen zugestellt haben'],
    'op.safelinks_clicks': ['Safe Links clicks', 'Safe-Links-Klicks'], 'op.safelinks_by_workload': ['Safe Links clicks by workload', 'Safe-Links-Klicks nach Workload'], 'op.own_domain_spoof': ['Own sender domains failing DMARC', 'Eigene Absenderdomänen mit DMARC-Fehler'],
    'op.post_delivery': ['Post-delivery actions (ZAP, manual remediation)', 'Aktionen nach Zustellung (ZAP, manuelle Bereinigung)'], 'op.threat_trend_daily': ['Threat trend (daily)', 'Bedrohungstrend (täglich)'], 'op.action_trend_daily': ['Delivery outcomes (daily)', 'Zustellausgänge (täglich)'],
    'op.threat_themes': ['Threats by type and classification', 'Bedrohungen nach Typ und Klassifizierung'], 'op.policy_actions': ['Which protection acted', 'Welcher Schutz gegriffen hat'], 'op.org_policies': ['Organisation-level policies and their action', 'Richtlinien auf Organisationsebene und ihre Aktion'],
    'op.mailbox_policies': ['Mailbox policies of recipients and their action', 'Postfachregeln der Empfänger und ihre Aktion'], 'op.licensing_context': ['Defender for Office 365 licences (licensing module)', 'Defender-for-Office-365-Lizenzen (Lizenzmodul)'],
    'op.antiphish_policy_changes': ['Anti-phish policy changes (audit trail)', 'Änderungen an Anti-Phish-Richtlinien (Audit-Trail)'], 'op.antiphish_outcomes': ['Phish outcomes per policy (daily)', 'Phishing-Ausgänge pro Richtlinie (täglich)'], 'op.hunting': ['Advanced Hunting access', 'Advanced-Hunting-Zugriff'],
    'or.threat_in_inbox': ['{0} of {1} threat message(s) still in an inbox; {2} removed after delivery', '{0} von {1} Nachricht(en) mit Bedrohung noch im Posteingang; {2} nach Zustellung entfernt'],
    'or.threat_allowed': ['{0} threat message(s) allowed, {1} delivered ({2} organisation, {3} mailbox)', '{0} Nachricht(en) mit Bedrohung erlaubt, {1} zugestellt ({2} Organisation, {3} Postfach)'],
    'or.safelinks_clicks': ['{0} clicks, {1} on URLs with a threat verdict, {2} clicked through', '{0} Klicks, {1} auf URLs mit Bedrohungsurteil, {2} durchgeklickt'],
    'or.own_domain_spoof': ['{0} inbound message(s) with an own domain, {1} failed DMARC, {2} delivered', '{0} eingehende Nachricht(en) mit eigener Domäne, {1} mit DMARC-Fehler, {2} zugestellt'],
    'or.post_delivery': ['{0} phish ZAP, {1} malware ZAP, {2} manual remediation', '{0} Phish-ZAP, {1} Malware-ZAP, {2} manuelle Bereinigung'], 'or.licensing': ['{0} users with a Defender for Office 365 plan (P2: {1}, P1: {2})', '{0} Benutzer mit Defender-for-Office-365-Plan (P2: {1}, P1: {2})'], 'or.rows': ['{0} row(s)', '{0} Zeile(n)'],
    'og.threat_in_inbox.why': ['Defender’s current verdict for these messages is phishing or malware, and their last known location is the inbox. Either zero-hour auto purge did not act, or an allow or the recipient kept them there.', 'Defenders aktuelles Urteil für diese Nachrichten ist Phishing oder Malware, und ihr letzter bekannter Ort ist der Posteingang. Entweder hat Zero-hour Auto Purge nicht gegriffen, oder ein Allow bzw. der Empfänger hat sie dort gehalten.'],
    'og.threat_in_inbox.next': ['Remediate them in Threat Explorer and check that ZAP is enabled in the anti-spam and anti-malware policies.', 'Im Threat Explorer bereinigen und prüfen, dass ZAP in den Anti-Spam- und Anti-Malware-Richtlinien aktiv ist.'],
    'og.threat_allowed.why': ['An allow overrode a phishing or malware verdict. Organisation-level allows are Tenant Allow/Block List entries, transport rules or connectors; mailbox allows are the recipient’s own safe senders.', 'Ein Allow hat ein Phishing- oder Malware-Urteil übersteuert. Allows auf Organisationsebene sind Einträge der Tenant Allow/Block List, Transportregeln oder Connectors; Postfach-Allows sind die sicheren Absender des Empfängers.'],
    'og.threat_allowed.next': ['Remove or narrow the allow, and let Tenant Allow/Block List entries expire.', 'Das Allow entfernen oder eingrenzen und Einträge der Tenant Allow/Block List ablaufen lassen.'],
    'og.safelinks_clicks.why': ['“Clicked through” means the user saw the Safe Links warning and chose to continue to the original URL.', '„Durchgeklickt“ heißt: Der Benutzer hat die Safe-Links-Warnung gesehen und ist trotzdem zur ursprünglichen URL weitergegangen.'],
    'og.safelinks_clicks.next': ['Switch off click-through in the Safe Links policies and follow up with the users.', 'Das Durchklicken in den Safe-Links-Richtlinien ausschalten und mit den Benutzern nachfassen.'],
    'og.own_domain_spoof.why': ['Inbound mail that carries one of your own sender domains in the From header and fails DMARC is either a spoof or a legitimate sender you have not authorised (missing SPF/DKIM).', 'Eingehende Mail mit einer Ihrer eigenen Absenderdomänen im From-Header, die an DMARC scheitert, ist entweder eine Fälschung oder ein legitimer Absender, den Sie nicht autorisiert haben (SPF/DKIM fehlt).'],
    'og.own_domain_spoof.next': ['Authorise legitimate senders with SPF/DKIM, then move the domains to p=reject; check what delivered the failing mail.', 'Legitime Absender per SPF/DKIM autorisieren, dann die Domänen auf p=reject stellen; prüfen, was die fehlgeschlagene Mail zugestellt hat.'],
    'og.post_delivery.why': ['ZAP removes mail after delivery when the verdict changes. Many ZAP actions mean threats reach inboxes first; none at all can mean ZAP is off.', 'ZAP entfernt Mail nach der Zustellung, wenn sich das Urteil ändert. Viele ZAP-Aktionen heißen: Bedrohungen erreichen zuerst Posteingänge; gar keine können heißen, dass ZAP aus ist.'],
    'og.post_delivery.next': ['Compare with “still in inboxes”: what ZAP removed is handled, what is left is not.', 'Mit „noch in Posteingängen“ vergleichen: Was ZAP entfernt hat, ist erledigt, der Rest nicht.'],
    // access (optional module)
    'r.lede': ['Defender XDR unified RBAC: who holds which Defender role – directly, via group, eligible through PIM for groups or requestable via an access package – for which data sources, and when the person last actually used the Defender portal. Device-group scoping for Defender for Endpoint is configured on the device groups page and is not exposed by the API.', 'Defender XDR Unified RBAC: Wer welche Defender-Rolle hat – direkt, über Gruppe, eligible per PIM für Gruppen oder über ein Access Package beantragbar –, für welche Datenquellen, und wann die Person das Defender-Portal zuletzt tatsächlich genutzt hat. Das Gerätegruppen-Scoping für Defender for Endpoint wird auf der Gerätegruppen-Seite konfiguriert und ist per API nicht sichtbar.'],
    'r.person': ['Person', 'Person'], 'r.role': ['Role', 'Rolle'], 'r.platform': ['Platform', 'Plattform'], 'r.state': ['State', 'Zustand'], 'r.path': ['Path', 'Weg'], 'r.scope': ['Data sources', 'Datenquellen'], 'r.ends': ['Ends', 'Endet'],
    'r.onlyPriv': ['Response/config permissions only', 'Nur Response-/Konfigurationsrechte'], 'r.privileged': ['response/config', 'Response/Konfig'], 'r.onlyUnused': ['Never used only', 'Nur nie genutzte'],
    'r.perms': ['Permission groups', 'Berechtigungsgruppen'], 'r.assignment': ['Assignment', 'Zuweisung'], 'r.lastUsed': ['Last used', 'Zuletzt genutzt'], 'r.activated': ['activated {0}', 'aktiviert {0}'],
    'pu.title': ['Permissions actually used (30 days)', 'Tatsächlich genutzte Berechtigungen (30 Tage)'],
    'pu.lede': ['What each person did with their Defender permissions in the last 30 days, derived from response actions, alert triage and the audit log. The table above sets this against the permissions each person holds. Viewing data and hunting leave no trace in these sources – the portal sign-in date covers read access.', 'Was jede Person in den letzten 30 Tagen mit ihren Defender-Berechtigungen getan hat – abgeleitet aus Response-Aktionen, Alert-Bearbeitung und dem Audit-Log. Die Tabelle oben stellt das den Berechtigungen gegenüber, die jede Person hält. Ansehen und Hunting hinterlassen in diesen Quellen keine Spur – Lesezugriff deckt das Portal-Anmeldedatum ab.'],
    'pu.sources': ['Sources: {0}', 'Quellen: {0}'], 'pu.noAudit': ['Enable the feature "Audit" (AuditLogsQuery.Read.All) to include setting, indicator and authorization changes.', 'Feature „Audit“ (AuditLogsQuery.Read.All) aktivieren, um auch Einstellungs-, Indikator- und Berechtigungsänderungen einzubeziehen.'],
    'pu.permission': ['Permission', 'Berechtigung'], 'pu.actions': ['Actions', 'Aktionen'], 'pu.count': ['Count', 'Anzahl'], 'pu.first': ['First', 'Erstmals'], 'pu.last': ['Last', 'Zuletzt'], 'pu.source': ['Source', 'Quelle'],
    'pu.none': ['No permission use recorded in the last 30 days in the sources that were read.', 'In den gelesenen Quellen keine Nutzung von Berechtigungen in den letzten 30 Tagen erfasst.'],
    'pu.noSources': ['No usage source could be read – nothing is measured. Enable the feature "Response" (Machine.Read.All, Alert.Read.All) and optionally "Audit" (AuditLogsQuery.Read.All), or check the warnings of the last run.', 'Keine Nutzungsquelle konnte gelesen werden – es wird nichts gemessen. Feature „Response“ (Machine.Read.All, Alert.Read.All) und optional „Audit“ (AuditLogsQuery.Read.All) aktivieren oder die Warnungen des letzten Laufs prüfen.'],
    'pc.title': ['Held but not used (30 days)', 'Gehalten, aber nicht genutzt (30 Tage)'],
    'pc.lede': ['Every Defender permission a person holds through unified RBAC (active or eligible), set against what they actually did. “Not used” is only shown when every source that could reveal the use was read successfully; otherwise the permission is “not measurable” and the reason says why.', 'Jede Defender-Berechtigung, die eine Person über Unified RBAC hält (aktiv oder eligible), gegen das, was sie tatsächlich getan hat. „Nicht genutzt“ steht nur da, wenn jede Quelle, die die Nutzung zeigen könnte, erfolgreich gelesen wurde; sonst ist die Berechtigung „nicht messbar“ und der Grund steht dabei.'],
    'pc.summary': ['{0} permission(s) held but not used by {1} person(s) · {2} not measurable', '{0} Berechtigung(en) bei {1} Person(en) gehalten, aber nicht genutzt · {2} nicht messbar'],
    'pc.src': ['Usage sources: {0}', 'Nutzungsquellen: {0}'],
    'pcsrc.actions': ['response actions', 'Response-Aktionen'], 'pcsrc.alerts': ['alerts', 'Alerts'], 'pcsrc.audit': ['audit log', 'Audit-Log'],
    'pcst.ok': ['read', 'gelesen'], 'pcst.off': ['not enabled', 'nicht aktiviert'], 'pcst.running': ['query running', 'Abfrage läuft'], 'pcst.started': ['query started, results next run', 'Abfrage gestartet, Ergebnisse beim nächsten Lauf'], 'pcst.failed': ['failed – see warnings', 'fehlgeschlagen – siehe Warnungen'],
    'pc.status': ['Status', 'Status'], 'pc.reason': ['Why', 'Warum'], 'pc.via': ['Through role', 'Über Rolle'], 'pc.onlyUnused': ['Not used only', 'Nur nicht genutzte'],
    'pcs.Used': ['used', 'genutzt'], 'pcs.Unused': ['not used', 'nicht genutzt'], 'pcs.NotMeasurable': ['not measurable', 'nicht messbar'],
    'pcr.activity': ['activity recorded', 'Aktivität erfasst'], 'pcr.signIn': ['Defender portal sign-in or recorded action', 'Anmeldung am Defender-Portal oder erfasste Aktion'], 'pcr.checked': ['no activity in the sources that show it', 'keine Aktivität in den Quellen, die sie zeigen'],
    'pcr.noSource': ['no Microsoft API shows the use of this permission', 'keine Microsoft-API zeigt die Nutzung dieser Berechtigung'], 'pcr.window': ['observation window still too short', 'Beobachtungszeitraum noch zu kurz'],
    'pcr.off.actions': ['feature “Response” not enabled', 'Feature „Response“ nicht aktiviert'], 'pcr.off.alerts': ['feature “Response” not enabled', 'Feature „Response“ nicht aktiviert'], 'pcr.off.audit': ['feature “Audit” not enabled', 'Feature „Audit“ nicht aktiviert'],
    'pcr.running.audit': ['audit log query still running', 'Audit-Log-Abfrage läuft noch'], 'pcr.started.audit': ['audit log query started – results with the next run', 'Audit-Log-Abfrage gestartet – Ergebnisse mit dem nächsten Lauf'],
    'pcr.failed.actions': ['reading response actions failed', 'Lesen der Response-Aktionen fehlgeschlagen'], 'pcr.failed.alerts': ['reading alerts failed', 'Lesen der Alerts fehlgeschlagen'], 'pcr.failed.audit': ['reading the audit log failed', 'Lesen des Audit-Logs fehlgeschlagen'],
    'pc.none': ['Nobody holds a unified RBAC permission.', 'Niemand hält eine Unified-RBAC-Berechtigung.'], 'pc.rerun': ['This view needs a newer access run – run the access module once.', 'Diese Ansicht braucht einen neueren Access-Lauf – das Access-Modul einmal ausführen.'], 'pu.used': ['used: {0}', 'genutzt: {0}'], 'pu.readOnly': ['read only', 'nur gelesen'],
    'r.usageNote': ['Usage = last interactive sign-in to the Defender portal (security.microsoft.com) or last recorded action (response, alert triage, audit log), observed since {0}; “never used” after {1} days without a sign-in.', 'Nutzung = letzte interaktive Anmeldung am Defender-Portal (security.microsoft.com) oder letzte erfasste Aktion (Response, Alert-Bearbeitung, Audit-Log), beobachtet seit {0}; „nie genutzt“ nach {1} Tagen ohne Anmeldung.'],
    'r.bypass': ['Full access outside unified RBAC', 'Vollzugriff außerhalb von Unified RBAC'],
    'r.bypass.lede': ['These Entra roles keep access to the whole Defender portal regardless of unified RBAC – they do not appear in the role table above.', 'Diese Entra-Rollen behalten Zugriff auf das gesamte Defender-Portal unabhängig von Unified RBAC – in der Rollentabelle oben erscheinen sie nicht.'],
    'si.title': ['Sign-in reality', 'Anmelde-Realität'],
    'si.lede': ['Successful Entra sign-ins of the last {0} days that Conditional Access should have stopped: legacy authentication, risky sign-ins, interactive sign-ins without any policy, sign-ins without MFA from devices that are not compliant and the device code flow. Privileged accounts come first.', 'Erfolgreiche Entra-Anmeldungen der letzten {0} Tage, die Conditional Access hätte stoppen sollen: Legacy-Authentifizierung, riskante Anmeldungen, interaktive Anmeldungen ohne jede Richtlinie, Anmeldungen ohne MFA von nicht konformen Geräten und der Gerätecode-Flow. Privilegierte Konten stehen oben.'],
    'si.summary': ['Legacy authentication: {0} account(s) · risky: {1} · no Conditional Access: {2} · no MFA, unmanaged device: {3} · privileged accounts affected: {4}', 'Legacy-Authentifizierung: {0} Konto/Konten · riskant: {1} · ohne Conditional Access: {2} · ohne MFA, nicht verwaltetes Gerät: {3} · betroffene privilegierte Konten: {4}'],
    'si.off': ['Needs the feature Advanced Hunting (ThreatHunting.Read.All).', 'Benötigt das Feature Advanced Hunting (ThreatHunting.Read.All).'],
    'si.unavailable': ['The table EntraIdSignInEvents could not be read – it needs Entra ID P2 (see notices below).', 'Die Tabelle EntraIdSignInEvents war nicht lesbar – sie setzt Entra ID P2 voraus (siehe Hinweise unten).'],
    'si.rerun': ['Available after the next access run.', 'Verfügbar nach dem nächsten Lauf des Zugriffsmoduls.'],
    'si.truncated': ['Only the 5,000 accounts with the most sign-ins are shown.', 'Es werden nur die 5.000 Konten mit den meisten Anmeldungen gezeigt.'],
    'si.none': ['No successful sign-in that bypassed Conditional Access – good.', 'Keine erfolgreiche Anmeldung an Conditional Access vorbei – gut.'],
    'si.kind': ['Pattern', 'Muster'], 'si.signIns': ['Sign-ins', 'Anmeldungen'], 'si.apps': ['Apps / clients', 'Apps / Clients'], 'si.countries': ['Countries', 'Länder'], 'si.onlyPriv': ['Only privileged accounts', 'Nur privilegierte Konten'], 'si.privileged': ['privileged', 'privilegiert'], 'si.last': ['Last sign-in', 'Letzte Anmeldung'],
    'sik.legacy': ['Legacy authentication', 'Legacy-Authentifizierung'], 'sik.risky': ['Risky sign-in', 'Riskante Anmeldung'], 'sik.noca': ['No Conditional Access', 'Ohne Conditional Access'], 'sik.singlefactor': ['No MFA, unmanaged device', 'Ohne MFA, nicht verwaltetes Gerät'], 'sik.devicecode': ['Device code flow', 'Gerätecode-Flow'],
    'si.dc': ['Device code flow (Entra sign-in logs): {0} account(s) · {1} sign-in(s) · privileged: {2}', 'Gerätecode-Flow (Entra-Anmeldeprotokolle): {0} Konto/Konten · {1} Anmeldung(en) · privilegiert: {2}'],
    'si.dcTruncated': ['Only the newest 5,000 device code sign-ins were evaluated.', 'Ausgewertet wurden nur die neuesten 5.000 Gerätecode-Anmeldungen.'],
    'si.logUnavailable': ['The Entra sign-in logs could not be read – they need Entra ID P1 and AuditLog.Read.All (see notices below). Device code flow and sign-in methods are unknown.', 'Die Entra-Anmeldeprotokolle waren nicht lesbar – sie setzen Entra ID P1 und AuditLog.Read.All voraus (siehe Hinweise unten). Gerätecode-Flow und Anmeldemethoden sind unbekannt.'],
    'si.pm.title': ['Privileged accounts: how they really sign in', 'Privilegierte Konten: wie sie sich wirklich anmelden'],
    'si.pm.lede': ['Accounts with an active, tenant-wide assignment of a highly privileged Entra role and the methods of their successful interactive sign-ins in the last {0} days. Phishing-resistant: passkey (FIDO2), Windows Hello for Business, platform credential for macOS, certificate-based authentication.', 'Konten mit aktiver, mandantenweiter Zuweisung einer hoch privilegierten Entra-Rolle und die Methoden ihrer erfolgreichen interaktiven Anmeldungen der letzten {0} Tage. Phishing-resistent: Passkey (FIDO2), Windows Hello for Business, Plattform-Anmeldeinformationen für macOS, zertifikatbasierte Authentifizierung.'],
    'si.pm.summary': ['{0} privileged account(s) · phishing-resistant only: {1} · not phishing-resistant: {2} · no sign-in: {3} · unknown: {4}', '{0} privilegierte(s) Konto/Konten · nur phishing-resistent: {1} · nicht phishing-resistent: {2} · keine Anmeldung: {3} · unbekannt: {4}'],
    'si.pm.none': ['No account with an active, tenant-wide assignment of a highly privileged Entra role found.', 'Kein Konto mit aktiver, mandantenweiter Zuweisung einer hoch privilegierten Entra-Rolle gefunden.'],
    'si.pm.roles': ['Roles', 'Rollen'], 'si.pm.methods': ['Methods used', 'Genutzte Methoden'], 'si.pm.pr': ['Phishing-resistant', 'Phishing-resistent'], 'si.pm.onlyWeak': ['Only not phishing-resistant', 'Nur nicht phishing-resistent'],
    'si.pm.weak': ['not phishing-resistant: {0}', 'nicht phishing-resistent: {0}'],
    'sipr.yes': ['Yes', 'Ja'], 'sipr.no': ['No', 'Nein'], 'sipr.nosignin': ['No sign-in', 'Keine Anmeldung'], 'sipr.unknown': ['Unknown', 'Unbekannt'],
    'r.level': ['Impact', 'Auswirkung'], 'lvl.High': ['Full access', 'Vollzugriff'], 'lvl.Low': ['Read all', 'Alles lesen'],
    'r.none': ['No unified RBAC assignments found. Is unified RBAC activated in the Defender portal (Permissions → Roles)?', 'Keine Unified-RBAC-Zuweisungen gefunden. Ist Unified RBAC im Defender-Portal aktiviert (Berechtigungen → Rollen)?'],
    'au.Used': ['used', 'genutzt'], 'au.Unused': ['never used', 'nie genutzt'], 'au.Unknown': ['no data yet', 'noch keine Daten'],
    'r.open': ['Requestable by large groups', 'Für große Gruppen beantragbar'], 'r.open.lede': ['A whole group of users can request these access packages themselves. Check that approvals and roles match.', 'Diese Access Packages kann ein ganzer Benutzerkreis selbst beantragen. Prüfen Sie, ob Genehmigungen und Rollen dazu passen.'],
    'r.package': ['Access package', 'Access Package'], 'r.policy': ['Policy', 'Richtlinie'], 'r.who': ['Who can request', 'Wer darf beantragen'], 'r.grants': ['Grants', 'Vermittelt'],
    'aud.allMemberUsers': ['all members', 'alle Mitglieder'], 'aud.allDirectoryUsers': ['all users incl. guests', 'alle Benutzer inkl. Gäste'], 'aud.allExternalUsers': ['all external users', 'alle externen Benutzer'], 'aud.allConfiguredConnectedOrganizationUsers': ['connected organisations', 'verbundene Organisationen'],
    'rs.Active': ['Active', 'Aktiv'], 'rs.Activated': ['Active (activated via PIM)', 'Aktiv (per PIM aktiviert)'], 'rs.Eligible': ['Eligible', 'Eligible'], 'rs.Requestable': ['Requestable', 'Beantragbar'],
    'w.lede': ['Pick Defender XDR unified RBAC roles (multiple selection) or search for a person. Shows everyone who has them – directly, via a group, eligible through PIM or requestable via an access package – plus Entra roles that bypass unified RBAC. Free text also matches permissions, e.g. “liveresponse”.', 'Wählen Sie Defender-XDR-Unified-RBAC-Rollen (Mehrfachauswahl) oder suchen Sie eine Person. Gezeigt werden alle, die sie haben – direkt, über Gruppe, eligible per PIM oder über ein Access Package beantragbar –, dazu Entra-Rollen, die Unified RBAC umgehen. Freitext findet auch Berechtigungen, z. B. „liveresponse“.'],
    'w.input': ['Person, group or permission …', 'Person, Gruppe oder Berechtigung …'], 'w.min': ['Enter at least three characters.', 'Mindestens drei Zeichen eingeben.'], 'w.noRole': ['No role or person matches this search.', 'Keine Rolle und keine Person passt zu dieser Suche.'],
    'w.start': ['Pick one or more roles or search for a person.', 'Wählen Sie eine oder mehrere Rollen oder suchen Sie eine Person.'],
    'w.pickRoles': ['Roles (multiple selection)', 'Rollen (Mehrfachauswahl)'], 'w.clear': ['Clear selection', 'Auswahl aufheben'],
    'w.kind': ['Type', 'Art'], 'w.group': ['Group', 'Gruppe'], 'w.user': ['User', 'Benutzer'], 'w.direct': ['Direct', 'Direkt'], 'w.permanent': ['permanent', 'dauerhaft'],
    'w.bypass': ['Includes Entra roles (e.g. Global/Security Administrator) that have every Defender permission regardless of unified RBAC.', 'Enthält Entra-Rollen (z. B. Global/Security Administrator), die unabhängig von Unified RBAC jede Defender-Berechtigung haben.'],
    'w.roles': ['Matching roles: {0}', 'Passende Rollen: {0}'], 'w.nobody': ['Nobody has any of these roles.', 'Niemand hat eine dieser Rollen.'],
    'm.lede': ['Which Defender roles you have now, which you can activate yourself and which you can request.', 'Welche Defender-Rollen Sie jetzt haben, welche Sie selbst aktivieren und welche Sie beantragen können.'],
    'm.active': ['Active', 'Aktiv'], 'm.active.i': ['You have these permissions right now.', 'Diese Rechte haben Sie in diesem Moment.'], 'm.pim': ['Activatable via PIM', 'Per PIM aktivierbar'],
    'm.pim.i': ['You are eligible; the role only takes effect after activation.', 'Sie sind berechtigt; die Rolle wird erst nach Aktivierung wirksam.'], 'm.req': ['Requestable', 'Beantragbar'],
    'm.req.i': ['You can request the role through these access packages.', 'Über diese Access Packages können Sie die Rolle beantragen.'], 'm.none': ['None.', 'Keine.'],
    'm.activate': ['Activate in PIM', 'In PIM aktivieren'], 'm.request': ['Request in My Access', 'In My Access beantragen'], 'm.all': ['Requestable by everyone', 'Für alle beantragbar'],
    'm.all.i': ['These packages are open to all users of your type.', 'Diese Pakete stehen allen Benutzern Ihres Typs offen.'], 'm.until': [' · until {0}', ' · bis {0}'],
    'm.asof': ['Data as of {0}. Changes appear after the next run.', 'Stand der Daten: {0}. Änderungen erscheinen nach dem nächsten Lauf.'],
    // changes
    'ch.lede': ['What changed between two runs. Every run is also kept as a dated snapshot in your company’s storage account.', 'Was sich zwischen zwei Läufen verändert hat. Jeder Lauf wird zusätzlich als datierter Snapshot im Storage Account Ihres Unternehmens aufbewahrt.'],
    'ch.kind': ['Kind', 'Art'], 'ch.area': ['Area', 'Bereich'], 'ch.what': ['What', 'Was'], 'ch.before': ['Before', 'Vorher'], 'ch.after': ['After', 'Nachher'],
    'ch.Added': ['Added', 'Neu'], 'ch.Changed': ['Changed', 'Geändert'], 'ch.Removed': ['Removed', 'Entfernt'], 'ch.Other': ['Not broken down', 'Ohne Aufschlüsselung'],
    'ch.state.present': ['present on device', 'auf dem Gerät vorhanden'], 'ch.state.removed': ['removed', 'entfernt'],
    'ch.chart': ['Changes per day', 'Änderungen pro Tag'], 'ch.day': ['Day', 'Tag'], 'ch.chart.hint': ['Hover a day for details, click it to filter the table.', 'Mouse-over zeigt Details zum Tag, ein Klick filtert die Tabelle.'],
    'ch.areas': ['By area', 'Nach Bereich'],
    'v.license': ['Licence', 'Lizenz'],
    'v.weeklyreport': ['Weekly report', 'Wochenbericht'],
    'wr.lede': ['A management summary of all modules, sent on a schedule to a Teams workflow or Power Automate flow: open findings now and a week ago, new and resolved findings, the most important open findings, expiring risk acceptances and modules that have stopped running.', 'Eine Management-Zusammenfassung aller Module, die nach Zeitplan an einen Teams-Workflow oder Power-Automate-Flow geht: offene Befunde jetzt und vor einer Woche, neue und behobene Befunde, die wichtigsten offenen Befunde, ablaufende Risikoakzeptanzen und Module, die nicht mehr laufen.'],
    'wr.status': ['Status', 'Status'], 'wr.on': ['On', 'Ein'], 'wr.off': ['Off', 'Aus'], 'wr.invalid': ['Webhook is not an https URL – nothing is sent', 'Webhook ist keine https-URL – es wird nichts gesendet'],
    'wr.target': ['Webhook', 'Webhook'], 'wr.src.report': ['GAPSIO_REPORT_WEBHOOK', 'GAPSIO_REPORT_WEBHOOK'], 'wr.src.notify': ['Notification webhook (GAPSIO_NOTIFY_WEBHOOK)', 'Benachrichtigungs-Webhook (GAPSIO_NOTIFY_WEBHOOK)'],
    'wr.schedule': ['Schedule (UTC)', 'Zeitplan (UTC)'], 'wr.lang': ['Language', 'Sprache'],
    'wr.last': ['Last sent', 'Zuletzt gesendet'], 'wr.lastSched': ['Last scheduled report', 'Letzter geplanter Bericht'], 'wr.never': ['never', 'nie'],
    'wr.res.sent': ['sent', 'gesendet'], 'wr.res.failed': ['failed', 'fehlgeschlagen'], 'wr.trig.schedule': ['schedule', 'Zeitplan'], 'wr.trig.test': ['test by {0}', 'Test von {0}'],
    'wr.off.hint': ['The weekly report is off. Set the app setting GAPSIO_REPORT_WEBHOOK to the URL of a Teams workflow or Power Automate flow (https), or to “notify” to use the notification webhook. See the documentation: Weekly report.', 'Der Wochenbericht ist aus. Setzen Sie die App-Einstellung GAPSIO_REPORT_WEBHOOK auf die URL eines Teams-Workflows oder Power-Automate-Flows (https) oder auf „notify“, um den Benachrichtigungs-Webhook zu verwenden. Siehe Dokumentation: Wochenbericht.'],
    'wr.once': ['A scheduled report is sent at most once within {0} hours. A test report does not change that.', 'Ein geplanter Bericht wird höchstens einmal innerhalb von {0} Stunden gesendet. Ein Testbericht ändert daran nichts.'],
    'wr.send': ['Send test report now', 'Testbericht jetzt senden'], 'wr.sent': ['Test report sent.', 'Testbericht gesendet.'],
    'wr.preview': ['Preview', 'Vorschau'], 'wr.preview.hint': ['Built from the current data – this is what the next report would contain.', 'Aus den aktuellen Daten erstellt – so sähe der nächste Bericht aus.'],
    'wr.attention': ['Needs attention', 'Handlungsbedarf'], 'wr.none': ['Nothing that needs attention.', 'Nichts, was Handlungsbedarf hat.'],
    'wr.open': ['Open findings (not accepted)', 'Offene Befunde (nicht akzeptiert)'], 'wr.vs': ['{0} days ago', 'vor {0} Tagen'],
    'wr.new': ['New', 'Neu'], 'wr.resolved': ['Resolved', 'Behoben'], 'wr.unassigned': ['High/Critical without assignee', 'Hoch/Kritisch ohne Zuständige'], 'wr.warnings': ['Notices in the last runs', 'Hinweise in den letzten Läufen'],
    'wr.module': ['Module', 'Modul'], 'wr.lastRun': ['Last run', 'Letzter Lauf'], 'wr.stale': ['not run for more than {0} hours', 'seit mehr als {0} Stunden nicht gelaufen'],
    'wr.top': ['Top open High/Critical findings', 'Wichtigste offene Befunde (Hoch/Kritisch)'], 'wr.assignee': ['Assignee', 'Zuständig'],
    'wr.expiring': ['Risk acceptances expiring within {0} days', 'Risikoakzeptanzen, die in {0} Tagen ablaufen'], 'wr.expired': ['Expired risk acceptances', 'Abgelaufene Risikoakzeptanzen'],
    'wr.owner': ['Owner', 'Verantwortlich'], 'wr.expires': ['Expires', 'Läuft ab'],
    'nav.fleet': ['Customers (MSP)', 'Kunden (MSP)'], 'v.fleet': ['All tenants', 'Alle Tenants'], 'tenant': ['Tenant', 'Tenant'], 'tenant.home': ['Own tenant', 'Eigener Tenant'],
    'tenant.switched': ['Switched to {0}.', 'Gewechselt zu {0}.'], 'tenant.reset': ['The selected tenant is no longer configured – back to the own tenant.', 'Der gewählte Tenant ist nicht mehr eingerichtet – zurück zum eigenen Tenant.'],
    'fl.lede': ['Every tenant this installation reads, with the open findings of its latest runs. Open a tenant to work in it – all views, reports and licence settings then apply to that tenant.', 'Alle Tenants, die diese Installation liest, mit den offenen Befunden ihrer letzten Läufe. Öffnen Sie einen Tenant, um darin zu arbeiten – alle Ansichten, Berichte und Lizenzeinstellungen gelten dann für diesen Tenant.'],
    'fl.tenants': ['Tenants', 'Tenants'], 'fl.critical': ['with critical findings', 'mit kritischen Befunden'], 'fl.stale': ['with stale data', 'mit veralteten Daten'], 'fl.unlicensed': ['without a valid licence', 'ohne gültige Lizenz'],
    'fl.c.name': ['Tenant', 'Tenant'], 'fl.c.open': ['Open findings', 'Offene Befunde'], 'fl.c.last': ['Last run', 'Letzter Lauf'], 'fl.c.status': ['Data', 'Daten'], 'fl.c.lic': ['Licence', 'Lizenz'],
    'fl.ok': ['Current', 'Aktuell'], 'fl.stale.mods': ['Stale: {0}', 'Veraltet: {0}'], 'fl.never': ['Never run', 'Noch nie gelaufen'], 'fl.open': ['Open', 'Öffnen'],
    'fl.run.all': ['Run all tenants', 'Alle Tenants ausführen'], 'fl.run.queued': ['Runs queued for {0} tenant(s).', 'Läufe für {0} Tenant(s) eingereiht.'], 'fl.error': ['Not readable: {0}', 'Nicht lesbar: {0}'],
    'fl.stale.help': ['A module counts as stale when it has not completed a run within {0} hours (GAPSIO_FLEET_STALE_HOURS).', 'Ein Modul gilt als veraltet, wenn es binnen {0} Stunden keinen Lauf abgeschlossen hat (GAPSIO_FLEET_STALE_HOURS).'],
    'fl.none': ['No tenants configured.', 'Keine Tenants eingerichtet.'],
    'lic.lede': ['Gapsio checks the licence offline – it never calls home. Without a valid licence Gapsio runs as Community edition: all checks run, summaries and charts are complete, but every list shows only its first {0} entries in clear – the rest is masked on the server. The assistant needs a licence.', 'Gapsio prüft die Lizenz offline – es wird nichts nach Hause gemeldet. Ohne gültige Lizenz läuft Gapsio als Community-Edition: alle Prüfungen laufen, Zusammenfassungen und Diagramme sind vollständig, aber jede Liste zeigt nur die ersten {0} Einträge im Klartext – der Rest wird serverseitig maskiert. Der Assistent braucht eine Lizenz.'],
    'lic.assistant': ['The assistant is switched on in this installation but needs a licence: it summarises the whole tenant and cannot be limited to the first entries. It appears in the portal as soon as a valid licence key is entered.', 'Der Assistent ist in dieser Installation eingeschaltet, braucht aber eine Lizenz: Er fasst den ganzen Tenant zusammen und lässt sich nicht auf die ersten Einträge begrenzen. Er erscheint im Portal, sobald ein gültiger Lizenzschlüssel eingetragen ist.'],
    'lic.community.rows': ['Community edition: {0} of {1} entries shown in clear, the rest is masked.', 'Community-Edition: {0} von {1} Einträgen im Klartext, der Rest ist maskiert.'],
    'lic.community.link': ['Get a licence for the full list.', 'Mit Lizenz die ganze Liste sehen.'], 'lic.community.masked': ['Masked – licence required', 'Maskiert – Lizenz erforderlich'],
    'lic.community.export': ['The export contains only the unmasked entries.', 'Der Export enthält nur die unmaskierten Einträge.'],
    'lic.status': ['Status', 'Status'], 'lic.customer': ['Licensed to', 'Lizenziert für'], 'lic.plan': ['Plan', 'Tarif'], 'lic.expires': ['Valid until', 'Gültig bis'], 'lic.id': ['Licence ID', 'Lizenz-ID'],
    'lic.tenant': ['Tenant', 'Tenant'], 'lic.source': ['Entered', 'Hinterlegt'], 'lic.src.Portal': ['in the portal by {0} on {1}', 'im Portal von {0} am {1}'], 'lic.src.AppSetting': ['at installation (-LicenseKey)', 'bei der Installation (-LicenseKey)'],
    'lic.enter': ['Enter licence key', 'Lizenzschlüssel eingeben'], 'lic.key': ['Licence key (starts with GP1.)', 'Lizenzschlüssel (beginnt mit GP1.)'], 'lic.save': ['Save licence', 'Lizenz speichern'],
    'lic.saved': ['Licence saved.', 'Lizenz gespeichert.'], 'lic.buy': ['Get a licence', 'Lizenz erwerben'], 'lic.days': ['{0} days left', 'noch {0} Tage'],
    'lic.st.None': ['No licence (Community edition)', 'Keine Lizenz (Community-Edition)'], 'lic.st.Valid': ['Valid', 'Gültig'], 'lic.st.ExpiringSoon': ['Expires soon', 'Läuft bald ab'],
    'lic.st.Expired': ['Expired', 'Abgelaufen'], 'lic.st.Invalid': ['Invalid key', 'Ungültiger Schlüssel'], 'lic.st.WrongTenant': ['Key belongs to another tenant', 'Schlüssel gehört zu einem anderen Tenant'],
    'lic.plan.Monthly': ['Monthly', 'Monatlich'], 'lic.plan.Annual': ['Annual', 'Jährlich'], 'lic.plan.Assessment': ['Assessment', 'Assessment'], 'lic.plan.Pilot': ['Pilot', 'Pilot'], 'lic.plan.Partner': ['Partner', 'Partner'], 'lic.plan.Trial': ['Trial', 'Testversion'],
    'lic.side': ['Licence: {0}', 'Lizenz: {0}'],
    'lic.n.None': ['Gapsio runs as Community edition without a licence key: lists show the first {0} entries, the rest is masked.', 'Gapsio läuft ohne Lizenzschlüssel als Community-Edition: Listen zeigen die ersten {0} Einträge, der Rest ist maskiert.'],
    'lic.n.ExpiringSoon': ['The Gapsio licence expires in {0} days.', 'Die Gapsio-Lizenz läuft in {0} Tagen ab.'],
    'lic.n.Expired': ['The Gapsio licence expired on {0}. After 30 days Gapsio falls back to the Community edition – please renew.', 'Die Gapsio-Lizenz ist am {0} abgelaufen. Nach 30 Tagen fällt Gapsio auf die Community-Edition zurück – bitte verlängern.'],
    'lic.n.Invalid': ['The Gapsio licence key is not valid – Community edition.', 'Der Gapsio-Lizenzschlüssel ist ungültig – Community-Edition.'], 'lic.n.WrongTenant': ['The Gapsio licence key belongs to another tenant – Community edition.', 'Der Gapsio-Lizenzschlüssel gehört zu einem anderen Tenant – Community-Edition.'],
    'lic.n.action': ['Licence …', 'Lizenz …'],
    'chart.more': ['+ {0} more', '+ {0} weitere'], 'chart.total': ['Total: {0}', 'Gesamt: {0}'], 'chart.on': ['On', 'An'], 'chart.off': ['Off', 'Aus'],
    'chart.na': ['Not applicable', 'Nicht anwendbar'], 'chart.unknown': ['Unknown', 'Unbekannt'], 'chart.share': ['{0} of {1} devices', '{0} von {1} Geräten'],
    'chart.onShort': ['on', 'an'], 'chart.noRun': ['no run', 'kein Lauf'],
    'd.glance': ['Protection at a glance', 'Schutz auf einen Blick'],
    'd.glance.lede': ['Per Defender feature: on, off or unknown. Hover a segment for the devices, click it to filter the table.', 'Pro Defender-Funktion: an, aus oder unbekannt. Mouse-over zeigt die Geräte, ein Klick filtert die Tabelle.'],
    'd.chartFilter': ['Chart selection', 'Diagramm-Auswahl'], 'd.platforms': ['Platforms', 'Plattformen'], 'd.runmode': ['Antivirus mode', 'Virenschutz-Modus'],
    'd.sensorHealth': ['EDR sensor', 'EDR-Sensor'], 'd.sigs': ['Signatures current', 'Signaturen aktuell'],
    'ov.trend': ['Trend (30 days)', 'Verlauf (30 Tage)'], 'ov.trend.findings': ['Open findings', 'Offene Befunde'], 'ov.trend.drift': ['Changes per day', 'Änderungen pro Tag'],
    'ov.trend.none': ['The trend fills up with every run.', 'Der Verlauf füllt sich mit jedem Lauf.'], 'ov.trend.np': ['Network protection on', 'Netzwerkschutz an'],
    'dv.np.EventsBlock': ['Network protection: derived from block events (no TVM assessment)', 'Netzwerkschutz: aus Block-Ereignissen abgeleitet (keine TVM-Bewertung)'],
    'dv.np.EventsAudit': ['Network protection: only audit events – it runs in audit mode', 'Netzwerkschutz: nur Audit-Ereignisse – läuft im Überwachungsmodus'],
    'ch.none': ['No changes yet. Deviations are recorded here from the second run on.', 'Noch keine Änderungen. Ab dem zweiten Lauf werden Abweichungen hier festgehalten.'],
    // office preview
    'office.title': ['Defender for Office 365 (all workloads)', 'Defender for Office 365 (All-Workloads)'],
    'office.lede': ['What got through across Exchange, Teams, SharePoint and OneDrive – and why: phish and malware still in inboxes, allow bypasses, Safe Links coverage, risky attachments, outbound compromise signals, malicious shared files and click-to-alert chains. Last 30 days.', 'Was über Exchange, Teams, SharePoint und OneDrive hinweg durchkam – und warum: Phishing und Malware noch in Posteingängen, Allow-Umgehungen, Safe-Links-Abdeckung, riskante Anhänge, Outbound-Kompromittierung, schädliche geteilte Dateien und Click-to-Alert-Ketten. Letzte 30 Tage.'],
    'office.window': ['Window: last {0} days', 'Fenster: letzte {0} Tage'],
    'v.purview': ['DLP overview', 'DLP-Übersicht'], 'v.purviewdevices': ['Endpoint DLP devices', 'Endpoint-DLP-Geräte'], 'v.purviewlicensing': ['Licences', 'Lizenzen'], 'v.purviewaccess': ['Permissions', 'Berechtigungen'], 'v.purviewhunting': ['Activity & audit', 'Aktivität & Audit'],
    'pv.title': ['Purview DLP (private preview)', 'Purview DLP (Private Preview)'],
    'pv.lede': ['Endpoint DLP coverage, Purview licences, DLP/label activity and configuration changes – data Purview spreads over many pages or does not show at all.', 'Endpoint-DLP-Abdeckung, Purview-Lizenzen, DLP-/Label-Aktivität und Konfigurationsänderungen – Daten, die Purview über viele Seiten verteilt oder gar nicht zeigt.'],
    'pv.empty': ['No Purview data yet.', 'Noch keine Purview-Daten.'],
    'pv.capable': ['DLP-capable devices', 'DLP-fähige Geräte'], 'pv.active': ['with DLP activity', 'mit DLP-Aktivität'], 'pv.silent': ['without DLP activity', 'ohne DLP-Aktivität'],
    'pv.feed': ['Purview audit feed in Advanced Hunting', 'Purview-Audit-Feed in Advanced Hunting'], 'pv.feed.on': ['available', 'vorhanden'], 'pv.feed.off': ['missing', 'fehlt'],
    'pv.feed.hint': ['CloudAppEvents contains no Purview audit records. Enable the Defender for Cloud Apps "Microsoft 365" connector – otherwise DLP activity, overrides, label changes and config changes stay empty.', 'CloudAppEvents enthält keine Purview-Audit-Einträge. Den Defender-for-Cloud-Apps-Connector „Microsoft 365“ aktivieren – sonst bleiben DLP-Aktivität, Overrides, Label- und Konfigurationsänderungen leer.'],
    'pv.findings': ['Findings', 'Befunde'], 'pv.alerts': ['DLP alerts (30 days)', 'DLP-Alerts (30 Tage)'], 'pv.behaviors': ['DLP behaviors (BehaviorInfo – alert tuning)', 'DLP-Behaviors (BehaviorInfo – Alert-Tuning)'], 'pv.behaviors.lede': ['Since October 2026 Defender XDR built-in alert tuning may route DLP signals into BehaviorInfo instead of AlertInfo. Incident queues and incident-based SOAR do not trigger on behaviors.', 'Seit Oktober 2026 kann das Defender-XDR-Alert-Tuning DLP-Signale in BehaviorInfo statt AlertInfo routen. Incident-Queues und incident-basiertes SOAR lösen bei Behaviors nicht aus.'], 'pv.dlptool': ['Troubleshooting why an Endpoint DLP policy does not apply to a specific file? Analyse MDEClientAnalyzerResult.zip or DisplayExtendedAttribute.exe output locally in your browser (zero upload):', 'Fehlersuche, warum eine Endpoint-DLP-Richtlinie auf einer konkreten Datei nicht greift? MDEClientAnalyzerResult.zip oder DisplayExtendedAttribute.exe-Ausgabe lokal im Browser auswerten (ohne Upload):'], 'pv.dlptool.link': ['Open Endpoint DLP Browser Analyzer', 'Endpoint-DLP-Browser-Analyzer öffnen'], 'pv.labels': ['Sensitivity labels', 'Vertraulichkeitsbezeichnungen'], 'pv.labels.na': ['Not available – grant InformationProtectionPolicy.Read.All.', 'Nicht verfügbar – InformationProtectionPolicy.Read.All erteilen.'],
    'pv.device': ['Device', 'Gerät'], 'pv.platform': ['Platform', 'Plattform'], 'pv.lastSeen': ['Last seen (MDE)', 'Zuletzt gesehen (MDE)'], 'pv.dlpState': ['Endpoint DLP', 'Endpoint DLP'], 'pv.events': ['Events', 'Ereignisse'], 'pv.lastDlp': ['Last DLP event', 'Letztes DLP-Ereignis'], 'pv.ops': ['Activities', 'Aktivitäten'], 'pv.yes': ['active', 'aktiv'], 'pv.no': ['no activity', 'keine Aktivität'],
    'pv.cap': ['Capability', 'Funktion'], 'pv.licensed': ['Licensed', 'Lizenziert'], 'pv.units': ['Units (assigned/purchased)', 'Einheiten (zugewiesen/gekauft)'], 'pv.skus': ['From SKUs / service plans', 'Aus SKUs / Service-Plänen'], 'pv.users': ['Users holding the plan', 'Benutzer mit Plan'],
    'pv.u.endpointdlp': ['Endpoint DLP (MICROSOFTENDPOINTDLP)', 'Endpoint DLP (MICROSOFTENDPOINTDLP)'], 'pv.u.mipPremium': ['Information Protection Premium (MIP_S_CLP2)', 'Information Protection Premium (MIP_S_CLP2)'], 'pv.u.mipStandard': ['Information Protection Standard (MIP_S_CLP1)', 'Information Protection Standard (MIP_S_CLP1)'], 'pv.u.insiderRisk': ['Insider Risk (INSIDER_RISK)', 'Insider Risk (INSIDER_RISK)'],
    'pv.role': ['Role', 'Rolle'], 'pv.principal': ['Principal', 'Principal'], 'pv.assignment': ['Assignment', 'Zuweisung'], 'pv.scope': ['What it allows', 'Was sie erlaubt'], 'pv.type': ['Type', 'Typ'],
    'pv.probe': ['Probe', 'Abfrage'], 'pv.status': ['Status', 'Status'], 'pv.rows': ['Rows', 'Zeilen'], 'pv.notes': ['Limits', 'Grenzen'],
    'pv.lic.lede': ['Which Purview capabilities the tenant owns, from which SKU/add-on, and how many users actually hold the key plans.', 'Welche Purview-Funktionen der Tenant besitzt, aus welcher SKU/welchem Add-on, und wie viele Benutzer die Schlüssel-Pläne tatsächlich haben.'],
    'pv.dev.lede': ['Onboarded Windows 10/11 and macOS devices are Endpoint DLP capable once device onboarding is on in Purview. Devices without any DLPEndpoint audit event in 30 days are likely not covered by a policy.', 'Onboarded Windows-10/11- und macOS-Geräte sind Endpoint-DLP-fähig, sobald das Geräte-Onboarding in Purview aktiv ist. Geräte ohne DLPEndpoint-Audit-Ereignis in 30 Tagen sind vermutlich von keiner Richtlinie erfasst.'],
    'pv.acc.lede': ['Entra roles with Purview/DLP reach – active and PIM-eligible. Purview role groups have no Graph API and are not listed.', 'Entra-Rollen mit Purview-/DLP-Reichweite – aktiv und PIM-berechtigt. Purview-Rollengruppen haben keine Graph-API und fehlen hier.'],
    'pv.hunt.lede': ['Advanced Hunting probes for security and audit: rule matches, overrides, exfil channels, label downgrades, who changed DLP/label/audit settings.', 'Advanced-Hunting-Abfragen für Security und Audit: Regel-Treffer, Overrides, Exfil-Kanäle, Label-Herabstufungen, wer DLP-/Label-/Audit-Einstellungen geändert hat.'],
    'office.probes': ['Probes: {0} ok, {1} errors', 'Probes: {0} ok, {1} Fehler'],
    'office.kpi': ['Quick KPIs', 'Schnell-KPIs'],
    'office.kpi.threatEvents': ['Threat events (30d)', 'Threat-Events (30T)'],
    'office.kpi.allowOutcomes': ['Allow outcomes (30d)', 'Allow-Resultate (30T)'],
    'office.kpi.clickUsers': ['Clickthrough users (30d)', 'Clickthrough-Benutzer (30T)'],
    'office.kpi.tablActive': ['Active TABL indicators', 'Aktive TABL-Indikatoren'],
    'office.kpi.overrides': ['Override deliveries (30d)', 'Override-Zustellungen (30T)'],
    'office.kpi.na': ['n/a', 'k. A.'],
    'office.probe': ['Probe', 'Probe'], 'office.workload': ['Workload', 'Workload'], 'office.result': ['Result', 'Ergebnis'],
    'office.status.ok': ['ok', 'ok'], 'office.status.error': ['error', 'Fehler'], 'office.status.unavailable': ['not available', 'nicht verfügbar'],
    'om.unavailableN': ['{0} check(s) are not available in this tenant', '{0} Prüfung(en) sind in diesem Tenant nicht verfügbar'],
    'om.unavailable.box': ['This tenant does not have the Advanced Hunting table for this page (the product or add-on that provides it is not licensed or not deployed). Nothing is wrong in Gapsio.', 'Dieser Tenant hat die Advanced-Hunting-Tabelle für diese Seite nicht (das Produkt oder Add-on dafür ist nicht lizenziert oder nicht bereitgestellt). In Gapsio ist nichts falsch.'],
    'om.kpi.teams': ['Teams messages with a threat delivered and not removed', 'zugestellte, nicht entfernte Teams-Nachrichten mit Bedrohung'], 'om.kpi.quarantine': ['phish/malware released from quarantine', 'Phishing/Malware aus der Quarantäne freigegeben'],
    'om.kpi.weakened': ['policy changes that weakened protection', 'Richtlinienänderungen, die den Schutz abschwächen'],
    'om.more': ['More pages', 'Weitere Seiten'],
    'oc.page.title': ['Policy changes', 'Richtlinienänderungen'],
    'oc.lede': ['Every change to the protection policies of Defender for Office 365 and Exchange Online Protection – anti-spam, anti-malware, Safe Links, Safe Attachments, allow lists, transport rules, quarantine policies, Teams – with who made it and what was set. From the Exchange admin audit trail; Gapsio keeps the history beyond the 30 days of Advanced Hunting.', 'Jede Änderung an den Schutzrichtlinien von Defender for Office 365 und Exchange Online Protection – Anti-Spam, Anti-Malware, Safe Links, Safe Attachments, Allow-Listen, Transportregeln, Quarantänerichtlinien, Teams – mit Urheber und gesetzten Werten. Aus dem Exchange-Admin-Audit-Trail; Gapsio bewahrt die Historie über die 30 Tage von Advanced Hunting hinaus auf.'],
    'oc.kpi.changes': ['changes in 30 days', 'Änderungen in 30 Tagen'], 'oc.kpi.weakened': ['of them weakened protection', 'davon schwächen den Schutz ab'], 'oc.kpi.history': ['changes in the history (kept for {0} day(s) so far)', 'Änderungen in der Historie (bisher {0} Tag(e) aufbewahrt)'],
    'oc.none': ['No policy changes recorded yet.', 'Noch keine Richtlinienänderungen verzeichnet.'],
    'oc.col.when': ['When', 'Wann'], 'oc.col.family': ['Policy type', 'Richtlinienart'], 'oc.col.object': ['Policy / object', 'Richtlinie / Objekt'], 'oc.col.cmdlet': ['Action', 'Aktion'], 'oc.col.actor': ['Changed by', 'Geändert von'], 'oc.col.rating': ['Rating', 'Bewertung'],
    'oc.weaker': ['weakens protection', 'schwächt den Schutz'], 'oc.failed': ['did not succeed', 'nicht erfolgreich'], 'oc.neutral': ['no weakening value', 'kein abschwächender Wert'], 'oc.driftView': ['rated in anti-phish drift', 'bewertet in Anti-Phishing-Drift'],
    'oc.filter.weaker': ['Only changes that weaken protection', 'Nur Änderungen, die den Schutz abschwächen'], 'oc.filter.recent': ['Last 30 days only', 'Nur die letzten 30 Tage'],
    'oc.detail.why': ['Why it weakens protection', 'Warum es den Schutz abschwächt'], 'oc.detail.settings': ['Values set', 'Gesetzte Werte'], 'oc.detail.result': ['Result', 'Ergebnis'],
    'oc.note': ['The policy configuration itself is not readable through an API, so a change is not compared with the value before. A change counts as weakening only when the value it sets is weak in itself. Anti-phish policies are rated in the anti-phish drift view. Source: CloudAppEvents (Defender for Cloud Apps, Microsoft 365 connector).', 'Die Richtlinienkonfiguration selbst ist über keine API lesbar, daher wird eine Änderung nicht mit dem Wert davor verglichen. Als Abschwächung zählt eine Änderung nur, wenn der gesetzte Wert für sich genommen schwach ist. Anti-Phishing-Richtlinien werden in der Anti-Phishing-Drift-Ansicht bewertet. Quelle: CloudAppEvents (Defender for Cloud Apps, Microsoft-365-Connector).'],
    'opf.AntiPhish': ['Anti-phishing', 'Anti-Phishing'], 'opf.AntiSpam': ['Anti-spam (inbound)', 'Anti-Spam (eingehend)'], 'opf.OutboundSpam': ['Outbound spam', 'Ausgehender Spam'], 'opf.ConnectionFilter': ['Connection filter', 'Verbindungsfilter'],
    'opf.AntiMalware': ['Anti-malware', 'Anti-Malware'], 'opf.SafeAttachments': ['Safe Attachments', 'Safe Attachments'], 'opf.SafeLinks': ['Safe Links', 'Safe Links'], 'opf.GlobalSettings': ['Global settings', 'Globale Einstellungen'],
    'opf.PresetPolicies': ['Preset security policies', 'Voreingestellte Sicherheitsrichtlinien'], 'opf.AllowBlockList': ['Tenant Allow/Block List', 'Tenant Allow/Block List'], 'opf.TransportRule': ['Transport rule', 'Transportregel'],
    'opf.QuarantinePolicy': ['Quarantine policy', 'Quarantänerichtlinie'], 'opf.Dkim': ['DKIM', 'DKIM'], 'opf.Teams': ['Teams protection', 'Teams-Schutz'], 'opf.AdvancedDelivery': ['Advanced delivery', 'Erweiterte Zustellung'], 'opf.Other': ['Other', 'Sonstige'],
    'opw.ruleDisabled': ['The rule was disabled, so its policy no longer applies to anyone.', 'Die Regel wurde deaktiviert, ihre Richtlinie gilt damit für niemanden mehr.'],
    'opw.hcPhishNotQuarantined': ['High confidence phishing is no longer quarantined.', 'Phishing mit hoher Zuverlässigkeit wird nicht mehr in Quarantäne gestellt.'],
    'opw.phishNotQuarantined': ['Phishing is delivered to the mailbox (junk folder or inbox) instead of quarantine.', 'Phishing wird ins Postfach (Junk-Ordner oder Posteingang) zugestellt statt in die Quarantäne.'],
    'opw.spamStaysInInbox': ['Spam stays in the inbox (header or subject is changed only).', 'Spam bleibt im Posteingang (nur Header oder Betreff wird geändert).'],
    'opw.zapOff': ['Zero-hour auto purge is off: mail is not removed when the verdict changes after delivery.', 'Zero-hour Auto Purge ist aus: Mail wird nicht entfernt, wenn sich das Urteil nach der Zustellung ändert.'],
    'opw.allowedSenders': ['Allowed senders or domains in the anti-spam policy skip spam filtering.', 'Zugelassene Absender oder Domänen in der Anti-Spam-Richtlinie überspringen die Spamfilterung.'],
    'opw.fileFilterOff': ['The common attachments filter is off.', 'Der Filter für gängige Anlagentypen ist aus.'],
    'opw.safeAttachmentsOff': ['Safe Attachments is switched off in this policy.', 'Safe Attachments ist in dieser Richtlinie ausgeschaltet.'],
    'opw.safeAttachmentsNoBlock': ['Safe Attachments no longer blocks: attachments are delivered whatever the scan finds.', 'Safe Attachments blockiert nicht mehr: Anlagen werden unabhängig vom Scanergebnis zugestellt.'],
    'opw.safeLinksOff': ['A Safe Links protection was switched off.', 'Ein Safe-Links-Schutz wurde ausgeschaltet.'],
    'opw.clickThroughAllowed': ['Users may click through the Safe Links warning to the original URL.', 'Benutzer dürfen die Safe-Links-Warnung zur ursprünglichen URL durchklicken.'],
    'opw.safeLinksExcluded': ['URLs are excluded from Safe Links rewriting.', 'URLs sind vom Umschreiben durch Safe Links ausgenommen.'],
    'opw.ipAllowList': ['IP addresses on the connection filter allow list skip spam filtering.', 'IP-Adressen auf der Zulassungsliste des Verbindungsfilters überspringen die Spamfilterung.'],
    'opw.globalProtectionOff': ['A tenant-wide Defender for Office 365 protection was switched off.', 'Ein mandantenweiter Schutz von Defender for Office 365 wurde ausgeschaltet.'],
    'opw.safeDocsBypass': ['Users may leave Protected View even when Safe Documents finds the file malicious.', 'Benutzer dürfen die geschützte Ansicht verlassen, auch wenn Safe Documents die Datei als schädlich erkennt.'],
    'opw.allowEntry': ['An allow entry was added to the Tenant Allow/Block List.', 'Ein Allow-Eintrag wurde in die Tenant Allow/Block List aufgenommen.'],
    'opw.allowEntryNoExpiry': ['An allow entry that never expires was added to the Tenant Allow/Block List.', 'Ein Allow-Eintrag ohne Ablaufdatum wurde in die Tenant Allow/Block List aufgenommen.'],
    'opw.spamFilterBypass': ['The transport rule sets SCL -1: matching mail skips spam filtering.', 'Die Transportregel setzt SCL -1: passende Mail überspringt die Spamfilterung.'],
    'opw.safeBypassHeader': ['The transport rule sets a header that skips Safe Links or Safe Attachments processing.', 'Die Transportregel setzt einen Header, der die Verarbeitung durch Safe Links oder Safe Attachments überspringt.'],
    'opw.dkimOff': ['DKIM signing was switched off for a domain.', 'Die DKIM-Signierung wurde für eine Domäne ausgeschaltet.'],
    'opw.teamsZapOff': ['Zero-hour auto purge for Teams was switched off.', 'Zero-hour Auto Purge für Teams wurde ausgeschaltet.'],
    'opw.filterBypass': ['Advanced delivery bypasses filtering for the listed senders or mailboxes – correct only for real phishing simulations and SecOps mailboxes.', 'Die erweiterte Zustellung umgeht die Filterung für die genannten Absender oder Postfächer – richtig nur für echte Phishing-Simulationen und SecOps-Postfächer.'],
    'oq.page.title': ['Quarantine', 'Quarantäne'],
    'oq.lede': ['What happened to quarantined mail in the last 30 days: releases, release requests and their denials, deletions – and whether released mail carries a phishing or malware verdict. From the audit trail, matched with the mail telemetry.', 'Was in den letzten 30 Tagen mit Mail in Quarantäne geschah: Freigaben, Freigabeanforderungen und deren Ablehnung, Löschungen – und ob freigegebene Mail ein Phishing- oder Malware-Urteil trägt. Aus dem Audit-Trail, abgeglichen mit der Mail-Telemetrie.'],
    'oq.kpi.released': ['released', 'freigegeben'], 'oq.kpi.threat': ['of them rated phishing or malware', 'davon als Phishing oder Malware bewertet'], 'oq.kpi.requested': ['release requests', 'Freigabeanforderungen'], 'oq.kpi.denied': ['denied', 'abgelehnt'], 'oq.kpi.deleted': ['deleted', 'gelöscht'],
    'oq.matched': ['{0} of {1} release(s) could be matched to the mail telemetry (EmailEvents, 30 days). Verdicts are known for those only.', '{0} von {1} Freigabe(n) ließen sich der Mail-Telemetrie zuordnen (EmailEvents, 30 Tage). Nur für diese ist das Urteil bekannt.'],
    'oq.releasers': ['Who released', 'Wer freigegeben hat'], 'oq.none': ['No quarantine activity in the last 30 days.', 'Keine Quarantäne-Aktivität in den letzten 30 Tagen.'],
    'oq.col.actor': ['Account', 'Konto'], 'oq.col.releases': ['Releases', 'Freigaben'], 'oq.col.phish': ['Phishing', 'Phishing'], 'oq.col.malware': ['Malware', 'Malware'], 'oq.col.last': ['Last release', 'Letzte Freigabe'],
    'oq.note': ['A release can be the correct handling of a false positive. Source: CloudAppEvents (audit operations starting with “Quarantine”, Defender for Cloud Apps with the Microsoft 365 connector) joined with EmailEvents on the network message ID.', 'Eine Freigabe kann der richtige Umgang mit einem Fehlalarm sein. Quelle: CloudAppEvents (Audit-Vorgänge, die mit „Quarantine“ beginnen, Defender for Cloud Apps mit Microsoft-365-Connector), verknüpft mit EmailEvents über die Netzwerknachrichten-ID.'],
    'ot.page.title': ['Teams protection', 'Teams-Schutz'],
    'ot.lede': ['Teams messages that Defender for Office 365 rates as phishing or malware: how many were blocked, how many were delivered, and which of those nobody removed afterwards. Last 30 days.', 'Teams-Nachrichten, die Defender for Office 365 als Phishing oder Malware bewertet: wie viele blockiert und wie viele zugestellt wurden, und welche davon danach niemand entfernt hat. Letzte 30 Tage.'],
    'ot.kpi.threats': ['messages with a phishing or malware verdict', 'Nachrichten mit Phishing- oder Malware-Urteil'], 'ot.kpi.blocked': ['blocked', 'blockiert'], 'ot.kpi.delivered': ['delivered', 'zugestellt'], 'ot.kpi.still': ['delivered and not removed', 'zugestellt und nicht entfernt'], 'ot.kpi.zap': ['removed by ZAP', 'von ZAP entfernt'], 'ot.kpi.clicks': ['Safe Links click-throughs in Teams', 'Safe-Links-Durchklicks in Teams'],
    'ot.senders': ['Senders', 'Absender'], 'ot.domains': ['Domains of the URLs in these messages', 'Domänen der URLs in diesen Nachrichten'], 'ot.none': ['No Teams messages with a phishing or malware verdict in the last 30 days.', 'Keine Teams-Nachrichten mit Phishing- oder Malware-Urteil in den letzten 30 Tagen.'],
    'ot.col.sender': ['Sender', 'Absender'], 'ot.col.type': ['Sender type', 'Absendertyp'], 'ot.col.external': ['In external conversations', 'In externen Unterhaltungen'], 'ot.col.last': ['Last message', 'Letzte Nachricht'], 'ot.col.domain': ['Domain', 'Domäne'], 'ot.col.urls': ['URLs', 'URLs'],
    'ot.note': ['The Teams tables hold every message of conversations with external participants and internal messages that contain URLs – not all Teams traffic. Advanced Hunting for Teams needs Defender for Office 365 Plan 2. Sources: MessageEvents, MessagePostDeliveryEvents, MessageUrlInfo, UrlClickEvents.', 'Die Teams-Tabellen enthalten jede Nachricht aus Unterhaltungen mit externen Teilnehmern und interne Nachrichten mit URLs – nicht den gesamten Teams-Verkehr. Advanced Hunting für Teams setzt Defender for Office 365 Plan 2 voraus. Quellen: MessageEvents, MessagePostDeliveryEvents, MessageUrlInfo, UrlClickEvents.'],
    'op.teams_threats': ['Teams messages with a phishing or malware verdict', 'Teams-Nachrichten mit Phishing- oder Malware-Urteil'], 'op.teams_post_delivery': ['Teams post-delivery actions (ZAP, manual remediation)', 'Teams: Aktionen nach Zustellung (ZAP, manuelle Bereinigung)'],
    'op.teams_threat_senders': ['Senders of Teams messages with a threat verdict', 'Absender von Teams-Nachrichten mit Bedrohungsurteil'], 'op.teams_url_domains': ['Domains of URLs in Teams messages with a threat verdict', 'Domänen von URLs in Teams-Nachrichten mit Bedrohungsurteil'],
    'op.quarantine_actions': ['Quarantine actions (audit trail)', 'Quarantäne-Aktionen (Audit-Trail)'], 'op.quarantine_released': ['Released from quarantine, with the verdict of the mail', 'Aus der Quarantäne freigegeben, mit dem Urteil der Mail'], 'op.quarantine_releasers': ['Who released from quarantine', 'Wer aus der Quarantäne freigegeben hat'],
    'op.policy_changes': ['Protection policy changes (audit trail)', 'Änderungen an Schutzrichtlinien (Audit-Trail)'],
    'or.teams_threats': ['{0} message(s) with a threat verdict: {1} blocked, {2} delivered, {3} not removed', '{0} Nachricht(en) mit Bedrohungsurteil: {1} blockiert, {2} zugestellt, {3} nicht entfernt'],
    'or.teams_post_delivery': ['{0} phish ZAP, {1} malware ZAP, {2} manual remediation', '{0} Phish-ZAP, {1} Malware-ZAP, {2} manuelle Bereinigung'],
    'or.quarantine_actions': ['{0} released, {1} release request(s), {2} denied, {3} deleted', '{0} freigegeben, {1} Freigabeanforderung(en), {2} abgelehnt, {3} gelöscht'],
    'or.quarantine_released': ['{0} release(s), {1} matched to mail telemetry: {2} phishing, {3} malware', '{0} Freigabe(n), {1} der Mail-Telemetrie zugeordnet: {2} Phishing, {3} Malware'],
    'or.policy_changes': ['{0} change(s) in 30 days, {1} weakened protection; {2} in the history', '{0} Änderung(en) in 30 Tagen, {1} schwächen den Schutz; {2} in der Historie'],
    'og.teams_threats.why': ['Defender for Office 365 gave these Teams messages a phishing or malware verdict. “Not removed” means the message was delivered and no ZAP or manual remediation is recorded for it.', 'Defender for Office 365 hat diesen Teams-Nachrichten ein Phishing- oder Malware-Urteil gegeben. „Nicht entfernt“ heißt: Die Nachricht wurde zugestellt, und es ist weder ZAP noch eine manuelle Bereinigung verzeichnet.'],
    'og.teams_threats.next': ['Remove the messages, check that ZAP for Teams is on and review who may start chats from outside the organisation.', 'Die Nachrichten entfernen, prüfen, dass ZAP für Teams aktiv ist, und klären, wer von außen Chats beginnen darf.'],
    'og.quarantine_released.why': ['Released mail reaches the mailbox. When Defender rates it as phishing or malware, the release was either the correct handling of a false positive or a mistake.', 'Freigegebene Mail gelangt ins Postfach. Bewertet Defender sie als Phishing oder Malware, war die Freigabe entweder der richtige Umgang mit einem Fehlalarm oder ein Fehler.'],
    'og.quarantine_released.next': ['Review each release, report false positives to Microsoft and let users only request the release of phishing.', 'Jede Freigabe prüfen, Fehlalarme an Microsoft melden und Benutzer die Freigabe von Phishing nur anfordern lassen.'],
    'og.policy_changes.why': ['Every audited change to a protection policy. A change is rated as weakening when the value it sets lowers protection in itself.', 'Jede protokollierte Änderung an einer Schutzrichtlinie. Als Abschwächung gilt eine Änderung, wenn der gesetzte Wert den Schutz für sich genommen senkt.'],
    'og.policy_changes.next': ['Confirm weakening changes against their change ticket and roll back what was not intended.', 'Abschwächende Änderungen mit ihrem Change-Ticket abgleichen und Unbeabsichtigtes zurücknehmen.'],
    'office.findings': ['Derived findings', 'Abgeleitete Findings'],
    'office.result.noData': ['No telemetry data in the selected window.', 'Keine Telemetriedaten im gewählten Zeitraum.'],
    'office.result.override': ['{0} messages, {1} overrides, {2} DMARC-fail in overrides', '{0} Nachrichten, {1} Overrides, {2} DMARC-Fail in Overrides'],
    'office.result.safelinks': ['{0} click-through events, {1} users, {2} URLs', '{0} Click-through-Ereignisse, {1} Benutzer, {2} URLs'],
    'office.result.zap': ['{0} analysed, {1} without post-delivery event', '{0} analysiert, {1} ohne Post-Delivery-Ereignis'],
    'office.result.auth': ['DMARC fail {0}, SPF fail {1}, DKIM fail {2}', 'DMARC fail {0}, SPF fail {1}, DKIM fail {2}'],
    'office.result.firstContact': ['{0} first-contact messages, {1} with threats', '{0} Erstkontakt-Nachrichten, {1} mit Bedrohung'],
    'office.result.attach': ['{0} attachments, {1} encrypted/password-protected', '{0} Anhänge, {1} verschlüsselt/passwortgeschützt'],
    'office.result.userOverlap': ['{0} users, {1} with >1 policy (max {2})', '{0} Benutzer, {1} mit >1 Policy (max {2})'],
    'office.result.domainOverlap': ['{0} domains, {1} with >1 policy (max {2})', '{0} Domänen, {1} mit >1 Policy (max {2})'],
    'office.result.duplicates': ['{0} action buckets, {1} duplicate-like (max {2} policies/action)', '{0} Aktions-Buckets, {1} duplikatähnlich (max {2} Policies/Aktion)'],
    'office.result.precedence': ['{0} conflict signals (allow-vs-block {1}, block-vs-allow {2})', '{0} Konflikt-Signale (allow-vs-block {1}, block-vs-allow {2})'],
    'office.result.licensing': ['MDO: {0} users with a plan ({1} P2 / {2} P1 units assigned) · MDE: {3} licensed users, {4} clients, {5} unlicensed clients', 'MDO: {0} Benutzer mit Plan ({1} P2- / {2} P1-Einheiten zugewiesen) · MDE: {3} lizenzierte Benutzer, {4} Clients, {5} unlizenzierte Clients'],
    'office.result.licensingUnavailable': ['Licensing context unavailable (module not enabled or not run yet).', 'Lizenzkontext nicht verfügbar (Modul nicht aktiviert oder noch nicht gelaufen).'],
    'office.result.tablCoverage': ['{0} indicators ({1} active), expiring in 14d: {2}', '{0} Indikatoren ({1} aktiv), Ablauf in 14T: {2}'],
    'office.result.dailyRows': ['{0} daily data points', '{0} tägliche Datenpunkte'],
    'office.result.campaignRows': ['{0} top campaign rows', '{0} Top-Kampagnenzeilen'],
    'office.result.mapRows': ['{0} top rows', '{0} Top-Zeilen'],
    'office.dashboard': ['MDO dashboard', 'MDO-Dashboard'],
    'office.dashboard.lede': ['Trend charts for threat categories and action outcomes (last 30 days).', 'Trenddiagramme für Bedrohungskategorien und Aktionsausgänge (letzte 30 Tage).'],
    'office.chart.threat': ['Threat categories by day', 'Bedrohungskategorien pro Tag'],
    'office.chart.actions': ['Action outcomes by day', 'Aktionsausgänge pro Tag'],
    'office.chart.noAction': ['No action data', 'Keine Aktionsdaten'],
    'office.actions.raw': ['Raw action values (top)', 'Rohwerte der Aktionen (Top)'],
    'office.actions.value': ['Action value', 'Aktionswert'],
    'office.campaigns': ['Top campaigns / themes', 'Top-Kampagnen / Themen'],
    'office.campaign': ['Campaign / theme', 'Kampagne / Thema'],
    'office.recipients': ['Recipients', 'Empfänger'],
    'office.tabl': ['IOC / Tenant Allow-Block List (TABL)', 'IOC / Tenant Allow-Block List (TABL)'],
    'office.tabl.lede': ['Configured indicator inventory and top action/type buckets from telemetry.', 'Konfigurierter Indikator-Bestand und wichtigste Action/Type-Buckets aus der Telemetrie.'],
    'office.tabl.type': ['Indicator type', 'Indikator-Typ'],
    'office.tabl.action': ['Action', 'Aktion'],
    'office.tabl.count': ['Indicators', 'Indikatoren'],
    'office.openDefender': ['Open in Defender Advanced Hunting', 'In Defender Advanced Hunting öffnen'],
    'office.metricDetails': ['Metric details', 'Metrik-Details'],
    'office.whatMeans': ['What this means', 'Was das bedeutet'],
    'office.nextStep': ['Next step', 'Nächster Schritt'],
    'office.none': ['None', 'Keine'],
    'office.policyMap': ['Effective policy map', 'Effective Policy-Map'],
    'office.policyMap.lede': ['Which protection acted on inbound mail, which organisation-level policies allowed or blocked it – and which allows come from the recipients’ own mailbox policies.', 'Welcher Schutz bei eingehender Mail gegriffen hat, welche Richtlinien auf Organisationsebene sie erlaubt oder blockiert haben – und welche Allows aus den eigenen Postfachregeln der Empfänger stammen.'],
    'office.map.users': ['Top recipients', 'Top-Empfänger'],
    'office.map.domains': ['Top domains', 'Top-Domänen'],
    'office.map.recipient': ['Recipient', 'Empfänger'],
    'office.map.domain': ['Domain', 'Domäne'],
    'office.map.events': ['Events', 'Ereignisse'],
    'office.map.policies': ['Policies', 'Policies'],
    'office.map.actions': ['Actions', 'Aktionen'],
    'office.map.policySet': ['Policy set', 'Policy-Set'],
    'office.map.none': ['No policy-map rows in the current window (often because user-level policy fields are empty in telemetry).', 'Keine Policy-Map-Zeilen im aktuellen Fenster (häufig weil User-Level-Policy-Felder in der Telemetrie leer sind).'],
    'office.empty': ['No Office data yet. Start a run with “Collect now”.', 'Noch keine Office-Daten. Mit „Jetzt erfassen“ einen Lauf starten.'],
    'office.result.apChanges': ['{0} audited anti-phish cmdlet calls (30d), {1} new, {2} in history', '{0} auditierte Anti-Phish-Cmdlet-Aufrufe (30T), {1} neu, {2} in der Historie'],
    'office.result.apOutcomes': ['{0} day/policy/outcome rows over {1} days, {2} policies', '{0} Tag/Policy/Ausgang-Zeilen über {1} Tage, {2} Policies'],
    'ap.title': ['Anti-phish drift', 'Anti-Phishing-Drift'],
    'ap.page.title': ['Anti-phish drift', 'Anti-Phishing-Drift'],
    'pm.page.title': ['Policy map', 'Policy-Map'],
    'ob.page.title': ['Policy baseline', 'Richtlinien-Baseline'],
    'ob.lede': ['Your EOP and Defender for Office 365 policies compared with Microsoft\'s Standard and Strict recommendations – setting by setting, read with the Exchange Online admin API (read-only).', 'Ihre EOP- und Defender-for-Office-365-Richtlinien im Vergleich mit den Standard- und Strict-Empfehlungen von Microsoft – Einstellung für Einstellung, gelesen über die Exchange Online Admin API (nur lesend).'],
    'ob.disabled': ['The policy baseline is opt-in. It needs the feature OfficePolicies (setting GAPSIO_FEATURES contains exo): ./setup/Grant-GapsioPermissions.ps1 -Features …,OfficePolicies grants Exchange.ManageAsApp and the read-only role Global Reader.', 'Die Richtlinien-Baseline ist optional. Sie braucht das Feature OfficePolicies (Einstellung GAPSIO_FEATURES enthält exo): ./setup/Grant-GapsioPermissions.ps1 -Features …,OfficePolicies vergibt Exchange.ManageAsApp und die schreibgeschützte Rolle Globaler Leser.'],
    'ob.unavailable': ['The policies could not be read: {0}', 'Die Richtlinien konnten nicht gelesen werden: {0}'],
    'ob.partial': ['Read partly: {0}', 'Teilweise gelesen: {0}'],
    'ob.stale': ['Showing the values last read on {0}.', 'Angezeigt werden die zuletzt am {0} gelesenen Werte.'],
    'ob.kpi.evaluated': ['policies evaluated', 'Richtlinien bewertet'], 'ob.kpi.below': ['settings below Standard', 'Einstellungen unter Standard'],
    'ob.kpi.strict': ['settings at Strict', 'Einstellungen auf Strict'], 'ob.kpi.transport': ['mail flow rules bypass filtering', 'Nachrichtenflussregeln umgehen Filter'],
    'ob.kpi.dkim': ['domains without DKIM', 'Domänen ohne DKIM'], 'ob.kpi.audit': ['mailbox auditing', 'Postfachüberwachung'],
    'ob.on': ['on', 'an'], 'ob.off': ['off', 'aus'],
    'ob.policies': ['Policies', 'Richtlinien'], 'ob.settings': ['Settings', 'Einstellungen'],
    'ob.col.type': ['Type', 'Typ'], 'ob.col.policy': ['Policy', 'Richtlinie'], 'ob.col.state': ['State', 'Status'], 'ob.col.setting': ['Setting', 'Einstellung'],
    'ob.col.current': ['Current', 'Aktuell'], 'ob.col.standard': ['Standard', 'Standard'], 'ob.col.strict': ['Strict', 'Strict'], 'ob.col.result': ['Result', 'Ergebnis'], 'ob.col.counts': ['Strict / Standard / below', 'Strict / Standard / darunter'],
    'ob.res.strict': ['Strict', 'Strict'], 'ob.res.standard': ['Standard', 'Standard'], 'ob.res.below': ['Below Standard', 'Unter Standard'], 'ob.res.unknown': ['Unknown', 'Unbekannt'], 'ob.res.na': ['Needs MDO', 'Braucht MDO'],
    'ob.st.default': ['Default policy', 'Standardrichtlinie'], 'ob.st.builtin': ['Built-in protection', 'Integrierter Schutz'], 'ob.st.preset': ['Preset {0} (managed by Microsoft)', 'Voreinstellung {0} (von Microsoft verwaltet)'],
    'ob.st.Enabled': ['Applied', 'Angewendet'], 'ob.st.Disabled': ['Rule switched off', 'Regel ausgeschaltet'], 'ob.st.none': ['No rule', 'Keine Regel'], 'ob.st.nobody': ['Covers no one', 'Gilt für niemanden'],
    'ob.fix': ['How to fix', 'Behebung'], 'ob.why': ['Why', 'Warum'],
    'ob.source': ['Baseline {0} from Microsoft Learn (page updated {1}):', 'Baseline {0} nach Microsoft Learn (Seite aktualisiert {1}):'],
    'ob.none': ['No policy was evaluated.', 'Keine Richtlinie bewertet.'],
    'office.goto.antiphish': ['Anti-phish drift has its own page →', 'Anti-Phishing-Drift hat eine eigene Seite →'],
    'office.goto.policymap': ['Policy map has its own page →', 'Die Policy-Map hat eine eigene Seite →'],
    'ap.lede': ['Tracks who changed which anti-phish policy setting (phishing threshold 1–4, impersonation/spoof actions, exclusions) and what happened to phish-classified mail per policy before and after. Settings come from the Exchange admin audit trail; outcomes from mail telemetry.', 'Zeigt, wer welche Anti-Phishing-Einstellung geändert hat (Phishing-Threshold 1–4, Impersonation-/Spoof-Aktionen, Ausnahmen) und was danach mit als Phishing erkannter Post pro Policy passiert ist. Einstellungen stammen aus dem Exchange-Admin-Audit, Ausgänge aus der Mail-Telemetrie.'],
    'ap.threshold.legend': ['Threshold: 1 = Standard, 2 = Aggressive, 3 = More aggressive, 4 = Most aggressive.', 'Threshold: 1 = Standard, 2 = Aggressiv, 3 = Aggressiver, 4 = Am aggressivsten.'],
    'ap.fact.policies': ['policies with audited changes', 'Policies mit auditierten Änderungen'],
    'ap.fact.changes': ['setting changes in history', 'Einstellungsänderungen in der Historie'],
    'ap.fact.history': ['days of history', 'Tage Historie'],
    'ap.fact.phish30': ['phish messages (30 days)', 'Phishing-Nachrichten (30 Tage)'],
    'ap.fact.delivered30': ['delivered share (30 days)', 'Zustellanteil (30 Tage)'],
    'ap.tab.changes': ['Changes', 'Änderungen'],
    'ap.tab.effects': ['Before / after', 'Vorher / nachher'],
    'ap.tab.periods': ['Setting periods', 'Einstellungs-Zeiträume'],
    'ap.tab.outcomes': ['Outcomes', 'Ausgänge'],
    'ap.changes.none': ['No anti-phish policy changes recorded yet. The history starts with the first Set-/New-AntiPhishPolicy call after installation (Advanced Hunting keeps 30 days; Gapsio keeps 400).', 'Noch keine Anti-Phishing-Änderungen erfasst. Die Historie beginnt mit dem ersten Set-/New-AntiPhishPolicy-Aufruf nach der Installation (Advanced Hunting hält 30 Tage, Gapsio 400).'],
    'ap.col.when': ['When', 'Wann'], 'ap.col.policy': ['Policy', 'Policy'], 'ap.col.cmdlet': ['Cmdlet', 'Cmdlet'], 'ap.col.actor': ['Changed by', 'Geändert von'],
    'ap.col.changes': ['Changed settings', 'Geänderte Einstellungen'], 'ap.col.direction': ['Direction', 'Richtung'],
    'ap.dir.weaker': ['weaker', 'schwächer'], 'ap.dir.stronger': ['stronger', 'stärker'], 'ap.dir.neutral': ['neutral', 'neutral'],
    'ap.dir.mixed': ['mixed', 'gemischt'],
    'ap.first': ['first seen', 'erstmals gesehen'],
    'ap.col.before': ['7 days before', '7 Tage vorher'], 'ap.col.after': ['7 days after', '7 Tage danach'], 'ap.col.delta': ['Δ delivered', 'Δ zugestellt'],
    'ap.window': ['{0} phish · {1} quarantined · {2} junk · {3} delivered ({4}%)', '{0} Phish · {1} Quarantäne · {2} Junk · {3} zugestellt ({4}%)'],
    'ap.window.none': ['no phish mail in window', 'keine Phishing-Post im Zeitraum'],
    'ap.incomplete': ['window not complete yet', 'Zeitraum noch nicht vollständig'],
    'ap.scope.all': ['all policies (no telemetry rows matched this policy name)', 'alle Policies (kein Telemetrie-Treffer für diesen Policy-Namen)'],
    'ap.effects.none': ['No effect-relevant changes in the history yet.', 'Noch keine wirkungsrelevanten Änderungen in der Historie.'],
    'ap.col.period': ['Period', 'Zeitraum'], 'ap.col.threshold': ['Threshold', 'Threshold'], 'ap.col.settings': ['Known settings', 'Bekannte Einstellungen'],
    'ap.col.phish': ['Phish', 'Phish'], 'ap.col.quarantine': ['Quarantine', 'Quarantäne'], 'ap.col.junk': ['Junk', 'Junk'], 'ap.col.delivered': ['Delivered', 'Zugestellt'], 'ap.col.block': ['Blocked', 'Blockiert'], 'ap.col.deliveredPct': ['Delivered %', 'Zugestellt %'],
    'ap.current': ['current', 'aktuell'],
    'ap.unknown': ['unknown (no change audited yet)', 'unbekannt (noch keine Änderung auditiert)'],
    'ap.periods.none': ['No phish-classified mail in the history window.', 'Keine als Phishing erkannte Post im Historienzeitraum.'],
    'ap.col.method': ['Detection', 'Erkennung'], 'ap.col.high': ['High confidence', 'Hohe Konfidenz'],
    'ap.method.Impersonation': ['Impersonation (user/domain/brand)', 'Impersonation (Benutzer/Domäne/Marke)'], 'ap.method.MailboxIntelligence': ['Mailbox intelligence', 'Mailbox Intelligence'],
    'ap.method.Spoof': ['Spoof intelligence / DMARC', 'Spoof Intelligence / DMARC'], 'ap.method.Filter': ['Filter / ML / reputation (threshold-driven)', 'Filter / ML / Reputation (Threshold-gesteuert)'],
    'ap.method.Unknown': ['No detection method recorded', 'Keine Erkennungsmethode erfasst'], 'ap.method.Other': ['Other', 'Sonstige'],
    'ap.chart.title': ['{0}: phish outcomes by day (last 30 days)', '{0}: Phishing-Ausgänge pro Tag (letzte 30 Tage)'],
    'ap.chart.note': ['Markers in the table above show on which day settings of this policy changed.', 'Die Tabelle oben zeigt, an welchem Tag sich Einstellungen dieser Policy geändert haben.'],
    'ap.caveats': ['Caveats', 'Einschränkungen'],
    'ap.policyState': ['Last known settings per policy', 'Zuletzt bekannte Einstellungen je Policy'],
    'ap.removed': ['removed', 'entfernt'],
    'coll.policyExclusions': ['Exclusion (policy)', 'Exclusion (Richtlinie)'], 'coll.localExclusions': ['Exclusion (local)', 'Exclusion (lokal)'], 'coll.indicators': ['Indicator', 'Indikator'],
    'coll.devices': ['Device', 'Gerät'], 'coll.baseline': ['Baseline', 'Baseline'], 'coll.asrRules': ['ASR rule', 'ASR-Regel'], 'coll.asrGroups': ['ASR device group', 'ASR-Gerätegruppe'],
    'coll.findings': ['Finding', 'Befund'], 'coll.entitlements': ['Permission', 'Recht'], 'coll.audiences': ['Open package', 'Offenes Paket'], 'coll.bypass': ['Entra bypass role', 'Entra-Bypass-Rolle'], 'coll.agents': ['Agent', 'Agent'],
    'coll.blueprints': ['Blueprint', 'Blueprint'], 'coll.policies': ['CA policy', 'CA-Richtlinie'], 'coll.coverage': ['Coverage', 'Abdeckung'],
    // categories, coverage, usage
    'cat.Coverage': ['Coverage', 'Abdeckung'], 'cat.Hygiene': ['Hygiene', 'Hygiene'], 'cat.Dependency': ['Dependency', 'Abhängigkeit'], 'cat.Updates': ['Updates', 'Updates'], 'cat.Inventory': ['Inventory', 'Inventar'], 'cat.Fleet': ['Fleet', 'Flotte'], 'cat.LeastPrivilege': ['Least privilege', 'Least Privilege'], 'cat.SignIn': ['Sign-in', 'Anmeldung'], 'cat.Response': ['Response', 'Response'], 'cat.Platform': ['macOS / Linux', 'macOS / Linux'], 'cat.Vulnerability': ['Vulnerability', 'Schwachstelle'],
    'cov.NotOnboarded': ['Not onboarded (Intune device)', 'Nicht onboarded (Intune-Gerät)'], 'cov.CanBeOnboarded': ['Discovered, can be onboarded', 'Erkannt, kann onboarded werden'],
    'cov.SensorInactive': ['Sensor inactive', 'Sensor inaktiv'], 'cov.Misconfigured': ['Sensor misconfigured', 'Sensor falsch konfiguriert'],
    'cov.ImpairedCommunications': ['Impaired communications', 'Eingeschränkte Kommunikation'], 'cov.NoSensorData': ['No sensor data', 'Keine Sensordaten'], 'cov.SensorIssue': ['Sensor problem', 'Sensorproblem'],
    'covsrc.Intune': ['Intune', 'Intune'], 'covsrc.Defender': ['Defender', 'Defender'], 'covsrc.DeviceDiscovery': ['Device discovery', 'Geräteerkennung'],
    'use.Used': ['Activity seen', 'Aktivität gesehen'], 'use.Unused': ['No activity (30 days)', 'Keine Aktivität (30 Tage)'], 'use.NotChecked': ['Not checked', 'Nicht geprüft'],
    'x.usage': ['Activity', 'Aktivität'], 'x.onlyUnused': ['No activity only', 'Nur ohne Aktivität'], 'x.usageHits': ['{0} events, last {1}', '{0} Ereignisse, zuletzt {1}'],
    'x.usage.help': ['Process and file events on any device in the last 30 days (Advanced Hunting). Wildcards and variables are not checked.', 'Prozess- und Dateiereignisse auf allen Geräten in den letzten 30 Tagen (Advanced Hunting). Platzhalter und Variablen werden nicht geprüft.'],
    'ov.coverage': ['devices without full Defender coverage', 'Geräte ohne vollständige Defender-Abdeckung'], 'ov.unused': ['exclusions without activity (30 days)', 'Exclusions ohne Aktivität (30 Tage)'],
    'ov.tampering': ['devices with tampering attempts (30 days)', 'Geräte mit Manipulationsversuchen (30 Tage)'], 'ov.inetHigh': ['internet-facing devices with high exposure', 'internet-exponierte Geräte mit hoher Exposure'], 'ov.inactive': ['devices inactive 90+ days still in inventory', 'Geräte seit 90+ Tagen inaktiv, noch im Inventar'],
    // devices
    'd.tab.devices': ['Devices ({0})', 'Geräte ({0})'], 'd.tab.coverage': ['Coverage gaps ({0})', 'Abdeckungslücken ({0})'],
    'd.np': ['Network prot.', 'Netzwerkschutz'], 'd.open': ['Open device page', 'Geräteseite öffnen'],
    'd.cov.lede': ['Devices Defender for Endpoint does not (fully) protect: Intune-managed devices that never showed up in Defender, onboarded devices with sensor problems and devices found by device discovery.', 'Geräte, die Defender for Endpoint nicht (vollständig) schützt: Intune-verwaltete Geräte, die nie in Defender aufgetaucht sind, onboardete Geräte mit Sensorproblemen und Geräte aus der Geräteerkennung.'],
    'd.cov.status': ['Status', 'Status'], 'd.cov.source': ['Source', 'Quelle'], 'd.cov.user': ['User', 'Benutzer'], 'd.cov.none': ['No coverage gaps found.', 'Keine Abdeckungslücken gefunden.'],
    'd.cov.feature': ['The Intune comparison needs the feature Coverage (Install-Gapsio.ps1 -Features …,Coverage).', 'Der Intune-Abgleich braucht die Funktion Coverage (Install-Gapsio.ps1 -Features …,Coverage).'],
    // device page
    'dv.back': ['← All devices', '← Alle Geräte'], 'dv.notfound': ['Device not found in the latest run.', 'Gerät im letzten Lauf nicht gefunden.'],
    'd.large': ['Large fleet: {0} devices. The list is searched and filtered on the server; charts show the totals of the last run.', 'Große Flotte: {0} Geräte. Die Liste wird serverseitig gesucht und gefiltert; die Diagramme zeigen die Summen des letzten Laufs.'],
    'd.remote.count': ['{0} devices match – page {1} of {2}', '{0} Geräte passen – Seite {1} von {2}'], 'd.remote.loading': ['Searching…', 'Suche…'], 'd.remote.error': ['Search failed: {0}', 'Suche fehlgeschlagen: {0}'],
    'd.prev': ['← Previous', '← Zurück'], 'd.next': ['Next →', 'Weiter →'], 'f.devicesN': ['{0} devices', '{0} Geräte'],
    'd.cov.truncated': ['Only the first {0} entries are shown here; the export contains this subset.', 'Hier werden nur die ersten {0} Einträge angezeigt; der Export enthält diese Teilmenge.'],
    'dv.protection': ['Protection state', 'Schutzzustand'], 'dv.asr': ['ASR rules on this device', 'ASR-Regeln auf diesem Gerät'], 'dv.local': ['Local exclusions', 'Lokale Exclusions'],
    'dv.policies': ['Policies with exclusions and their assignments', 'Richtlinien mit Exclusions und ihre Zuweisungen'], 'dv.policies.note': ['This list shows only policies that target this device (server-side target resolution). For old snapshots without target IDs, Gapsio falls back to a platform filter.', 'Diese Liste zeigt nur Richtlinien, die dieses Gerät tatsächlich targeten (serverseitige Target-Auflösung). Bei alten Snapshots ohne Target-IDs nutzt Gapsio als Fallback den Plattform-Filter.'],
    'dv.policies.count': ['Resolved for this device: {0}', 'Für dieses Gerät aufgelöst: {0}'],
    'dv.findings': ['Findings for this device', 'Befunde zu diesem Gerät'], 'dv.agents': ['Local AI agents', 'Lokale KI-Agents'], 'dv.changes': ['Changes', 'Änderungen'],
    'dv.links': ['Open in', 'Öffnen in'], 'dv.defender': ['Defender portal', 'Defender-Portal'], 'dv.intune': ['Intune', 'Intune'],
    'dv.user': ['Last user', 'Letzter Benutzer'], 'dv.join': ['Join type', 'Join-Typ'], 'dv.sensor': ['Sensor health', 'Sensorzustand'], 'dv.exposure': ['Exposure level', 'Gefährdungsstufe'],
    'dv.tags': ['Device tags', 'Geräte-Tags'], 'dv.inet': ['Internet-facing', 'Internet-exponiert'], 'dv.assetValue': ['Asset value', 'Asset-Wert'], 'dv.tvmExcluded': ['Excluded from Vulnerability Management', 'Von Vulnerability Management ausgeschlossen'],
    'dv.tampering': ['Tampering attempts (30 d)', 'Manipulationsversuche (30 T)'], 'dv.troubleshooting': ['Troubleshooting mode (30 d)', 'Troubleshooting-Modus (30 T)'], 'dv.tsActive': ['active now', 'gerade aktiv'], 'dv.clientVersion': ['Sensor version', 'Sensorversion'],
    'dv.thirdParty': ['Third-party AV/EDR', 'Fremd-AV/EDR'], 'ov.thirdParty': ['devices with a third-party AV/EDR product', 'Geräte mit Fremd-AV/EDR-Produkt'], 'd.thirdParty': ['Third-party AV/EDR', 'Fremd-AV/EDR'], 'chart.3pav.1': ['third-party product present', 'Fremdprodukt vorhanden'], 'chart.3pav.0': ['Defender only', 'nur Defender'],
    // licensing (optional module, Defender for Endpoint only)
    'li.lede': ['Indication, not an audit: which Defender plans are purchased and assigned and who holds them. For Defender for Endpoint, Gapsio also maps onboarded client devices to users (Intune primary user, Defender logon events) and shows which devices were used in the last {0} days only by people without a plan. Server licences are not visible in Microsoft 365.', 'Indikation, kein Audit: welche Defender-Pläne gekauft und zugewiesen sind und wer sie hält. Für Defender for Endpoint ordnet Gapsio zusätzlich onboardete Client-Geräte Benutzern zu (primärer Intune-Benutzer, Defender-Anmeldeereignisse) und zeigt, welche Geräte in den letzten {0} Tagen nur von Personen ohne Plan genutzt wurden. Serverlizenzen sind in Microsoft 365 nicht sichtbar.'],
    'li.skus': ['Purchased plans', 'Gekaufte Pläne'], 'li.sku': ['Product', 'Produkt'], 'li.tier': ['Plan', 'Plan'], 'li.enabled': ['Purchased', 'Gekauft'], 'li.consumed': ['Assigned', 'Zugewiesen'], 'li.free': ['Free', 'Frei'], 'li.over': ['over-assigned', 'überzugewiesen'],
    'li.tier.P2': ['Plan 2', 'Plan 2'], 'li.tier.P1': ['Plan 1', 'Plan 1'], 'li.tier.MDB': ['Defender for Business', 'Defender for Business'], 'li.tier.Server': ['Servers', 'Server'],
    'li.licensedUsers': ['users with an MDE plan', 'Benutzer mit MDE-Plan'], 'li.clients': ['onboarded clients', 'onboardete Clients'], 'li.clientsUnlicensed': ['clients used only by unlicensed users', 'Clients nur von Unlizenzierten genutzt'], 'li.clientsNoUser': ['clients without any user seen', 'Clients ohne erkannten Benutzer'],
    'li.usersNoDevice': ['licensed users without a device', 'lizenzierte Benutzer ohne Gerät'], 'li.usersOver': ['users above {0} devices', 'Benutzer über {0} Geräten'], 'li.servers': ['onboarded servers (separate licence)', 'onboardete Server (separate Lizenz)'], 'li.p1only': ['clients covered by Plan 1 only', 'Clients nur durch Plan 1 abgedeckt'],
    'li.devices': ['Client devices', 'Client-Geräte'], 'li.devices.lede': ['Every onboarded client with the users seen in the window and the best plan among them. “No user” means neither Intune nor the logon events named anyone.', 'Jeder onboardete Client mit den im Zeitraum gesehenen Benutzern und dem besten Plan darunter. „Kein Benutzer“ heißt: weder Intune noch die Anmeldeereignisse nennen jemanden.'],
    'li.state': ['Licence state', 'Lizenzstatus'], 'ls.Licensed': ['Licensed', 'Lizenziert'], 'ls.Unlicensed': ['Unlicensed', 'Unlizenziert'], 'ls.NoUser': ['No user', 'Kein Benutzer'], 'ls.Server': ['Server', 'Server'],
    'li.users': ['Users seen', 'Gesehene Benutzer'], 'li.licensedBy': ['Covered by', 'Abgedeckt durch'], 'li.confidence': ['Mapping', 'Zuordnung'], 'lc.Intune': ['Intune primary user', 'Primärer Intune-Benutzer'], 'lc.Logon': ['Logon events', 'Anmeldeereignisse'], 'lc.LoggedOn': ['Defender logged-on user', 'Angemeldeter Benutzer (Defender)'], 'lc.None': ['–', '–'],
    'li.userTable': ['Licensed users', 'Lizenzierte Benutzer'], 'li.userTable.lede': ['Users with a Defender for Endpoint plan and the onboarded client devices they were seen on.', 'Benutzer mit Defender-for-Endpoint-Plan und die onboardeten Client-Geräte, auf denen sie gesehen wurden.'],
    'li.user': ['User', 'Benutzer'], 'li.deviceCount': ['Devices', 'Geräte'], 'lu.InUse': ['In use', 'In Nutzung'], 'lu.NoDevice': ['No device', 'Kein Gerät'], 'lu.OverLimit': ['Above {0} devices', 'Über {0} Geräten'], 'lu.Disabled': ['Account disabled', 'Konto deaktiviert'],
    'li.onlyUnlicensed': ['Unlicensed only', 'Nur unlizenzierte'], 'li.onlyNoDevice': ['Without device only', 'Nur ohne Gerät'],
    'li.usage': ['Usage', 'Nutzung'], 'lg.Personal': ['Personal', 'Persönlich'], 'lg.Shared': ['Shared', 'Geteilt'], 'lg.Kiosk': ['Kiosk / shared PC', 'Kiosk / Shared PC'], 'lg.VDI': ['Virtual desktop', 'Virtueller Desktop'],
    'li.usage.why': ['Why this usage', 'Warum diese Nutzung'], 'li.distinctUsers': ['Distinct people', 'Unterschiedliche Personen'], 'li.model': ['Hardware model', 'Hardwaremodell'], 'li.serviceAccounts': ['Service / admin accounts (not counted)', 'Dienst-/Admin-Konten (nicht gezählt)'],
    'li.clientsShared': ['shared, kiosk or VDI clients', 'geteilte, Kiosk- oder VDI-Clients'], 'li.clientsNoUserPersonal': ['personal clients without any user seen', 'persönliche Clients ohne erkannten Benutzer'], 'li.svcAccounts': ['service / admin accounts ignored', 'Dienst-/Admin-Konten ignoriert'],
    'li.sharedDeviceCount': ['Shared devices', 'Geteilte Geräte'], 'li.sharedDevices.hint': ['Shared, kiosk and VDI devices the user was seen on – they do not count against the limit.', 'Geteilte, Kiosk- und VDI-Geräte, auf denen der Benutzer gesehen wurde – sie zählen nicht gegen das Limit.'],
    'li.serversTable': ['Servers', 'Server'], 'li.servers.lede': ['Onboarded servers are licensed per server (Defender for Servers via Defender for Cloud, or Defender for Endpoint for Servers). Microsoft Graph does not show these; the count is here so you can reconcile it with Azure.', 'Onboardete Server werden pro Server lizenziert (Defender for Servers über Defender for Cloud oder Defender for Endpoint for Servers). Microsoft Graph zeigt diese nicht; die Zahl steht hier zum Abgleich mit Azure.'],
    'li.caveats': ['Read before acting', 'Vor dem Handeln lesen'], 'li.aggregate': ['User details are pseudonymised in this installation (GAPSIO_LICENSING_DETAIL=aggregate).', 'Benutzerdetails sind in dieser Installation pseudonymisiert (GAPSIO_LICENSING_DETAIL=aggregate).'],
    'li.none': ['No data.', 'Keine Daten.'], 'li.window': ['Observation window: {0} days · device allowance per user used for the hint: {1}', 'Beobachtungszeitraum: {0} Tage · für den Hinweis verwendete Gerätegrenze pro Benutzer: {1}'],
    'dv.sigver': ['Signature version', 'Signaturversion'], 'dv.engver': ['Engine / platform', 'Engine / Plattform'], 'dv.sigtime': ['Signatures published', 'Signaturen veröffentlicht'],
    'dv.target': ['Target', 'Soll'], 'dv.effective': ['On the device', 'Auf dem Gerät'], 'dv.none': ['None.', 'Keine.'],
    'chk.AntivirusEnabled': ['Antivirus enabled', 'Virenschutz aktiv'], 'chk.RealtimeProtection': ['Real-time protection', 'Echtzeitschutz'], 'chk.BehaviorMonitoring': ['Behavior monitoring', 'Verhaltensüberwachung'],
    'chk.CloudProtection': ['Cloud protection', 'Cloudschutz'], 'chk.PUAProtection': ['PUA protection', 'PUA-Schutz'], 'chk.TamperProtection': ['Tamper protection', 'Manipulationsschutz'],
    'chk.NetworkProtection': ['Network protection', 'Netzwerkschutz'], 'chk.ControlledFolderAccess': ['Controlled folder access', 'Überwachter Ordnerzugriff'], 'chk.EdrBlockMode': ['EDR in block mode', 'EDR im Blockmodus'],
    'chk.AntivirusSignatureVersion': ['Signatures current', 'Signaturen aktuell'], 'chk.AntivirusReporting': ['Antivirus reporting', 'Virenschutz-Reporting'], 'chk.SensorEnabled': ['EDR sensor enabled', 'EDR-Sensor aktiv'],
    'chk.SensorDataCollection': ['Sensor data collection', 'Sensor-Datenerfassung'], 'chk.ImpairedCommunications': ['Sensor communication', 'Sensor-Kommunikation'], 'chk.PassiveModeOff': ['Not in passive mode', 'Nicht im Passivmodus'],
    // accepted risks
    'acc.accept': ['Create exception …', 'Ausnahme erstellen …'], 'acc.save': ['Save exception', 'Ausnahme speichern'], 'acc.cancel': ['Cancel', 'Abbrechen'], 'acc.revoke': ['Revoke', 'Widerrufen'],
    'acc.justification': ['Justification', 'Begründung'], 'acc.owner': ['Owner', 'Verantwortlich'], 'acc.ticket': ['Ticket / change (optional)', 'Ticket / Change (optional)'], 'acc.expires': ['Valid until', 'Gültig bis'],
    'acc.until': ['Accepted until {0}', 'Akzeptiert bis {0}'], 'acc.by': ['by {0}', 'von {0}'], 'acc.saved': ['Risk accepted.', 'Risiko akzeptiert.'], 'acc.revoked': ['Acceptance revoked.', 'Akzeptanz widerrufen.'],
    'acc.hide': ['Hide accepted', 'Akzeptierte ausblenden'], 'acc.tag': ['Accepted', 'Akzeptiert'], 'acc.expired': ['Expired', 'Abgelaufen'], 'acc.revokedTag': ['Revoked', 'Widerrufen'],
    'acc.help': ['Accepted findings and exclusions stay visible but no longer count as open and do not trigger notifications. After the expiry date they are open again.', 'Akzeptierte Befunde und Exclusions bleiben sichtbar, zählen aber nicht mehr als offen und lösen keine Benachrichtigung aus. Nach dem Ablaufdatum sind sie wieder offen.'],
    'acc.title': ['Exceptions & assignments', 'Ausnahmen & Zuweisungen'], 'acc.lede': ['Consciously accepted findings and exclusions – with justification, owner and expiry or unlimited – and who is working on what. The record auditors ask for.', 'Bewusst akzeptierte Befunde und Exclusions – mit Begründung, Verantwortlichem und Ablaufdatum oder unbegrenzt – und wer woran arbeitet. Der Nachweis, nach dem Prüfer fragen.'],
    'acc.tab.list': ['Exceptions', 'Ausnahmen'], 'acc.tab.log': ['Audit log', 'Protokoll'], 'acc.what': ['What', 'Was'], 'acc.status': ['Status', 'Status'], 'acc.active': ['Active', 'Aktiv'],
    'acc.at': ['Accepted', 'Akzeptiert am'], 'acc.action': ['Action', 'Aktion'], 'acc.act.accept': ['accepted', 'akzeptiert'], 'acc.act.revoke': ['revoked', 'widerrufen'], 'acc.none': ['No accepted risks yet.', 'Noch keine akzeptierten Risiken.'],
    'acc.err.just': ['Please give a justification (at least 10 characters).', 'Bitte eine Begründung angeben (mindestens 10 Zeichen).'], 'acc.err.owner': ['Please name an owner.', 'Bitte einen Verantwortlichen angeben.'],
    'acc.kind.finding': ['Finding', 'Befund'], 'acc.kind.exclusion': ['Exclusion', 'Exclusion'], 'demo.readonly': ['Demo: changes are not saved.', 'Demo: Änderungen werden nicht gespeichert.'],
    'acc.noExpiry': ['No expiry (unlimited)', 'Kein Ablaufdatum (unbegrenzt)'], 'acc.unlimited': ['Accepted indefinitely', 'Unbegrenzt akzeptiert'], 'acc.never': ['unlimited', 'unbegrenzt'],
    'acc.section.exception': ['Exception', 'Ausnahme'], 'acc.section.assign': ['Assignment', 'Zuweisung'], 'acc.exceptionHelp': ['An exception documents a consciously accepted risk. Choose a date or make it unlimited; it can be revoked at any time.', 'Eine Ausnahme dokumentiert ein bewusst akzeptiertes Risiko. Mit Datum oder unbegrenzt; sie kann jederzeit widerrufen werden.'],
    // assignments
    'asg.assign': ['Assign …', 'Zuweisen …'], 'asg.save': ['Assign', 'Zuweisen'], 'asg.clear': ['Unassign', 'Zuweisung aufheben'], 'asg.to': ['Assigned to {0}', 'Zugewiesen an {0}'], 'asg.by': ['by {0} on {1}', 'von {0} am {1}'],
    'asg.search': ['Search people, groups or distribution lists – or type an e-mail address', 'Personen, Gruppen oder Verteilerlisten suchen – oder E-Mail-Adresse eingeben'], 'asg.note': ['Note (optional)', 'Notiz (optional)'],
    'asg.useEmail': ['Use e-mail address {0}', 'E-Mail-Adresse {0} verwenden'], 'asg.noResults': ['No matches in the directory.', 'Keine Treffer im Verzeichnis.'], 'asg.searching': ['Searching …', 'Suche …'],
    'asg.dirUnavailable': ['Directory search is not available (permission missing) – you can still enter an e-mail address.', 'Verzeichnissuche nicht verfügbar (Berechtigung fehlt) – eine E-Mail-Adresse kann trotzdem eingegeben werden.'],
    'asg.saved': ['Assigned.', 'Zugewiesen.'], 'asg.cleared': ['Assignment removed.', 'Zuweisung aufgehoben.'], 'asg.err.none': ['Please pick a person, group or e-mail address.', 'Bitte eine Person, Gruppe oder E-Mail-Adresse wählen.'],
    'asg.help': ['Assigned items stay open; the assignee is shown in the findings list and sent with notifications so a flow can e-mail them.', 'Zugewiesene Einträge bleiben offen; die zugewiesene Stelle erscheint in der Befundliste und wird mit Benachrichtigungen mitgesendet, damit ein Flow sie per E-Mail erreichen kann.'],
    'asg.col': ['Assigned to', 'Zugewiesen an'], 'asg.any': ['Assigned (any)', 'Zugewiesen (alle)'], 'asg.none': ['Unassigned', 'Nicht zugewiesen'], 'asg.tab': ['Assignments', 'Zuweisungen'], 'asg.at': ['Assigned on', 'Zugewiesen am'], 'asg.empty': ['No assignments yet.', 'Noch keine Zuweisungen.'],
    'asg.type.user': ['User', 'Benutzer'], 'asg.type.group': ['Group', 'Gruppe'], 'asg.type.distributionList': ['Distribution list', 'Verteilerliste'], 'asg.type.email': ['E-mail', 'E-Mail'],
    'acc.act.assign': ['assigned', 'zugewiesen'], 'acc.act.unassign': ['unassigned', 'Zuweisung aufgehoben'],
    'd.aad': ['Entra device ID', 'Entra-Geräte-ID'], 'v.device': ['Device', 'Gerät'], 'v.accepted': ['Exceptions & assignments', 'Ausnahmen & Zuweisungen'],
    'g.registry.na': ['Neither the Agent 365 package catalog (CopilotPackages.Read.All) nor the legacy registry is available in this tenant (no Agent 365 licence or permission not granted). Agents from Entra Agent ID and Defender are still shown.', 'Weder der Agent-365-Paketkatalog (CopilotPackages.Read.All) noch die alte Registry ist in diesem Tenant verfügbar (keine Agent-365-Lizenz oder Berechtigung nicht erteilt). Agents aus Entra Agent ID und Defender werden weiterhin angezeigt.'],
    'g.registry.legacy': ['Agent 365 data comes from the legacy registry (retired from May 2026). Grant CopilotPackages.Read.All to switch to the Agent 365 package catalog.', 'Agent-365-Daten stammen aus der alten Registry (wird ab Mai 2026 abgeschaltet). CopilotPackages.Read.All erteilen, um auf den Agent-365-Paketkatalog umzustellen.'],
    'g.publisher2': ['Publisher', 'Herausgeber'], 'g.blocked': ['Blocked in the organisation', 'In der Organisation blockiert'], 'g.availability': ['Availability / deployment', 'Verfügbarkeit / Bereitstellung'],
    'ai.title': ['Gapsio Assistant', 'Gapsio-Assistent'], 'ai.open': ['Ask the assistant', 'Assistent fragen'], 'ai.close': ['Close', 'Schließen'],
    'ai.placeholder': ['Ask about findings, devices or where to find something …', 'Frag nach Befunden, Geräten oder wo etwas zu finden ist …'],
    'ai.send': ['Send', 'Senden'], 'ai.thinking': ['Thinking …', 'Denke nach …'], 'ai.clear': ['New conversation', 'Neue Unterhaltung'],
    'ai.intro': ['I answer from the current Gapsio data only – read-only, nothing is changed. Try: “What should I fix first?”, “Why is device X flagged?”, “Where do I see unused exclusions?”', 'Ich antworte nur aus den aktuellen Gapsio-Daten – nur lesend, nichts wird geändert. Zum Beispiel: „Was soll ich zuerst beheben?“, „Warum ist Gerät X markiert?“, „Wo sehe ich ungenutzte Exclusions?“'],
    'ai.failed': ['The assistant could not answer: {0}', 'Der Assistent konnte nicht antworten: {0}'], 'ai.disclaimer': ['AI-generated via Azure OpenAI in your subscription from your snapshot, live Defender Advanced Hunting data and the Gapsio docs. Verify before acting.', 'KI-generiert über Azure OpenAI in Ihrer Subscription aus Ihrem Snapshot, Live-Daten aus Defender Advanced Hunting und der Gapsio-Dokumentation. Vor dem Handeln prüfen.'],
    'ai.tools': ['Looked up', 'Nachgeschlagen'], 'ai.sources': ['Sources', 'Quellen']
  };
  function t(key, ...args) {
    const v = L[key];
    let s = v ? v[lang === 'de' ? 1 : 0] : key;
    args.forEach((a, i) => { s = s.split(`{${i}}`).join(String(a)); });
    return s;
  }
  /** Bilingual text from the back end ({ en, de }) or a plain string. */
  function tx(v) {
    if (v === null || v === undefined) return '';
    if (typeof v === 'object' && !Array.isArray(v)) return v[lang] || v.en || v.de || '';
    return String(v);
  }
  /** Translated code with fallback to the code itself (e.g. new values from a newer back end). */
  const code = (prefix, c) => (c && L[`${prefix}.${c}`]) ? t(`${prefix}.${c}`) : (c || '–');
  /** Assignment and path texts from the back end ("Group: X", "Excluded: X" …) in German. */
  function assignText(s) {
    if (lang !== 'de' || !s) return s || '';
    return String(s).replace(/^All devices$/, 'Alle Geräte').replace(/^All users$/, 'Alle Benutzer').replace(/^Group: /, 'Gruppe: ').replace(/^Excluded: /, 'Ausgeschlossen: ')
      .replace(/^direct$/, 'direkt').replace(/^PIM for groups: /, 'PIM für Gruppen: ').replace(/^Access package: /, 'Access Package: ').replace(/\(assigned/, '(zugewiesen').replace(/in package/, 'im Paket').replace(/via group/, 'über Gruppe');
  }

  const SEV = ['Critical', 'High', 'Medium', 'Low'];
  const SEV_VAR = { Critical: '--sev-krit', High: '--sev-hoch', Medium: '--sev-mittel', Low: '--sev-niedrig' };
  const state = { me: null, endpoint: null, agents: null, access: null, licensing: null, officePreview: null, purview: null, digest: null, tenant: null, mine: null, changes: {}, runs: null, view: null, acceptances: null, assignments: null };
  const modules = () => arr(state.me && state.me.modules).length ? arr(state.me.modules) : ['endpoint', 'agents'];
  const hasMod = (m) => modules().includes(m);

  // ---------- DOM helpers ----------
  function h(tag, attrs, ...children) {
    const el = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === null || v === undefined || v === false) continue;
        if (k === 'class') el.className = v;
        else if (k === 'style') el.style.cssText = v; // CSSOM instead of an attribute: CSP-compliant without 'unsafe-inline'
        else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
        else el.setAttribute(k, v === true ? '' : String(v));
      }
    }
    for (const c of children.flat(Infinity)) {
      if (c === null || c === undefined || c === false) continue;
      el.append(c instanceof Node ? c : document.createTextNode(String(c)));
    }
    return el;
  }
  const $ = (sel) => document.querySelector(sel);
  const fmtDate = (s) => { if (!s) return '–'; const d = new Date(s); return isNaN(d) ? String(s) : d.toLocaleString(locale(), { dateStyle: 'medium', timeStyle: 'short' }); };
  const fmtDay = (s) => { if (!s) return '–'; const d = new Date(s); return isNaN(d) ? String(s) : d.toLocaleDateString(locale(), { dateStyle: 'medium' }); };
  const num = (n) => Number(n || 0).toLocaleString(locale());
  const arr = (x) => Array.isArray(x) ? x : (x === null || x === undefined ? [] : [x]);
  const sevRank = (s) => { const i = SEV.indexOf(s); return i < 0 ? 9 : i; };

  function toast(msg) {
    const el = $('#toast');
    el.textContent = msg;
    el.classList.add('show');
    clearTimeout(toast._t);
    toast._t = setTimeout(() => el.classList.remove('show'), 4500);
  }

  // ---------- MSP fleet: selected customer tenant (per browser tab) ----------
  const fleet = { tenant: '' };
  try { fleet.tenant = sessionStorage.getItem('gapsio-tenant') || ''; } catch { fleet.tenant = ''; }
  const tenants = () => arr(state.me && state.me.tenants);
  const hasFleet = () => !!(state.me && state.me.isAdmin && tenants().length > 1);
  const tenantName = (x) => (x && (x.home ? (x.name || t('tenant.home')) : x.name)) || (x && x.id) || '';
  function setTenantSelection(id) {
    fleet.tenant = id || '';
    try { if (fleet.tenant) sessionStorage.setItem('gapsio-tenant', fleet.tenant); else sessionStorage.removeItem('gapsio-tenant'); } catch { /* storage not available */ }
  }
  function resetData() {
    state.endpoint = state.agents = state.access = state.licensing = state.mine = state.officePreview = state.purview = state.digest = state.tenant = null;
    state.runs = state.acceptances = state.assignments = null; state.changes = {};
  }
  async function switchTenant(id, view) {
    const home = tenants().find(x => x.home);
    // The demo has one data set: show what would happen instead of pretending to switch
    if (window.GAPSIO_DEMO && !(home && id === home.id)) { const sel = $('.tenant-switch select'); if (sel) sel.value = state.me.tenantId; toast(t('demo.tenant')); return; }
    setTenantSelection(home && id === home.id ? '' : id);
    resetData();
    try { state.me = await api('me'); } catch (e) { toast(t('error', e.message)); return; }
    syncTenant();
    renderChrome();
    const target = tenants().find(x => x.id === (fleet.tenant || (home && home.id)));
    if (view && location.hash !== view) location.hash = view; else await route();
    if (target) toast(t('tenant.switched', tenantName(target)));
  }
  /** After api('me'): drop a selection the server did not accept (tenant removed from GAPSIO_TENANTS, not an admin). */
  function syncTenant() {
    if (fleet.tenant && (!hasFleet() || !state.me || state.me.tenantId !== fleet.tenant)) { setTenantSelection(''); toast(t('tenant.reset')); }
  }

  async function api(path, opts = {}) {
    // Demo mode (dist/demo): data comes from demo-data.js instead of the API.
    if (window.GAPSIO_DEMO) {
      const d = window.GAPSIO_DEMO;
      const key = path.split('?')[0];
      if (key === 'run') return { message: t('demo.run') };
      if (opts.method === 'POST') return { message: t('demo.readonly') };
      if (key === 'changes') return d.changes || [];
      if (key === 'devices' || key === 'device') return demoDevices(path, d);
      if (key in d) return d[key];
      const e = new Error('No data'); e.status = 404; throw e;
    }
    // The fleet overview and "run all tenants" always act from the home tenant
    const tenantHeader = fleet.tenant && path.split('?')[0] !== 'fleet' && !/[?&]fleet=1\b/.test(path) ? { 'X-Gapsio-Tenant': fleet.tenant } : {};
    const res = await fetch(`api/${path}`, { ...opts, credentials: 'same-origin', referrerPolicy: 'same-origin', headers: { 'X-Gapsio': '1', ...tenantHeader, ...(opts.headers || {}) } });
    if (res.status === 401) { location.href = '/.auth/login/aad?post_login_redirect_uri=' + encodeURIComponent(location.pathname + location.hash); throw new Error(t('not.signed.in')); }
    let body = null;
    try { body = await res.json(); } catch { body = null; }
    if (!res.ok) { const e = new Error((body && body.message) || `HTTP ${res.status}`); e.status = res.status; throw e; }
    return body;
  }

  // ---------- Cells ----------
  function sevCell(s) { return h('span', { class: `sev sev-${s}` }, s ? code('sev', s) : '–'); }
  function checkCell(v) {
    if (v === 'GOOD') return h('span', { class: 'state good' }, t('ok'));
    if (v === 'BAD') return h('span', { class: 'state bad' }, t('problem'));
    if (v === 'N/A') return h('span', { class: 'muted' }, t('na'));
    return h('span', { class: 'muted' }, '–');
  }
  const typeText = (r) => code('type', r.type);
  const scopeText = (r, catalog) => r.scope === 'ASR' && r.asrRule ? t('scope.ASRRule', (catalog && catalog[r.asrRule]) || r.asrRule) : code('scope', r.scope || 'AV');
  const reasons = (risk) => list(arr(risk && risk.reasons).map(tx));

  function csvExport(name, columns, rows) {
    // Cells from tenant data (device, app or user names) must not run as formulas in Excel (CSV injection, OWASP):
    // text that starts with = + - @ tab or CR gets a leading apostrophe; plain numbers such as -3 stay numbers.
    const esc = (v) => {
      let s = v === null || v === undefined ? '' : String(v);
      if (/^[=+\-@\t\r]/.test(s) && !/^[+-]?\d+([.,]\d+)?%?$/.test(s)) s = `'${s}`;
      return /[";\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
    };
    const lines = [columns.map(c => esc(c.title)).join(';')].concat(rows.map(r => columns.map(c => esc(c.csv ? c.csv(r) : c.text ? c.text(r) : '')).join(';')));
    const blob = new Blob(['﻿' + lines.join('\n')], { type: 'text/csv;charset=utf-8' });
    const a = h('a', { href: URL.createObjectURL(blob), download: `${name}-${new Date().toISOString().slice(0, 10)}.csv` });
    document.body.append(a); a.click(); a.remove();
  }

  /** Community edition: rows beyond the first N arrive masked from the server (_masked = true). */
  const isMasked = (r) => !!(r && r._masked);
  const communityRows = () => (state.me && state.me.tier === 'Community' && Number(state.me.communityRows)) || 0;
  function communityNotice(rows, total, clear) {
    const n = rows.filter(isMasked).length;
    if (!n && total === undefined) return null;
    const all = total || rows.length;
    const shown = clear !== undefined ? Math.min(clear, all) : all - n;
    return h('div', { class: 'community-note', role: 'note' }, t('lic.community.rows', num(shown), num(all)), ' ', h('a', { href: '#/license' }, t('lic.community.link')), ' ', h('span', { class: 'muted' }, t('lic.community.export')));
  }
  function maskRow(tr) { tr.classList.add('masked'); tr.classList.remove('clickable'); tr.removeAttribute('tabindex'); tr.title = t('lic.community.masked'); tr.setAttribute('aria-label', t('lic.community.masked')); }
  const maskedLast = (sort) => (a, b) => (isMasked(a) - isMasked(b)) || (sort ? sort(a, b) : 0);

  /** Table with search, optional filters, detail row and CSV export. */
  function dataTable({ name, columns, rows, search, filters = [], detail, empty, sort, rowClass }) {
    const wrap = h('div');
    const q = h('input', { type: 'search', placeholder: t('search'), 'aria-label': t('search.aria') });
    const filterEls = filters.map(f => {
      if (f.type === 'check') { const cb = h('input', { type: 'checkbox' }); cb.checked = !!f.checked; return { f, el: h('label', { class: 'check' }, cb, f.label), input: cb }; }
      const opts = f.options.map(o => (typeof o === 'object' ? o : { value: o, label: f.optionLabel ? f.optionLabel(o) : o }));
      const sel = h('select', { 'aria-label': f.label }, h('option', { value: '' }, `${f.label}: ${t('all')}`), opts.map(o => h('option', { value: o.value }, o.label)));
      return { f, el: sel, input: sel };
    });
    const exportBtn = h('button', { type: 'button' }, t('export.csv'));
    const toolbar = h('div', { class: 'toolbar' }, q, filterEls.map(x => x.el), h('span', { class: 'spacer' }), exportBtn);
    const count = h('div', { class: 'count' });
    const tbody = h('tbody');
    const table = h('table', null, h('thead', null, h('tr', null, columns.map(c => h('th', { scope: 'col' }, c.title)))), tbody);
    const body = h('div');
    const note = h('div');
    wrap.append(toolbar, count, note, body);

    let current = [];
    function apply() {
      const term = q.value.trim().toLowerCase();
      current = rows.filter(r => {
        if (term && !(isMasked(r) || search(r).toLowerCase().includes(term))) return false;
        for (const { f, input } of filterEls) {
          if (f.type === 'check') { if (input.checked && !f.test(r)) return false; }
          else if (input.value && !f.test(r, input.value)) return false;
        }
        return true;
      });
      if (sort || rows.some(isMasked)) current.sort(maskedLast(sort));
      tbody.replaceChildren();
      const max = 1500;
      for (const r of current.slice(0, max)) {
        const tr = h('tr', { class: [detail ? 'clickable' : '', rowClass ? rowClass(r) : ''].join(' ').trim() || null, tabindex: detail ? '0' : null }, columns.map(c => h('td', null, c.cell ? c.cell(r) : c.text(r))));
        if (isMasked(r)) maskRow(tr);
        else if (detail) {
          const toggle = () => {
            const next = tr.nextElementSibling;
            if (next && next.classList.contains('detail')) { next.remove(); tr.setAttribute('aria-expanded', 'false'); return; }
            tr.after(h('tr', { class: 'detail' }, h('td', { colspan: columns.length }, h('div', { class: 'detail' }, detail(r)))));
            tr.setAttribute('aria-expanded', 'true');
          };
          tr.setAttribute('aria-expanded', 'false');
          tr.addEventListener('click', toggle);
          tr.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(); } });
        }
        tbody.append(tr);
      }
      count.textContent = current.length > max ? t('entries.capped', num(current.length), max) : (current.length === 1 ? t('entry') : t('entries', num(current.length)));
      note.replaceChildren(communityNotice(current) || '');
      body.replaceChildren(current.length ? h('div', { class: 'table-wrap' }, table) : h('div', { class: 'empty' }, rows.length ? t('no.match') : (empty || t('no.entries'))));
    }
    q.addEventListener('input', apply);
    filterEls.forEach(x => x.input.addEventListener('change', apply));
    exportBtn.addEventListener('click', () => csvExport(name, columns, current.filter(r => !isMasked(r))));
    apply();
    return wrap;
  }

  function dl(pairs) {
    return h('dl', null, pairs.filter(p => p && p[1] !== undefined && p[1] !== null && p[1] !== '').map(([k, v]) => [h('dt', null, k), h('dd', null, v)]));
  }

  /** Applies ?q=… of the route to the search field of a table (device links from the assistant: #/devices?q=NAME). */
  function prefillSearch(table, params) {
    const q = params && params.get && params.get('q');
    const input = q && table.querySelector('input[type=search]');
    if (input) { input.value = q; input.dispatchEvent(new Event('input')); }
  }

  /** Device table for large fleets: search and filters run on the server (api/devices), one page at a time. */
  function remoteDeviceTable({ name, columns, filters = [], detail, empty, fixed = {}, size = 200 }) {
    const wrap = h('div');
    const q = h('input', { type: 'search', placeholder: t('search'), 'aria-label': t('search.aria') });
    const filterEls = filters.map(f => {
      if (f.type === 'check') { const cb = h('input', { type: 'checkbox' }); cb.checked = !!f.checked; return { f, el: h('label', { class: 'check' }, cb, f.label), input: cb }; }
      const opts = f.options.map(o => (typeof o === 'object' ? o : { value: o, label: f.optionLabel ? f.optionLabel(o) : o }));
      const sel = h('select', { 'aria-label': f.label }, h('option', { value: '' }, `${f.label}: ${t('all')}`), opts.map(o => h('option', { value: o.value }, o.label)));
      return { f, el: sel, input: sel };
    });
    const exportBtn = h('button', { type: 'button' }, t('export.csv'));
    const prev = h('button', { type: 'button' }, t('d.prev')), next = h('button', { type: 'button' }, t('d.next'));
    const toolbar = h('div', { class: 'toolbar' }, q, filterEls.map(x => x.el), h('span', { class: 'spacer' }), exportBtn);
    const count = h('div', { class: 'count' });
    const tbody = h('tbody');
    const table = h('table', null, h('thead', null, h('tr', null, columns.map(c => h('th', { scope: 'col' }, c.title)))), tbody);
    const body = h('div');
    const pager = h('div', { class: 'toolbar' }, prev, next);
    const note = h('div');
    wrap.append(toolbar, count, note, body, pager);
    let page = 0, current = [], total = 0, pages = 0, seq = 0, timer = null;
    const params = () => {
      const p = new URLSearchParams({ ...fixed, page: String(page), size: String(size) });
      const term = q.value.trim(); if (term) p.set('q', term);
      for (const { f, input } of filterEls) { if (f.type === 'check') { if (input.checked) p.set(f.key, '1'); } else if (input.value) p.set(f.key, input.value); }
      return p.toString();
    };
    async function load() {
      const my = ++seq;
      count.textContent = t('d.remote.loading');
      let res;
      try { res = await api(`devices?${params()}`); } catch (e) { if (my === seq) { count.textContent = ''; body.replaceChildren(h('div', { class: 'empty' }, t('d.remote.error', e.message))); } return; }
      if (my !== seq) return;
      current = arr(res.rows); total = Number(res.total) || 0; pages = Number(res.pages) || 0;
      tbody.replaceChildren();
      for (const r of current) {
        const tr = h('tr', { class: detail ? 'clickable' : null, tabindex: detail ? '0' : null }, columns.map(c => h('td', null, c.cell ? c.cell(r) : c.text(r))));
        if (isMasked(r)) maskRow(tr);
        else if (detail) {
          const toggle = () => {
            const nx = tr.nextElementSibling;
            if (nx && nx.classList.contains('detail')) { nx.remove(); tr.setAttribute('aria-expanded', 'false'); return; }
            tr.after(h('tr', { class: 'detail' }, h('td', { colspan: columns.length }, h('div', { class: 'detail' }, detail(r)))));
            tr.setAttribute('aria-expanded', 'true');
          };
          tr.setAttribute('aria-expanded', 'false');
          tr.addEventListener('click', toggle);
          tr.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(); } });
        }
        tbody.append(tr);
      }
      count.textContent = total ? t('d.remote.count', num(total), num(page + 1), num(pages)) : '';
      note.replaceChildren(res.tier === 'Community' && total > communityRows() ? communityNotice(current, total, communityRows()) : '');
      body.replaceChildren(current.length ? h('div', { class: 'table-wrap' }, table) : h('div', { class: 'empty' }, q.value || filterEls.some(x => x.input.value || x.input.checked) ? t('no.match') : (empty || t('no.entries'))));
      prev.disabled = page <= 0; next.disabled = page + 1 >= pages;
      pager.style.display = pages > 1 ? '' : 'none';
    }
    const restart = () => { page = 0; load(); };
    q.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(restart, 300); });
    filterEls.forEach(x => x.input.addEventListener('change', restart));
    prev.addEventListener('click', () => { if (page > 0) { page--; load(); } });
    next.addEventListener('click', () => { if (page + 1 < pages) { page++; load(); } });
    exportBtn.addEventListener('click', () => csvExport(name, columns, current.filter(r => !isMasked(r))));
    wrap.setFilter = (key, value) => { const x = filterEls.find(f => f.f.key === key); if (x) { x.input.value = value; restart(); } };
    load();
    return wrap;
  }
  function list(items) { return h('ul', null, arr(items).map(i => h('li', null, i))); }
  function tabs(view, items, active) {
    return h('div', { class: 'tabs', role: 'tablist' }, items.map(([id, label]) => h('button', { class: 'tab', role: 'tab', type: 'button', 'aria-selected': String(id === active), onclick: () => { location.hash = `#/${view}?tab=${id}`; } }, label)));
  }

  // ---------- Charts: inline SVG, no library. Labels are always text nodes. ----------
  const SVGNS = 'http://www.w3.org/2000/svg';
  function sv(tag, attrs, ...children) {
    const el = document.createElementNS(SVGNS, tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'style') el.style.cssText = v;
      else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, String(v));
    }
    for (const c of children.flat(Infinity)) { if (c !== null && c !== undefined && c !== false) el.append(c instanceof Node ? c : document.createTextNode(String(c))); }
    return el;
  }
  let tipEl = null;
  function showTip(x, y, content) {
    if (!tipEl) { tipEl = h('div', { class: 'chart-tip', role: 'tooltip' }); document.body.append(tipEl); }
    tipEl.replaceChildren(...arr(content).flat().filter(Boolean));
    tipEl.classList.add('show');
    const w = tipEl.offsetWidth, ht = tipEl.offsetHeight, pad = 14;
    let left = x + pad, top = y + pad;
    if (left + w > window.innerWidth - 8) left = x - w - pad;
    if (top + ht > window.innerHeight - 8) top = y - ht - pad;
    tipEl.style.left = `${Math.max(8, left)}px`; tipEl.style.top = `${Math.max(8, top)}px`;
  }
  const hideTip = () => { if (tipEl) tipEl.classList.remove('show'); };
  /** Hover, keyboard focus and click for one chart element. */
  function interactive(el, content, onSelect) {
    el.setAttribute('tabindex', '0');
    el.addEventListener('mousemove', e => showTip(e.clientX, e.clientY, content()));
    el.addEventListener('mouseleave', hideTip);
    el.addEventListener('focus', () => { const r = el.getBoundingClientRect(); showTip(r.right, r.top, content()); });
    el.addEventListener('blur', hideTip);
    if (onSelect) {
      el.classList.add('selectable');
      el.addEventListener('click', () => { hideTip(); onSelect(); });
      el.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); hideTip(); onSelect(); } });
    }
    return el;
  }
  function tipBody(title, lines, items) {
    const max = 8, list = arr(items);
    return [h('b', null, title), ...arr(lines).map(l => h('div', null, l)),
      list.length ? h('ul', null, list.slice(0, max).map(i => h('li', null, i)), list.length > max ? h('li', { class: 'muted' }, t('chart.more', list.length - max)) : null) : null];
  }
  const pct = (a, b) => b ? Math.round((a / b) * 100) : 0;
  /** Width available in the content area (views render off-DOM, so measure #main). */
  function contentWidth() { const m = $('#main'); if (!m || !m.clientWidth) return 940; const cs = getComputedStyle(m); return m.clientWidth - parseFloat(cs.paddingLeft || 0) - parseFloat(cs.paddingRight || 0); }

  /** Donut: segments [{ id, label, value, color, items }]. Hover shows the items (e.g. device names), click selects. */
  function donut({ title, segments, centre, sub, onSelect }) {
    const segs = segments.filter(x => x.value > 0);
    const total = segs.reduce((a, x) => a + x.value, 0);
    const C = 50, R = 46, r = 31;
    const pt = (rad, a) => `${(C + rad * Math.cos(a)).toFixed(2)} ${(C + rad * Math.sin(a)).toFixed(2)}`;
    const arcPath = (a0, a1) => {
      if (a1 - a0 > Math.PI * 2 - 1e-3) { const m = a0 + Math.PI; return `${arcPath(a0, m)}${arcPath(m, a0 + Math.PI * 2)}`; }
      const large = a1 - a0 > Math.PI ? 1 : 0;
      return `M${pt(R, a0)}A${R} ${R} 0 ${large} 1 ${pt(R, a1)}L${pt(r, a1)}A${r} ${r} 0 ${large} 0 ${pt(r, a0)}Z`;
    };
    const svg = sv('svg', { viewBox: '0 0 100 100', class: 'donut', role: 'img', 'aria-label': `${title}: ${segs.map(x => `${x.label} ${x.value}`).join(', ')}` });
    if (!total) svg.append(sv('circle', { cx: C, cy: C, r: (R + r) / 2, fill: 'none', 'stroke-width': R - r, style: 'stroke:var(--rule)' }));
    let a0 = -Math.PI / 2;
    for (const x of segs) {
      const a1 = a0 + (x.value / total) * Math.PI * 2;
      const path = sv('path', { d: arcPath(a0, a1), class: segs.length === 1 ? 'seg full' : 'seg', style: `fill:${x.color}` });
      svg.append(interactive(path, () => tipBody(`${title} · ${x.label}`, [t('chart.share', num(x.value), num(total)) + ` (${pct(x.value, total)} %)`], x.items), onSelect ? () => onSelect(x) : null));
      a0 = a1;
    }
    svg.append(sv('text', { x: C, y: sub ? 50 : 54, 'text-anchor': 'middle', class: 'donut-centre' }, centre === undefined ? num(total) : centre));
    if (sub) svg.append(sv('text', { x: C, y: 63, 'text-anchor': 'middle', class: 'donut-sub' }, sub));
    const legend = h('ul', { class: 'chart-legend' }, segments.filter(x => x.value > 0 || x.always).map(x => {
      const li = h('li', { style: `--c:${x.color}` }, h('span', null, x.label), h('b', null, num(x.value)));
      if (onSelect && x.value > 0) { li.classList.add('selectable'); li.setAttribute('tabindex', '0'); li.addEventListener('click', () => onSelect(x)); li.addEventListener('keydown', e => { if (e.key === 'Enter') onSelect(x); }); }
      return li;
    }));
    return h('figure', { class: 'chart donut-card' }, h('figcaption', { title }, title), svg, legend);
  }

  /** Stacked columns: buckets [{ id, label, title, values: { key: n }, items }]; keys [{ id, label, color }]. */
  function columnChart({ title, buckets, keys, onSelect, note, width = 640 }) {
    const W = Math.round(width), H = Math.round(Math.min(220, Math.max(150, width * 0.3))), padL = 34, padB = 24, padT = 8;
    const sums = buckets.map(b => keys.reduce((a, k) => a + (Number(b.values && b.values[k.id]) || 0), 0));
    const raw = Math.max(1, ...sums);
    const step = Math.pow(10, Math.floor(Math.log10(raw)));
    const max = [1, 2, 2.5, 5, 10].map(m => m * step).find(m => m >= raw) || raw;
    const plotW = W - padL - 4, plotH = H - padB - padT;
    const bw = plotW / Math.max(1, buckets.length);
    const y = v => padT + plotH - (v / max) * plotH;
    const svg = sv('svg', { viewBox: `0 0 ${W} ${H}`, class: 'columns', role: 'img', 'aria-label': `${title}: ${buckets.map((b, i) => `${b.label} ${sums[i]}`).join(', ')}` });
    for (const v of [0, max / 2, max]) {
      svg.append(sv('line', { x1: padL, x2: W - 4, y1: y(v), y2: y(v), class: 'grid' }), sv('text', { x: padL - 6, y: y(v) + 3.5, 'text-anchor': 'end', class: 'axis' }, num(Math.round(v * 10) / 10)));
    }
    const every = Math.ceil(buckets.length / (width < 600 ? 5 : 8));
    buckets.forEach((b, i) => {
      const x = padL + i * bw;
      const g = sv('g', { class: 'col' });
      let acc = 0;
      for (const k of keys) {
        const v = Number(b.values && b.values[k.id]) || 0;
        if (!v) continue;
        g.append(sv('rect', { x: x + bw * 0.15, width: Math.max(1, bw * 0.7), y: y(acc + v), height: Math.max(0.5, y(acc) - y(acc + v)), style: `fill:${k.color}` }));
        acc += v;
      }
      if (b.empty) g.append(sv('line', { x1: x + bw * 0.2, x2: x + bw * 0.8, y1: y(0) - 1, y2: y(0) - 1, class: 'nodata' }));
      const hit = sv('rect', { x, width: bw, y: padT, height: plotH, class: 'hit' });
      g.append(hit);
      interactive(hit, () => tipBody(b.title || b.label, b.empty ? [t('chart.noRun')] : [...keys.filter(k => b.values && b.values[k.id]).map(k => `${k.label}: ${num(b.values[k.id])}`), keys.length > 1 ? t('chart.total', num(sums[i])) : null].filter(Boolean), b.items), onSelect && sums[i] ? () => onSelect(b) : null);
      svg.append(g);
      if (i % every === 0 || (i === buckets.length - 1 && i % every >= every / 2)) svg.append(sv('text', { x: x + bw / 2, y: H - 6, 'text-anchor': 'middle', class: 'axis' }, b.label));
    });
    const legend = h('ul', { class: 'chart-legend inline' }, keys.map(k => h('li', { style: `--c:${k.color}` }, h('span', null, k.label))));
    return h('figure', { class: 'chart columns-card' }, h('figcaption', null, title), svg, legend, note ? h('p', { class: 'muted small' }, note) : null);
  }
  /** Day keys (local yyyy-mm-dd) for the last n days, oldest first. */
  function lastDays(n) {
    const out = [], d = new Date(); d.setHours(12, 0, 0, 0);
    for (let i = n - 1; i >= 0; i--) { const x = new Date(d); x.setDate(d.getDate() - i); out.push(dayKey(x)); }
    return out;
  }
  function dayKey(v) { const d = v instanceof Date ? v : new Date(v); if (isNaN(d)) return ''; return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`; }
  const dayShort = (k) => new Date(`${k}T12:00:00`).toLocaleDateString(locale(), { day: 'numeric', month: 'short' });
  const dayLong = (k) => new Date(`${k}T12:00:00`).toLocaleDateString(locale(), { dateStyle: 'full' });
  const DRIFT_KEYS = () => [
    { id: 'Added', label: code('ch', 'Added'), color: 'var(--sev-ok)' },
    { id: 'Changed', label: code('ch', 'Changed'), color: 'var(--sev-mittel)' },
    { id: 'Removed', label: code('ch', 'Removed'), color: 'var(--sev-krit)' }];

  /** Before/after with the differing parts marked (separators ; and , keep their place). */
  function diffParts(before, after) {
    const split = (v) => String(v || '').split(/(;\s*|,\s*)/);
    const sep = (x) => !x || /^[;,]\s*$/.test(x);
    const bag = (parts) => { const m = new Map(); parts.forEach(x => { if (!sep(x)) m.set(x, (m.get(x) || 0) + 1); }); return m; };
    const mark = (parts, other, cls) => parts.map(x => { if (sep(x)) return x; const n = other.get(x) || 0; if (n > 0) { other.set(x, n - 1); return x; } return h('mark', { class: cls }, x); });
    const b = split(before), a = split(after);
    return { before: mark(b, bag(a), 'del'), after: mark(a, bag(b), 'ins') };
  }
  const stateText = (v) => v === 'present' ? t('ch.state.present') : v === 'removed' ? t('ch.state.removed') : (v || '–');
  function changeCells(r) {
    // Added: After shows the new state in green. Removed: Before shows what was there, After says "removed" in red.
    if (r.change === 'Added') return { before: h('span', { class: 'muted' }, '–'), after: h('span', { class: 'diff ins-all' }, stateText(r.after)) };
    if (r.change === 'Removed') return { before: h('span', null, stateText(r.before)), after: h('span', { class: 'diff del-all' }, t('ch.state.removed')) };
    const d = diffParts(r.before, r.after);
    return { before: h('span', { class: 'diff' }, d.before), after: h('span', { class: 'diff' }, d.after) };
  }
  const changeKind = (r) => h('span', { class: `chg chg-${r.change}` }, code('ch', r.change));

  /** Overview: open findings and drift per day over the last 30 days, from the run index. */
  function trendCharts(runs, avail) {
    const chartW = avail && avail > 760 ? (avail - 14) / 2 - 30 : Math.max(340, (avail || 700) - 30);
    const days = lastDays(30);
    const withFindings = runs.filter(r => r.findings && (r.module === 'endpoint' || r.module === 'agents' || r.module === 'access' || r.module === 'licensing'));
    if (!runs.length) return null;
    // Open findings: the last run of each module per day, carried forward over days without a run
    const perModule = {};
    for (const r of [...withFindings].sort((a, b) => String(a.at).localeCompare(String(b.at)))) (perModule[r.module] = perModule[r.module] || {})[dayKey(r.at)] = r.findings;
    const last = {};
    const fBuckets = days.map(k => {
      const values = {}; let any = false;
      for (const m of Object.keys(perModule)) {
        if (perModule[m][k]) last[m] = perModule[m][k];
        else if (!last[m]) { const before = Object.keys(perModule[m]).filter(d => d < k).sort().pop(); if (before) last[m] = perModule[m][before]; }
        if (last[m]) { any = true; for (const sv2 of SEV) values[sv2] = (values[sv2] || 0) + (Number(last[m][sv2]) || 0); }
      }
      return { id: k, label: dayShort(k), title: dayLong(k), values, empty: !any };
    });
    const dBuckets = days.map(k => {
      const values = {}; const mods = {};
      for (const r of runs.filter(x => dayKey(x.at) === k)) {
        const d = r.drift || {};
        let known = 0;
        for (const key of ['Added', 'Changed', 'Removed']) { values[key] = (values[key] || 0) + (Number(d[key]) || 0); known += Number(d[key]) || 0; }
        const rest = Math.max(0, (Number(r.changes) || 0) - known); if (rest) values.Other = (values.Other || 0) + rest;
        if (r.changes) mods[r.module] = (mods[r.module] || 0) + Number(r.changes);
      }
      const top = Object.entries(mods).sort((a, b) => b[1] - a[1])[0];
      return { id: k, label: dayShort(k), title: dayLong(k), values, module: top ? top[0] : 'endpoint', items: Object.entries(mods).map(([m, n]) => `${code('mod', m)}: ${num(n)}`) };
    });
    const out = h('div', { class: 'trend' });
    if (withFindings.length) out.append(columnChart({ width: chartW, title: t('ov.trend.findings'), buckets: fBuckets, keys: SEV.map(x => ({ id: x, label: code('sev', x), color: `var(${SEV_VAR[x]})` })), onSelect: () => { location.hash = '#/findings'; } }));
    out.append(columnChart({
      width: chartW, title: t('ov.trend.drift'), buckets: dBuckets, keys: [...DRIFT_KEYS(), ...(dBuckets.some(b => b.values.Other) ? [{ id: 'Other', label: code('ch', 'Other'), color: 'var(--muted)' }] : [])],
      onSelect: b => { location.hash = `#/changes?module=${b.module}&day=${b.id}`; }
    }));
    if (!withFindings.length) out.append(h('p', { class: 'muted small' }, t('ov.trend.none')));
    return out;
  }

  // ---------- Loading data ----------
  // Demo: the paged device API (search, page, detail) emulated on the inline demo data. ?large in the URL shows the large-fleet view.
  function demoDevices(path, d) {
    const p = new URLSearchParams(path.split('?')[1] || '');
    const all = arr(state.demoDevices || (d.endpoint && d.endpoint.devices));
    if (path.startsWith('device?')) { const x = all.find(r => r.deviceId === p.get('id')); if (!x) { const e = new Error('Device not found.'); e.status = 404; throw e; } return { device: x }; }
    const onOff = (v) => v === 'GOOD' ? 'on' : v === 'BAD' ? 'off' : v === 'N/A' ? 'na' : 'unknown';
    const chartState = (r, id) => id === 'sig' ? (/^(true|1)$/i.test(String(r.signatureUpToDate)) ? 'on' : /^(false|0)$/i.test(String(r.signatureUpToDate)) ? 'off' : 'unknown')
      : id === 'sensor' ? (!r.sensorHealth ? 'unknown' : /^active$/i.test(r.sensorHealth) ? 'on' : 'off')
        : id === 'mode' ? (r.avMode === '0' ? 'Active' : r.avMode === '4' ? 'EdrBlock' : r.avMode === '1' || r.avMode === '2' ? 'Passive' : 'Unknown')
          : id === 'os' ? (r.os || '–') : onOff(r.checks ? r.checks[id] : undefined);
    const issue = r => Object.values(r.checks || {}).includes('BAD') || (r.avMode && r.avMode !== '0') || r.localExclusions > 0 || r.exclusionAlerts > 0 || r.asrBelowMinimum > 0;
    const q = (p.get('q') || '').toLowerCase(), [cid, sid] = (p.get('chart') || '|').split('|');
    const hits = all.filter(r => (!p.get('os') || r.os === p.get('os')) && (!p.get('group') || r.deviceGroup === p.get('group')) && (p.get('issues') !== '1' || issue(r)) && (p.get('asrBelow') !== '1' || r.asrBelowMinimum > 0)
      && (!cid || chartState(r, cid) === sid) && (!q || `${r.deviceName} ${r.os} ${r.deviceGroup || ''} ${r.lastUser || ''}`.toLowerCase().includes(q)))
      .sort((a, b) => (issue(b) - issue(a)) || String(a.deviceName).localeCompare(String(b.deviceName)));
    const size = Math.max(1, Number(p.get('size')) || 200), page = Number(p.get('page')) || 0;
    return { total: hits.length, page, size, pages: Math.ceil(hits.length / size), rows: hits.slice(page * size, (page + 1) * size) };
  }

  // Device collections are stored in pages. Up to INLINE_MAX devices are loaded completely (tables and charts work
  // locally); above that the Devices view switches to server-side search (large fleets with hundreds of thousands of devices).
  const INLINE_MAX = 10000;
  async function loadPages(name, meta, maxPages) {
    const n = Math.min(Number(meta.pages) || 0, maxPages);
    const pages = await Promise.all(Array.from({ length: n }, (_, i) => api(`${name}?page=${i}`).catch(() => [])));
    return pages.flatMap(p => arr(p));
  }
  async function loadEndpoint(force) {
    if (!state.endpoint || force) {
      const ep = await api('endpoint');
      if (!ep.devices && ep.devicesPages) {
        ep.largeFleet = Number(ep.devicesPages.count) > INLINE_MAX;
        if (!ep.largeFleet) ep.devices = await loadPages('devices', ep.devicesPages, 1000);
      }
      if (!ep.coverage && ep.coveragePages) {
        const maxPages = Math.ceil(INLINE_MAX / (Number(ep.coveragePages.pageSize) || 2000));
        ep.coverage = await loadPages('coverage', ep.coveragePages, maxPages);
        ep.coverageTruncated = Number(ep.coveragePages.pages) > maxPages;
      }
      if (!ep.vulnerabilities && ep.vulnerabilitiesPages) ep.vulnerabilities = await loadPages('vulnerabilities', ep.vulnerabilitiesPages, 10);
      if (window.GAPSIO_DEMO && /[?&]large\b/.test(location.search) && ep.devices && ep.deviceStats) {
        // Demo of the large-fleet view: the list comes from the emulated paged API
        state.demoDevices = ep.devices;
        ep.devicesPages = { count: ep.devices.length, pages: 1, pageSize: 2000 }; ep.largeFleet = true; delete ep.devices;
      }
      state.endpoint = ep;
    }
    return state.endpoint;
  }
  async function loadDevice(ep, id) {
    const local = arr(ep.devices).find(x => x.deviceId === id);
    if (local || !ep.devicesPages) return local || null;
    try { const r = await api(`device?id=${encodeURIComponent(id)}`); return (r && r.device) || null; } catch { return null; }
  }
  async function loadAccess(force) { if (!state.access || force) state.access = await api('access'); return state.access; }
  async function loadLicensing(force) { if (!state.licensing || force) state.licensing = await api('licensing'); return state.licensing; }
  async function loadAgents(force) { if (!state.agents || force) state.agents = await api('agents'); return state.agents; }
  async function loadOfficePreview(force) { if (!state.officePreview || force) state.officePreview = await api('officepreview'); return state.officePreview; }
  async function loadPurview(force) { if (!state.purview || force) state.purview = await api('purviewpreview'); return state.purview; }
  async function loadDigest(force) { if (!state.digest || force) state.digest = await api('digest'); return state.digest; }
  async function loadTenant(force) { if (!state.tenant || force) state.tenant = await api('tenant'); return state.tenant; }
  async function loadAcceptances(force) {
    if (!state.acceptances || force) {
      await Promise.all([
        api('acceptances').then(x => { state.acceptances = arr(x.acceptances); }).catch(() => { state.acceptances = []; }),
        api('assignments').then(x => { state.assignments = arr(x.assignments); }).catch(() => { state.assignments = []; })]);
    }
    return state.acceptances;
  }
  const acceptedMap = () => { const m = {}; for (const a of arr(state.acceptances)) if (a.active) m[a.key] = a; return m; };
  const assignedMap = () => { const m = {}; for (const a of arr(state.assignments)) if (a.assignee) m[a.key] = a; return m; };
  const assigneeText = (a) => !a ? '' : a.mail && a.mail !== a.displayName ? `${a.displayName} <${a.mail}>` : (a.displayName || a.mail || '');
  const assigneeChip = (a, onRemove) => h('span', { class: `chip chip-${a.type}` }, h('span', { class: 'chip-type' }, t(`asg.type.${a.type}`) || a.type), ' ', a.displayName || a.mail, a.mail && a.mail !== a.displayName ? h('span', { class: 'muted small' }, ` ${a.mail}`) : null,
    onRemove ? h('button', { type: 'button', class: 'chip-x', 'aria-label': t('asg.clear'), onclick: (e) => { e.stopPropagation(); onRemove(); } }, '×') : null);
  const yesNo = (v) => v === true || /^(true|1)$/i.test(String(v)) ? t('yes') : v === false || /^(false|0)$/i.test(String(v)) ? t('no') : (v || null);
  const deviceLink = (id, name) => id ? h('a', { href: `#/device?id=${encodeURIComponent(id)}`, onclick: (e) => e.stopPropagation() }, name || id) : (name || '–');
  const usageCell = (r) => !r.usage ? h('span', { class: 'muted' }, '–') : h('span', { class: `state ${r.usage === 'Unused' ? 'warn' : r.usage === 'Used' ? 'good' : ''}`, title: r.usageHits ? t('x.usageHits', num(r.usageHits), fmtDay(r.usageLast)) : t('x.usage.help') }, code('use', r.usage));

  /** People picker: searches users, groups and distribution lists via the API; a typed e-mail address is always an option. */
  function peoplePicker() {
    let chosen = null, timer = null, seq = 0;
    const isMail = (s) => /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(s);
    const input = h('input', { type: 'search', autocomplete: 'off', placeholder: t('asg.search'), 'aria-label': t('asg.search') });
    const list = h('ul', { class: 'picker-list', hidden: true, role: 'listbox' });
    const chosenBox = h('div', { class: 'picker-chosen', hidden: true });
    const el = h('div', { class: 'picker' }, chosenBox, input, list);
    const pick = (a) => { chosen = a; chosenBox.replaceChildren(assigneeChip(a, () => pick(null))); chosenBox.hidden = !a; input.hidden = !!a; list.hidden = true; if (!a) { input.value = ''; input.focus(); } };
    const render = (items, notice) => {
      list.replaceChildren();
      const q = input.value.trim();
      for (const a of items) list.append(h('li', { role: 'option', tabindex: '0', onclick: () => pick(a), onkeydown: (e) => { if (e.key === 'Enter') pick(a); } },
        h('span', { class: `chip-type chip-${a.type}` }, t(`asg.type.${a.type}`)), ' ', h('strong', null, a.displayName), a.mail ? h('span', { class: 'muted small' }, ` ${a.mail}`) : null));
      if (isMail(q) && !items.some(a => (a.mail || '').toLowerCase() === q.toLowerCase())) list.append(h('li', { role: 'option', tabindex: '0', onclick: () => pick({ type: 'email', mail: q, displayName: q }) }, h('span', { class: 'chip-type chip-email' }, t('asg.type.email')), ' ', t('asg.useEmail', q)));
      if (notice) list.append(h('li', { class: 'muted small picker-note' }, notice));
      else if (!list.children.length && q.length >= 2) list.append(h('li', { class: 'muted small picker-note' }, t('asg.noResults')));
      list.hidden = !list.children.length;
    };
    input.addEventListener('input', () => {
      clearTimeout(timer);
      const q = input.value.trim();
      if (q.length < 2) { list.hidden = true; return; }
      timer = setTimeout(async () => {
        const my = ++seq; render([], t('asg.searching'));
        try {
          const r = await api(`directory/search?q=${encodeURIComponent(q)}`);
          if (my !== seq) return;
          const unavailable = arr(r.notices).length && !arr(r.results).length;
          render(arr(r.results), unavailable ? t('asg.dirUnavailable') : null);
        } catch { if (my === seq) render([], t('asg.dirUnavailable')); }
      }, 250);
    });
    input.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); const q = input.value.trim(); if (isMail(q)) pick({ type: 'email', mail: q, displayName: q }); else if (list.firstElementChild && list.firstElementChild.getAttribute('role') === 'option') list.firstElementChild.click(); } });
    return { el, get: () => chosen || (isMail(input.value.trim()) ? { type: 'email', mail: input.value.trim(), displayName: input.value.trim() } : null) };
  }

  const post = (path, body) => api(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });

  /** Workflow block for a detail row: assignment (who works on it) and exception (accepted risk with or without expiry). */
  function acceptBox(item, kind, module, title) {
    const box = h('div', { class: 'accept' });
    const after = async (msg) => { await loadAcceptances(true); toast(msg); route(); };
    const stop = (e) => e.stopPropagation();

    // --- Assignment
    const asg = assignedMap()[item.key];
    const asgSec = h('div', { class: 'wf-section' }, h('h4', null, t('acc.section.assign')));
    if (asg) {
      asgSec.append(h('p', null, assigneeChip(asg.assignee, async () => { try { await post('assignments/clear', { key: item.key }); await after(t('asg.cleared')); } catch (err) { toast(t('error', err.message)); } }), ' ', h('span', { class: 'muted small' }, t('asg.by', asg.assignedBy, fmtDay(asg.assignedAt)))),
        asg.note ? h('p', { class: 'muted small' }, asg.note) : '');
    } else {
      const openA = h('button', { type: 'button' }, t('asg.assign'));
      const picker = peoplePicker();
      const note = h('input', { type: 'text', maxlength: '1000', 'aria-label': t('asg.note'), placeholder: t('asg.note') });
      const formA = h('form', { class: 'accept-form', hidden: true, onclick: stop }, picker.el, note,
        h('div', { class: 'accept-actions' }, h('button', { type: 'submit', class: 'primary' }, t('asg.save')), h('button', { type: 'button', onclick: () => { formA.hidden = true; openA.hidden = false; } }, t('acc.cancel'))));
      openA.addEventListener('click', (e) => { stop(e); formA.hidden = false; openA.hidden = true; picker.el.querySelector('input').focus(); });
      formA.addEventListener('submit', async (e) => {
        e.preventDefault();
        const who = picker.get(); if (!who) { toast(t('asg.err.none')); return; }
        try { await post('assignments', { key: item.key, kind, module, title, assignee: who, note: note.value.trim() }); await after(t('asg.saved')); } catch (err) { toast(t('error', err.message)); }
      });
      asgSec.append(h('p', { class: 'muted small' }, t('asg.help')), openA, formA);
    }

    // --- Exception
    const a = acceptedMap()[item.key];
    const excSec = h('div', { class: 'wf-section' }, h('h4', null, t('acc.section.exception')));
    if (a) {
      excSec.append(h('p', null, h('span', { class: 'tag accepted' }, a.expires ? t('acc.until', fmtDay(a.expires)) : t('acc.unlimited')), ' ', t('acc.by', a.acceptedBy), ' · ', a.owner, a.ticket ? ` · ${a.ticket}` : ''),
        h('p', { class: 'muted small' }, a.justification),
        h('button', { type: 'button', onclick: async (e) => { stop(e); try { await post('acceptances/revoke', { key: item.key }); await after(t('acc.revoked')); } catch (err) { toast(t('error', err.message)); } } }, t('acc.revoke')));
    } else {
      const open = h('button', { type: 'button' }, t('acc.accept'));
      const d = new Date(); d.setDate(d.getDate() + 90);
      const iso = (x) => x.toISOString().slice(0, 10);
      const just = h('textarea', { rows: '3', maxlength: '1000', 'aria-label': t('acc.justification') });
      const owner = h('input', { type: 'text', maxlength: '200', 'aria-label': t('acc.owner') });
      const ticket = h('input', { type: 'text', maxlength: '100', 'aria-label': t('acc.ticket') });
      const exp = h('input', { type: 'date', value: iso(d), min: iso(new Date(Date.now() + 864e5)), 'aria-label': t('acc.expires') });
      const never = h('input', { type: 'checkbox' });
      never.addEventListener('change', () => { exp.disabled = never.checked; });
      const form = h('form', { class: 'accept-form', hidden: true, onclick: stop },
        h('label', null, t('acc.justification'), just), h('label', null, t('acc.owner'), owner), h('label', null, t('acc.ticket'), ticket),
        h('label', null, t('acc.expires'), exp), h('label', { class: 'check' }, never, ' ', t('acc.noExpiry')),
        h('div', { class: 'accept-actions' }, h('button', { type: 'submit', class: 'primary' }, t('acc.save')), h('button', { type: 'button', onclick: () => { form.hidden = true; open.hidden = false; } }, t('acc.cancel'))));
      open.addEventListener('click', (e) => { stop(e); form.hidden = false; open.hidden = true; just.focus(); });
      form.addEventListener('submit', async (e) => {
        e.preventDefault();
        if (just.value.trim().length < 10) { toast(t('acc.err.just')); return; }
        if (!owner.value.trim()) { toast(t('acc.err.owner')); return; }
        try {
          await post('acceptances', { key: item.key, kind, module, title, justification: just.value.trim(), owner: owner.value.trim(), ticket: ticket.value.trim(), expires: never.checked ? null : exp.value });
          await after(t('acc.saved'));
        } catch (err) { toast(t('error', err.message)); }
      });
      excSec.append(h('p', { class: 'muted small' }, t('acc.exceptionHelp')), open, form);
    }
    box.append(h('div', { class: 'workflow' }, asgSec, excSec));
    return box;
  }

  const ASR_MODES = ['Block', 'Warn', 'Audit', 'Off'];
  function modeCell(m) {
    if (!m) return h('span', { class: 'muted' }, '–');
    if (m === 'n/a') return h('span', { class: 'muted' }, t('na'));
    return h('span', { class: `state ${m === 'Block' ? 'good' : m === 'Off' ? 'bad' : 'warn'}` }, code('asr', m));
  }
  function modeBar(c) {
    const total = ASR_MODES.reduce((a, k) => a + (c[k] || 0), 0);
    if (!total) return h('span', { class: 'muted' }, t('a.noDeviceData'));
    const col = { Block: '--sev-ok', Warn: '--sev-niedrig', Audit: '--sev-mittel', Off: '--sev-krit' };
    return h('span', { class: 'modebar', title: ASR_MODES.map(k => `${code('asr', k)}: ${c[k] || 0}`).join(', ') },
      h('span', { class: 'modebar-track' }, ASR_MODES.filter(k => c[k]).map(k => h('span', { style: `width:${(c[k] / total) * 100}%;background:var(${col[k]})` }))),
      h('span', { class: 'small muted' }, ASR_MODES.filter(k => c[k]).map(k => `${c[k]} ${code('asr', k)}`).join(' · ')));
  }
  const modeSummary = (c) => ASR_MODES.map(k => `${code('asr', k)} ${(c || {})[k] || 0}`).join(', ');
  const caClass = (st) => st === 'Protected' ? 'good' : (st === 'ReportOnly' || st === 'Unclear') ? 'warn' : (st === 'NoAgentId' || st === 'UserContext' ? '' : 'bad');
  function caCell(ca) { if (!ca) return h('span', { class: 'muted' }, '–'); return h('span', { class: `state ${caClass(ca.status)}` }, code('ca', ca.status)); }
  function controlsText(p) {
    const c = arr(p.controls);
    let s = c.length ? c.map(x => code('ctl', x)).join(p.operator === 'OR' ? t('ctl.or') : t('ctl.and')) : t('ctl.none');
    if (arr(p.riskLevels).length) s += t('ctl.risk', arr(p.riskLevels).join(', '));
    return s;
  }
  const viaText = (p) => p.excluded ? t('g.excluded') : `${code('via', p.via)}${p.filter ? ` (${p.filter})` : ''}`;
  const caPolicyLine = (p) => `${p.name} (${code('pst', p.state)}) – ${viaText(p)}; ${controlsText(p)}`;

  function warningsBlock(warnings) {
    const w = arr(warnings);
    if (!w.length) return null;
    return h('details', { class: 'warnings' }, h('summary', null, t('warnings', w.length)), list(w));
  }

  function noData(err, module) {
    const box = h('div', { class: 'empty' });
    if (err && err.status === 404) {
      const isAdmin = state.me && state.me.isAdmin;
      box.append(h('p', null, isAdmin ? t('nodata.admin') : t('nodata.user')),
        isAdmin ? h('button', { class: 'primary', type: 'button', onclick: (e) => runNow(module, e.target) }, t('run.now')) : '');
    } else {
      box.append(h('p', null, t('load.failed', err ? err.message : t('unknown.error'))));
    }
    return box;
  }

  // Shared helper for Audit Evidence & Executive Report: loads all enabled module snapshots & control mapping
  async function loadAuditContext() {
    const map = await api('controls');
    const snaps = { endpoint: null, agents: null, access: null, licensing: null, officepreview: null, purviewpreview: null, digest: null, tenant: null };
    await Promise.all([
      loadEndpoint().then(x => { snaps.endpoint = x; }).catch(() => null),
      hasMod('agents') ? loadAgents().then(x => { snaps.agents = x; }).catch(() => null) : null,
      hasMod('access') ? loadAccess().then(x => { snaps.access = x; }).catch(() => null) : null,
      hasMod('licensing') ? loadLicensing().then(x => { snaps.licensing = x; }).catch(() => null) : null,
      hasMod('officepreview') ? loadOfficePreview().then(x => { snaps.officepreview = x; }).catch(() => null) : null,
      hasMod('purviewpreview') ? loadPurview().then(x => { snaps.purviewpreview = x; }).catch(() => null) : null,
      hasMod('digest') ? loadDigest().then(x => { snaps.digest = x; }).catch(() => null) : null,
      hasMod('tenant') ? loadTenant().then(x => { snaps.tenant = x; }).catch(() => null) : null
    ]);
    await loadAcceptances();
    const acc = acceptedMap();
    const all = Object.entries(snaps).flatMap(([m, s]) => arr(s && s.findings).filter(f => f && f.category && f.key).map(f => ({ ...f, module: m, accepted: acc[f.key] || null })));
    const rows = arr(map.frameworks).flatMap(fw => arr(fw.controls).map(c => {
      const match = arr(c.match);
      const mods = [...new Set(match.filter(x => x.includes(':')).map(x => x.split(':')[0]))];
      const assessed = mods.length ? mods.some(m => snaps[m]) : Object.values(snaps).some(Boolean);
      const fs = all.filter(f => match.includes(`${f.module}:${f.category}`) || match.includes(f.category)).sort((a, b) => sevRank(a.severity) - sevRank(b.severity));
      const open = fs.filter(f => !f.accepted), accepted = fs.filter(f => f.accepted);
      return { frameworkId: fw.id, framework: fw.name, fwShort: fw.short || fw.name, id: c.id, title: tx(c.title), areas: [...new Set(match.map(x => x.split(':').pop()))], mods, open, accepted, findings: fs,
        status: !assessed ? 'NotAssessed' : open.length ? 'Open' : accepted.length ? 'Accepted' : 'Clear' };
    }));
    const ts = Object.values(snaps).map(s => s && s.generatedAt).filter(Boolean).sort().pop();
    return { map, snaps, all, rows, ts };
  }

  // ---------- Views ----------
  /** Office preview: anti-phish drift page (settings history + outcome correlation). */
  function renderAntiPhish(main, o, params) {
    const ap = o.antiphish;
    if (ap && typeof ap === 'object') {
      const apChanges = arr(ap.changes), apEffects = arr(ap.effects), apPeriods = arr(ap.periods), apMatrix = arr(ap.matrix), apDaily = arr(ap.daily), apPolicies = arr(ap.policies);
      const phish30 = apMatrix.reduce((a, m) => a + Number(m.events || 0), 0);
      const deliv30 = apMatrix.reduce((a, m) => a + Number(m.Delivered || 0), 0);
      const dirBadge = (d) => h('span', { class: `chg chg-${d === 'weaker' ? 'Removed' : d === 'stronger' ? 'Added' : 'Changed'}` }, t(`ap.dir.${d}`));
      const evDir = (e) => (e.weaker && e.stronger) ? 'mixed' : e.weaker ? 'weaker' : e.stronger ? 'stronger' : 'neutral';
      const diffLine = (d) => h('li', null, h('span', { class: 'mono' }, d.setting), ': ',
        d.before === null || d.before === undefined ? h('span', { class: 'muted' }, `${t('ap.first')} → `) : h('span', { class: 'diff' }, h('mark', { class: 'del' }, String(d.before)), ' → '),
        h('span', { class: 'diff' }, h('mark', { class: d.direction === 'weaker' ? 'del' : 'ins' }, String(d.after))),
        d.direction !== 'neutral' ? [' ', dirBadge(d.direction)] : null);
      const win = (w) => !w || !Number(w.events) ? h('span', { class: 'muted' }, t('ap.window.none')) : t('ap.window', num(w.events), num(w.Quarantine || 0), num(w.Junk || 0), num(w.Delivered || 0), w.deliveredPct === null ? '–' : w.deliveredPct);
      const methodLabel = (m) => L[`ap.method.${m}`] ? t(`ap.method.${m}`) : (m || '–');
      const settingsText = (s) => Object.entries(s || {}).map(([k, v]) => `${k}=${typeof v === 'object' && v ? v.value : v}`).join('; ');

      main.append(h('p', { class: 'muted small' }, t('ap.threshold.legend')));
      main.append(h('div', { class: 'facts' },
        h('div', { class: 'fact' }, h('b', null, num(apPolicies.length)), h('span', null, t('ap.fact.policies'))),
        h('div', { class: 'fact' }, h('b', null, num(apChanges.length)), h('span', null, t('ap.fact.changes'))),
        h('div', { class: 'fact' }, h('b', null, num(ap.historyDays || 0)), h('span', null, t('ap.fact.history'))),
        h('div', { class: 'fact' }, h('b', null, num(phish30)), h('span', null, t('ap.fact.phish30'))),
        h('div', { class: 'fact' }, h('b', null, phish30 ? `${pct(deliv30, phish30)} %` : '–'), h('span', null, t('ap.fact.delivered30')))));

      const panes = {};
      const paneIds = [['changes', t('ap.tab.changes')], ['effects', t('ap.tab.effects')], ['periods', t('ap.tab.periods')], ['outcomes', t('ap.tab.outcomes')]];
      let apActive = (params && params.get && params.get('ap')) || 'changes';
      if (!paneIds.some(([id]) => id === apActive)) apActive = 'changes';
      const bar = h('div', { class: 'tabs', role: 'tablist' });
      const show = (id) => { apActive = id; for (const [pid] of paneIds) { panes[pid].hidden = pid !== id; } bar.querySelectorAll('.tab').forEach(b => b.setAttribute('aria-selected', String(b.dataset.id === id))); };
      for (const [id, label] of paneIds) {
        bar.append(h('button', { class: 'tab', role: 'tab', type: 'button', 'data-id': id, 'aria-selected': String(id === apActive), onclick: () => show(id) }, label));
        panes[id] = h('div', { class: 'tabpane', hidden: id !== apActive });
      }
      main.append(bar, ...paneIds.map(([id]) => panes[id]));

      // Changes timeline
      if (apChanges.length) {
        panes.changes.append(dataTable({
          name: 'ap-changes', rows: apChanges,
          sort: (a, b) => new Date(b.ts) - new Date(a.ts),
          search: r => `${r.policy || ''} ${r.cmdlet || ''} ${r.actor || ''} ${arr(r.diffs).map(d => `${d.setting} ${d.before} ${d.after}`).join(' ')}`,
          filters: [
            { label: t('ap.col.policy'), options: [...new Set(apChanges.map(r => r.policy).filter(Boolean))].sort(), test: (r, v) => r.policy === v },
            { label: t('ap.col.direction'), options: ['weaker', 'stronger', 'neutral', 'mixed'], optionLabel: d => t(`ap.dir.${d}`), test: (r, v) => evDir(r) === v }
          ],
          columns: [
            { title: t('ap.col.when'), text: r => fmtDate(r.ts) },
            { title: t('ap.col.policy'), text: r => r.policy || '–' },
            { title: t('ap.col.cmdlet'), cell: r => h('span', { class: 'mono nowrap' }, r.cmdlet || '–'), text: r => r.cmdlet || '' },
            { title: t('ap.col.actor'), text: r => r.actor || '–' },
            { title: t('ap.col.direction'), cell: r => dirBadge(evDir(r)), text: r => t(`ap.dir.${evDir(r)}`) },
            { title: t('ap.col.changes'), cell: r => arr(r.diffs).length ? h('ul', { class: 'plain small' }, arr(r.diffs).map(diffLine)) : h('span', { class: 'muted' }, '–'), text: r => arr(r.diffs).map(d => `${d.setting}: ${d.before ?? ''} → ${d.after}`).join('; ') }
          ]
        }));
        if (apPolicies.length) {
          panes.changes.append(h('h4', null, t('ap.policyState')));
          panes.changes.append(dataTable({
            name: 'ap-policies', rows: apPolicies,
            search: r => `${r.policy || ''} ${settingsText(r.settings)}`,
            columns: [
              { title: t('ap.col.policy'), cell: r => h('span', null, r.policy || '–', r.removed ? [' ', h('span', { class: 'chg chg-Removed' }, t('ap.removed'))] : null), text: r => r.policy || '' },
              { title: t('ap.col.threshold'), text: r => (r.settings && r.settings.PhishThresholdLevel) ? String(r.settings.PhishThresholdLevel.value) : '–' },
              { title: t('ap.col.when'), text: r => fmtDate(r.lastChange) },
              { title: t('ap.col.settings'), cell: r => h('ul', { class: 'plain small' }, Object.entries(r.settings || {}).map(([k, v]) => h('li', null, h('span', { class: 'mono' }, k), ` = ${v && typeof v === 'object' ? v.value : v}`, h('span', { class: 'muted' }, ` (${fmtDate(v && v.since)}, ${(v && v.actor) || '–'})`)))), text: r => settingsText(r.settings) }
            ]
          }));
        }
      }
      else panes.changes.append(h('p', { class: 'muted small' }, t('ap.changes.none')));

      // Before / after effects
      if (apEffects.length) {
        panes.effects.append(dataTable({
          name: 'ap-effects', rows: apEffects,
          sort: (a, b) => new Date(b.ts) - new Date(a.ts),
          search: r => `${r.policy || ''} ${r.cmdlet || ''} ${arr(r.changed).join(' ')}`,
          rowClass: r => r.deliveredDelta !== null && r.deliveredDelta >= 10 ? 'bad' : null,
          columns: [
            { title: t('ap.col.when'), text: r => fmtDate(r.ts) },
            { title: t('ap.col.policy'), cell: r => h('span', null, r.policy || '–', r.scope === 'all' ? h('span', { class: 'muted small' }, ` (${t('ap.scope.all')})`) : null), text: r => r.policy || '' },
            { title: t('ap.col.changes'), cell: r => h('ul', { class: 'plain small mono' }, arr(r.changed).map(c => h('li', null, c))), text: r => arr(r.changed).join('; ') },
            { title: t('ap.col.before'), cell: r => h('span', { class: 'small' }, win(r.before)), text: r => String((r.before || {}).deliveredPct ?? '') },
            { title: t('ap.col.after'), cell: r => h('span', { class: 'small' }, win(r.after), r.afterComplete ? null : h('span', { class: 'muted' }, ` · ${t('ap.incomplete')}`)), text: r => String((r.after || {}).deliveredPct ?? '') },
            { title: t('ap.col.delta'), cell: r => r.deliveredDelta === null || r.deliveredDelta === undefined ? h('span', { class: 'muted' }, '–') : h('b', { class: r.deliveredDelta >= 10 ? 'bad' : r.deliveredDelta <= -10 ? 'good' : null }, `${r.deliveredDelta > 0 ? '+' : ''}${r.deliveredDelta} pp`), text: r => String(r.deliveredDelta ?? '') }
          ]
        }));
      }
      else panes.effects.append(h('p', { class: 'muted small' }, t('ap.effects.none')));

      // Setting periods per policy
      if (apPeriods.length) {
        panes.periods.append(dataTable({
          name: 'ap-periods', rows: apPeriods,
          sort: (a, b) => (a.policy || '').localeCompare(b.policy || '') || (b.from || '').localeCompare(a.from || ''),
          search: r => `${r.policy || ''} ${r.threshold || ''} ${settingsText(r.settings)}`,
          filters: [{ label: t('ap.col.policy'), options: [...new Set(apPeriods.map(r => r.policy).filter(Boolean))].sort(), test: (r, v) => r.policy === v }],
          columns: [
            { title: t('ap.col.policy'), text: r => r.policy || '–' },
            { title: t('ap.col.period'), cell: r => h('span', null, `${dayShort(r.from)} – ${dayShort(r.to)}`, r.current ? [' ', h('span', { class: 'chg chg-Added' }, t('ap.current'))] : null), text: r => `${r.from} ${r.to}` },
            { title: t('ap.col.threshold'), cell: r => r.threshold ? h('b', null, String(r.threshold)) : h('span', { class: 'muted small' }, t('ap.unknown')), text: r => String(r.threshold || '') },
            { title: t('ap.col.settings'), cell: r => Object.keys(r.settings || {}).length ? h('ul', { class: 'plain small' }, Object.entries(r.settings).filter(([k]) => k !== 'PhishThresholdLevel').map(([k, v]) => h('li', null, h('span', { class: 'mono' }, k), ` = ${v}`))) : h('span', { class: 'muted' }, '–'), text: r => settingsText(r.settings) },
            { title: t('ap.col.phish'), text: r => num((r.outcomes || {}).events || 0) },
            { title: t('ap.col.quarantine'), text: r => num((r.outcomes || {}).Quarantine || 0) },
            { title: t('ap.col.junk'), text: r => num((r.outcomes || {}).Junk || 0) },
            { title: t('ap.col.block'), text: r => num((r.outcomes || {}).Block || 0) },
            { title: t('ap.col.delivered'), text: r => num((r.outcomes || {}).Delivered || 0) },
            { title: t('ap.col.deliveredPct'), cell: r => { const p = (r.outcomes || {}).deliveredPct; return p === null || p === undefined ? h('span', { class: 'muted' }, '–') : h('b', { class: p >= 50 ? 'bad' : p >= 20 ? 'warn' : null }, `${p} %`); }, text: r => String((r.outcomes || {}).deliveredPct ?? '') }
          ]
        }));
      }
      else panes.periods.append(h('p', { class: 'muted small' }, t('ap.periods.none')));

      // Outcomes: per policy × detection method (30d) + daily chart per policy
      if (apMatrix.length) {
        panes.outcomes.append(dataTable({
          name: 'ap-matrix', rows: apMatrix,
          sort: (a, b) => (b.events || 0) - (a.events || 0),
          search: r => `${r.policy || ''} ${r.method || ''}`,
          filters: [{ label: t('ap.col.policy'), options: [...new Set(apMatrix.map(r => r.policy).filter(Boolean))].sort(), test: (r, v) => r.policy === v }],
          columns: [
            { title: t('ap.col.policy'), text: r => r.policy || '–' },
            { title: t('ap.col.method'), text: r => methodLabel(r.method) },
            { title: t('ap.col.phish'), text: r => num(r.events || 0) },
            { title: t('ap.col.high'), text: r => num(r.high || 0) },
            { title: t('ap.col.quarantine'), text: r => num(r.Quarantine || 0) },
            { title: t('ap.col.junk'), text: r => num(r.Junk || 0) },
            { title: t('ap.col.block'), text: r => num(r.Block || 0) },
            { title: t('ap.col.delivered'), text: r => num(r.Delivered || 0) },
            { title: t('ap.col.deliveredPct'), cell: r => r.deliveredPct === null || r.deliveredPct === undefined ? h('span', { class: 'muted' }, '–') : h('b', { class: r.deliveredPct >= 50 ? 'bad' : r.deliveredPct >= 20 ? 'warn' : null }, `${r.deliveredPct} %`), text: r => String(r.deliveredPct ?? '') }
          ]
        }));
        const outcomeKeys = [
          { id: 'Block', label: t('ap.col.block'), color: 'var(--sev-krit)' },
          { id: 'Quarantine', label: t('ap.col.quarantine'), color: 'var(--sev-hoch)' },
          { id: 'Junk', label: t('ap.col.junk'), color: 'var(--sev-mittel)' },
          { id: 'Delivered', label: t('ap.col.delivered'), color: 'var(--sev-ok)' },
          { id: 'Other', label: 'Other', color: 'var(--muted)' }];
        const days30 = lastDays(30);
        const topPolicies = [...apMatrix.reduce((m, r) => m.set(r.policy, (m.get(r.policy) || 0) + Number(r.events || 0)), new Map()).entries()].sort((a, b) => b[1] - a[1]).slice(0, 5).map(([p]) => p);
        for (const p of topPolicies) {
          const byDay = {};
          for (const r of apDaily) { if (r.policy !== p) continue; const d = dayKey(`${r.day}T12:00:00`); if (!d) continue; const b = byDay[d] || (byDay[d] = {}); b[r.outcome] = (b[r.outcome] || 0) + Number(r.events || 0); }
          const changeDays = new Set(apChanges.filter(c => c.policy === p || (c.policy && p && (p.toLowerCase().includes(c.policy.toLowerCase()) || c.policy.toLowerCase().includes(p.toLowerCase())))).map(c => dayKey(c.ts)));
          const buckets = days30.map(d => ({ id: d, label: changeDays.has(d) ? `▲${dayShort(d)}` : dayShort(d), title: changeDays.has(d) ? `${dayLong(d)} · ${t('ap.tab.changes')}` : dayLong(d), values: byDay[d] || {}, empty: !byDay[d] }));
          panes.outcomes.append(columnChart({ width: Math.max(420, contentWidth() - 30), title: t('ap.chart.title', p), buckets, keys: outcomeKeys, note: changeDays.size ? t('ap.chart.note') : null }));
        }
      }
      else panes.outcomes.append(h('p', { class: 'muted small' }, t('ap.periods.none')));

      if (arr(ap.caveats).length) main.append(h('details', { class: 'warnings' }, h('summary', null, t('ap.caveats')), h('ul', null, arr(ap.caveats).map(c => h('li', null, c)))));
    }
    else main.append(h('p', { class: 'muted small' }, t('office.empty')));
  }
  /** Office preview: which policy acted on inbound mail (EmailActionPolicy, organisation-level and mailbox policies). */
  /** Office module: changes to the protection policies of all families (audit trail). */
  function renderOfficeChanges(main, o) {
    const pc = o.policyChanges || {};
    const changes = arr(pc.changes);
    const fact = (b, s) => h('div', { class: 'fact' }, h('b', null, b), h('span', null, s));
    main.append(h('div', { class: 'facts' }, fact(num(pc.changes30d || 0), t('oc.kpi.changes')), fact(num(pc.weakened30d || 0), t('oc.kpi.weakened')), fact(num(arr(pc.changes).length), t('oc.kpi.history', num(pc.historyDays || 0)))));
    const family = c => code('opf', c.family);
    const rating = c => c.failed ? 'failed' : arr(c.weaker).length ? 'weaker' : c.family === 'AntiPhish' ? 'drift' : 'neutral';
    const ratingText = c => ({ failed: t('oc.failed'), weaker: t('oc.weaker'), drift: t('oc.driftView'), neutral: t('oc.neutral') })[rating(c)];
    const settings = c => Object.entries(c.settings || {}).map(([k, v]) => `${k} = ${v}`);
    main.append(dataTable({
      name: 'office-policy-changes', rows: changes, sort: (a, b) => String(b.ts).localeCompare(String(a.ts)),
      search: c => `${c.target || ''} ${c.cmdlet || ''} ${c.actor || ''} ${family(c)} ${settings(c).join(' ')}`,
      filters: [
        { label: t('oc.col.family'), options: [...new Set(changes.map(c => c.family))].sort(), optionLabel: f => code('opf', f), test: (c, v) => c.family === v },
        { type: 'check', label: t('oc.filter.weaker'), checked: false, test: c => arr(c.weaker).length > 0 },
        { type: 'check', label: t('oc.filter.recent'), checked: false, test: c => !!c.recent }],
      columns: [
        { title: t('oc.col.when'), text: c => fmtDate(c.ts) },
        { title: t('oc.col.family'), text: family },
        { title: t('oc.col.object'), text: c => c.target || '–' },
        { title: t('oc.col.cmdlet'), cell: c => h('span', { class: 'mono' }, c.cmdlet), text: c => c.cmdlet },
        { title: t('oc.col.actor'), text: c => c.actor || '–' },
        { title: t('oc.col.rating'), cell: c => rating(c) === 'weaker' ? h('span', { class: 'state bad' }, ratingText(c)) : rating(c) === 'drift' ? h('a', { href: '#/officeantiphish' }, ratingText(c)) : h('span', { class: 'muted' }, ratingText(c)), text: ratingText }],
      detail: c => dl([
        [t('oc.detail.why'), arr(c.weaker).length ? list(arr(c.weaker).map(w => `${L[`opw.${w.id}`] ? t(`opw.${w.id}`) : w.id}${w.setting ? ` (${w.setting} = ${w.value})` : ''}`)) : null],
        [t('oc.detail.settings'), settings(c).length ? h('ul', null, settings(c).map(x => h('li', { class: 'mono small' }, x))) : null],
        [t('oc.detail.result'), c.result || null]]),
      empty: t('oc.none')
    }));
    main.append(h('p', { class: 'muted small' }, t('oc.note')));
  }

  /** Office policy baseline: EOP/MDO policies against Microsoft's Standard/Strict values (mailPolicies + mailPolicySummary). */
  function renderMailPolicies(main, o) {
    const s = o.mailPolicySummary || {};
    const rows = arr(o.mailPolicies);
    if (!s.state || s.state === 'disabled') { main.append(h('div', { class: 'empty' }, t('ob.disabled'))); return; }
    if (s.state === 'unavailable') main.append(h('div', { class: 'warnings' }, t('ob.unavailable', s.reason || ''), s.stale ? [' ', t('ob.stale', fmtDate(s.staleSince))] : ''));
    else if (s.state === 'partial') main.append(h('div', { class: 'warnings' }, t('ob.partial', s.reason || ''), h('ul', null, arr(s.cmdlets).filter(c => c && c.status !== 'ok').map(c => h('li', { class: 'small' }, `${c.cmdlet}: ${c.error || ''}`)))));
    if (!rows.length && s.state === 'unavailable') return;
    const cat = s.settings || {};
    const typeName = id => (s.types && s.types[id]) ? tx(s.types[id]) : id;
    const settingTitle = r => cat[r.settingId] ? tx(cat[r.settingId].title) : r.settingId;
    const resTag = r => h('span', { class: `chg chg-${r === 'below' ? 'Removed' : (r === 'strict' || r === 'standard') ? 'Added' : 'Changed'}` }, code('ob.res', r));
    const c = s.counts || {};
    const fact = (b, l) => h('div', { class: 'fact' }, h('b', null, b), h('span', null, l));
    const nOrDash = v => v === null || v === undefined ? '–' : num(v);
    main.append(h('div', { class: 'facts' }, fact(nOrDash(c.evaluated), t('ob.kpi.evaluated')), fact(nOrDash(c.below), t('ob.kpi.below')), fact(nOrDash(c.strict), t('ob.kpi.strict')),
      fact(nOrDash(s.transportBypass), t('ob.kpi.transport')), fact(nOrDash(s.dkimDisabled), t('ob.kpi.dkim')),
      fact(s.auditDisabled === true ? t('ob.off') : s.auditDisabled === false ? t('ob.on') : '–', t('ob.kpi.audit'))));
    const polState = p => p.preset === 'BuiltIn' ? t('ob.st.builtin') : p.preset ? t('ob.st.preset', p.preset) : p.isDefault ? t('ob.st.default') : p.coversNobody ? t('ob.st.nobody') : code('ob.st', p.ruleState);
    const pols = arr(s.policies);
    if (pols.length) {
      main.append(h('h2', null, t('ob.policies')));
      main.append(dataTable({
        name: 'office-baseline-policies', rows: pols, search: p => `${p.policy || ''} ${typeName(p.policyType)}`,
        filters: [{ label: t('ob.col.type'), options: [...new Set(pols.map(p => p.policyType))], optionLabel: typeName, test: (p, v) => p.policyType === v }],
        columns: [
          { title: t('ob.col.type'), text: p => typeName(p.policyType) }, { title: t('ob.col.policy'), text: p => p.policy || '–' },
          { title: t('ob.col.state'), cell: p => (p.coversNobody || (!p.isDefault && !p.preset && p.ruleState !== 'Enabled')) ? h('span', { class: 'tag warn' }, polState(p)) : polState(p), text: polState },
          { title: t('ob.col.counts'), cell: p => p.applied && !p.preset ? h('span', null, `${num(p.strict || 0)} / ${num(p.standard || 0)} / `, p.below ? h('b', { class: 'bad' }, num(p.below)) : '0') : '–', text: p => p.applied && !p.preset ? `${p.strict || 0} / ${p.standard || 0} / ${p.below || 0}` : '' }]
      }));
    }
    const groups = [];
    const byPol = new Map();
    for (const r of rows) { const k = `${r.policyType}|${r.policy}`; if (!byPol.has(k)) { byPol.set(k, []); groups.push(k); } byPol.get(k).push(r); }
    main.append(h('h2', null, t('ob.settings')));
    if (!groups.length) { main.append(h('p', { class: 'muted' }, t('ob.none'))); }
    for (const k of groups) {
      const list = byPol.get(k);
      main.append(h('h3', null, `${typeName(list[0].policyType)}: ${list[0].policy || '–'}`));
      main.append(dataTable({
        name: `office-baseline-${k.replace(/[^A-Za-z0-9]+/g, '-').toLowerCase()}`, rows: list, search: r => `${settingTitle(r)} ${r.property || ''} ${r.current || ''}`,
        sort: (a, b) => ['below', 'unknown', 'standard', 'strict', 'na'].indexOf(a.result) - ['below', 'unknown', 'standard', 'strict', 'na'].indexOf(b.result),
        filters: [{ label: t('ob.col.result'), options: ['below', 'standard', 'strict', 'unknown', 'na'], optionLabel: r => code('ob.res', r), test: (r, v) => r.result === v }],
        columns: [
          { title: t('ob.col.setting'), cell: r => h('span', null, settingTitle(r), h('br'), h('span', { class: 'muted small mono' }, r.property || '')), text: r => `${settingTitle(r)} (${r.property || ''})` },
          { title: t('ob.col.current'), cell: r => h('span', { class: 'mono' }, r.current ?? '–'), text: r => r.current ?? '' },
          { title: t('ob.col.standard'), cell: r => h('span', { class: 'mono' }, r.standard ?? '–'), text: r => r.standard ?? '' },
          { title: t('ob.col.strict'), cell: r => h('span', { class: 'mono' }, r.strict ?? '–'), text: r => r.strict ?? '' },
          { title: t('ob.col.result'), cell: r => resTag(r.result), text: r => code('ob.res', r.result) }],
        detail: r => { const d = cat[r.settingId]; return d ? h('div', null, h('p', null, h('b', null, `${t('ob.why')}: `), tx(d.rationale)), h('p', null, h('b', null, `${t('ob.fix')}: `), h('span', { class: 'mono' }, tx(d.fix)))) : h('p', { class: 'muted' }, r.settingId); },
        rowClass: r => r.result === 'below' ? 'chg-row-Removed' : ''
      }));
    }
    if (s.learnUrl) main.append(h('p', { class: 'muted small' }, t('ob.source', s.baselineVersion || '', s.sourceUpdated || ''), ' ', h('a', { href: s.learnUrl, target: '_blank', rel: 'noopener' }, s.learnUrl)));
  }

  function renderPolicyMap(main, rows) {
    const row = k => rows.find(r => r.key === k);
    const section = (key, title, lede, columns, search) => {
      main.append(h('h2', null, title), h('p', { class: 'lede' }, lede));
      const r = row(key);
      if (!r) { main.append(h('p', { class: 'muted small' }, t('om.oldData'))); return; }
      if (r.status !== 'ok') { main.append(h('p', { class: 'muted small' }, t('om.probeFailed', r.error || ''))); return; }
      main.append(dataTable({ name: `office-${key}`, rows: arr(r.result), sort: (a, b) => (b.messages || 0) - (a.messages || 0), search, columns, empty: t('om.none') }));
    };
    section('policy_actions', t('om.pm.actions'), t('om.pm.actions.lede'), [
      { title: t('om.col.protection'), text: r => r.EmailActionPolicy || '–' }, { title: t('om.col.action'), text: r => r.EmailAction || '–' },
      { title: t('om.col.messages'), text: r => num(r.messages) }, { title: t('om.col.recipients'), text: r => num(r.recipients) }], r => `${r.EmailActionPolicy || ''} ${r.EmailAction || ''}`);
    const isAllow = v => /allow/i.test(v || '');
    const cols = (pol, act) => [
      { title: t('x.policy'), text: r => r[pol] || '–' },
      { title: t('om.col.action'), cell: r => h('span', { class: isAllow(r[act]) ? 'tag warn' : 'tag' }, r[act] || '–'), text: r => r[act] || '–' },
      { title: t('om.col.messages'), text: r => num(r.messages) },
      { title: t('om.col.withThreat'), cell: r => r.withThreat && isAllow(r[act]) ? h('b', { class: 'bad' }, num(r.withThreat)) : num(r.withThreat), text: r => String(r.withThreat || 0) },
      { title: t('om.col.delivered'), text: r => num(r.delivered) }, { title: t('om.col.recipients'), text: r => num(r.recipients) }];
    section('org_policies', t('om.pm.org'), t('om.pm.org.lede'), cols('OrgLevelPolicy', 'OrgLevelAction'), r => `${r.OrgLevelPolicy || ''} ${r.OrgLevelAction || ''}`);
    section('mailbox_policies', t('om.pm.mailbox'), t('om.pm.mailbox.lede'), cols('UserLevelPolicy', 'UserLevelAction'), r => `${r.UserLevelPolicy || ''} ${r.UserLevelAction || ''}`);
  }

  const views = {
    async noaccess(main) {
      main.append(h('h1', null, 'Gapsio'), h('div', { class: 'empty' }, t('noaccess')));
    },

    async overview(main) {
      let ep = null, ac = null, ag = null, li = null, of = null, pv = null, dg = null, tn = null, epErr = null, acErr = null, agErr = null, liErr = null, ofErr = null, pvErr = null, dgErr = null, tnErr = null;
      await Promise.all([
        hasMod('digest') ? loadDigest().then(x => dg = x).catch(e => dgErr = e) : null,
        hasMod('tenant') ? loadTenant().then(x => tn = x).catch(e => tnErr = e) : null,
        loadEndpoint().then(x => ep = x).catch(e => epErr = e),
        hasMod('agents') ? loadAgents().then(x => ag = x).catch(e => agErr = e) : null,
        hasMod('access') ? loadAccess().then(x => ac = x).catch(e => acErr = e) : null,
        hasMod('licensing') ? loadLicensing().then(x => li = x).catch(e => liErr = e) : null,
        hasMod('officepreview') ? loadOfficePreview().then(x => of = x).catch(e => ofErr = e) : null,
        hasMod('purviewpreview') ? loadPurview().then(x => pv = x).catch(e => pvErr = e) : null]);
      main.append(h('h1', null, t('ov.title')));
      const unavailable = [['endpoint', epErr], ['agents', agErr], ['access', acErr], ['licensing', liErr], ['officepreview', ofErr], ['purviewpreview', pvErr], ['digest', dgErr], ['tenant', tnErr]].filter(([, err]) => err);
      const partial = unavailable.length ? t('ov.partial', unavailable.map(([module]) => code('mod', module)).join(', ')) : '';
      for (const [module, err] of unavailable) main.append(h('h2', null, code('mod', module)), noData(err, module));
      if (!ep && !ac && !ag && !li && !of && !pv && !dg && !tn) return;

      if (ep || ag || ac || li || of || pv || dg || tn) {
        await loadAcceptances();
        const acc = acceptedMap();
        const allFindings = [
          ...arr(ep && ep.findings), ...arr(ag && ag.findings), ...arr(ac && ac.findings), ...arr(li && li.findings),
          ...arr(of && of.findings).filter(f => f && f.key), ...arr(pv && pv.findings).filter(f => f && f.key), ...arr(dg && dg.findings).filter(f => f && f.key), ...arr(tn && tn.findings).filter(f => f && f.key)
        ].filter(f => f && f.key);
        const counts = {};
        for (const f of allFindings) if (!acc[f.key]) counts[f.severity] = (counts[f.severity] || 0) + 1;
        const total = SEV.reduce((a, s) => a + (counts[s] || 0), 0);
        const line = h('div', { class: 'ward-line', role: 'img', 'aria-label': [t('ov.aria', SEV.map(s => `${code('sev', s)} ${counts[s] || 0}`).join(', ')), partial].filter(Boolean).join(' ') },
          total ? SEV.filter(s => counts[s]).map(s => h('span', { style: `width:${(counts[s] / total) * 100}%;background:var(${SEV_VAR[s]})`, title: `${code('sev', s)}: ${counts[s]}` })) : h('span', { style: `width:100%;background:var(${partial ? '--muted' : '--sev-ok'})` }));
        const legend = h('div', { class: 'ward-legend' }, SEV.map(s => h('a', { href: `#/findings?sev=${encodeURIComponent(s)}`, style: `--c:var(${SEV_VAR[s]})` }, h('b', null, num(counts[s])), h('i', null, code('sev', s)))));
        const crit = counts.Critical || 0;
        const comb = allFindings.filter(f => !acc[f.key] && f.category === 'Combined').length;
        const statement = total === 0 && !partial ? t('ov.clean') : `${t('ov.open', num(total))}${crit ? t('ov.crit', crit) : ''}.${comb ? t('ov.combined', comb) : ''}${partial ? ` ${partial}` : ''}`;
        main.append(h('section', { class: 'ward', 'aria-label': t('v.findings') }, line, legend, h('p', { class: 'ward-statement' }, statement)));
      }
      const fact = (b, s) => h('div', { class: 'fact' }, h('b', null, b), h('span', null, s));
      if (ep) {
        const s = ep.summary;
        main.append(h('h2', null, t('nav.endpoint')), h('div', { class: 'facts' },
          fact(num(s.devices), t('ov.devices')), fact(num(s.policyExclusions), t('ov.policyExcl')), fact(num(s.localExclusionsPresent), t('ov.localExcl')),
          fact(num(s.edrExclusions), t('ov.edr')), fact(t('ov.of', s.asrRulesOk || 0, s.asrRulesTotal || 0), t('ov.asr')), fact(t('ov.of', s.baselineOk || 0, s.baselineTotal || 0), t('ov.baseline')),
          s.coverageGaps !== undefined ? fact(num(s.coverageGaps), t('ov.coverage')) : null, s.unusedExclusions !== undefined ? fact(num(s.unusedExclusions), t('ov.unused')) : null,
          s.fleet ? fact(num(s.fleet.tampering30d), t('ov.tampering')) : null, s.fleet ? fact(num(s.fleet.internetFacingHigh), t('ov.inetHigh')) : null,
          s.fleet && s.fleet.inactive90d !== null && s.fleet.inactive90d !== undefined ? fact(num(s.fleet.inactive90d), t('ov.inactive')) : null,
          s.fleet && s.fleet.thirdPartyAv ? fact(num(s.fleet.thirdPartyAv), t('ov.thirdParty')) : null,
          s.policyConflicts ? fact(num(s.policyConflicts), t('ov.conflicts')) : null,
          s.usbWithoutPolicy ? fact(num(s.usbWithoutPolicy), t('ov.usb')) : null,
          s.disruptionGaps ? fact(num(s.disruptionGaps), t('ov.disruption')) : null,
          s.detectionRulesOff ? fact(t('ov.of', s.detectionRulesOff, s.detectionRules || 0), t('ov.detections')) : null));
      }
      if (hasMod('agents')) {
        if (ag) {
          const s = ag.summary;
          main.append(h('h2', null, t('nav.agents')), h('div', { class: 'facts' },
            fact(num(s.cloudAgents), t('ov.cloud', s.withEntraId || 0)), fact(t('ov.of', s.identitiesCovered || 0, s.withEntraId || 0), t('ov.caId')),
            fact(t('ov.of', s.usersCovered || 0, s.agentUsers || 0), t('ov.caUser')), fact(num(s.localAgents), t('ov.local', s.localDevices || 0)),
            fact(num(s.localAutoApprove), t('ov.autoApprove'))));
        }
      }
      if (of && arr(of.results).length) {
        const byKey = Object.fromEntries(arr(of.results).map(r => [r.key, r]));
        const val = (k, f) => byKey[k] && byKey[k].status === 'ok' ? num((arr(byKey[k].result)[0] || {})[f] || 0) : '–';
        main.append(h('h2', null, h('a', { href: '#/officepreview' }, t('nav.office'))), h('div', { class: 'facts' },
          fact(val('threat_in_inbox', 'inInbox'), t('om.kpi.inbox')),
          fact(val('threat_allowed', 'messages'), t('om.kpi.allowed')),
          fact(val('safelinks_clicks', 'clickedThrough'), t('om.kpi.clicks')),
          fact(val('teams_threats', 'stillThere'), t('om.kpi.teams')),
          fact(val('spo_malware', 'files'), t('om.kpi.spo')),
          fact(val('click_then_endpoint', 'chains'), t('om.kpi.chains'))));
      }
      if (pv && pv.summary) {
        const s = pv.summary;
        main.append(h('h2', null, h('a', { href: '#/purview' }, t('nav.purview'))), h('div', { class: 'facts' },
          fact(num(s.capableDevices || 0), t('pv.capable')),
          fact(num(s.dlpActiveDevices || 0), t('pv.active')),
          fact(num(s.silentDevices || 0), t('pv.silent')),
          s.dlpBehaviors !== null && s.dlpBehaviors !== undefined ? fact(num(s.dlpBehaviors), t('ov.pv.behaviors')) : null,
          s.labels !== null && s.labels !== undefined ? fact(num(s.labels), t('ov.pv.labels')) : null));
      }
      if (ac) {
        const s = ac.summary;
        main.append(h('h2', null, t('nav.access')), h('div', { class: 'facts' },
          fact(num(s.standingPrivileged !== undefined ? s.standingPrivileged : s.privilegedActive), t('ov.priv')), fact(num(s.eligible), t('ov.elig')),
          s.unusedActive !== undefined ? fact(num(s.unusedActive), t('ov.unusedAcc')) : null, s.bypassUsers !== undefined ? fact(num(s.bypassUsers), t('ov.bypass')) : null,
          s.openAudiences ? fact(num(s.openAudiences), t('ov.openPkg')) : null));
      }
      if (li && li.summary) {
        const s = li.summary;
        main.append(h('h2', null, h('a', { href: '#/licensing' }, t('nav.licensing'))), h('div', { class: 'facts' },
          fact(`${num(s.p2Consumed)} / ${num(s.p2Enabled)}`, `${t('li.tier.P2')} · ${t('li.consumed').toLowerCase()} / ${t('li.enabled').toLowerCase()}`),
          fact(num(s.licensedUsers), t('li.licensedUsers')), fact(num(s.clients), t('li.clients')), fact(num(s.clientsUnlicensed), t('li.clientsUnlicensed')),
          fact(num(s.usersNoDevice), t('li.usersNoDevice')), fact(num(s.servers), t('li.servers'))));
      }

      if (dg && dg.summary && arr(dg.items).length) {
        const s = dg.summary;
        main.append(h('h2', null, h('a', { href: '#/digest' }, t('nav.digest'))), h('div', { class: 'facts' },
          fact(num(s.new7d), t('ov.dg.new')), fact(num(s.deadlines), t('ov.dg.deadlines')), fact(s.nextDeadline ? fmtDay(s.nextDeadline) : '–', t('ov.dg.next')), fact(num(s.due14d), t('ov.dg.due'))));
      }

      if (tn && tn.summary) {
        const s = tn.summary, ss = tn.secureScore || {};
        main.append(h('h2', null, h('a', { href: '#/tenant' }, t('nav.tenant'))), h('div', { class: 'facts' },
          fact(num(s.pass), t('tb.f.pass')), fact(num(s.fail), t('tb.f.fail')), fact(num(s.unknown), t('tb.f.unknown')),
          ss.status === 'ok' ? fact(`${num(ss.percent)} %`, t('tb.f.score')) : null));
      }

      const runs = await api('runs').catch(() => []);
      const trend = trendCharts(arr(runs), contentWidth());
      if (trend) main.append(h('h2', null, t('ov.trend')), trend);
      if (arr(runs).length) {
        main.append(h('h2', null, t('ov.runs')), dataTable({
          name: 'runs', rows: arr(runs).slice(0, 20), search: r => r.module,
          columns: [
            { title: t('col.time'), text: r => fmtDate(r.at) },
            { title: t('col.module'), text: r => code('mod', r.module) },
            { title: t('col.changes'), text: r => r.changes },
            { title: t('col.notices'), text: r => r.warnings },
            { title: t('col.duration'), text: r => r.durationSec ? `${r.durationSec} s` : '–' }]
        }));
      }
      const wb = warningsBlock([...arr(ep && ep.warnings), ...arr(ag && ag.warnings), ...arr(ac && ac.warnings), ...arr(li && li.warnings), ...arr(of && of.warnings), ...arr(pv && pv.warnings), ...arr(dg && dg.warnings), ...arr(tn && tn.warnings)]);
      if (wb) main.append(wb);
    },

    async findings(main, params) {
      main.append(h('h1', null, t('v.findings')), h('p', { class: 'lede' }, t('f.lede')));
      let ep = null, ag = null, ac = null, li = null, of = null, pv = null, dg = null, tn = null, err = null;
      await Promise.all([loadEndpoint().then(x => ep = x).catch(e => err = e), hasMod('agents') ? loadAgents().then(x => ag = x).catch(() => null) : null,
        hasMod('access') ? loadAccess().then(x => ac = x).catch(() => null) : null, hasMod('licensing') ? loadLicensing().then(x => li = x).catch(() => null) : null,
        hasMod('officepreview') ? loadOfficePreview().then(x => of = x).catch(() => null) : null, hasMod('purviewpreview') ? loadPurview().then(x => pv = x).catch(() => null) : null,
        hasMod('digest') ? loadDigest().then(x => dg = x).catch(() => null) : null, hasMod('tenant') ? loadTenant().then(x => tn = x).catch(() => null) : null]);
      if (!ep && !ag && !ac && !li && !of && !pv && !dg && !tn) { main.append(noData(err, 'endpoint')); return; }
      await loadAcceptances();
      const acc = acceptedMap(), asg = assignedMap();
      const rows = [...arr(ep && ep.findings).map(f => ({ ...f, module: 'endpoint' })), ...arr(ag && ag.findings).map(f => ({ ...f, module: 'agents' })), ...arr(ac && ac.findings).map(f => ({ ...f, module: 'access' })), ...arr(li && li.findings).map(f => ({ ...f, module: 'licensing' })), ...arr(of && of.findings).filter(f => f && f.key).map(f => ({ ...f, module: 'officepreview' })), ...arr(pv && pv.findings).filter(f => f && f.key).map(f => ({ ...f, module: 'purviewpreview' })), ...arr(dg && dg.findings).filter(f => f && f.key).map(f => ({ ...f, module: 'digest' })), ...arr(tn && tn.findings).filter(f => f && f.key).map(f => ({ ...f, module: 'tenant' }))].map(f => ({ ...f, accepted: acc[f.key] || null, assigned: asg[f.key] ? asg[f.key].assignee : null }));
      const cats = [...new Set(rows.map(r => r.category))].sort();
      const assignees = [...new Set(rows.filter(r => r.assigned).map(r => r.assigned.displayName))].sort();
      const table = dataTable({
        name: 'findings', rows, sort: (a, b) => sevRank(a.severity) - sevRank(b.severity),
        search: r => `${tx(r.title)} ${tx(r.detail)} ${r.deviceName || ''} ${code('cat', r.category)} ${assigneeText(r.assigned)}`,
        filters: [
          { label: t('f.severity'), options: SEV, optionLabel: s => code('sev', s), test: (r, v) => r.severity === v },
          { label: t('f.category'), options: cats, optionLabel: c => code('cat', c), test: (r, v) => r.category === v },
          { label: t('col.module'), options: [...new Set(rows.map(r => r.module))], optionLabel: m => code('mod', m), test: (r, v) => r.module === v },
          { label: t('asg.col'), options: ['__any', '__none', ...assignees], optionLabel: v => v === '__any' ? t('asg.any') : v === '__none' ? t('asg.none') : v, test: (r, v) => v === '__any' ? !!r.assigned : v === '__none' ? !r.assigned : (r.assigned && r.assigned.displayName === v) },
          { type: 'check', label: t('acc.hide'), checked: true, test: r => !r.accepted }],
        columns: [
          { title: t('f.severity'), cell: r => sevCell(r.severity), text: r => code('sev', r.severity) },
          { title: t('f.finding'), cell: r => h('span', null, tx(r.title), r.accepted ? h('span', { class: 'tag accepted' }, t('acc.tag')) : null, r.stale ? h('span', { class: 'tag warn', title: t('f.stale.text') }, t('f.stale')) : null), text: r => tx(r.title) + (r.accepted ? ` (${t('acc.tag')})` : '') + (r.stale ? ` (${t('f.stale')})` : '') },
          { title: t('f.category'), text: r => `${code('mod', r.module)} · ${code('cat', r.category)}` },
          { title: t('f.device'), cell: r => r.deviceCount ? h('span', { title: arr(r.deviceSample).join(', ') }, t('f.devicesN', num(r.deviceCount))) : deviceLink(r.deviceId, r.deviceName), text: r => r.deviceCount ? t('f.devicesN', num(r.deviceCount)) : (r.deviceName || '–') },
          { title: t('asg.col'), cell: r => r.assigned ? assigneeChip(r.assigned) : h('span', { class: 'muted' }, '–'), text: r => assigneeText(r.assigned) || '–' }],
        detail: r => h('div', null, dl([[t('f.description'), tx(r.detail)], [t('f.recommendation'), tx(r.recommendation)], [t('f.device'), r.deviceCount ? list(arr(r.deviceSample)) : r.deviceName], [t('f.stale.label'), r.stale ? t('f.stale.text') : null]]), acceptBox(r, 'finding', r.module, tx(r.title))),
        empty: t('f.none')
      });
      main.append(table);
      if (params.get('sev')) { const sel = table.querySelector('select'); sel.value = params.get('sev'); sel.dispatchEvent(new Event('change')); }
    },

    async exclusions(main, params) {
      main.append(h('h1', null, t('x.title')), h('p', { class: 'lede' }, t('x.lede')));
      let ep; try { ep = await loadEndpoint(); } catch (e) { main.append(noData(e, 'endpoint')); return; }
      await loadAcceptances();
      const acc = acceptedMap();
      const accTag = (r) => acc[r.key] ? h('span', { class: 'tag accepted' }, t('acc.tag')) : null;
      const usageFilter = { type: 'check', label: t('x.onlyUnused'), test: r => r.usage === 'Unused' };
      const usageCol = { title: t('x.usage'), cell: usageCell, text: r => r.usage ? code('use', r.usage) : '' };
      const active = params.get('tab') || 'policy';
      main.append(tabs('exclusions', [['policy', t('x.tab.policy')], ['local', t('x.tab.local')], ['indicators', t('x.tab.indicators')], ['edr', t('x.tab.edr')]], active));
      const asrNames = {}; arr(ep.asrCatalog).forEach(x => { asrNames[x.id] = x.name; });
      const riskCol = { title: t('x.risk'), cell: r => sevCell(r.risk && r.risk.level), text: r => r.risk && code('sev', r.risk.level) };
      const riskSort = (a, b) => (b.risk ? b.risk.score : 0) - (a.risk ? a.risk.score : 0);
      const riskFilter = { label: t('x.risk'), options: SEV, optionLabel: s => code('sev', s), test: (r, v) => r.risk && r.risk.level === v };
      const assigns = (r) => arr(r.assignments).map(assignText).join(', ');

      if (active === 'policy') {
        const rows = arr(ep.policyExclusions);
        main.append(dataTable({
          name: 'exclusions-policies', rows, sort: riskSort,
          search: r => `${r.value} ${r.policyName} ${typeText(r)} ${assigns(r)}`,
          filters: [riskFilter,
            { label: t('x.type'), options: [...new Set(rows.map(r => r.type))].sort(), optionLabel: c => code('type', c), test: (r, v) => r.type === v },
            { label: t('x.platform'), options: [...new Set(rows.map(r => r.platform))].sort(), test: (r, v) => r.platform === v },
            { type: 'check', label: t('x.onlyGlobal'), test: r => r.scope === 'Global' }, usageFilter],
          columns: [riskCol,
            { title: t('x.type'), text: typeText },
            { title: t('x.value'), cell: r => h('span', null, h('span', { class: 'mono' }, r.value), accTag(r)), text: r => r.value },
            usageCol,
            { title: t('x.effect'), text: r => scopeText(r, asrNames) },
            { title: t('x.policy'), text: r => r.policyName },
            { title: t('x.assignment'), cell: r => r.assigned === false ? h('span', null, h('span', { class: 'tag' }, t('x.notEffective')), ' ', assigns(r) || t('x.unassigned')) : assigns(r), text: r => (r.assigned === false ? `${t('x.notEffective')}: ` : '') + (assigns(r) || t('x.unassigned')) }],
          detail: r => h('div', null, dl([[t('x.rating'), reasons(r.risk)], [t('x.usage'), r.usageHits ? t('x.usageHits', num(r.usageHits), fmtDay(r.usageLast)) : (r.usage ? code('use', r.usage) : null)], [t('x.source'), code('src', r.source)], [t('x.platform'), r.platform], [t('x.setting'), h('span', { class: 'mono' }, r.definitionId || '')], [t('x.modified'), fmtDate(r.lastModified)]]), acceptBox(r, 'exclusion', 'endpoint', `${r.value} (${r.policyName})`)),
          empty: t('x.none.policy')
        }));
      } else if (active === 'local') {
        const rows = arr(ep.localExclusions);
        main.append(h('p', { class: 'muted small' }, ep.localDetection === 'AdvancedHuntingAndInventory' ? t('x.local.inv') : t('x.local.ah')));
        main.append(dataTable({
          name: 'exclusions-local', rows, sort: riskSort,
          search: r => `${r.value} ${r.deviceName} ${typeText(r)} ${r.addedBy ? r.addedBy.process : ''}`,
          filters: [riskFilter,
            { label: t('x.origin'), options: [...new Set(rows.map(r => r.origin))].sort(), optionLabel: c => code('origin', c), test: (r, v) => r.origin === v },
            { label: t('x.platform'), options: [...new Set(rows.map(r => r.platform).filter(Boolean))].sort(), test: (r, v) => r.platform === v },
            { type: 'check', label: t('x.onlyPresent'), checked: true, test: r => r.present }, usageFilter],
          columns: [riskCol,
            { title: t('x.type'), text: typeText },
            { title: t('x.value'), cell: r => h('span', null, h('span', { class: 'mono' }, r.value), accTag(r)), text: r => r.value },
            { title: t('d.device'), cell: r => deviceLink(r.deviceId, r.deviceName), text: r => r.deviceName },
            usageCol,
            { title: t('x.origin'), text: r => code('origin', r.origin) },
            { title: t('x.setBy'), cell: r => h('span', { class: 'mono' }, (r.addedBy && r.addedBy.process) || '–'), text: r => r.addedBy && r.addedBy.process },
            { title: t('x.status'), cell: r => r.present ? h('span', { class: 'state warn' }, t('x.present')) : h('span', { class: 'muted' }, t('x.removed', fmtDay(r.removedAt))), text: r => r.present ? t('x.present') : t('x.removed', fmtDay(r.removedAt)) }],
          detail: r => h('div', null, dl([[t('x.rating'), reasons(r.risk)], [t('x.usage'), r.usageHits ? t('x.usageHits', num(r.usageHits), fmtDay(r.usageLast)) : (r.usage ? code('use', r.usage) : null)], [t('x.detectedBy'), code('src', r.source || 'AdvancedHunting')], [t('x.confirmed'), r.confirmedAt ? fmtDate(r.confirmedAt) : null], [t('x.firstSeen'), fmtDate(r.firstSeen)], [t('x.lastChange'), fmtDate(r.lastChange)],
            [t('x.cmd'), h('span', { class: 'mono' }, (r.addedBy && r.addedBy.commandLine) || '–')], [t('x.account'), (r.addedBy && r.addedBy.account) || '–'], [t('x.effect'), scopeText(r, asrNames)]]),
            r.present ? acceptBox(r, 'exclusion', 'endpoint', `${r.value} @ ${r.deviceName}`) : null),
          empty: t('x.none.local')
        }));
      } else if (active === 'edr') {
        main.append(h('p', { class: 'muted small' }, t('x.edr.lede')));
        const rows = [
          ...arr(ep.policyExclusions).filter(r => r.scope === 'Global').map(r => ({ ...r, where: t('x.where.policy', r.policyName), kind: t('x.kind.global') })),
          ...arr(ep.localExclusions).filter(r => r.present && r.scope === 'Global').map(r => ({ ...r, where: t('x.where.local', r.deviceName), kind: t('x.kind.globalLocal') })),
          ...arr(ep.indicators).map(r => ({ ...r, where: arr(r.deviceGroups).length ? t('x.where.groups', arr(r.deviceGroups).join(', ')) : t('x.allDevices'), kind: t('x.kind.ind', r.type), platform: t('all') }))];
        main.append(dataTable({
          name: 'edr-exclusions', rows, sort: riskSort,
          search: r => `${r.value} ${r.where} ${r.kind}`,
          filters: [riskFilter, { label: t('x.kind'), options: [...new Set(rows.map(r => r.kind))].sort(), test: (r, v) => r.kind === v }],
          columns: [riskCol,
            { title: t('x.kind'), text: r => r.kind },
            { title: t('x.value'), cell: r => h('span', { class: 'mono' }, r.value), text: r => r.value },
            { title: t('x.platform'), text: r => r.platform || '–' },
            { title: t('x.where'), text: r => r.where }],
          detail: r => dl([[t('x.rating'), reasons(r.risk)], [t('x.source'), r.source ? code('src', r.source) : null], [t('x.createdBy'), r.createdBy], [t('x.expires'), r.expires ? fmtDay(r.expires) : null]]),
          empty: t('x.none.edr')
        }));
      } else {
        const rows = arr(ep.indicators);
        main.append(dataTable({
          name: 'allow-indicators', rows, sort: riskSort,
          search: r => `${r.value} ${r.title} ${r.type} ${r.createdBy}`,
          filters: [riskFilter, { label: t('x.type'), options: [...new Set(rows.map(r => r.type))].sort(), test: (r, v) => r.type === v }],
          columns: [riskCol,
            { title: t('x.type'), text: r => r.type },
            { title: t('x.value'), cell: r => h('span', { class: 'mono' }, r.value), text: r => r.value },
            { title: t('x.title.col'), text: r => r.title },
            { title: t('x.createdBy'), text: r => r.createdBy },
            { title: t('x.expires'), text: r => r.expires ? fmtDay(r.expires) : t('never') }],
          detail: r => dl([[t('x.rating'), reasons(r.risk)], [t('x.created'), fmtDate(r.created)], [t('x.deviceGroups'), arr(r.deviceGroups).join(', ') || t('all')]]),
          empty: t('x.none.ind')
        }));
      }
    },

    async devices(main, params) {
      main.append(h('h1', null, t('v.devices')), h('p', { class: 'lede' }, t('d.lede')));
      let ep; try { ep = await loadEndpoint(); } catch (e) { main.append(noData(e, 'endpoint')); return; }
      const rows = arr(ep.devices);
      const cov = arr(ep.coverage);
      const large = !!ep.largeFleet;
      const devCount = large ? Number(ep.devicesPages.count) : rows.length;
      const covCount = ep.coveragePages ? Number(ep.coveragePages.count) : cov.length;
      const active = params.get('tab') || 'devices';
      main.append(tabs('devices', [['devices', t('d.tab.devices', num(devCount))], ['coverage', t('d.tab.coverage', num(covCount))]], active));
      if (active === 'coverage') {
        main.append(h('p', { class: 'muted small' }, t('d.cov.lede')));
        if (ep.coverageTruncated) main.append(h('p', { class: 'muted small' }, t('d.cov.truncated', num(cov.length))));
        const hasDevice = (id) => large ? !!id : rows.some(d => d.deviceId === id);
        main.append(dataTable({
          name: 'coverage', rows: cov, sort: (a, b) => String(a.status).localeCompare(String(b.status)) || String(a.deviceName).localeCompare(String(b.deviceName)),
          search: r => `${r.deviceName} ${r.os || ''} ${r.user || ''}`,
          filters: [
            { label: t('d.cov.status'), options: [...new Set(cov.map(r => r.status))].sort(), optionLabel: c => code('cov', c), test: (r, v) => r.status === v },
            { label: t('d.cov.source'), options: [...new Set(cov.map(r => r.source))].sort(), optionLabel: c => code('covsrc', c), test: (r, v) => r.source === v }],
          columns: [
            { title: t('d.device'), cell: r => r.deviceId && hasDevice(r.deviceId) ? deviceLink(r.deviceId, r.deviceName) : r.deviceName, text: r => r.deviceName },
            { title: t('d.cov.status'), cell: r => h('span', { class: `state ${r.status === 'CanBeOnboarded' ? 'warn' : 'bad'}` }, code('cov', r.status)), text: r => code('cov', r.status) },
            { title: t('d.platform'), text: r => r.os || '–' },
            { title: t('d.cov.source'), text: r => code('covsrc', r.source) },
            { title: t('d.cov.user'), text: r => r.user || '–' },
            { title: t('d.lastSeen'), text: r => fmtDate(r.lastSeen) }],
          detail: r => dl([[t('d.aad'), r.aadDeviceId ? h('span', { class: 'mono' }, r.aadDeviceId) : null], [t('dv.links'), r.intuneDeviceId ? h('a', { href: `https://intune.microsoft.com/#view/Microsoft_Intune_Devices/DeviceSettingsMenuBlade/~/overview/mdmDeviceId/${encodeURIComponent(r.intuneDeviceId)}`, target: '_blank', rel: 'noopener noreferrer' }, t('dv.intune')) : null]]),
          empty: t('d.cov.none')
        }));
        main.append(h('p', { class: 'muted small' }, t('d.cov.feature')));
        return;
      }
      const c = (r, k) => r.checks ? r.checks[k] : undefined;
      const problem = r => Object.values(r.checks || {}).includes('BAD') || (r.avMode && r.avMode !== '0') || r.localExclusions > 0 || r.exclusionAlerts > 0 || r.asrBelowMinimum > 0;
      const asrName = {}; arr(ep.asrCatalog).forEach(x => { asrName[x.id] = x.name; });
      const modeText = (r) => L[`mode.${r.avModeText}`] ? t(`mode.${r.avModeText}`) : (r.avModeText || '–');

      // Charts: one donut per protection feature (+ platform, antivirus mode, sensor, signatures)
      const onOff = (v) => v === 'GOOD' ? 'on' : v === 'BAD' ? 'off' : v === 'N/A' ? 'na' : 'unknown';
      const STATE_SEGS = [['on', 'chart.on', 'var(--sev-ok)'], ['off', 'chart.off', 'var(--sev-krit)'], ['na', 'chart.na', 'var(--rule)'], ['unknown', 'chart.unknown', 'var(--muted)']];
      const PALETTE = ['var(--accent)', 'var(--sev-niedrig)', 'var(--sev-mittel)', 'var(--sev-hoch)', 'var(--ink-2)', 'var(--muted)', 'var(--rule-strong)'];
      const modeClass = (r) => r.avMode === '0' ? 'Active' : r.avMode === '4' ? 'EdrBlock' : r.avMode === '1' || r.avMode === '2' ? 'Passive' : 'Unknown';
      const sigState = (r) => /^(true|1)$/i.test(String(r.signatureUpToDate)) ? 'on' : /^(false|0)$/i.test(String(r.signatureUpToDate)) ? 'off' : 'unknown';
      const sensorState = (r) => !r.sensorHealth ? 'unknown' : /^active$/i.test(r.sensorHealth) ? 'on' : 'off';
      const FEATURES = ['TamperProtection', 'RealtimeProtection', 'CloudProtection', 'BehaviorMonitoring', 'PUAProtection', 'NetworkProtection', 'ControlledFolderAccess', 'EdrBlockMode'];
      const charts = [
        ...FEATURES.map(k => ({ id: k, title: code('chk', k), get: r => onOff(c(r, k)), segs: STATE_SEGS, rate: true })),
        { id: 'sig', title: t('d.sigs'), get: sigState, segs: STATE_SEGS, rate: true },
        { id: 'sensor', title: t('d.sensorHealth'), get: sensorState, segs: [['on', 'chart.on', 'var(--sev-ok)'], ['off', 'problem', 'var(--sev-krit)'], ['unknown', 'chart.unknown', 'var(--muted)']], rate: true, label: (r) => r.sensorHealth },
        { id: 'mode', title: t('d.runmode'), get: modeClass, segs: [['Active', 'mode.Active', 'var(--sev-ok)'], ['EdrBlock', 'mode.EdrBlock', 'var(--sev-hoch)'], ['Passive', 'mode.Passive', 'var(--sev-krit)'], ['Unknown', 'mode.Unknown', 'var(--muted)']] },
        { id: '3pav', title: t('d.thirdParty'), get: r => arr(r.thirdPartyAv).length ? '1' : '0', segs: [['1', 'chart.3pav.1', 'var(--sev-mittel)'], ['0', 'chart.3pav.0', 'var(--sev-ok)']], label: r => arr(r.thirdPartyAv).join(', ') },
        { id: 'os', title: t('d.platforms'), get: r => r.os || '–', segs: (large ? Object.keys((ep.deviceStats && ep.deviceStats.charts.os) || {}) : [...new Set(rows.map(r => r.os || '–'))]).sort().map((o, i) => [o, null, PALETTE[i % PALETTE.length]]) }];
      const chartOptions = [];
      charts.forEach(ch => ch.segs.forEach(([id, lk]) => chartOptions.push({ value: `${ch.id}|${id}`, label: `${ch.title}: ${lk ? t(lk) : id}` })));
      const chartTest = (r, v) => { const [cid, sid] = v.split('|'); const ch = charts.find(x => x.id === cid); return ch ? ch.get(r) === sid : true; };
      const columns = [
        { title: t('d.device'), cell: r => r.reporting === false ? h('span', null, deviceLink(r.deviceId, r.deviceName), ' ', h('span', { class: 'tag warn', title: t('d.notReporting.title') }, t('d.notReporting'))) : deviceLink(r.deviceId, r.deviceName), text: r => r.deviceName + (r.reporting === false ? ` (${t('d.notReporting')})` : '') },
        { title: t('d.platform'), text: r => r.os },
        { title: t('d.mode'), cell: r => h('span', { class: `state ${r.avMode === '0' ? 'good' : r.avMode ? 'bad' : ''}` }, modeText(r)), text: modeText },
        { title: t('d.tamper'), cell: r => checkCell(c(r, 'TamperProtection')), text: r => c(r, 'TamperProtection') },
        { title: t('d.rtp'), cell: r => checkCell(c(r, 'RealtimeProtection')), text: r => c(r, 'RealtimeProtection') },
        { title: t('d.cloud'), cell: r => checkCell(c(r, 'CloudProtection')), text: r => c(r, 'CloudProtection') },
        { title: t('d.bm'), cell: r => checkCell(c(r, 'BehaviorMonitoring')), text: r => c(r, 'BehaviorMonitoring') },
        { title: t('d.pua'), cell: r => checkCell(c(r, 'PUAProtection')), text: r => c(r, 'PUAProtection') },
        { title: t('d.np'), cell: r => checkCell(c(r, 'NetworkProtection')), text: r => c(r, 'NetworkProtection') },
        { title: t('d.asrBelow'), cell: r => r.asrBelowMinimum === null || r.asrBelowMinimum === undefined ? h('span', { class: 'muted' }, '–') : h('span', { class: `state ${r.asrBelowMinimum ? 'bad' : 'good'}` }, String(r.asrBelowMinimum)), text: r => r.asrBelowMinimum },
        { title: t('d.policyExcl'), cell: r => r.policyExclusions === null || r.policyExclusions === undefined ? h('span', { class: 'muted' }, '–') : h('span', { class: r.policyExclusions ? 'state warn' : 'muted' }, String(r.policyExclusions)), text: r => r.policyExclusions },
        { title: t('d.local'), cell: r => r.localExclusions ? h('span', { class: `state ${r.localExclusionsHighRisk ? 'bad' : 'warn'}` }, String(r.localExclusions)) : h('span', { class: 'muted' }, '0'), text: r => r.localExclusions }];
      const detail = r => dl([[t('d.device'), h('a', { href: `#/device?id=${encodeURIComponent(r.deviceId)}` }, t('d.open'))], [t('d.group'), r.deviceGroup], [t('d.os'), [r.os, r.osVersion].filter(Boolean).join(' ')], [t('d.lastSeen'), r.reporting === false ? `${t('d.notReporting')}${r.lastSeen ? ` · ${fmtDate(r.lastSeen)}` : ''}` : fmtDate(r.lastSeen)],
        [t('d.sig'), yesNo(r.signatureUpToDate)], [t('d.plat'), yesNo(r.platformUpToDate)], [t('d.alerts'), r.exclusionAlerts],
        [t('d.checks'), list(Object.entries(r.checks || {}).map(([k, v]) => `${code('chk', k)}: ${v === 'GOOD' ? t('ok') : v === 'BAD' ? t('problem') : t('na')}`))],
        [t('d.asr'), r.asr ? list(Object.entries(r.asr).map(([k, v]) => `${asrName[k] || k}: ${v === 'n/a' ? t('na') : code('asr', v)}`)) : null]]);

      if (large) {
        // Server-side search: the list comes from api/devices?q=..., the charts from the aggregates of the last run.
        const st = ep.deviceStats || { charts: {}, groups: {} };
        main.append(h('p', { class: 'muted small' }, t('d.large', num(devCount))));
        const table = remoteDeviceTable({
          name: 'devices', columns, detail, empty: t('d.none'),
          filters: [
            { key: 'chart', label: t('d.chartFilter'), options: chartOptions },
            { key: 'os', label: t('d.platform'), options: Object.keys(st.charts.os || {}).filter(o => o !== '–').sort() },
            { key: 'group', label: t('d.group'), options: Object.keys(st.groups || {}).sort() },
            { key: 'issues', type: 'check', label: t('d.onlyIssues') }]
        });
        const select = (cid, sid) => { table.setFilter('chart', `${cid}|${sid}`); table.scrollIntoView({ behavior: 'smooth', block: 'start' }); };
        const cards = charts.map(ch => {
          const counts = st.charts[ch.id] || {};
          const segments = ch.segs.map(([id, lk, color]) => ({ id, label: lk ? t(lk) : id, color, value: counts[id] || 0 }));
          const total = devCount, on = counts.on || counts.Active || 0, na = counts.na || 0, unknown = counts.unknown || counts.Unknown || 0;
          const base = total - na, known = total - unknown - na;
          return donut({
            title: ch.title, segments, centre: ch.rate || ch.id === 'mode' ? (known ? `${pct(on, base)} %` : '–') : num(total),
            sub: !(ch.rate || ch.id === 'mode') ? t('v.devices') : !known ? t('chart.unknown') : ch.id === 'mode' ? t('mode.Active').toLowerCase() : t('chart.onShort'),
            onSelect: x => select(ch.id, x.id)
          });
        });
        main.append(h('h2', null, t('d.glance')), h('p', { class: 'muted small' }, t('d.glance.lede')), h('div', { class: 'glance' }, cards));
        main.append(table);
        prefillSearch(table, params);
        return;
      }

      const table = dataTable({
        name: 'devices', rows, sort: (a, b) => (problem(b) - problem(a)) || String(a.deviceName).localeCompare(String(b.deviceName)),
        search: r => `${r.deviceName} ${r.os} ${r.deviceGroup || ''}`,
        filters: [
          { label: t('d.chartFilter'), options: chartOptions, test: chartTest },
          { label: t('d.platform'), options: [...new Set(rows.map(r => r.os).filter(Boolean))].sort(), test: (r, v) => r.os === v },
          { label: t('d.group'), options: [...new Set(rows.map(r => r.deviceGroup).filter(Boolean))].sort(), test: (r, v) => r.deviceGroup === v },
          { type: 'check', label: t('d.onlyIssues'), test: problem }],
        columns, detail,
        empty: t('d.none')
      });
      if (rows.length) {
        const chartSel = table.querySelector('select');
        const select = (cid, sid) => { chartSel.value = `${cid}|${sid}`; chartSel.dispatchEvent(new Event('change')); table.scrollIntoView({ behavior: 'smooth', block: 'start' }); };
        const cards = charts.map(ch => {
          const groups = {};
          for (const r of rows) (groups[ch.get(r)] = groups[ch.get(r)] || []).push(r);
          const segments = ch.segs.map(([id, lk, color]) => ({
            id, label: lk ? t(lk) : id, color, value: (groups[id] || []).length,
            items: (groups[id] || []).map(r => `${r.deviceName}${ch.label && ch.label(r) ? ` (${ch.label(r)})` : ''}`).sort()
          }));
          // Share of devices with the feature on – unknown counts against it, not applicable does not count
          const on = (groups.on || groups.Active || []).length, base = rows.length - (groups.na || []).length;
          const known = rows.length - (groups.unknown || groups.Unknown || []).length - (groups.na || []).length;
          return donut({
            title: ch.title, segments, centre: ch.rate || ch.id === 'mode' ? (known ? `${pct(on, base)} %` : '–') : num(rows.length),
            sub: !(ch.rate || ch.id === 'mode') ? t('v.devices') : !known ? t('chart.unknown') : ch.id === 'mode' ? t('mode.Active').toLowerCase() : t('chart.onShort'),
            onSelect: x => select(ch.id, x.id)
          });
        });
        main.append(h('h2', null, t('d.glance')), h('p', { class: 'muted small' }, t('d.glance.lede')), h('div', { class: 'glance' }, cards));
      }
      main.append(table);
      prefillSearch(table, params);
    },

    async device(main, params) {
      const id = params.get('id') || '';
      main.append(h('p', null, h('a', { href: '#/devices' }, t('dv.back'))));
      let ep; try { ep = await loadEndpoint(); } catch (e) { main.append(noData(e, 'endpoint')); return; }
      const d = await loadDevice(ep, id);
      if (!d) { main.append(h('h1', null, t('v.device')), h('div', { class: 'empty' }, t('dv.notfound'))); return; }
      await loadAcceptances();
      const acc = acceptedMap();
      let ag = null; if (hasMod('agents')) { try { ag = await loadAgents(); } catch { ag = null; } }
      const modeText = L[`mode.${d.avModeText}`] ? t(`mode.${d.avModeText}`) : (d.avModeText || '–');
      const links = [h('a', { href: `https://security.microsoft.com/machines/v2/${encodeURIComponent(d.deviceId)}/overview`, target: '_blank', rel: 'noopener noreferrer' }, t('dv.defender'))];
      if (d.intuneDeviceId) links.push(' · ', h('a', { href: `https://intune.microsoft.com/#view/Microsoft_Intune_Devices/DeviceSettingsMenuBlade/~/overview/mdmDeviceId/${encodeURIComponent(d.intuneDeviceId)}`, target: '_blank', rel: 'noopener noreferrer' }, t('dv.intune')));
      main.append(h('h1', null, d.deviceName), h('p', { class: 'lede' }, [d.os, d.osVersion].filter(Boolean).join(' '), d.deviceGroup ? ` · ${d.deviceGroup}` : '', d.deviceType ? ` · ${d.deviceType}` : ''));
      if (d.reporting === false) main.append(h('div', { class: 'warnings' }, t('d.notReporting.box')));
      main.append(h('div', { class: 'detail card' }, dl([
        [t('d.mode'), h('span', { class: `state ${d.avMode === '0' ? 'good' : d.avMode ? 'bad' : ''}` }, modeText)],
        [t('dv.sensor'), d.sensorHealth || '–'], [t('dv.exposure'), d.exposure || null], [t('dv.user'), d.lastUser || null], [t('dv.join'), d.joinType || null],
        [t('dv.tags'), arr(d.tags).length ? arr(d.tags).join(', ') : null], [t('dv.inet'), d.internetFacing === true ? h('span', { class: d.exposure === 'High' ? 'state bad' : 'state warn' }, t('yes')) : (d.internetFacing === false ? t('no') : null)],
        [t('dv.assetValue'), d.assetValue || null], [t('dv.tvmExcluded'), d.tvmExcluded === true ? `${t('yes')}${d.tvmExclusionReason ? ` – ${d.tvmExclusionReason}` : ''}` : null],
        [t('dv.tampering'), d.tampering30d > 0 ? h('span', { class: 'state bad' }, `${d.tampering30d}${d.tamperingLast ? ` · ${fmtDate(d.tamperingLast)}` : ''}`) : null],
        [t('dv.thirdParty'), arr(d.thirdPartyAv).length ? h('span', { class: d.avMode === '0' ? 'state warn' : '' }, arr(d.thirdPartyAv).join(', ')) : null],
        [t('dv.troubleshooting'), d.troubleshooting30d > 0 || d.troubleshootingActive ? h('span', { class: d.troubleshootingActive ? 'state bad' : 'state warn' }, `${d.troubleshooting30d || 0}${d.troubleshootingActive ? ` · ${t('dv.tsActive')}` : ''}${d.troubleshootingLast ? ` · ${fmtDate(d.troubleshootingLast)}` : ''}`) : null],
        [t('dv.clientVersion'), d.clientVersion || null],
        [t('dv.aiAgent'), d.aiAgentProtection && d.aiAgentProtection !== 'NotSupported' ? h('span', { class: d.aiAgentProtection === 'Block' ? 'state good' : d.aiAgentProtection === 'Audit' ? 'state warn' : d.aiAgentProtection === 'Unknown' ? '' : 'state bad', title: t('g.runtime.i') }, code('rp', d.aiAgentProtection)) : null],
        [t('d.lastSeen'), d.reporting === false ? h('span', { class: 'state warn' }, `${t('d.notReporting')}${d.lastSeen ? ` · ${fmtDate(d.lastSeen)}` : ''}`) : fmtDate(d.lastSeen)], [t('dv.sigver'), d.avSignatureVersion || null], [t('dv.engver'), [d.avEngineVersion, d.avPlatformVersion].filter(Boolean).join(' / ') || null],
        [t('dv.sigtime'), d.avSignatureTime ? fmtDate(d.avSignatureTime) : null], [t('d.sig'), yesNo(d.signatureUpToDate)], [t('d.plat'), yesNo(d.platformUpToDate)],
        [t('d.aad'), d.aadDeviceId ? h('span', { class: 'mono small' }, d.aadDeviceId) : null], [t('dv.links'), h('span', null, links)]])));

      const order = ['AntivirusEnabled', 'RealtimeProtection', 'BehaviorMonitoring', 'CloudProtection', 'PUAProtection', 'TamperProtection', 'NetworkProtection', 'ControlledFolderAccess', 'EdrBlockMode', 'AntivirusSignatureVersion', 'SensorEnabled', 'ImpairedCommunications', 'PassiveModeOff'];
      const checks = Object.keys(d.checks || {}).sort((a, b) => (order.indexOf(a) + 1 || 99) - (order.indexOf(b) + 1 || 99));
      main.append(h('h2', null, t('dv.protection')), checks.length ? h('div', { class: 'checks' }, checks.map(k => h('div', { class: 'check-item' }, checkCell(d.checks[k]), ' ', code('chk', k)))) : h('p', { class: 'muted' }, t('dv.none')),
        d.networkProtectionSource ? h('p', { class: 'muted small' }, t(`dv.np.${d.networkProtectionSource}`)) : '');

      const cat = {}; arr(ep.asrCatalog).forEach(x => { cat[x.id] = x; });
      const rules = arr(ep.asrRules);
      if (d.asr) {
        const asrRows = Object.entries(d.asr).map(([k, v]) => ({ id: k, mode: v, rule: rules.find(r => r.id === k) || {} }));
        main.append(h('h2', null, t('dv.asr')), dataTable({
          name: `asr-${d.deviceName}`, rows: asrRows, search: r => (cat[r.id] && cat[r.id].name) || r.id,
          columns: [
            { title: t('a.rule'), text: r => (cat[r.id] && cat[r.id].name) || r.id },
            { title: t('dv.target'), text: r => r.rule.minimum ? `${code('asr', r.rule.minimum)} → ${code('asr', r.rule.recommended || r.rule.minimum)}` : '–' },
            { title: t('dv.effective'), cell: r => modeCell(r.mode), text: r => r.mode === 'n/a' ? t('na') : code('asr', r.mode) }]
        }));
      }

      if (arr(d.cves).length) {
        main.append(h('h2', null, h('a', { href: '#/vulnerabilities' }, t('vr.dv.title'))), dataTable({
          name: `vulnerabilities-${d.deviceName}`, rows: arr(d.cves), sort: (a, b) => (b.priority - a.priority), search: r => `${r.cveId} ${r.update || ''}`,
          columns: [
            { title: t('vr.col.priority'), text: r => num(r.priority) },
            { title: t('vr.col.cve'), text: r => r.cveId },
            { title: t('vr.col.cvss'), text: r => r.cvss === null || r.cvss === undefined ? '–' : `${r.cvss}${r.severity ? ` · ${r.severity}` : ''}` },
            { title: t('vr.col.exploit'), cell: r => r.exploit ? h('span', { class: 'state bad' }, t('yes')) : h('span', { class: 'muted' }, t('no')), text: r => r.exploit ? t('yes') : t('no') },
            { title: t('vr.col.update'), cell: r => r.update ? h('span', { class: 'mono small' }, r.update) : h('span', { class: 'muted small' }, t('vr.noUpdate')), text: r => r.update || '' }]
        }), h('p', { class: 'muted small' }, t('vr.dv.more')));
      }

      const locals = arr(ep.localExclusions).filter(x => x.deviceId === d.deviceId);
      main.append(h('h2', null, t('dv.local')), locals.length ? dataTable({
        name: `local-${d.deviceName}`, rows: locals, search: r => `${r.value} ${r.addedBy ? r.addedBy.commandLine : ''}`,
        filters: [{ type: 'check', label: t('x.onlyPresent'), checked: true, test: r => r.present }],
        columns: [
          { title: t('x.risk'), cell: r => sevCell(r.risk && r.risk.level), text: r => r.risk && code('sev', r.risk.level) },
          { title: t('x.type'), text: typeText },
          { title: t('x.value'), cell: r => h('span', null, h('span', { class: 'mono' }, r.value), acc[r.key] ? h('span', { class: 'tag accepted' }, t('acc.tag')) : null), text: r => r.value },
          { title: t('x.setBy'), cell: r => h('span', { class: 'mono' }, (r.addedBy && r.addedBy.process) || '–'), text: r => r.addedBy && r.addedBy.process },
          { title: t('x.firstSeen'), text: r => fmtDate(r.firstSeen) },
          { title: t('x.status'), text: r => r.present ? t('x.present') : t('x.removed', fmtDay(r.removedAt)) }],
        detail: r => h('div', null, dl([[t('x.cmd'), h('span', { class: 'mono' }, (r.addedBy && r.addedBy.commandLine) || '–')], [t('x.account'), (r.addedBy && r.addedBy.account) || '–'], [t('x.rating'), reasons(r.risk)]]), r.present ? acceptBox(r, 'exclusion', 'endpoint', `${r.value} @ ${r.deviceName}`) : null)
      }) : h('p', { class: 'muted' }, t('dv.none')));

      const findings = [...arr(ep.findings), ...arr(ag && ag.findings)].filter(f => f.deviceId === d.deviceId || (f.deviceName && f.deviceName === d.deviceName));
      main.append(h('h2', null, t('dv.findings')), findings.length ? dataTable({
        name: `findings-${d.deviceName}`, rows: findings, sort: (a, b) => sevRank(a.severity) - sevRank(b.severity), search: r => tx(r.title),
        columns: [
          { title: t('f.severity'), cell: r => sevCell(r.severity), text: r => code('sev', r.severity) },
          { title: t('f.finding'), cell: r => h('span', null, tx(r.title), acc[r.key] ? h('span', { class: 'tag accepted' }, t('acc.tag')) : null), text: r => tx(r.title) }],
        detail: r => h('div', null, dl([[t('f.description'), tx(r.detail)], [t('f.recommendation'), tx(r.recommendation)]]), acceptBox(r, 'finding', ag && arr(ag.findings).includes(r) ? 'agents' : 'endpoint', tx(r.title)))
      }) : h('p', { class: 'muted' }, t('dv.none')));

      if (ag) {
        const agents = arr(ag.agents).filter(a => a.agentType === 'Local' && a.device && (a.device.id === d.deviceId || a.device.name === d.deviceName));
        main.append(h('h2', null, t('dv.agents')), agents.length ? list(agents.map(a => `${a.name}${a.vendor ? ` (${a.vendor})` : ''}${a.user ? ` · ${a.user}` : ''}${a.autoApprove ? ` · ${t('g.autoApprove')}` : ''}${arr(a.mcpServers).length ? ` · MCP: ${arr(a.mcpServers).map(m => m.name).join(', ')}` : ''}`)) : h('p', { class: 'muted' }, t('dv.none')));
      }

      const pols = arr(ep.policyExclusions);
      const byPolicy = {}; pols.forEach(p => { (byPolicy[p.policyId] = byPolicy[p.policyId] || { id: p.policyId, name: p.policyName, platform: p.platform, assignments: p.assignments, assigned: p.assigned, n: 0 }).n++; });
      const plat = String(d.os || '').toLowerCase().slice(0, 3);
      const matchedPolicyIds = new Set(arr(d.policyExclusionPolicyIds));
      const relevant = matchedPolicyIds.size
        ? Object.values(byPolicy).filter(p => matchedPolicyIds.has(p.id))
        : Object.values(byPolicy).filter(p => String(p.platform || '').toLowerCase().startsWith(plat));
      const resolved = d.policyExclusions === null || d.policyExclusions === undefined ? '–' : String(d.policyExclusions);
      main.append(h('h2', null, t('dv.policies')), h('p', { class: 'muted small' }, t('dv.policies.count', resolved)), h('p', { class: 'muted small' }, t('dv.policies.note')), relevant.length ? list(relevant.map(p => `${p.name}: ${p.n} · ${arr(p.assignments).map(assignText).join(', ') || t('x.unassigned')}`)) : h('p', { class: 'muted' }, t('dv.none')));

      let changes = []; try { changes = arr(state.changes.endpoint || (state.changes.endpoint = await api('changes?module=endpoint'))); } catch { changes = []; }
      const mine = changes.filter(c => JSON.stringify(c.label || '').includes(d.deviceName)).slice(0, 50);
      main.append(h('h2', null, t('dv.changes')), mine.length ? dataTable({
        name: `changes-${d.deviceName}`, rows: mine, search: r => tx(r.label),
        rowClass: r => `chg-row chg-row-${r.change}`,
        columns: [{ title: t('col.time'), text: r => fmtDate(r.at) }, { title: t('ch.kind'), cell: changeKind, text: r => code('ch', r.change) }, { title: t('ch.what'), text: r => tx(r.label) },
          { title: t('ch.before'), cell: r => changeCells(r).before, text: r => r.before || '–' }, { title: t('ch.after'), cell: r => changeCells(r).after, text: r => r.after || '–' }]
      }) : h('p', { class: 'muted' }, t('dv.none')));
    },

    async accepted(main, params) {
      main.append(h('h1', null, t('acc.title')), h('p', { class: 'lede' }, t('acc.lede')));
      const active = params.get('tab') || 'list';
      main.append(tabs('accepted', [['list', t('acc.tab.list')], ['assignments', t('asg.tab')], ['log', t('acc.tab.log')]], active));
      if (active === 'log') {
        let log = []; try { log = arr(await api('acceptances/log')); } catch (e) { main.append(noData(e, 'endpoint')); return; }
        main.append(dataTable({
          name: 'acceptance-log', rows: log, search: r => `${r.title} ${r.by} ${r.justification || ''} ${r.ticket || ''} ${assigneeText(r.assignee)}`,
          columns: [
            { title: t('col.time'), text: r => fmtDate(r.at) }, { title: t('acc.action'), text: r => t(`acc.act.${r.action}`) }, { title: t('acc.what'), text: r => r.title || r.key },
            { title: t('acc.by', ''), text: r => r.by }, { title: t('acc.expires'), text: r => r.expires ? fmtDay(r.expires) : (r.action === 'accept' ? t('acc.never') : '–') },
            { title: t('asg.col'), text: r => assigneeText(r.assignee) || '–' }, { title: t('acc.justification'), text: r => r.justification || '–' }],
          empty: t('acc.none')
        }));
        return;
      }
      await loadAcceptances(true);
      if (active === 'assignments') {
        const rows = arr(state.assignments);
        main.append(h('p', { class: 'muted small' }, t('asg.help')));
        main.append(dataTable({
          name: 'assignments', rows, sort: (a, b) => String(b.assignedAt).localeCompare(String(a.assignedAt)),
          search: r => `${r.title} ${assigneeText(r.assignee)} ${r.note || ''}`,
          filters: [{ label: t('asg.col'), options: ['user', 'group', 'distributionList', 'email'], optionLabel: v => t(`asg.type.${v}`), test: (r, v) => r.assignee && r.assignee.type === v }],
          columns: [
            { title: t('acc.what'), text: r => `${t(`acc.kind.${r.kind}`) || r.kind}: ${r.title}` },
            { title: t('asg.col'), cell: r => assigneeChip(r.assignee), text: r => assigneeText(r.assignee) },
            { title: t('asg.at'), text: r => `${fmtDate(r.assignedAt)} · ${r.assignedBy}` }, { title: t('asg.note'), text: r => r.note || '–' }],
          detail: r => h('div', null, h('button', { type: 'button', onclick: async () => { try { await post('assignments/clear', { key: r.key }); await loadAcceptances(true); toast(t('asg.cleared')); route(); } catch (err) { toast(t('error', err.message)); } } }, t('asg.clear'))),
          empty: t('asg.empty')
        }));
        return;
      }
      const rows = arr(state.acceptances);
      const status = (r) => r.revokedAt ? 'revoked' : r.active ? 'active' : 'expired';
      main.append(dataTable({
        name: 'acceptances', rows, sort: (a, b) => String(a.expires || '9999').localeCompare(String(b.expires || '9999')),
        search: r => `${r.title} ${r.owner} ${r.ticket || ''} ${r.justification}`,
        filters: [{ label: t('acc.status'), options: ['active', 'expired', 'revoked'], optionLabel: c => c === 'active' ? t('acc.active') : c === 'expired' ? t('acc.expired') : t('acc.revokedTag'), test: (r, v) => status(r) === v }],
        columns: [
          { title: t('acc.what'), text: r => `${t(`acc.kind.${r.kind}`) || r.kind}: ${r.title}` },
          { title: t('acc.status'), cell: r => h('span', { class: `state ${status(r) === 'active' ? 'good' : 'warn'}` }, status(r) === 'active' ? t('acc.active') : status(r) === 'expired' ? t('acc.expired') : t('acc.revokedTag')), text: status },
          { title: t('acc.owner'), text: r => r.owner }, { title: t('acc.expires'), text: r => r.expires ? fmtDay(r.expires) : t('acc.never') }, { title: t('acc.ticket'), text: r => r.ticket || '–' }],
        detail: r => h('div', null, dl([[t('acc.justification'), r.justification], [t('acc.at'), `${fmtDate(r.acceptedAt)} · ${r.acceptedBy}`], [t('acc.revokedTag'), r.revokedAt ? `${fmtDate(r.revokedAt)} · ${r.revokedBy}` : null]]),
          r.active ? h('button', { type: 'button', onclick: async () => { try { await post('acceptances/revoke', { key: r.key }); await loadAcceptances(true); toast(t('acc.revoked')); route(); } catch (err) { toast(t('error', err.message)); } } }, t('acc.revoke')) : null),
        empty: t('acc.none')
      }));
    },

    async asr(main, params) {
      main.append(h('h1', null, t('v.asr')), h('p', { class: 'lede' }, t('a.lede')));
      let ep; try { ep = await loadEndpoint(); } catch (e) { main.append(noData(e, 'endpoint')); return; }
      const rules = arr(ep.asrRules);
      if (!rules.length) { main.append(h('div', { class: 'empty' }, t('a.none'))); return; }
      const active = params.get('tab') || 'rules';
      main.append(tabs('asr', [['rules', t('a.tab.rules')], ['groups', t('a.tab.groups')], ['devices', t('a.tab.devices')], ['exclusions', t('a.tab.exclusions')]], active));
      const stClass = s => s === 'OK' ? 'good' : (s === 'NoDeviceData' ? '' : (s === 'BlockRecommended' ? 'warn' : 'bad'));
      const grp = (g) => g === '(no group)' ? t('a.ownGroup') : g;
      if (active === 'rules') {
        main.append(dataTable({
          name: 'asr-rules', rows: rules, sort: (a, b) => (a.status === 'OK') - (b.status === 'OK') || sevRank(a.severity) - sevRank(b.severity),
          search: r => `${r.name} ${r.guid} ${code('st', r.status)}`,
          filters: [{ label: t('b.status'), options: [...new Set(rules.map(r => r.status))].sort(), optionLabel: s => code('st', s), test: (r, v) => r.status === v }],
          columns: [
            { title: t('b.weight'), cell: r => sevCell(r.severity), text: r => code('sev', r.severity) },
            { title: t('a.rule'), text: r => r.name },
            { title: t('b.target'), text: r => r.minimum === r.recommended ? code('asr', r.minimum) : t('a.target2', code('asr', r.minimum), code('asr', r.recommended)) },
            { title: t('a.configured'), text: r => { const a = arr(r.configured).filter(c => c.assigned); return a.length ? [...new Set(a.map(c => code('asr', c.mode)))].join(' / ') : t('x.unassigned'); } },
            { title: t('a.effective'), cell: r => modeBar(r.effective || {}), text: r => modeSummary(r.effective) },
            { title: t('b.status'), cell: r => h('span', { class: `state ${stClass(r.status)}` }, code('st', r.status)), text: r => code('st', r.status) }],
          detail: r => dl([[t('a.guid'), h('span', { class: 'mono' }, r.guid)], [t('a.note'), tx(r.note)],
            [t('a.policies'), arr(r.configured).length ? list(arr(r.configured).map(c => `${c.policyName}: ${code('asr', c.mode)}${c.assigned ? ` – ${arr(c.assignments).map(assignText).join(', ')}` : t('b.notAssigned')}`)) : t('none')],
            [t('a.belowByGroup'), arr(r.belowByGroup).length ? list(arr(r.belowByGroup).map(g => t('a.devicesN', grp(g.group), g.devices))) : t('none')],
            [t('a.naUnknown'), `${(r.effective || {}).NotApplicable || 0} / ${(r.effective || {}).Unknown || 0}`]])
        }));
      } else if (active === 'groups') {
        const groups = arr(ep.asrGroups);
        const sel = h('select', { 'aria-label': t('d.group') }, groups.map(g => h('option', { value: g.group }, t('a.groupOpt', grp(g.group), g.devices, g.devicesBelow))));
        const out = h('div');
        const render = () => {
          const g = groups.find(x => x.group === sel.value);
          out.replaceChildren();
          if (!g) return;
          const rows = rules.map(r => ({ rule: r, c: (g.rules || {})[r.id] || {} }));
          out.append(dataTable({
            name: `asr-group-${g.group}`, rows, sort: (a, b) => (b.c.below || 0) - (a.c.below || 0),
            search: x => x.rule.name,
            columns: [
              { title: t('a.rule'), text: x => x.rule.name },
              { title: t('b.target'), text: x => code('asr', x.rule.minimum) },
              { title: t('a.modeInGroup'), cell: x => modeBar(x.c), text: x => modeSummary(x.c) },
              { title: t('a.below'), cell: x => h('span', { class: `state ${x.c.below ? 'bad' : 'good'}` }, String(x.c.below || 0)), text: x => x.c.below || 0 }]
          }));
        };
        sel.addEventListener('change', render);
        main.append(h('p', { class: 'muted small' }, t('a.groups.lede')), h('div', { class: 'toolbar' }, sel), out);
        if (!groups.length) main.append(h('div', { class: 'empty' }, t('a.noGroups')));
        render();
      } else if (active === 'devices' && ep.largeFleet) {
        const st = ep.deviceStats || { groups: {} };
        main.append(h('p', { class: 'muted small' }, t('d.large', num(ep.devicesPages.count))));
        main.append(remoteDeviceTable({
          name: 'asr-devices', fixed: { asrBelow: '1' }, empty: t('a.noWin'),
          filters: [{ key: 'group', label: t('d.group'), options: Object.keys(st.groups || {}).sort() }],
          columns: [
            { title: t('d.device'), cell: d => deviceLink(d.deviceId, d.deviceName), text: d => d.deviceName },
            { title: t('d.group'), text: d => d.deviceGroup || '–' },
            { title: t('a.block'), text: d => d.asrBlocked ?? '–' },
            { title: t('a.below'), cell: d => h('span', { class: `state ${d.asrBelowMinimum ? 'bad' : 'good'}` }, String(d.asrBelowMinimum)), text: d => d.asrBelowMinimum }]
        }));
      } else if (active === 'devices') {
        const devs = arr(ep.devices).filter(d => /^Windows/.test(d.os || ''));
        main.append(dataTable({
          name: 'asr-devices', rows: devs, sort: (a, b) => (b.asrBelowMinimum || 0) - (a.asrBelowMinimum || 0),
          search: d => `${d.deviceName} ${d.deviceGroup || ''}`,
          filters: [{ label: t('d.group'), options: [...new Set(devs.map(d => d.deviceGroup).filter(Boolean))].sort(), test: (d, v) => d.deviceGroup === v },
            { type: 'check', label: t('a.onlyBelow'), test: d => d.asrBelowMinimum > 0 }],
          columns: [
            { title: t('d.device'), text: d => d.deviceName },
            { title: t('d.group'), text: d => d.deviceGroup || '–' },
            { title: t('a.block'), text: d => d.asrBlocked ?? '–' },
            { title: t('a.below'), cell: d => d.asrBelowMinimum === null || d.asrBelowMinimum === undefined ? h('span', { class: 'muted' }, '–') : h('span', { class: `state ${d.asrBelowMinimum ? 'bad' : 'good'}` }, String(d.asrBelowMinimum)), text: d => d.asrBelowMinimum }],
          detail: d => h('table', { class: 'mini' }, h('tbody', null, rules.map(r => h('tr', null, h('td', null, r.name), h('td', null, modeCell(d.asr ? d.asr[r.id] : null)), h('td', { class: 'muted small' }, t('a.targetN', code('asr', r.minimum))))))),
          empty: t('a.noWin')
        }));
      } else {
        const names = {}; arr(ep.asrCatalog).forEach(x => { names[x.id] = x.name; });
        const rows = [...arr(ep.policyExclusions).filter(r => r.type === 'ASR').map(r => ({ ...r, where: r.policyName })),
          ...arr(ep.localExclusions).filter(r => r.present && r.type === 'ASR').map(r => ({ ...r, where: t('x.where.local', r.deviceName) }))];
        main.append(dataTable({
          name: 'asr-exclusions', rows, sort: (a, b) => (b.risk ? b.risk.score : 0) - (a.risk ? a.risk.score : 0),
          search: r => `${r.value} ${scopeText(r, names)} ${r.where}`,
          columns: [
            { title: t('x.risk'), cell: r => sevCell(r.risk && r.risk.level), text: r => r.risk && code('sev', r.risk.level) },
            { title: t('x.value'), cell: r => h('span', { class: 'mono' }, r.value), text: r => r.value },
            { title: t('a.appliesTo'), text: r => scopeText(r, names) },
            { title: t('x.where'), text: r => r.where }],
          detail: r => dl([[t('x.rating'), reasons(r.risk)], [t('x.assignment'), arr(r.assignments).map(assignText).join(', ')]]),
          empty: t('a.noExcl')
        }));
      }
    },

    async agents(main, params) {
      main.append(h('h1', null, t('g.title')), h('p', { class: 'lede' }, t('g.lede')), h('p', { class: 'muted small' }, t('g.beta')));
      let ag; try { ag = await loadAgents(); } catch (e) { main.append(noData(e, 'agents')); return; }
      if (ag.securityDefaults) main.append(h('div', { class: 'warnings' }, t('g.secdef')));
      if (ag.registryStatus === 'NotAvailable') main.append(h('p', { class: 'muted small' }, t('g.registry.na')));
      else if (ag.registrySource === 'AgentRegistry') main.append(h('p', { class: 'muted small' }, t('g.registry.legacy')));
      const all = arr(ag.agents);
      const cloud = all.filter(a => a.agentType !== 'Local');
      const local = all.filter(a => a.agentType === 'Local');
      const mcps = arr(ag.mcpServers);
      const active = params.get('tab') || 'cloud';
      main.append(tabs('agents', [['cloud', t('g.tab.cloud', cloud.length)], ['local', t('g.tab.local', local.length)], ['mcp', t('g.tab.mcp', mcps.length)]], active));
      const mono = (v) => v ? h('span', { class: 'mono small' }, v) : h('span', { class: 'muted' }, '–');

      if (active === 'mcp') {
        main.append(h('p', { class: 'muted small' }, t('g.mcp.lede')));
        const mcpFlags = (m) => {
          const out = [];
          if (m.unencrypted) out.push(t('g.mcp.unencrypted'));
          if (m.unpinned) out.push(t('g.unpinned'));
          if (m.external) out.push(t('g.external'));
          return out;
        };
        main.append(dataTable({
          name: 'mcp-servers', rows: mcps, sort: (a, b) => (b.unencrypted === true) - (a.unencrypted === true) || (b.unpinned === true) - (a.unpinned === true) || (b.agentCount || 0) - (a.agentCount || 0),
          search: m => `${m.name || ''} ${m.command || ''} ${m.endpoint || ''} ${arr(m.agents).join(' ')} ${arr(m.devices).join(' ')}`,
          filters: [
            { label: t('g.mcp.kind'), options: [...new Set(mcps.map(m => m.kind).filter(Boolean))].sort(), test: (m, v) => m.kind === v },
            { type: 'check', label: t('g.mcp.onlyRisky'), test: m => m.unencrypted === true || m.unpinned === true }],
          columns: [
            { title: t('g.mcp'), text: m => m.name || '–' },
            { title: t('g.mcp.kind'), text: m => m.kind || '–' },
            { title: t('g.mcp.endpoint'), cell: m => mono(m.endpoint || m.command), text: m => m.endpoint || m.command || '–' },
            { title: t('g.mcp.flags'), cell: m => { const fl = mcpFlags(m); return fl.length ? h('span', { class: m.unencrypted ? 'state bad' : 'state warn' }, fl.join(', ')) : h('span', { class: 'muted' }, '–'); }, text: m => mcpFlags(m).join(', ') },
            { title: t('g.mcp.agents'), text: m => num(m.agentCount || 0) },
            { title: t('g.mcp.devices'), text: m => num(m.deviceCount || 0) }],
          detail: m => dl([
            [t('g.mcp.agents'), arr(m.agents).length ? list(m.agents) : null],
            [t('g.mcp.devices'), arr(m.devices).length ? list(m.devices) : null]]),
          empty: t('g.mcp.none')
        }));
      } else if (active === 'local') {
        main.append(h('p', { class: 'muted small' }, t('g.local.lede')));
        // Defender runtime protection for AI agents on the agent's device (configured by policy; empty = not evaluated yet)
        const runtimeCell = (v) => !v ? h('span', { class: 'muted' }, '–')
          : h('span', { class: v === 'Block' ? 'state good' : v === 'Audit' ? 'state warn' : (v === 'NotSupported' || v === 'Unknown') ? 'muted' : 'state bad', title: t('g.runtime.i') }, code('rp', v));
        const devState = (a) => {
          const d = a.device || {};
          const bad = [];
          if (d.tamper === 'BAD') bad.push(t('g.tamperOff'));
          if (d.localExclusions > 0) bad.push(t('g.localExcl', d.localExclusions));
          return bad;
        };
        main.append(dataTable({
          name: 'local-agents', rows: local, sort: (a, b) => (b.autoApprove === true) - (a.autoApprove === true) || devState(b).length - devState(a).length || String(a.name).localeCompare(String(b.name)),
          search: a => `${a.name} ${a.vendor || ''} ${(a.device && a.device.name) || ''} ${a.user || ''}`,
          filters: [
            { label: t('g.vendor'), options: [...new Set(local.map(a => a.vendor).filter(Boolean))].sort(), test: (a, v) => a.vendor === v },
            { label: t('d.group'), options: [...new Set(local.map(a => a.device && a.device.group).filter(Boolean))].sort(), test: (a, v) => a.device && a.device.group === v },
            { type: 'check', label: t('g.onlyAuto'), test: a => a.autoApprove === true },
            { type: 'check', label: t('g.onlyNoRuntime'), test: a => ['NotConfigured', 'Off', 'Conflict'].includes(a.device && a.device.runtimeProtection) }],
          columns: [
            { title: t('g.agent'), cell: a => h('span', null, a.name || '–', h('br'), h('span', { class: 'muted small' }, a.vendor || '')), text: a => a.name },
            { title: t('g.device'), text: a => (a.device && a.device.name) || '–' },
            { title: t('g.user'), text: a => a.user || '–' },
            { title: t('g.autoApprove'), cell: a => a.autoApprove ? h('span', { class: 'state bad' }, t('yes')) : h('span', { class: 'muted' }, t('no')), text: a => a.autoApprove ? t('yes') : t('no') },
            { title: t('g.mcp'), cell: a => { const n = arr(a.mcpServers).length, u = arr(a.mcpServers).filter(m => m.unpinned).length; return u ? h('span', { class: 'state warn' }, t('g.mcpUnpinned', n, u)) : String(n); }, text: a => arr(a.mcpServers).length },
            { title: t('g.runtime'), cell: a => runtimeCell(a.device && a.device.runtimeProtection), text: a => (a.device && a.device.runtimeProtection) ? code('rp', a.device.runtimeProtection) : '–' },
            { title: t('g.deviceState'), cell: a => { const b = devState(a); return b.length ? h('span', { class: 'state bad' }, b.join(', ')) : (a.device && a.device.tamper ? h('span', { class: 'state good' }, t('g.deviceOk')) : h('span', { class: 'muted' }, '–')); }, text: a => devState(a).join(', ') }],
          detail: a => dl([[t('g.process'), a.process ? h('span', { class: 'mono' }, a.process) : null], [t('g.trusted'), a.trustedProcess === null || a.trustedProcess === undefined ? null : (a.trustedProcess ? t('yes') : t('no'))],
            [t('g.entraLocal'), a.agentId ? h('span', { class: 'mono small' }, a.agentId) : null],
            [t('g.caAgent'), a.agentId && a.caIdentity ? caCell(a.caIdentity) : null],
            [t('g.netInsp'), a.device && a.device.networkInspection ? code('rp', a.device.networkInspection) : null],
            [t('g.mxc'), a.device && a.device.mxcContainment ? t(`g.mxc.${a.device.mxcContainment}`) : null],
            [t('g.version'), a.version], [t('g.devGroup'), a.device && a.device.group], [t('g.avMode'), a.device && a.device.avMode ? code('mode', a.device.avMode) : null],
            [t('g.asrBelow'), a.device && a.device.asrBelowMinimum !== null && a.device.asrBelowMinimum !== undefined ? String(a.device.asrBelowMinimum) : null],
            [t('g.mcpList'), arr(a.mcpServers).length ? list(arr(a.mcpServers).map(m => `${m.name}${m.command ? ` – ${m.command}` : ''}${m.endpoint ? ` – ${m.endpoint}` : ''}${m.unpinned ? ` (${t('g.unpinned')})` : ''}`)) : t('none')],
            [t('g.sources'), arr(a.sources).map(s => code('src', s)).join(', ')]]),
          empty: t('g.none.local')
        }));
      } else {
        main.append(dataTable({
          name: 'cloud-agents', rows: cloud, sort: (a, b) => (caClass(b.caIdentity && b.caIdentity.status) === 'bad') - (caClass(a.caIdentity && a.caIdentity.status) === 'bad') || String(a.name).localeCompare(String(b.name)),
          search: r => `${r.name} ${r.platform} ${r.blueprintAppId || ''} ${r.agentId || ''} ${r.agentUserId || ''} ${r.agentUserUpn || ''} ${r.blueprintName || ''}`,
          filters: [
            { label: t('g.platCat'), options: [...new Set(cloud.map(r => r.platformCategory).filter(Boolean))].sort(), optionLabel: c => L[`g.platCat.${c}`] ? t(`g.platCat.${c}`) : c, test: (r, v) => r.platformCategory === v },
            { label: t('d.platform'), options: [...new Set(cloud.map(r => r.platform).filter(Boolean))].sort(), test: (r, v) => r.platform === v },
            { label: t('g.caAgent'), options: [...new Set(cloud.map(r => r.caIdentity && r.caIdentity.status).filter(Boolean))].sort(), optionLabel: s => code('ca', s), test: (r, v) => r.caIdentity && r.caIdentity.status === v },
            { type: 'check', label: t('g.onlyOpen'), test: r => caClass(r.caIdentity && r.caIdentity.status) === 'bad' || (r.caUser && caClass(r.caUser.status) === 'bad') }],
          columns: [
            { title: t('g.agent'), cell: r => h('span', null, r.name || '–', h('br'), h('span', { class: 'muted small' }, `${r.platform || ''}${r.agentEnabled === false ? ` · ${t('g.disabled')}` : ''}${r.riskLevel && ['high', 'medium'].includes(r.riskLevel) ? ` · ${t('g.risk')}: ${r.riskLevel}` : ''}`)), text: r => r.name },
            { title: t('g.bpId'), cell: r => mono(r.blueprintAppId), text: r => r.blueprintAppId },
            { title: t('g.agentId'), cell: r => mono(r.agentId), text: r => r.agentId },
            { title: t('g.userId'), cell: r => mono(r.agentUserId), text: r => r.agentUserId },
            { title: t('g.caAgent'), cell: r => caCell(r.caIdentity), text: r => r.caIdentity && code('ca', r.caIdentity.status) },
            { title: t('g.caUser'), cell: r => r.agentUserId ? caCell(r.caUser) : h('span', { class: 'muted' }, t('g.noUser')), text: r => r.caUser ? code('ca', r.caUser.status) : '' }],
          detail: r => dl([
            [t('g.blueprint'), r.blueprintName ? `${r.blueprintName}${r.blueprintPublisher ? ` (${r.blueprintPublisher})` : ''}` : (r.blueprintAppId ? t('g.bpInvisible') : null)],
            [t('g.bpObj'), [r.blueprintId, r.blueprintPrincipalId].filter(Boolean).join(' / ') || null],
            [t('g.agentApp'), r.agentAppId], [t('g.agentUser'), r.agentUserUpn], [t('g.sponsors'), arr(r.sponsors).length ? list(r.sponsors) : t('none')],
            [t('g.publisher2'), r.publisher || null], [t('g.blocked'), r.blocked === true ? t('yes') : null], [t('g.availability'), r.availableTo ? `${r.availableTo} / ${r.deployedTo || '–'}` : null],
            [t('g.sources'), arr(r.sources).map(s => code('src', s)).join(', ')], [t('g.defStatus'), [r.publishedStatus, r.lifecycle, r.availability].filter(Boolean).join(' · ') || null], [t('g.created'), fmtDate(r.created)],
            [t('g.owners'), arr(r.owners).length ? list(r.owners) : null], [t('g.model'), r.model || null], [t('g.version'), r.version || null], [t('g.instances'), r.instanceCount ?? null],
            [t('g.guardrails'), r.guardrails === null || r.guardrails === undefined ? null : (r.guardrails === 0 ? h('span', { class: 'state warn' }, t('none')) : String(r.guardrails))],
            [t('g.tools'), r.tools === null && r.dataSources === null ? null : `${r.tools ?? '–'} / ${r.dataSources ?? '–'}`],
            [t('g.permissions'), r.permissions ?? null], [t('g.sharedWith'), r.sharedWith ?? null],
            [t('g.risk'), r.riskLevel ? h('span', { class: r.riskLevel === 'high' ? 'state bad' : r.riskLevel === 'medium' ? 'state warn' : 'muted' }, `${r.riskLevel}${r.riskState ? ` (${r.riskState})` : ''}`) : null],
            [t('g.highRiskPerms'), arr(r.highRiskPermissions).length ? h('span', { class: 'state warn' }, arr(r.highRiskPermissions).join(', ')) : null],
            [t('g.lastActive'), r.lastActive ? `${fmtDate(r.lastActive)}${r.inactiveDays !== null && r.inactiveDays !== undefined ? ` (${t('g.inactiveDays', r.inactiveDays)})` : ''}` : null],
            [t('g.endpoints'), arr(r.endpoints).length ? list(arr(r.endpoints).map(e => `${e.url || '?'}${e.transport ? ` – ${e.transport}` : ''}${e.external ? ` (${t('g.external')})` : ''}`)) : null],
            [t('g.mcpList'), arr(r.mcpServers).length ? list(arr(r.mcpServers).map(m => `${m.name || '?'}${m.kind ? ` – ${m.kind}` : ''}${m.endpoint && m.endpoint !== m.name ? ` – ${m.endpoint}` : ''}`)) : null],
            [t('g.connected'), arr(r.connectedAgents).length ? list(r.connectedAgents) : null], [t('g.channels'), arr(r.channels).length ? arr(r.channels).join(', ') : null],
            [t('g.caPolAgent'), arr(r.caIdentity && r.caIdentity.policies).length ? list(arr(r.caIdentity.policies).map(caPolicyLine)) : t('none')],
            [t('g.caPolUser'), r.caUser ? (arr(r.caUser.policies).length ? list(arr(r.caUser.policies).map(caPolicyLine)) : t('none')) : null]]),
          empty: t('g.none.cloud')
        }));
        const bps = arr(ag.blueprints);
        if (bps.length) {
          main.append(h('h2', null, t('g.blueprints')), dataTable({
            name: 'blueprints', rows: bps, search: r => `${r.name} ${r.appId} ${r.publisher || ''}`,
            columns: [
              { title: t('g.blueprint'), text: r => r.name },
              { title: t('g.bpAppId'), cell: r => h('span', { class: 'mono small' }, r.appId), text: r => r.appId },
              { title: t('g.publisher'), text: r => r.publisher || '–' },
              { title: t('g.agents'), text: r => r.agents }]
          }));
        }
      }
      main.append(warningsBlock(ag.warnings) || '');
    },

    async agentca(main) {
      main.append(h('h1', null, t('c.title')), h('p', { class: 'lede' }, t('c.lede')));
      let ag; try { ag = await loadAgents(); } catch (e) { main.append(noData(e, 'agents')); return; }
      const pols = arr(ag.policies);
      const targetText = (r) => arr(r.targets).map(x => t(`tg.${x.code}`, x.count || x.rule || '')).join('; ') + (r.excludes ? t('c.excludes', r.excludes) : '');
      const resText = (r) => !r.resources ? '–' : (L[`res.${r.resources}`] ? t(`res.${r.resources}`) : t('res.n', r.resources));
      main.append(dataTable({
        name: 'ca-agents', rows: pols, sort: (a, b) => String(a.state).localeCompare(String(b.state)),
        search: r => `${r.name} ${targetText(r)} ${controlsText(r)}`,
        columns: [
          { title: t('c.policy'), text: r => r.name },
          { title: t('c.state'), cell: r => h('span', { class: r.state === 'Enabled' ? 'state good' : r.state === 'ReportOnly' ? 'state warn' : 'muted' }, code('pst', r.state)), text: r => code('pst', r.state) },
          { title: t('c.target'), text: targetText },
          { title: t('c.resources'), text: resText },
          { title: t('c.effect'), text: controlsText },
          { title: t('c.covers'), text: r => t('c.coversN', r.coveredIdentities, r.coveredUsers) }],
        empty: t('c.none')
      }));
      const weak = (ca) => ca && !['Protected', 'NoAgentId', 'UserContext'].includes(ca.status);
      const open = arr(ag.agents).filter(a => (a.agentId && weak(a.caIdentity)) || (a.agentUserId && weak(a.caUser)));
      main.append(h('h2', null, t('c.weak')), h('p', { class: 'muted small' }, t('c.weak.lede')), dataTable({
        name: 'agents-unprotected', rows: open, search: r => `${r.name} ${r.agentId || ''} ${r.agentUserUpn || ''}`,
        columns: [
          { title: t('g.agent'), text: r => r.name },
          { title: t('g.agentId'), cell: r => h('span', { class: 'mono small' }, r.agentId || '–'), text: r => r.agentId },
          { title: t('g.caAgent'), cell: r => caCell(r.caIdentity), text: r => r.caIdentity && code('ca', r.caIdentity.status) },
          { title: t('g.caUser'), cell: r => r.agentUserId ? caCell(r.caUser) : h('span', { class: 'muted' }, '–'), text: r => r.caUser ? code('ca', r.caUser.status) : '' }],
        empty: t('c.allOk')
      }));
    },

    async baseline(main) {
      main.append(h('h1', null, t('b.title')));
      let ep; try { ep = await loadEndpoint(); } catch (e) { main.append(noData(e, 'endpoint')); return; }
      main.append(h('p', { class: 'lede' }, t('b.lede', tx(ep.baselineName) || 'Gapsio', ep.baselineSource === 'custom' ? t('b.src.custom') : t('b.src.default'))));
      const rows = arr(ep.baseline);
      const stClass = s => (s === 'OK' || s === 'Default') ? 'good' : (s === 'NotRelevant' || s === 'NoData') ? '' : (s === 'Inconsistent' ? 'warn' : 'bad');
      main.append(dataTable({
        name: 'baseline', rows, sort: (a, b) => (a.status === 'OK') - (b.status === 'OK') || sevRank(a.severity) - sevRank(b.severity),
        search: r => `${tx(r.title)} ${tx(r.category)} ${r.platform} ${code('st', r.status)}`,
        filters: [
          { label: t('d.platform'), options: [...new Set(rows.map(r => r.platform))].sort(), test: (r, v) => r.platform === v },
          { label: t('b.status'), options: [...new Set(rows.map(r => r.status))].sort(), optionLabel: s => code('st', s), test: (r, v) => r.status === v }],
        columns: [
          { title: t('b.weight'), cell: r => sevCell(r.severity), text: r => code('sev', r.severity) },
          { title: t('b.check'), text: r => tx(r.title) },
          { title: t('d.platform'), text: r => r.platform },
          { title: t('b.target'), text: r => tx(r.expected) },
          { title: t('b.status'), cell: r => h('span', { class: `state ${stClass(r.status)}` }, code('st', r.status)), text: r => code('st', r.status) },
          { title: t('b.devices'), text: r => r.effective ? t('b.devCount', r.effective.good, r.effective.bad) : '–' }],
        detail: r => dl([[t('b.why'), tx(r.rationale)], [t('b.fix'), tx(r.remediation)],
          [t('b.configuredIn'), arr(r.configured).length ? list(arr(r.configured).map(c => `${c.policyName}: ${c.value} – ${c.ok ? t('b.meets') : t('b.deviates')}${c.assigned === false ? t('b.notAssigned') : ''}`)) : t('b.noPolicy')],
          [t('b.setting'), h('span', { class: 'mono' }, r.definitionId || t('b.deviceOnly'))]])
      }));
      if (arr(ep.seenDefenderSettings).length) {
        main.append(h('details', { class: 'warnings' }, h('summary', null, t('b.seen', arr(ep.seenDefenderSettings).length)), h('ul', null, arr(ep.seenDefenderSettings).map(s => h('li', { class: 'mono' }, s)))));
      }
    },

    async purviewdevices(main, params) { return views.purview(main, params, 'devices'); },
    async purviewlicensing(main, params) { return views.purview(main, params, 'licensing'); },
    async purviewaccess(main, params) { return views.purview(main, params, 'access'); },
    async purviewhunting(main, params) { return views.purview(main, params, 'hunting'); },

    async purview(main, params, section = 'overview') {
      const ledes = { overview: 'pv.lede', devices: 'pv.dev.lede', licensing: 'pv.lic.lede', access: 'pv.acc.lede', hunting: 'pv.hunt.lede' };
      const titles = { overview: 'pv.title', devices: 'v.purviewdevices', licensing: 'v.purviewlicensing', access: 'v.purviewaccess', hunting: 'v.purviewhunting' };
      main.append(h('h1', null, t(titles[section])), h('p', { class: 'lede' }, t(ledes[section])));
      let o; try { o = await loadPurview(); } catch (e) { main.append(noData(e, 'purviewpreview')); return; }
      if (!o || !arr(o.results).length) { main.append(h('div', { class: 'empty' }, t('pv.empty'))); return; }
      const s = o.summary || {};
      const byKey = Object.fromEntries(arr(o.results).map(r => [r.key, r]));
      const res = k => arr((byKey[k] || {}).result);
      main.append(h('div', { class: 'facts' },
        h('div', { class: 'fact' }, h('b', null, fmtDate(o.generatedAt)), h('span', null, t('office.probes', num(o.ok || 0), num(o.errors || 0)))),
        h('div', { class: 'fact' }, h('b', null, num(s.capableDevices || 0)), h('span', null, t('pv.capable'))),
        h('div', { class: 'fact' }, h('b', null, num(s.dlpActiveDevices || 0)), h('span', null, t('pv.active'))),
        h('div', { class: 'fact' }, h('b', null, num(s.silentDevices || 0)), h('span', null, t('pv.silent'))),
        h('div', { class: 'fact' }, h('b', null, t(s.auditFeed ? 'pv.feed.on' : 'pv.feed.off')), h('span', null, t('pv.feed')))));
      if (!s.auditFeed) main.append(h('p', { class: 'muted small' }, t('pv.feed.hint')));

      if (section === 'overview') {
        const findings = arr(o.findings);
        if (findings.length) {
          main.append(h('h3', null, t('pv.findings')));
          main.append(dataTable({
            name: 'purview-findings', rows: findings,
            search: f => `${tx(f.title)} ${tx(f.detail)} ${f.severity || ''}`,
            filters: [{ label: t('f.severity'), options: ['Critical', 'High', 'Medium', 'Low'], test: (f, v) => f.severity === v }],
            columns: [
              { title: t('f.severity'), cell: f => sevCell(f.severity), text: f => f.severity || '' },
              { title: t('f.finding'), text: f => tx(f.title) },
              { title: t('f.description'), text: f => tx(f.detail) },
              { title: t('f.recommendation'), text: f => tx(f.recommendation) }
            ]
          }));
        }
        const daily = res('dlp_alerts_daily');
        if (daily.length) {
          const keys = [
            { id: 'High', label: 'High', color: 'var(--sev-hoch)' }, { id: 'Medium', label: 'Medium', color: 'var(--sev-mittel)' },
            { id: 'Low', label: 'Low', color: 'var(--sev-ok)' }, { id: 'Informational', label: 'Info', color: 'var(--muted)' }
          ];
          const byDay = {};
          for (const r of daily) { const d = dayKey(r.day); if (!d) continue; const b = byDay[d] || (byDay[d] = {}); b[r.bucket] = (b[r.bucket] || 0) + Number(r.events || 0); }
          main.append(columnChart({ width: Math.max(420, contentWidth() - 30), title: t('pv.alerts'), buckets: lastDays(30).map(d => ({ id: d, label: dayShort(d), title: dayLong(d), values: byDay[d] || {}, empty: !byDay[d] })), keys }));
        }
        const alerts = res('dlp_alerts');
        if (alerts.length) main.append(dataTable({ name: 'purview-alerts', rows: alerts, search: r => `${r.Title} ${r.Severity}`,
          columns: [{ title: t('f.severity'), text: r => r.Severity || '' }, { title: t('col.title'), text: r => r.Title || '' }, { title: t('pv.events'), text: r => num(r.alerts || 0) }, { title: t('pv.lastDlp'), text: r => fmtDate(r.LastEvent) }] }));
        const behaviors = res('dlp_behaviors');
        if (behaviors.length) {
          main.append(h('h3', null, t('pv.behaviors')), h('p', { class: 'muted small' }, t('pv.behaviors.lede')));
          main.append(dataTable({ name: 'purview-behaviors', rows: behaviors, search: r => `${r.ActionType || ''} ${r.Categories || ''}`,
            columns: [{ title: 'ActionType', text: r => r.ActionType || '–' }, { title: 'Categories', text: r => r.Categories || '–' }, { title: 'Behaviors', text: r => num(r.behaviors || 0) }, { title: 'Users', text: r => num(r.users || 0) }, { title: 'Devices', text: r => num(r.devices || 0) }, { title: t('pv.lastDlp'), text: r => fmtDate(r.LastEvent) }] }));
        }
        main.append(h('p', { class: 'muted small' }, t('pv.dlptool'), ' ', h('a', { href: 'https://gapsio.cloud/tools/dlp-analyzer', target: '_blank', rel: 'noopener noreferrer' }, t('pv.dlptool.link'))));
        main.append(h('h3', null, t('pv.labels')));
        if (o.labels == null) main.append(h('p', { class: 'muted small' }, t('pv.labels.na')));
        else main.append(dataTable({ name: 'purview-labels', rows: arr(o.labels), search: l => `${l.name} ${l.parent}`,
          columns: [{ title: 'Label', text: l => (l.parent ? `${l.parent} / ` : '') + (l.name || '') }, { title: 'Sensitivity', text: l => String(l.sensitivity ?? '') }, { title: 'Active', text: l => String(l.isActive ?? '') }, { title: 'Formats', text: l => arr(l.contentFormats).join(', ') }] }));
        if (arr(o.notes).length) main.append(h('details', { class: 'warnings' }, h('summary', null, t('pv.notes')), h('ul', null, arr(o.notes).map(n => h('li', null, n)))));
        if (arr(o.warnings).length) main.append(h('details', { class: 'warnings' }, h('summary', null, `Warnings (${arr(o.warnings).length})`), h('ul', null, arr(o.warnings).map(n => h('li', { class: 'small' }, n)))));
        return;
      }

      if (section === 'devices') {
        main.append(dataTable({
          name: 'purview-devices', rows: arr(o.devices),
          sort: (a, b) => (a.dlpActive === b.dlpActive ? 0 : a.dlpActive ? 1 : -1) || String(a.device).localeCompare(String(b.device)),
          search: d => `${d.device} ${d.platform} ${arr(d.operations).join(' ')}`,
          filters: [{ label: t('pv.dlpState'), options: [t('pv.yes'), t('pv.no')], test: (d, v) => (d.dlpActive ? t('pv.yes') : t('pv.no')) === v }],
          columns: [
            { title: t('pv.device'), text: d => d.device },
            { title: t('pv.platform'), text: d => `${d.platform || ''} ${d.osVersion || ''}`.trim() },
            { title: t('pv.lastSeen'), text: d => fmtDate(d.lastSeen) },
            { title: t('pv.dlpState'), cell: d => h('span', { class: `sev sev-${d.dlpActive ? 'Low' : 'Medium'}` }, d.dlpActive ? t('pv.yes') : t('pv.no')), text: d => d.dlpActive ? t('pv.yes') : t('pv.no') },
            { title: t('pv.events'), text: d => num(d.dlpEvents || 0) },
            { title: t('pv.lastDlp'), text: d => d.dlpLast ? fmtDate(d.dlpLast) : '–' },
            { title: t('pv.ops'), text: d => arr(d.operations).join(', ') }
          ]
        }));
        const plat = res('devices_platform');
        if (plat.length) main.append(h('h3', null, t('pv.platform')), dataTable({ name: 'purview-platforms', rows: plat,
          columns: [{ title: t('pv.platform'), text: r => r.OSPlatform }, { title: 'Onboarded', text: r => num(r.devices || 0) }, { title: t('pv.capable'), text: r => num(r.capable || 0) }] }));
        return;
      }

      if (section === 'licensing') {
        const lic = o.licensing;
        if (!lic) { main.append(h('p', { class: 'muted' }, t('pv.empty'))); return; }
        main.append(h('div', { class: 'facts' }, ...Object.entries(lic.users || {}).map(([k, v]) => h('div', { class: 'fact' }, h('b', null, v == null ? '–' : num(v)), h('span', null, t(`pv.u.${k}`))))));
        main.append(dataTable({
          name: 'purview-capabilities', rows: arr(lic.capabilities),
          search: c => `${c.label} ${arr(c.sources).map(x => x.skuPartNumber).join(' ')}`,
          filters: [{ label: t('pv.licensed'), options: ['✓', '✗'], test: (c, v) => (c.licensed ? '✓' : '✗') === v }],
          columns: [
            { title: t('pv.cap'), text: c => c.label },
            { title: t('pv.licensed'), cell: c => h('span', { class: `sev sev-${c.licensed ? 'Low' : 'High'}` }, c.licensed ? '✓' : '✗'), text: c => c.licensed ? '✓' : '✗' },
            { title: t('pv.units'), text: c => c.licensed ? `${num(c.consumed)}/${num(c.enabled)}` : '–' },
            { title: t('pv.skus'), text: c => arr(c.sources).map(x => `${x.skuPartNumber} (${num(x.consumed)}/${num(x.enabled)}): ${arr(x.plans).join(', ')}`).join(' · ') }
          ]
        }));
        return;
      }

      if (section === 'access') {
        main.append(dataTable({
          name: 'purview-roles', rows: arr(o.roles),
          search: r => `${r.role} ${r.principal} ${r.upn}`,
          filters: [
            { label: t('pv.role'), options: [...new Set(arr(o.roles).map(r => r.role))], test: (r, v) => r.role === v },
            { label: t('pv.assignment'), options: ['active', 'eligible'], test: (r, v) => r.assignment === v }
          ],
          columns: [
            { title: t('pv.role'), text: r => r.role },
            { title: t('pv.principal'), text: r => r.upn || r.principal || '' },
            { title: t('pv.type'), text: r => r.type || '' },
            { title: t('pv.assignment'), text: r => r.assignment },
            { title: t('pv.scope'), text: r => r.scope }
          ]
        }));
        return;
      }

      // hunting
      for (const r of arr(o.results).filter(r => !['devices_capable', 'devices_platform', 'dlp_alerts_daily'].includes(r.key))) {
        const rowsIn = arr(r.result);
        main.append(h('h3', null, r.title), h('p', { class: 'muted small' }, `${r.workload} · ${r.status === 'ok' ? `${num(rowsIn.length)} ${t('pv.rows')}` : `error: ${r.error || ''}`}`));
        if (!rowsIn.length) continue;
        const cols = Object.keys(rowsIn[0]);
        main.append(dataTable({ name: `purview-h-${r.key}`, rows: rowsIn, search: x => cols.map(c => String(x[c] ?? '')).join(' '),
          columns: cols.map(c => ({ title: c, text: x => { const v = x[c]; return Array.isArray(v) ? v.join(', ') : (/^(LastEvent|FirstEvent|LastSeen|Timestamp|day)$/i.test(c) ? fmtDate(v) : String(v ?? '')); } })) }));
      }
    },

    async officeantiphish(main, params) { return views.officepreview(main, params, 'antiphish'); },
    async officepolicymap(main, params) { return views.officepreview(main, params, 'policymap'); },
    async officebaseline(main, params) { return views.officepreview(main, params, 'baseline'); },
    async officechanges(main, params) { return views.officepreview(main, params, 'changes'); },
    async officequarantine(main, params) { return views.officepreview(main, params, 'quarantine'); },
    async officeteams(main, params) { return views.officepreview(main, params, 'teams'); },
    async officeworkloads(main, params) { return views.officepreview(main, params, 'workloads'); },

    async officepreview(main, params, section = 'overview') {
      const pages = { baseline: ['ob.page.title', 'ob.lede'], antiphish: ['ap.page.title', 'ap.lede'], policymap: ['pm.page.title', 'office.policyMap.lede'], changes: ['oc.page.title', 'oc.lede'], quarantine: ['oq.page.title', 'oq.lede'], teams: ['ot.page.title', 'ot.lede'], workloads: ['ow.page.title', 'ow.lede'] };
      const page = pages[section] || ['office.title', 'office.lede'];
      main.append(h('h1', null, t(page[0])), h('p', { class: 'lede' }, t(page[1])));
      let o; try { o = await loadOfficePreview(); } catch (e) { main.append(noData(e, 'officepreview')); return; }
      const rows = arr(o.results);
      if (!rows.length) { main.append(h('div', { class: 'empty' }, t('office.empty'))); return; }
      if (!o.schema || o.schema < 6) main.append(h('p', { class: 'muted small' }, t('om.oldData')));
      const fact = (b, s) => h('div', { class: 'fact' }, h('b', null, b), h('span', null, s));
      main.append(h('div', { class: 'facts' },
        fact(fmtDate(o.generatedAt), t('office.collected')), fact(t('office.window', num(o.windowDays || 0)), t('office.probes', num(o.ok || 0), num(o.errors || 0)))));
      if (section === 'antiphish') { renderAntiPhish(main, o, params); return; }
      if (section === 'policymap') { renderPolicyMap(main, rows); return; }
      if (section === 'baseline') { renderMailPolicies(main, o); return; }

      const byKey = Object.fromEntries(rows.map(r => [r.key, r]));
      const okRow = k => byKey[k] && byKey[k].status === 'ok';
      const one = k => okRow(k) ? (arr(byKey[k].result)[0] || {}) : null;   // null: the probe failed or is missing – never shown as 0
      const many = k => okRow(k) ? arr(byKey[k].result) : [];
      const val = (k, f) => { const x = one(k); return x === null ? '–' : num(x[f] || 0); };
      const probeTitle = r => L[`op.${r.key}`] ? t(`op.${r.key}`) : (r.title || r.key);
      // A page whose probes did not run says why (unavailable in the tenant, or failed) instead of showing zeros
      const pageState = (keys) => {
        const bad = keys.map(k => byKey[k]).filter(r => !r || r.status !== 'ok');
        if (!bad.length) return true;
        const unavailable = bad.every(r => r && r.status === 'unavailable');
        main.append(h('div', { class: 'warnings' }, unavailable ? t('om.unavailable.box') : h('ul', null, bad.map(r => h('li', { class: 'small' }, r ? `${probeTitle(r)}: ${r.error || ''}` : t('om.oldData'))))));
        return bad.length < keys.length;
      };
      if (section === 'changes') { if (pageState(['policy_changes'])) renderOfficeChanges(main, o); else if (o.policyChanges && arr(o.policyChanges.changes).length) renderOfficeChanges(main, o); return; }
      if (section === 'quarantine') {
        if (!pageState(['quarantine_actions', 'quarantine_released'])) return;
        const qa = one('quarantine_actions'), qr = one('quarantine_released');
        const threat = qr === null ? '–' : num((qr.phish || 0) + (qr.malware || 0));
        main.append(h('div', { class: 'facts' }, fact(val('quarantine_actions', 'released'), t('oq.kpi.released')), fact(threat, t('oq.kpi.threat')),
          fact(val('quarantine_actions', 'requested'), t('oq.kpi.requested')), fact(val('quarantine_actions', 'denied'), t('oq.kpi.denied')), fact(val('quarantine_actions', 'deleted'), t('oq.kpi.deleted'))));
        if (qr && qr.releases) main.append(h('p', { class: 'muted small' }, t('oq.matched', num(qr.matched || 0), num(qr.releases || 0))));
        const who = many('quarantine_releasers');
        main.append(h('h2', null, t('oq.releasers')));
        main.append(dataTable({
          name: 'office-quarantine', rows: who, sort: (a, b) => ((b.phish || 0) + (b.malware || 0)) - ((a.phish || 0) + (a.malware || 0)) || (b.releases || 0) - (a.releases || 0), search: r => `${r.Actor || ''}`,
          columns: [
            { title: t('oq.col.actor'), text: r => r.Actor || '–' }, { title: t('oq.col.releases'), text: r => num(r.releases) },
            { title: t('oq.col.phish'), cell: r => r.phish ? h('b', { class: 'bad' }, num(r.phish)) : '0', text: r => String(r.phish || 0) },
            { title: t('oq.col.malware'), cell: r => r.malware ? h('b', { class: 'bad' }, num(r.malware)) : '0', text: r => String(r.malware || 0) },
            { title: t('oq.col.last'), text: r => fmtDate(r.lastRelease) }],
          empty: qa && qa.events ? t('om.none') : t('oq.none')
        }));
        main.append(h('p', { class: 'muted small' }, t('oq.note')));
        return;
      }
      if (section === 'teams') {
        if (!pageState(['teams_threats', 'teams_post_delivery'])) return;
        const tp = one('teams_post_delivery');
        const teamsClicks = many('safelinks_by_workload').filter(r => String(r.Workload || '').toLowerCase() === 'teams').reduce((n, r) => n + Number(r.clickedThrough || 0), 0);
        main.append(h('div', { class: 'facts' }, fact(val('teams_threats', 'threats'), t('ot.kpi.threats')), fact(val('teams_threats', 'blocked'), t('ot.kpi.blocked')), fact(val('teams_threats', 'delivered'), t('ot.kpi.delivered')),
          fact(val('teams_threats', 'stillThere'), t('ot.kpi.still')), fact(tp === null ? '–' : num((tp.phishZap || 0) + (tp.malwareZap || 0)), t('ot.kpi.zap')), fact(okRow('safelinks_by_workload') ? num(teamsClicks) : '–', t('ot.kpi.clicks'))));
        const senders = many('teams_threat_senders');
        main.append(h('h2', null, t('ot.senders')));
        main.append(dataTable({
          name: 'office-teams-senders', rows: senders, sort: (a, b) => (b.messages || 0) - (a.messages || 0), search: r => `${r.SenderEmailAddress || ''} ${r.ThreatTypes || ''}`,
          columns: [
            { title: t('ot.col.sender'), text: r => r.SenderEmailAddress || '–' }, { title: t('ot.col.type'), text: r => r.SenderType || '–' }, { title: t('om.col.threatType'), text: r => r.ThreatTypes || '–' },
            { title: t('om.col.messages'), text: r => num(r.messages) },
            { title: t('om.col.delivered'), cell: r => r.delivered ? h('b', { class: 'bad' }, num(r.delivered)) : '0', text: r => String(r.delivered || 0) },
            { title: t('ot.col.external'), text: r => num(r.external) }, { title: t('ot.col.last'), text: r => fmtDate(r.lastSeen) }],
          empty: t('ot.none')
        }));
        const domains = many('teams_url_domains');
        if (domains.length) {
          main.append(h('h2', null, t('ot.domains')));
          main.append(dataTable({
            name: 'office-teams-domains', rows: domains, sort: (a, b) => (b.messages || 0) - (a.messages || 0), search: r => `${r.UrlDomain || ''} ${r.ThreatTypes || ''}`,
            columns: [
              { title: t('ot.col.domain'), cell: r => h('span', { class: 'mono' }, r.UrlDomain || '–'), text: r => r.UrlDomain || '–' }, { title: t('om.col.threatType'), text: r => r.ThreatTypes || '–' },
              { title: t('ot.col.urls'), text: r => num(r.urls) }, { title: t('om.col.messages'), text: r => num(r.messages) }]
          }));
        }
        main.append(h('p', { class: 'muted small' }, t('ot.note')));
        return;
      }
      if (section === 'workloads') {
        const s = o.summary || {};
        const spo = one('spo_malware'), att = one('email_risky_attachments'), outb = one('outbound_threats'), clk = one('click_then_endpoint');
        const spoFiles = many('spo_malware_files'), chains = many('click_then_endpoint_list'), campaigns = many('url_cross_workload'), outSenders = many('outbound_threat_senders'), topAtt = many('email_risky_attachments_top');
        main.append(h('div', { class: 'facts' },
          fact(spo === null ? '–' : num(spo.detections || 0), t('ow.kpi.spo')),
          fact(s.spoMalwareExposed == null ? '–' : num(s.spoMalwareExposed), t('ow.kpi.exposed')),
          fact(att === null ? '–' : num(att.execOrLure || 0), t('ow.kpi.attach')),
          fact(outb === null ? '–' : num(outb.messages || 0), t('ow.kpi.outbound')),
          fact(clk === null ? '–' : num(clk.chains || 0), t('ow.kpi.chains')),
          fact(okRow('url_cross_workload') ? num(campaigns.length) : '–', t('ow.kpi.domains'))));
        main.append(h('h2', null, t('ow.spo')), h('p', { class: 'lede' }, t('ow.spo.lede')));
        if (!okRow('spo_malware_files')) pageState(['spo_malware_files']);
        else main.append(dataTable({
          name: 'office-spo-files', rows: spoFiles, sort: (a, b) => ((b.downloads || 0) + (b.shares || 0)) - ((a.downloads || 0) + (a.shares || 0)) || (b.detections || 0) - (a.detections || 0),
          search: r => `${r.FileName || ''} ${r.Site || ''} ${r.Application || ''}`,
          columns: [
            { title: t('ow.col.file'), text: r => r.FileName || '–' },
            { title: t('ow.col.app'), text: r => r.Application || '–' },
            { title: t('ow.col.site'), cell: r => h('span', { class: 'mono small' }, r.Site || '–'), text: r => r.Site || '–' },
            { title: t('ow.col.downloads'), cell: r => r.downloads ? h('b', { class: 'bad' }, num(r.downloads)) : '0', text: r => String(r.downloads || 0) },
            { title: t('ow.col.shares'), cell: r => r.shares ? h('b', { class: 'bad' }, num(r.shares)) : '0', text: r => String(r.shares || 0) },
            { title: t('ot.col.last'), text: r => fmtDate(r.lastSeen) }],
          empty: t('ow.spo.none')
        }));
        main.append(h('h2', null, t('ow.chains')), h('p', { class: 'lede' }, t('ow.chains.lede')));
        if (!okRow('click_then_endpoint_list')) pageState(['click_then_endpoint_list']);
        else main.append(dataTable({
          name: 'office-click-chains', rows: chains, sort: (a, b) => String(b.AlertTime || '').localeCompare(String(a.AlertTime || '')),
          search: r => `${r.User || ''} ${r.DeviceName || ''} ${r.AlertTitle || ''} ${r.Url || ''}`,
          columns: [
            { title: t('ow.col.user'), text: r => r.User || '–' },
            { title: t('f.device'), text: r => r.DeviceName || '–' },
            { title: t('ow.col.alert'), text: r => r.AlertTitle || '–' },
            { title: t('f.severity'), cell: r => sevCell(r.AlertSeverity), text: r => r.AlertSeverity || '–' },
            { title: t('ow.col.source'), text: r => r.ServiceSource || r.Workload || '–' },
            { title: t('ow.col.alertTime'), text: r => fmtDate(r.AlertTime) }],
          empty: t('ow.chains.none')
        }));
        main.append(h('h2', null, t('ow.campaigns')), h('p', { class: 'lede' }, t('ow.campaigns.lede')));
        if (!okRow('url_cross_workload')) pageState(['url_cross_workload']);
        else main.append(dataTable({
          name: 'office-cross-domains', rows: campaigns, sort: (a, b) => ((b.emailMessages || 0) + (b.teamsMessages || 0)) - ((a.emailMessages || 0) + (a.teamsMessages || 0)),
          search: r => `${r.UrlDomain || ''}`,
          columns: [
            { title: t('ot.col.domain'), cell: r => h('span', { class: 'mono' }, r.UrlDomain || '–'), text: r => r.UrlDomain || '–' },
            { title: t('ow.col.mailMsgs'), text: r => num(r.emailMessages || 0) },
            { title: t('ow.col.teamsMsgs'), text: r => num(r.teamsMessages || 0) },
            { title: t('om.col.delivered'), cell: r => ((r.emailDelivered || 0) + (r.teamsDelivered || 0)) ? h('b', { class: 'bad' }, num((r.emailDelivered || 0) + (r.teamsDelivered || 0))) : '0', text: r => String((r.emailDelivered || 0) + (r.teamsDelivered || 0)) },
            { title: t('ot.col.last'), text: r => fmtDate(r.lastSeen) }],
          empty: t('ow.campaigns.none')
        }));
        main.append(h('h2', null, t('ow.outbound')), h('p', { class: 'lede' }, t('ow.outbound.lede')));
        if (!okRow('outbound_threat_senders')) pageState(['outbound_threat_senders']);
        else main.append(dataTable({
          name: 'office-outbound-senders', rows: outSenders, sort: (a, b) => (b.messages || 0) - (a.messages || 0),
          search: r => `${r.SenderFromAddress || ''}`,
          columns: [
            { title: t('ot.col.sender'), text: r => r.SenderFromAddress || '–' },
            { title: t('oq.col.phish'), cell: r => r.phish ? h('b', { class: 'bad' }, num(r.phish)) : '0', text: r => String(r.phish || 0) },
            { title: t('oq.col.malware'), cell: r => r.malware ? h('b', { class: 'bad' }, num(r.malware)) : '0', text: r => String(r.malware || 0) },
            { title: t('ow.col.spam'), text: r => num(r.spam || 0) },
            { title: t('om.col.delivered'), text: r => num(r.delivered || 0) },
            { title: t('ot.col.last'), text: r => fmtDate(r.lastSeen) }],
          empty: t('ow.outbound.none')
        }));
        main.append(h('h2', null, t('ow.attach')), h('p', { class: 'lede' }, t('ow.attach.lede')));
        if (!okRow('email_risky_attachments_top')) pageState(['email_risky_attachments_top']);
        else main.append(dataTable({
          name: 'office-risky-attachments', rows: topAtt, sort: (a, b) => (b.attachments || 0) - (a.attachments || 0),
          search: r => `${r.ext || ''}`,
          columns: [
            { title: t('ow.col.ext'), cell: r => h('span', { class: 'mono' }, r.ext ? `.${r.ext}` : '–'), text: r => r.ext ? `.${r.ext}` : '–' },
            { title: t('ow.col.attachments'), text: r => num(r.attachments || 0) },
            { title: t('om.col.messages'), text: r => num(r.messages || 0) },
            { title: t('om.col.recipients'), text: r => num(r.recipients || 0) },
            { title: t('om.col.withThreat'), cell: r => r.withThreat ? h('b', { class: 'bad' }, num(r.withThreat)) : '0', text: r => String(r.withThreat || 0) }],
          empty: t('ow.attach.none')
        }));
        main.append(h('p', { class: 'muted small' }, t('ow.note')));
        return;
      }
      const pd = one('post_delivery');
      main.append(h('div', { class: 'facts' },
        fact(val('threat_in_inbox', 'inInbox'), t('om.kpi.inbox')), fact(val('threat_allowed', 'messages'), t('om.kpi.allowed')),
        fact(val('safelinks_clicks', 'clickedThrough'), t('om.kpi.clicks')), fact(val('own_domain_spoof', 'dmarcFailDelivered'), t('om.kpi.spoof')),
        fact(pd === null ? '–' : num((pd.phishZap || 0) + (pd.malwareZap || 0)), t('om.kpi.zap'))));
      const qrel = one('quarantine_released'), pch = one('policy_changes');
      main.append(h('div', { class: 'facts' },
        fact(val('teams_threats', 'stillThere'), h('a', { href: '#/officeteams' }, t('om.kpi.teams'))),
        fact(qrel === null ? '–' : num((qrel.phish || 0) + (qrel.malware || 0)), h('a', { href: '#/officequarantine' }, t('om.kpi.quarantine'))),
        fact(pch === null ? '–' : num(pch.weakened30d || 0), h('a', { href: '#/officechanges' }, t('om.kpi.weakened')))));
      main.append(h('div', { class: 'facts' },
        fact(val('spo_malware', 'files'), h('a', { href: '#/officeworkloads' }, t('om.kpi.spo'))),
        fact(val('email_risky_attachments', 'execOrLure'), h('a', { href: '#/officeworkloads' }, t('om.kpi.attachments'))),
        fact(val('outbound_threats', 'messages'), h('a', { href: '#/officeworkloads' }, t('om.kpi.outbound'))),
        fact(val('click_then_endpoint', 'chains'), h('a', { href: '#/officeworkloads' }, t('om.kpi.chains')))));
      const failed = rows.filter(r => r.status !== 'ok' && r.status !== 'unavailable');
      if (failed.length) main.append(h('details', { class: 'warnings', open: true }, h('summary', null, t('om.failedN', failed.length)),
        h('ul', null, failed.map(r => h('li', { class: 'small' }, `${probeTitle(r)}: ${r.error || ''}`)))));
      const unavailable = rows.filter(r => r.status === 'unavailable');
      if (unavailable.length) main.append(h('details', { class: 'warnings' }, h('summary', null, t('om.unavailableN', unavailable.length)),
        h('ul', null, unavailable.map(r => h('li', { class: 'small' }, `${probeTitle(r)}: ${r.error || ''}`)))));

      const findings = arr(o.findings);
      main.append(h('h2', null, t('office.findings')));
      main.append(dataTable({
        name: 'office-preview-findings', rows: findings, sort: (a, b) => sevRank(a.severity) - sevRank(b.severity),
        search: f => `${tx(f.title)} ${tx(f.detail)}`,
        filters: [{ label: t('f.severity'), options: SEV, optionLabel: s => code('sev', s), test: (f, v) => f.severity === v }],
        columns: [
          { title: t('f.severity'), cell: f => sevCell(f.severity), text: f => code('sev', f.severity) },
          { title: t('f.finding'), text: f => tx(f.title) },
          { title: t('f.description'), text: f => tx(f.detail) },
          { title: t('f.recommendation'), text: f => tx(f.recommendation) }],
        empty: t('om.findings.none')
      }));
      main.append(h('p', null, `${t('om.more')}: `, ...['officeantiphish', 'officepolicymap', 'officebaseline', 'officechanges', 'officequarantine', 'officeteams', 'officeworkloads'].flatMap((v, i) => [i ? ' · ' : '', h('a', { href: `#/${v}` }, t(`v.${v}`))])));

      const threatTrend = many('threat_trend_daily'), actionTrend = many('action_trend_daily');
      if (threatTrend.length || actionTrend.length) {
        main.append(h('h2', null, t('om.trends')));
        const days = lastDays(30);
        const threatKeys = [
          { id: 'Phish', label: 'Phish', color: 'var(--sev-hoch)' }, { id: 'Malware', label: 'Malware', color: 'var(--sev-krit)' },
          { id: 'Spam', label: 'Spam', color: 'var(--sev-mittel)' }, { id: 'Other', label: t('om.other'), color: 'var(--muted)' }];
        const actionKeys = [
          { id: 'Block', label: t('om.out.block'), color: 'var(--sev-krit)' }, { id: 'Quarantine', label: t('om.out.quarantine'), color: 'var(--sev-hoch)' },
          { id: 'Junk', label: t('om.out.junk'), color: 'var(--sev-mittel)' }, { id: 'Allow', label: t('om.out.delivered'), color: 'var(--sev-ok)' },
          { id: 'Other', label: t('om.other'), color: 'var(--muted)' }];
        const buckets = (rowsIn) => {
          const byDay = {};
          for (const r of rowsIn) { const d = dayKey(r.day); if (!d) continue; const b = byDay[d] || (byDay[d] = {}); b[r.bucket] = (b[r.bucket] || 0) + Number(r.events || 0); }
          return days.map(d => ({ id: d, label: dayShort(d), title: dayLong(d), values: byDay[d] || {}, empty: !byDay[d] }));
        };
        if (threatTrend.length) main.append(columnChart({ width: Math.max(420, contentWidth() - 30), title: t('office.chart.threat'), buckets: buckets(threatTrend), keys: threatKeys }));
        if (actionTrend.length) main.append(columnChart({ width: Math.max(420, contentWidth() - 30), title: t('om.chart.outcomes'), buckets: buckets(actionTrend), keys: actionKeys }));
      }

      const allows = many('threat_allowed_policies');
      if (allows.length) {
        main.append(h('h2', null, t('om.allows')), h('p', { class: 'lede' }, t('om.allows.lede')));
        main.append(dataTable({
          name: 'office-allows', rows: allows, sort: (a, b) => (b.messages || 0) - (a.messages || 0), search: r => `${r.Policy || ''} ${r.Level || ''}`,
          columns: [
            { title: t('x.policy'), text: r => r.Policy || t('om.unnamed') },
            { title: t('om.col.level'), text: r => code('oml', r.Level) },
            { title: t('om.col.threats'), text: r => num(r.messages) },
            { title: t('om.col.delivered'), cell: r => r.delivered ? h('b', { class: 'bad' }, num(r.delivered)) : '0', text: r => String(r.delivered || 0) },
            { title: t('om.col.recipients'), text: r => num(r.recipients) }]
        }));
      }
      const wl = many('safelinks_by_workload');
      if (wl.length) {
        main.append(h('h2', null, t('om.safelinks')));
        main.append(dataTable({
          name: 'office-safelinks', rows: wl, search: r => `${r.Workload || ''}`,
          columns: [
            { title: t('om.col.workload'), text: r => r.Workload || '–' }, { title: t('om.col.clicks'), text: r => num(r.clicks) },
            { title: t('om.col.threatClicks'), text: r => num(r.threatClicks) },
            { title: t('om.col.clickedThrough'), cell: r => r.clickedThrough ? h('b', { class: 'bad' }, num(r.clickedThrough)) : '0', text: r => String(r.clickedThrough || 0) }]
        }));
      }
      const themes = many('threat_themes');
      if (themes.length) {
        main.append(h('h2', null, t('om.themes')));
        main.append(dataTable({
          name: 'office-themes', rows: themes, sort: (a, b) => (b.events || 0) - (a.events || 0), search: r => `${r.ThreatTypes || ''} ${r.ThreatClassification || ''}`,
          columns: [
            { title: t('om.col.threatType'), text: r => r.ThreatTypes || '–' }, { title: t('om.col.classification'), text: r => r.ThreatClassification || '–' },
            { title: t('om.col.messages'), text: r => num(r.events) }, { title: t('om.col.delivered'), text: r => num(r.delivered) }, { title: t('om.col.recipients'), text: r => num(r.recipients) }]
        }));
      }

      // Every probe with its status, what it means and a link into Advanced Hunting
      const drill = {
        threat_in_inbox: 'EmailEvents | where Timestamp > ago(30d) | where EmailDirection == "Inbound" | where ThreatTypes has "Phish" or ThreatTypes has "Malware" | where tolower(LatestDeliveryLocation) startswith "inbox" | project Timestamp, RecipientEmailAddress, SenderFromAddress, Subject, ThreatTypes, DetectionMethods, DeliveryLocation, LatestDeliveryLocation, OrgLevelPolicy, UserLevelPolicy, NetworkMessageId | order by Timestamp desc',
        threat_allowed: 'EmailEvents | where Timestamp > ago(30d) | where EmailDirection == "Inbound" | where ThreatTypes has "Phish" or ThreatTypes has "Malware" | where tolower(OrgLevelAction) has "allow" or tolower(UserLevelAction) has "allow" | project Timestamp, RecipientEmailAddress, SenderFromAddress, Subject, ThreatTypes, DeliveryAction, OrgLevelAction, OrgLevelPolicy, UserLevelAction, UserLevelPolicy, NetworkMessageId | order by Timestamp desc',
        safelinks_clicks: 'UrlClickEvents | where Timestamp > ago(30d) | where IsClickedThrough == true | project Timestamp, AccountUpn, Url, Workload, ActionType, ThreatTypes | order by Timestamp desc',
        own_domain_spoof: 'let own = EmailEvents | where Timestamp > ago(30d) | where EmailDirection in ("Outbound", "Intra-org") | summarize by Domain = tolower(SenderFromDomain); EmailEvents | where Timestamp > ago(30d) | where EmailDirection == "Inbound" | where tolower(SenderFromDomain) in (own) | where tolower(AuthenticationDetails) matches regex "dmarc\\"?\\\\s*[:=]\\\\s*\\"?fail" | project Timestamp, RecipientEmailAddress, SenderFromAddress, SenderMailFromAddress, SenderIPv4, Subject, DeliveryAction, AuthenticationDetails, Connectors | order by Timestamp desc',
        post_delivery: 'EmailPostDeliveryEvents | where Timestamp > ago(30d) | summarize count() by ActionType, ActionTrigger, ActionResult',
        spo_malware: 'CloudAppEvents | where Timestamp > ago(30d) | where Application in ("Microsoft SharePoint Online", "Microsoft OneDrive for Business", "Microsoft Teams") | where ActionType == "FileMalwareDetected" | project Timestamp, Application, AccountDisplayName, RawEventData | order by Timestamp desc',
        email_risky_attachments: 'EmailAttachmentInfo | where Timestamp > ago(30d) | join kind=inner (EmailEvents | where Timestamp > ago(30d) | where EmailDirection == "Inbound" and DeliveryAction =~ "Delivered") on NetworkMessageId | extend ext = tolower(extract("\\\\.([a-z0-9]+)$", 1, FileName)) | where ext in ("html", "htm", "svg", "iso", "img", "vhd", "vhdx", "lnk", "one", "hta", "js", "vbs", "ps1", "bat", "cmd", "scr", "exe", "dll", "msi", "docm", "xlsm", "pptm") | project Timestamp, RecipientEmailAddress, SenderFromAddress, FileName, ext, ThreatTypes | order by Timestamp desc',
        outbound_threats: 'EmailEvents | where Timestamp > ago(30d) | where EmailDirection == "Outbound" | where ThreatTypes has "Phish" or ThreatTypes has "Malware" or ThreatTypes has "Spam" | project Timestamp, SenderFromAddress, RecipientEmailAddress, Subject, ThreatTypes, DeliveryAction | order by Timestamp desc',
        click_then_endpoint: 'UrlClickEvents | where Timestamp > ago(30d) | where isnotempty(ThreatTypes) and (IsClickedThrough == true or ActionType =~ "ClickAllowed") | project ClickTime = Timestamp, User = tolower(AccountUpn), Workload, ThreatTypes, Url | join kind=inner (AlertEvidence | where Timestamp > ago(30d) | project AlertId, User = tolower(AccountUpn), DeviceName | join kind=inner (AlertInfo | where Timestamp > ago(30d) | where Severity in ("High", "Medium") | project AlertId, Title, Severity, AlertTime = Timestamp) on AlertId) on User | where AlertTime between (ClickTime .. (ClickTime + 24h)) | order by AlertTime desc'
      };
      const resultText = (r) => {
        if (r.status === 'unavailable') return t('office.status.unavailable');
        if (r.status !== 'ok') return t('om.failed');
        const x = arr(r.result)[0];
        if (!x) return t('office.result.noData');
        const n = f => num(x[f] || 0);
        switch (r.key) {
          case 'threat_in_inbox': return t('or.threat_in_inbox', n('inInbox'), n('messages'), n('deliveredThenRemoved'));
          case 'threat_allowed': return t('or.threat_allowed', n('messages'), n('delivered'), n('byOrgPolicy'), n('byMailboxPolicy'));
          case 'safelinks_clicks': return t('or.safelinks_clicks', n('clicks'), n('threatClicks'), n('clickedThrough'));
          case 'own_domain_spoof': return t('or.own_domain_spoof', n('messages'), n('dmarcFail'), n('dmarcFailDelivered'));
          case 'post_delivery': return t('or.post_delivery', n('phishZap'), n('malwareZap'), n('manual'));
          case 'teams_threats': return t('or.teams_threats', n('threats'), n('blocked'), n('delivered'), n('stillThere'));
          case 'teams_post_delivery': return t('or.teams_post_delivery', n('phishZap'), n('malwareZap'), n('manual'));
          case 'quarantine_actions': return t('or.quarantine_actions', n('released'), n('requested'), n('denied'), n('deleted'));
          case 'quarantine_released': return t('or.quarantine_released', n('releases'), n('matched'), n('phish'), n('malware'));
          case 'policy_changes': return t('or.policy_changes', n('changes30d'), n('weakened30d'), n('tracked'));
          case 'spo_malware': return t('or.spo_malware', n('detections'), n('files'), n('sharepoint'), n('onedrive'), n('teams'));
          case 'email_risky_attachments': return t('or.email_risky_attachments', n('execOrLure'), n('macroOffice'), n('messages'), n('withThreat'));
          case 'outbound_threats': return t('or.outbound_threats', n('messages'), n('phish'), n('malware'), n('spam'), n('senders'));
          case 'click_then_endpoint': return t('or.click_then_endpoint', n('chains'), n('highAlerts'), n('users'), n('devices'));
          case 'licensing_context': return t('or.licensing', n('mdoUsers'), n('mdoP2Consumed'), n('mdoP1Consumed'));
          case 'antiphish_policy_changes': return t('office.result.apChanges', n('rows'), n('newChanges'), n('tracked'));
          case 'antiphish_outcomes': return t('office.result.apOutcomes', n('rows'), n('days'), n('policies'));
          default: return t('or.rows', num(arr(r.result).length));
        }
      };
      const probeStatus = r => r.status === 'ok' ? 'ok' : r.status === 'unavailable' ? 'unavailable' : 'error';
      main.append(h('h2', null, t('om.probes')), h('p', { class: 'lede' }, t('om.probes.lede')));
      main.append(dataTable({
        name: 'office-preview', rows,
        search: r => `${probeTitle(r)} ${r.workload || ''} ${r.error || ''}`,
        filters: [{ label: t('x.status'), options: ['ok', 'unavailable', 'error'], optionLabel: s => t(`office.status.${s}`), test: (r, v) => probeStatus(r) === v }],
        columns: [
          { title: t('office.probe'), text: probeTitle },
          { title: t('office.workload'), text: r => r.workload || '–' },
          { title: t('x.status'), cell: r => h('span', { class: probeStatus(r) === 'unavailable' ? 'muted' : `state ${r.status === 'ok' ? 'good' : 'bad'}` }, t(`office.status.${probeStatus(r)}`)), text: r => t(`office.status.${probeStatus(r)}`) },
          { title: t('office.result'), text: resultText }],
        detail: r => h('div', null,
          dl([
            [t('office.whatMeans'), L[`og.${r.key}.why`] ? t(`og.${r.key}.why`) : null],
            [t('office.nextStep'), L[`og.${r.key}.next`] ? t(`og.${r.key}.next`) : null],
            [t('error', ''), r.status !== 'ok' ? (r.error || t('om.failed')) : null]]),
          drill[r.key] ? h('p', null, h('a', { href: `https://security.microsoft.com/v2/advanced-hunting?query=${encodeURIComponent(drill[r.key])}`, target: '_blank', rel: 'noopener noreferrer' }, t('office.openDefender'))) : null)
      }));
      main.append(h('p', { class: 'muted small' }, t('om.note')));
      if (arr(o.warnings).length) main.append(h('details', { class: 'warnings' }, h('summary', null, t('om.notices', arr(o.warnings).length)), h('ul', null, arr(o.warnings).map(n => h('li', { class: 'small' }, n)))));
    },

    // ---------- Posture checks (back end: Posture.ps1) ----------
    async conflicts(main) {
      main.append(h('h1', null, t('v.conflicts')), h('p', { class: 'lede' }, t('pcf.lede')));
      let ep; try { ep = await loadEndpoint(); } catch (e) { main.append(noData(e, 'endpoint')); return; }
      if (!Array.isArray(ep.policyConflicts)) { main.append(h('div', { class: 'empty' }, t('posture.rerun'))); return; }
      const rows = ep.policyConflicts;
      const fact = (b, s) => h('div', { class: 'fact' }, h('b', null, b), h('span', null, s));
      const noDev = r => r.devices === null || r.devices === undefined;
      main.append(h('div', { class: 'facts' },
        fact(num(rows.length), t('pcf.fact.settings')), fact(num(rows.filter(r => r.isAsrRule).length), t('pcf.fact.asr')),
        fact(num(rows.reduce((m, r) => Math.max(m, r.devices || 0), 0)), t('pcf.fact.devices'))));
      main.append(dataTable({
        name: 'policy-conflicts', rows,
        search: r => `${r.setting} ${r.definitionId} ${arr(r.values).map(v => `${v.value} ${arr(v.policies).map(p => p.name).join(' ')}`).join(' ')}`,
        filters: [
          { label: t('x.platform'), options: [...new Set(rows.map(r => r.platform))].sort(), test: (r, v) => r.platform === v },
          { type: 'check', label: t('pcf.onlyAsr'), test: r => r.isAsrRule === true }],
        columns: [
          { title: t('x.setting'), cell: r => h('span', null, r.setting, r.filtered ? [' ', h('span', { class: 'tag warn' }, t('pcf.filtered'))] : null, h('br'), h('span', { class: 'muted small mono' }, r.definitionId)), text: r => r.setting },
          { title: t('x.platform'), text: r => r.platform },
          { title: t('pcf.values'), cell: r => h('ul', { class: 'plain small' }, arr(r.values).map(v => h('li', null, h('b', null, String(v.value)), ' – ', arr(v.policies).map(p => p.name).join(', ')))), text: r => arr(r.values).map(v => `${v.value}: ${arr(v.policies).map(p => p.name).join(', ')}`).join(' | ') },
          { title: t('pcf.devices'), cell: r => noDev(r) ? h('span', { class: 'muted small' }, t('pcf.byAssignment')) : h('span', { title: arr(r.deviceNames).join(', ') }, num(r.devices)), text: r => noDev(r) ? t('pcf.byAssignment') : String(r.devices) }],
        detail: r => h('div', null, dl([
          [t('pcf.effect'), r.isAsrRule ? t('pcf.effect.asr') : t('pcf.effect.setting')],
          [t('pcf.filters'), arr(r.filters).length ? list(arr(r.filters).map(f => `${f.policyName}: ${f.mode} ${f.name}`)) : null],
          [t('pcf.policies'), h('ul', null, arr(r.values).flatMap(v => arr(v.policies).map(p => h('li', null, `${p.name}: ${v.value} (${arr(p.assignments).map(assignText).join(', ')})`))))],
          [t('f.device'), arr(r.deviceNames).length ? arr(r.deviceNames).join(', ') + (r.devices > arr(r.deviceNames).length ? ' …' : '') : null]])),
        empty: t('pcf.none')
      }));
      main.append(h('p', { class: 'muted small' }, t('pcf.note')));
    },

    async devicecontrol(main) {
      main.append(h('h1', null, t('v.devicecontrol')), h('p', { class: 'lede' }, t('dvc.lede')));
      let ep; try { ep = await loadEndpoint(); } catch (e) { main.append(noData(e, 'endpoint')); return; }
      const dc = ep.deviceControl;
      if (!dc) { main.append(h('div', { class: 'empty' }, t('posture.rerun'))); return; }
      const s = dc.summary || {};
      const fact = (b, x) => h('div', { class: 'fact' }, h('b', null, b), h('span', null, x));
      main.append(h('div', { class: 'facts' },
        fact(num(s.assignedPolicies), t('dvc.fact.policies')), fact(num(s.usbDevices), t('dvc.fact.usb')),
        fact(num(s.usbWithoutPolicy), t('dvc.fact.nopolicy')), fact(num(s.denied), t('dvc.fact.denied'))));
      if (dc.usage !== 'ok') main.append(h('p', { class: 'muted small' }, t(dc.usage === 'off' ? 'dvc.usage.off' : 'dvc.usage.failed')));
      const polState = r => r.hasPolicy === true ? 'yes' : r.supported === false ? 'unsupported' : r.hasPolicy === false ? 'no' : 'unknown';
      const polCell = r => {
        const st = polState(r);
        if (st === 'yes') return h('span', null, h('span', { class: 'tag' }, t('dvc.pol.yes')), h('br'), h('span', { class: 'muted small' }, arr(r.policies).join(', ')));
        return h('span', { class: st === 'no' ? 'tag warn' : 'tag muted' }, t(`dvc.pol.${st}`));
      };
      const devices = arr(dc.devices);
      main.append(dataTable({
        name: 'device-control', rows: devices,
        search: r => `${r.deviceName} ${r.os || ''} ${arr(r.policies).join(' ')} ${arr(r.triggeredPolicies).join(' ')}`,
        filters: [
          { label: t('dvc.col.policy'), options: ['no', 'yes', 'unsupported', 'unknown'], optionLabel: v => t(`dvc.pol.${v}`), test: (r, v) => polState(r) === v },
          { type: 'check', label: t('dvc.onlyOpen'), test: r => polState(r) === 'no' && r.mounts > 0 }],
        columns: [
          { title: t('f.device'), cell: r => h('span', null, deviceLink(r.deviceId, r.deviceName), r.os ? [h('br'), h('span', { class: 'muted small' }, r.os)] : null), text: r => r.deviceName },
          { title: t('dvc.col.mounts'), text: r => num(r.mounts) },
          { title: t('dvc.col.drives'), text: r => num(r.drives) },
          { title: t('dvc.col.last'), text: r => r.lastMount ? fmtDate(r.lastMount) : '–' },
          { title: t('dvc.col.policy'), cell: polCell, text: r => t(`dvc.pol.${polState(r)}`) },
          { title: t('dvc.col.events'), cell: r => r.triggers ? h('span', { title: arr(r.triggeredPolicies).join(', ') }, t('dvc.events', num(r.triggers), num(r.denied))) : h('span', { class: 'muted' }, '–'), text: r => r.triggers ? t('dvc.events', r.triggers, r.denied) : '–' }],
        empty: t(dc.usage === 'ok' ? 'dvc.none' : 'dvc.none.nodata')
      }));
      main.append(h('h2', null, t('dvc.policies')));
      main.append(dataTable({
        name: 'device-control-policies', rows: arr(dc.policies),
        search: r => `${r.name} ${arr(r.assignments).join(' ')}`,
        columns: [
          { title: t('x.policy'), text: r => r.name },
          { title: t('x.platform'), text: r => r.platform },
          { title: t('x.assignment'), cell: r => r.assigned ? arr(r.assignments).map(assignText).join(', ') : h('span', { class: 'tag warn' }, t('x.unassigned')), text: r => r.assigned ? arr(r.assignments).map(assignText).join(', ') : t('x.unassigned') },
          { title: t('dvc.col.settings'), text: r => num(r.settings) }],
        empty: t('dvc.policies.none')
      }));
      main.append(h('p', { class: 'muted small' }, t('dvc.note')));
    },

    async vulnerabilities(main) {
      main.append(h('h1', null, t('v.vulnerabilities')), h('p', { class: 'lede' }, t('vr.lede')));
      let ep; try { ep = await loadEndpoint(); } catch (e) { main.append(noData(e, 'endpoint')); return; }
      const s = ep.summary && ep.summary.vulnerabilities;
      if (!s) { main.append(h('div', { class: 'empty' }, t('posture.rerun'))); return; }
      if (s.state !== 'ok') { main.append(h('div', { class: 'empty' }, t(s.state === 'off' ? 'vr.state.off' : 'vr.state.unavailable'))); return; }
      const rows = arr(ep.vulnerabilities);
      const fact = (b, x) => h('div', { class: 'fact' }, h('b', null, b), h('span', null, x));
      main.append(h('div', { class: 'facts' },
        fact(num(s.cves), t('vr.fact.cves')), fact(num(s.exploitable), t('vr.fact.exploitable')), fact(num(s.devicesAffected), t('vr.fact.devices')),
        fact(num(s.weakenedDevices), t('vr.fact.weakened')), fact(num(s.high), t('vr.fact.high'))));
      if (s.truncated) main.append(h('p', { class: 'muted small' }, t('vr.truncated', num(s.limit), num(s.cves))));
      if (!s.correlated && rows.length) main.append(h('div', { class: 'warnings' }, t('vr.uncorrelated')));
      const reasonText = (codes) => arr(codes).map(c => code('vr.r', c)).join(', ');
      const devList = (r) => arr(r.affected).map(a => h('li', null, deviceLink(a.deviceId, a.deviceName),
        arr(a.weakenedReasons).length ? [' – ', h('span', { class: 'state bad' }, reasonText(a.weakenedReasons))] : null,
        a.internetFacing ? [' ', h('span', { class: 'tag warn' }, t('vr.col.inet'))] : null));
      main.append(dataTable({
        name: 'exploitable-vulnerabilities', rows, sort: (a, b) => (b.priority - a.priority) || ((b.cvss || 0) - (a.cvss || 0)),
        search: r => `${r.cveId} ${arr(r.software).join(' ')} ${r.update || ''} ${arr(r.affected).map(a => a.deviceName).join(' ')}`,
        filters: [
          { label: t('vr.col.finding'), options: ['High', 'Medium'], optionLabel: v => code('sev', v), test: (r, v) => r.findingSeverity === v },
          { type: 'check', label: t('vr.onlyExploit'), test: r => r.exploit === true }],
        columns: [
          { title: t('vr.col.priority'), cell: r => h('span', null, h('b', null, num(r.priority)), r.findingSeverity ? [' ', sevCell(r.findingSeverity)] : null), text: r => String(r.priority) },
          { title: t('vr.col.cve'), cell: r => h('span', null, h('a', { href: `https://security.microsoft.com/vulnerabilities/vulnerability/${encodeURIComponent(r.cveId)}/overview`, target: '_blank', rel: 'noopener noreferrer', onclick: (e) => e.stopPropagation() }, r.cveId), arr(r.software).length ? [h('br'), h('span', { class: 'muted small' }, arr(r.software).join('; '))] : null), text: r => r.cveId },
          { title: t('vr.col.cvss'), cell: r => h('span', null, r.cvss === null || r.cvss === undefined ? '–' : String(r.cvss), r.severity ? [h('br'), h('span', { class: 'muted small' }, r.severity)] : null), text: r => r.cvss === null || r.cvss === undefined ? '' : String(r.cvss) },
          { title: t('vr.col.exploit'), cell: r => r.exploit ? h('span', { class: 'state bad' }, t('yes')) : h('span', { class: 'muted' }, t('no')), text: r => r.exploit ? t('yes') : t('no') },
          { title: t('vr.col.devices'), text: r => num(r.devices) },
          { title: t('vr.col.weakened'), cell: r => r.weakenedDevices ? h('span', { class: 'state bad', title: reasonText(r.weakenedReasons) }, num(r.weakenedDevices)) : h('span', { class: 'muted' }, '0'), text: r => String(r.weakenedDevices || 0) },
          { title: t('vr.col.inet'), cell: r => r.internetFacingDevices ? h('span', { class: 'state warn' }, num(r.internetFacingDevices)) : h('span', { class: 'muted' }, '0'), text: r => String(r.internetFacingDevices || 0) },
          { title: t('vr.col.update'), cell: r => r.update ? h('span', { class: 'mono small' }, r.update) : h('span', { class: 'muted small' }, t('vr.noUpdate')), text: r => r.update || '' }],
        detail: r => h('div', null, dl([
          [t('vr.col.published'), r.publishedDate ? `${fmtDay(r.publishedDate)}${r.ageDays !== null && r.ageDays !== undefined ? ` (${r.ageDays} d)` : ''}` : null],
          [t('vr.col.software'), arr(r.software).length ? list(arr(r.software)) : null],
          [t('vr.col.tags'), arr(r.cveTags).length ? arr(r.cveTags).join(', ') : null],
          [t('vr.col.reasons'), arr(r.weakenedReasons).length ? reasonText(r.weakenedReasons) : null],
          [t('f.device'), arr(r.affected).length ? h('ul', { class: 'plain small' }, devList(r), r.devices > arr(r.affected).length ? h('li', { class: 'muted' }, '…') : null) : null]])),
        empty: t('vr.none')
      }));
      main.append(h('p', { class: 'muted small' }, t('vr.note')));
    },

    async disruption(main) {
      main.append(h('h1', null, t('v.disruption')), h('p', { class: 'lede' }, t('dis.lede')));
      let ep; try { ep = await loadEndpoint(); } catch (e) { main.append(noData(e, 'endpoint')); return; }
      const d = ep.disruption;
      if (!d) { main.append(h('div', { class: 'empty' }, t('posture.rerun'))); return; }
      const s = d.summary || {};
      const fact = (b, x) => h('div', { class: 'fact' }, h('b', null, b), h('span', null, x));
      main.append(h('div', { class: 'facts' },
        fact(num(s.gaps), t('dis.fact.gaps')), fact(num(s.ok), t('dis.fact.ok')), fact(num((s.notMeasurable || 0) + (s.review || 0)), t('dis.fact.manual')),
        fact(d.eventsStatus === 'ok' ? num(s.events30d) : '–', t('dis.fact.events'))));
      const cls = { Gap: 'tag warn', OK: 'tag', Review: 'tag warn', NotMeasurable: 'tag muted' };
      const rank = { Gap: 0, Review: 1, NotMeasurable: 2, OK: 3 };
      main.append(dataTable({
        name: 'disruption-checks', rows: arr(d.checks), sort: (a, b) => (rank[a.status] ?? 9) - (rank[b.status] ?? 9),
        search: r => `${tx(r.title)} ${tx(r.detail)} ${tx(r.where)}`,
        filters: [{ label: t('pc.status'), options: ['Gap', 'Review', 'NotMeasurable', 'OK'], optionLabel: v => code('diss', v), test: (r, v) => r.status === v }],
        columns: [
          { title: t('dis.col.check'), cell: r => h('span', null, tx(r.title), r.source ? [h('br'), h('span', { class: 'muted small mono nowrap' }, r.source)] : null), text: r => tx(r.title) },
          { title: t('pc.status'), cell: r => h('span', { class: cls[r.status] || 'tag muted' }, code('diss', r.status)), text: r => code('diss', r.status) },
          { title: t('dis.col.result'), cell: r => h('span', { class: 'small' }, tx(r.detail)), text: r => tx(r.detail) },
          { title: t('dis.col.where'), cell: r => r.where ? h('span', { class: 'small' }, tx(r.where)) : h('span', { class: 'muted' }, '–'), text: r => tx(r.where) || '–' }],
        detail: r => arr(r.devices).length ? h('div', null, dl([[t('f.device'), list(arr(r.devices))]])) : h('div', { class: 'muted small' }, tx(r.detail))
      }));
      main.append(h('h2', null, t('dis.events')), h('p', { class: 'lede' }, t('dis.events.lede')));
      if (d.eventsStatus !== 'ok') main.append(h('p', { class: 'muted small' }, t(d.eventsStatus === 'off' ? 'dis.events.off' : 'dis.events.unavailable')));
      else main.append(dataTable({
        name: 'disruption-events', rows: arr(d.events),
        search: r => `${r.actionType} ${r.reportType}`,
        columns: [
          { title: t('dis.col.action'), cell: r => h('span', { class: 'mono' }, r.actionType), text: r => r.actionType },
          { title: t('dis.col.report'), text: r => r.reportType || '–' },
          { title: t('pu.count'), text: r => num(r.events) },
          { title: t('pcf.devices'), text: r => num(r.devices) },
          { title: t('pu.last'), text: r => fmtDate(r.last) }],
        empty: t('dis.events.none')
      }));
      main.append(h('p', { class: 'muted small' }, t('dis.note', d.minSense || '10.8470')));
    },

    async detections(main) {
      main.append(h('h1', null, t('v.detections')), h('p', { class: 'lede' }, t('det.lede')));
      let ep; try { ep = await loadEndpoint(); } catch (e) { main.append(noData(e, 'endpoint')); return; }
      const st = ep.detectionRulesStatus;
      if (st === undefined) { main.append(h('div', { class: 'empty' }, t('posture.rerun'))); return; }
      if (st !== 'ok') { main.append(h('div', { class: 'empty' }, h('p', null, t(st === 'off' ? 'det.off' : 'det.failed')), st === 'off' ? h('p', { class: 'mono small' }, './setup/Install-Gapsio.ps1 -ResourceGroup <rg> -Features <…>,Detections') : null)); return; }
      const rows = arr(ep.detectionRules);
      const fact = (b, x) => h('div', { class: 'fact' }, h('b', null, b), h('span', null, x));
      main.append(h('div', { class: 'facts' },
        fact(num(rows.length), t('det.fact.rules')), fact(num(rows.filter(r => r.status === 'autoDisabled').length), t('det.fact.auto')),
        fact(num(rows.filter(r => r.status === 'disabled').length), t('det.fact.disabled')), fact(num(rows.filter(r => r.status === 'enabled' && arr(r.impactActions).length).length), t('det.fact.actions'))));
      const freq = (f) => {
        const x = String(f || ''); let m;
        if (x === '0' || /^PT0[SMH]$/.test(x)) return t('det.nrt');
        if ((m = /^PT(\d+)H$/.exec(x)) || (m = /^(\d+)H$/.exec(x))) return t('det.every.h', m[1]);
        if ((m = /^PT(\d+)M$/.exec(x))) return t('det.every.min', m[1]);
        if ((m = /^P(\d+)D$/.exec(x))) return t('det.every.h', String(Number(m[1]) * 24));
        return x || '–';
      };
      const cls = { autoDisabled: 'tag warn', disabled: 'tag muted', enabled: 'tag' };
      main.append(dataTable({
        name: 'detection-rules', rows,
        search: r => `${r.name} ${r.alertTitle || ''} ${r.status} ${arr(r.actions).join(' ')} ${r.lastModifiedBy || ''} ${r.createdBy || ''}`,
        filters: [
          { label: t('pc.status'), options: [...new Set(rows.map(r => r.status))], optionLabel: v => code('dets', v), test: (r, v) => r.status === v },
          { label: t('f.severity'), options: [...new Set(rows.map(r => r.severity).filter(Boolean))], test: (r, v) => r.severity === v },
          { type: 'check', label: t('det.onlyActions'), test: r => arr(r.impactActions).length > 0 }],
        columns: [
          { title: t('det.col.rule'), cell: r => h('span', null, r.name, r.alertTitle && r.alertTitle !== r.name ? [h('br'), h('span', { class: 'muted small' }, r.alertTitle)] : null), text: r => r.name },
          { title: t('pc.status'), cell: r => h('span', null, h('span', { class: cls[r.status] || 'tag muted' }, code('dets', r.status)), r.lastRun && /failed/i.test(r.lastRun.status) ? [' ', h('span', { class: 'tag warn' }, t('det.lastRunFailed'))] : null), text: r => code('dets', r.status) },
          { title: t('det.col.schedule'), text: r => freq(r.frequency) },
          { title: t('f.severity'), text: r => r.severity || '–' },
          { title: t('det.col.actions'), cell: r => arr(r.actions).length ? h('span', { class: 'small' }, arr(r.actions).map((a, i) => [i ? ', ' : null, arr(r.impactActions).includes(a) ? h('b', null, a) : a])) : h('span', { class: 'muted' }, '–'), text: r => arr(r.actions).join(', ') || '–' },
          { title: t('det.col.alerts'), cell: r => r.alerts30d === null || r.alerts30d === undefined ? h('span', { class: 'muted', title: t('det.alerts.unknown') }, '–') : num(r.alerts30d), text: r => r.alerts30d === null || r.alerts30d === undefined ? '–' : String(r.alerts30d) },
          { title: t('x.modified'), cell: r => h('span', null, fmtDay(r.lastModified), r.lastModifiedBy ? [h('br'), h('span', { class: 'muted small' }, r.lastModifiedBy)] : null), text: r => `${fmtDay(r.lastModified)} ${r.lastModifiedBy || ''}` }],
        detail: r => h('div', null, dl([
          [t('x.createdBy'), r.createdBy], [t('det.col.groups'), arr(r.deviceGroups).join(', ') || t('det.groups.all')],
          [t('det.lastRun'), r.lastRun ? `${r.lastRun.status}${r.lastRun.errorCode ? ` (${r.lastRun.errorCode})` : ''} · ${fmtDate(r.lastRun.at)}${r.lastRun.failureReason ? ` · ${r.lastRun.failureReason}` : ''}` : t('det.lastRun.none')],
          [t('det.lastAlert'), r.lastAlert ? fmtDate(r.lastAlert) : null]])),
        empty: t('det.none')
      }));
      main.append(h('p', { class: 'muted small' }, t('det.note')));
    },

    async evidence(main) {
      main.append(h('h1', null, t('v.evidence')), h('p', { class: 'lede' }, t('ev.lede')));
      let ctx; try { ctx = await loadAuditContext(); } catch (e) { main.append(h('div', { class: 'empty' }, t('load.failed', e.message))); return; }
      const { map, snaps, rows, ts } = ctx;
      const fact = (b, x) => h('div', { class: 'fact' }, h('b', null, b), h('span', null, x));
      const count = s => num(rows.filter(r => r.status === s).length);
      main.append(h('div', { class: 'facts' },
        fact(ts ? fmtDay(ts) : '–', t('ev.fact.asof', (state.me && state.me.version) || '')), fact(count('Open'), t('ev.fact.open')),
        fact(count('Clear'), t('ev.fact.clear')), fact(count('Accepted'), t('ev.fact.accepted')), fact(count('NotAssessed'), t('ev.fact.na'))));
      main.append(h('p', { class: 'muted small' }, tx(map.note)),
        h('div', { class: 'toolbar' }, h('button', { type: 'button', class: 'primary', onclick: () => window.print() }, t('ev.print'))));
      if (Object.values(snaps).some(s => s && s.tier === 'Community')) main.append(h('p', { class: 'muted small' }, t('ev.community')));
      const cls = { Open: 'tag warn', Clear: 'tag', Accepted: 'tag accepted', NotAssessed: 'tag muted' };
      const sevText = fs => SEV.map(s => [s, fs.filter(f => f.severity === s).length]).filter(([, n]) => n).map(([s, n]) => `${n} ${code('sev', s)}`).join(' · ');
      const devText = f => f.deviceCount ? t('f.devicesN', num(f.deviceCount)) : (f.deviceName || '–');
      main.append(dataTable({
        name: 'evidence-controls', rows,
        search: r => `${r.framework} ${r.id} ${r.title} ${r.areas.map(a => code('cat', a)).join(' ')}`,
        filters: [
          { label: t('ev.col.framework'), options: [...new Set(rows.map(r => r.framework))], test: (r, v) => r.framework === v },
          { label: t('pc.status'), options: ['Open', 'Accepted', 'Clear', 'NotAssessed'], optionLabel: v => code('evs', v), test: (r, v) => r.status === v }],
        columns: [
          { title: t('ev.col.framework'), cell: r => h('span', { title: r.framework }, r.fwShort), text: r => r.framework },
          { title: t('ev.col.control'), cell: r => h('span', null, h('b', null, r.id), ' ', r.title), text: r => `${r.id} ${r.title}` },
          { title: t('pc.status'), cell: r => h('span', { class: cls[r.status] }, code('evs', r.status)), text: r => code('evs', r.status) },
          { title: t('ev.col.open'), text: r => r.open.length ? sevText(r.open) : '–' },
          { title: t('ev.col.accepted'), text: r => r.accepted.length ? num(r.accepted.length) : '–' },
          { title: t('ev.col.areas'), cell: r => h('span', { class: 'small' }, r.areas.map(a => code('cat', a)).join(', ')), text: r => r.areas.map(a => code('cat', a)).join(', ') }],
        detail: r => r.findings.length ? h('ul', { class: 'plain' }, r.findings.map(f => h('li', null, sevCell(f.severity), ' ', tx(f.title), f.deviceName || f.deviceCount ? ` · ${devText(f)}` : '',
          f.accepted ? [' ', h('span', { class: 'tag accepted' }, f.accepted.expires ? t('acc.until', fmtDay(f.accepted.expires)) : t('acc.unlimited')), ` ${f.accepted.owner || ''}`] : null)))
          : h('span', { class: 'muted small' }, t(r.status === 'NotAssessed' ? 'ev.na.detail' : 'ev.clear.detail'))
      }));
      // Flat list for the auditor: one row per control and finding (CSV export)
      const flat = rows.flatMap(r => r.findings.map(f => ({ r, f })));
      main.append(h('h2', null, t('ev.flat')), h('p', { class: 'lede' }, t('ev.flat.lede')));
      main.append(dataTable({
        name: 'evidence-findings', rows: flat, sort: (a, b) => String(a.r.framework).localeCompare(String(b.r.framework)) || String(a.r.id).localeCompare(String(b.r.id), undefined, { numeric: true }) || sevRank(a.f.severity) - sevRank(b.f.severity),
        search: x => `${x.r.framework} ${x.r.id} ${x.r.title} ${tx(x.f.title)} ${x.f.deviceName || ''}`,
        filters: [
          { label: t('ev.col.framework'), options: [...new Set(flat.map(x => x.r.framework))], test: (x, v) => x.r.framework === v },
          { label: t('f.severity'), options: SEV, optionLabel: s => code('sev', s), test: (x, v) => x.f.severity === v },
          { type: 'check', label: t('acc.hide'), test: x => !x.f.accepted }],
        columns: [
          { title: t('ev.col.framework'), cell: x => h('span', { title: x.r.framework }, x.r.fwShort), text: x => x.r.framework },
          { title: t('ev.col.control'), text: x => `${x.r.id} ${x.r.title}` },
          { title: t('f.severity'), cell: x => sevCell(x.f.severity), text: x => code('sev', x.f.severity) },
          { title: t('f.finding'), text: x => tx(x.f.title) },
          { title: t('f.device'), text: x => devText(x.f) },
          { title: t('ev.col.exception'), text: x => x.f.accepted ? `${x.f.accepted.expires ? t('acc.until', fmtDay(x.f.accepted.expires)) : t('acc.unlimited')} · ${x.f.accepted.owner || ''}${x.f.accepted.ticket ? ` · ${x.f.accepted.ticket}` : ''}` : '–' }],
        empty: t('ev.flat.none')
      }));
    },

    async report(main) {
      let ctx; try { ctx = await loadAuditContext(); } catch (e) { main.append(h('h1', null, t('v.report')), h('div', { class: 'empty' }, t('load.failed', e.message))); return; }
      const { map, snaps, all, rows, ts } = ctx;
      let meta = { org: '', by: '' };
      try { meta = { ...meta, ...JSON.parse(sessionStorage.getItem('gapsio.report.meta') || '{}') }; } catch { /* ignore */ }
      const saveMeta = () => { try { sessionStorage.setItem('gapsio.report.meta', JSON.stringify(meta)); } catch { /* ignore */ } };

      const open = all.filter(f => !f.accepted);
      const accepted = all.filter(f => f.accepted);
      const critHigh = open.filter(f => f.severity === 'Critical' || f.severity === 'High').length;
      const medLow = open.filter(f => f.severity === 'Medium' || f.severity === 'Low').length;
      const epSum = snaps.endpoint && snaps.endpoint.summary;
      const devCount = epSum ? Number(epSum.devices || 0) : (snaps.endpoint && Array.isArray(snaps.endpoint.devices) ? snaps.endpoint.devices.length : 0);
      const activeMods = Object.entries(snaps).filter(([, s]) => Boolean(s));

      // Header + editable report branding (screen toolbar is hidden in PDF print)
      const orgNode = h('dd', null, meta.org || '–');
      const byNode = h('dd', null, meta.by || '–');
      const orgRow = h('div', { class: 'report-head-item', hidden: !meta.org }, h('dt', null, t('rep.meta.org')), orgNode);
      const byRow = h('div', { class: 'report-head-item', hidden: !meta.by }, h('dt', null, t('rep.meta.by')), byNode);
      const orgIn = h('input', { type: 'text', value: meta.org, placeholder: t('rep.org.ph'), maxlength: '120', 'aria-label': t('rep.org') });
      const byIn = h('input', { type: 'text', value: meta.by, placeholder: t('rep.by.ph'), maxlength: '120', 'aria-label': t('rep.by') });
      orgIn.addEventListener('input', () => { meta.org = orgIn.value.trim(); orgNode.textContent = meta.org || '–'; orgRow.hidden = !meta.org; saveMeta(); });
      byIn.addEventListener('input', () => { meta.by = byIn.value.trim(); byNode.textContent = meta.by || '–'; byRow.hidden = !meta.by; saveMeta(); });

      const top5 = [...open].sort((a, b) => sevRank(a.severity) - sevRank(b.severity) || (Number(b.deviceCount) || 0) - (Number(a.deviceCount) || 0) || tx(a.title).localeCompare(tx(b.title))).slice(0, 5);
      const devText = f => f.deviceCount ? t('f.devicesN', num(f.deviceCount)) : (f.deviceName || '–');
      const downloadSummaryCsv = () => {
        const csvRows = [];
        csvRows.push({ sec: 'Summary', item: t('rep.meta.date'), val: ts ? fmtDate(ts) : '–', sev: '', scope: '', rec: '' });
        if (meta.org) csvRows.push({ sec: 'Summary', item: t('rep.meta.org'), val: meta.org, sev: '', scope: '', rec: '' });
        if (meta.by) csvRows.push({ sec: 'Summary', item: t('rep.meta.by'), val: meta.by, sev: '', scope: '', rec: '' });
        csvRows.push({ sec: 'KPI', item: t('rep.kpi.crithigh'), val: String(critHigh), sev: '', scope: '', rec: '' });
        csvRows.push({ sec: 'KPI', item: t('rep.kpi.medlow'), val: String(medLow), sev: '', scope: '', rec: '' });
        csvRows.push({ sec: 'KPI', item: t('rep.kpi.accepted'), val: String(accepted.length), sev: '', scope: '', rec: '' });
        csvRows.push({ sec: 'KPI', item: t('rep.kpi.devices'), val: String(devCount), sev: '', scope: '', rec: '' });
        for (const fw of arr(map.frameworks)) {
          const fwRows = rows.filter(r => r.framework === fw.name);
          const clear = fwRows.filter(r => r.status === 'Clear').length;
          const acc = fwRows.filter(r => r.status === 'Accepted').length;
          const opn = fwRows.filter(r => r.status === 'Open').length;
          const na = fwRows.filter(r => r.status === 'NotAssessed').length;
          csvRows.push({ sec: fw.short || fw.name, item: `${clear} ${code('evs', 'Clear')} / ${acc} ${code('evs', 'Accepted')} / ${opn} ${code('evs', 'Open')} / ${na} ${code('evs', 'NotAssessed')}`, val: `${fwRows.length} controls`, sev: '', scope: '', rec: '' });
        }
        for (const f of top5) {
          csvRows.push({ sec: 'TopFinding', item: tx(f.title), val: code('mod', f.module), sev: code('sev', f.severity), scope: devText(f), rec: tx(f.recommendation) });
        }
        csvExport('gapsio-executive-report', [
          { title: 'Section', text: r => r.sec },
          { title: 'Item', text: r => r.item },
          { title: 'Value / Module', text: r => r.val },
          { title: t('f.severity'), text: r => r.sev },
          { title: t('rep.col.scope'), text: r => r.scope },
          { title: t('rep.col.rec'), text: r => r.rec }
        ], csvRows);
      };

      main.append(
        h('h1', null, t('v.report')),
        h('p', { class: 'lede no-print' }, t('rep.lede')),
        h('div', { class: 'report-meta no-print' },
          h('label', null, t('rep.org'), orgIn),
          h('label', null, t('rep.by'), byIn)),
        h('div', { class: 'toolbar no-print' },
          h('button', { type: 'button', class: 'primary', onclick: () => window.print() }, t('rep.print')),
          h('button', { type: 'button', onclick: downloadSummaryCsv }, t('rep.csv'))),
        h('dl', { class: 'report-head' },
          orgRow, byRow,
          h('div', { class: 'report-head-item' }, h('dt', null, t('rep.meta.date')), h('dd', null, ts ? fmtDate(ts) : '–')),
          h('div', { class: 'report-head-item' }, h('dt', null, t('rep.meta.ver')), h('dd', null, (state.me && state.me.version) || '–')))
      );

      if (Object.values(snaps).some(s => s && s.tier === 'Community')) main.append(h('p', { class: 'muted small' }, t('ev.community')));

      const fact = (b, x) => h('div', { class: 'fact' }, h('b', null, b), h('span', null, x));
      main.append(h('div', { class: 'facts' },
        fact(num(critHigh), t('rep.kpi.crithigh')),
        fact(num(medLow), t('rep.kpi.medlow')),
        fact(num(accepted.length), t('rep.kpi.accepted')),
        fact(num(devCount), t('rep.kpi.devices')),
        fact(num(activeMods.length), t('rep.kpi.modules'))));

      // Compliance readiness per framework
      main.append(h('h2', null, t('rep.comp')), h('p', { class: 'lede' }, t('rep.comp.lede')));
      const compGrid = h('div', { class: 'report-comp' }, arr(map.frameworks).map(fw => {
        const fwRows = rows.filter(r => r.framework === fw.name);
        const total = fwRows.length || 1;
        const cClear = fwRows.filter(r => r.status === 'Clear').length;
        const cAcc = fwRows.filter(r => r.status === 'Accepted').length;
        const cOpen = fwRows.filter(r => r.status === 'Open').length;
        const cNa = fwRows.filter(r => r.status === 'NotAssessed').length;
        const okPct = Math.round(((cClear + cAcc) / total) * 100);
        const seg = (n, cls) => n ? h('span', { class: cls, style: `width:${(n / total) * 100}%`, title: `${n}` }) : null;
        return h('section', { class: 'card report-comp-card' },
          h('h3', null, fw.name),
          h('p', { class: 'muted small' }, t('rep.comp.ratio', num(cClear + cAcc), num(fwRows.length), num(okPct))),
          h('div', { class: 'report-bar', role: 'img', 'aria-label': `${fw.name}: ${okPct}%` },
            seg(cClear, 'seg-clear'), seg(cAcc, 'seg-acc'), seg(cOpen, 'seg-open'), seg(cNa, 'seg-na')),
          h('ul', { class: 'report-legend' },
            h('li', null, h('i', { class: 'dot seg-clear' }), `${code('evs', 'Clear')}: `, h('b', null, num(cClear))),
            h('li', null, h('i', { class: 'dot seg-acc' }), `${code('evs', 'Accepted')}: `, h('b', null, num(cAcc))),
            h('li', null, h('i', { class: 'dot seg-open' }), `${code('evs', 'Open')}: `, h('b', null, num(cOpen))),
            h('li', null, h('i', { class: 'dot seg-na' }), `${code('evs', 'NotAssessed')}: `, h('b', null, num(cNa)))));
      }));
      main.append(compGrid);

      // Top 5 Priority Actions
      main.append(h('h2', null, t('rep.top')), h('p', { class: 'lede' }, t('rep.top.lede')));
      if (!top5.length) {
        main.append(h('div', { class: 'empty' }, t('rep.top.none')));
      } else {
        main.append(h('div', { class: 'table-wrap report-top' },
          h('table', null,
            h('thead', null, h('tr', null,
              h('th', null, t('f.severity')), h('th', null, t('rep.col.module')), h('th', null, t('f.finding')),
              h('th', null, t('rep.col.scope')), h('th', null, t('rep.col.rec')))),
            h('tbody', null, top5.map(f => h('tr', null,
              h('td', null, sevCell(f.severity)),
              h('td', null, code('mod', f.module), h('br'), h('span', { class: 'muted small' }, code('cat', f.category))),
              h('td', null, h('b', null, tx(f.title))),
              h('td', null, devText(f)),
              h('td', null, tx(f.recommendation) || '–')))))));
      }

      // Module coverage table
      main.append(h('h2', null, t('rep.cov')),
        h('div', { class: 'table-wrap' },
          h('table', null,
            h('thead', null, h('tr', null,
              h('th', null, t('rep.col.module')), h('th', null, t('rep.col.asof')),
              h('th', null, t('rep.col.open')), h('th', null, t('rep.col.accepted')), h('th', null, t('rep.col.total')))),
            h('tbody', null, activeMods.map(([m, s]) => {
              const modOpen = open.filter(f => f.module === m).length;
              const modAcc = accepted.filter(f => f.module === m).length;
              return h('tr', null,
                h('td', null, h('b', null, code('mod', m))),
                h('td', null, s.generatedAt ? fmtDate(s.generatedAt) : '–'),
                h('td', null, num(modOpen)),
                h('td', null, num(modAcc)),
                h('td', null, num(modOpen + modAcc)));
            })))));

      main.append(h('p', { class: 'muted small report-foot' }, t('rep.foot')));
    },

    async access(main) {
      main.append(h('h1', null, t('nav.access')), h('p', { class: 'lede' }, t('r.lede')));
      let ac; try { ac = await loadAccess(); } catch (e) { main.append(noData(e, 'access')); return; }
      const rows = arr(ac.entitlements);
      if (ac.usageObservedSince) main.append(h('p', { class: 'muted small' }, t('r.usageNote', fmtDay(ac.usageObservedSince), ac.unusedDays || 30)));
      const usageCell = r => {
        const cls = r.usage === 'Unused' ? 'tag warn' : r.usage === 'Used' ? 'tag' : 'tag muted';
        return h('span', null, h('span', { class: cls }, code('au', r.usage || 'Unknown')), r.lastUsed ? [' ', h('span', { class: 'muted small' }, fmtDay(r.lastUsed))] : null,
          r.lastActivated ? [h('br'), h('span', { class: 'muted small' }, t('r.activated', fmtDay(r.lastActivated)))] : null,
          r.usage === 'Used' ? [h('br'), h('span', { class: 'muted small' }, arr(r.usedPermissions).length ? t('pu.used', arr(r.usedPermissions).join(', ')) : t('pu.readOnly'))] : null);
      };
      main.append(dataTable({
        name: 'access', rows, sort: (a, b) => String(a.displayName).localeCompare(String(b.displayName)) || String(a.role).localeCompare(String(b.role)),
        search: r => `${r.displayName} ${r.upn} ${r.role} ${r.via} ${r.assignment || ''} ${r.scope || ''}`,
        filters: [
          { label: t('r.state'), options: [...new Set(rows.map(r => r.state))].sort(), optionLabel: s => code('rs', s), test: (r, v) => r.state === v },
          { label: t('r.role'), options: [...new Set(rows.map(r => r.role))].sort(), test: (r, v) => r.role === v },
          { type: 'check', label: t('r.onlyPriv'), test: r => r.privileged === true },
          { type: 'check', label: t('r.onlyUnused'), test: r => r.usage === 'Unused' }],
        columns: [
          { title: t('r.person'), cell: r => h('span', null, r.displayName || r.principalId, h('br'), h('span', { class: 'muted small' }, r.upn || r.principalType)), text: r => r.upn || r.displayName },
          { title: t('r.role'), cell: r => h('span', null, r.role, r.privileged === true ? [' ', h('span', { class: 'tag' }, t('r.privileged'))] : null, h('br'), h('span', { class: 'muted small' }, arr(r.permissionGroups).join(', '))), text: r => r.role },
          { title: t('r.state'), text: r => code('rs', r.state) },
          { title: t('r.path'), cell: r => h('span', null, assignText(r.via), r.assignment ? [h('br'), h('span', { class: 'muted small' }, r.assignment)] : null), text: r => assignText(r.via) },
          { title: t('r.scope'), text: r => r.scope },
          { title: t('r.lastUsed'), cell: usageCell, text: r => code('au', r.usage || 'Unknown') },
          { title: t('r.ends'), text: r => r.end ? fmtDay(r.end) : t('unlimited') }],
        empty: t('r.none')
      }));
      // Held versus used: one row per person and permission (backend: Get-GapsioPermissionCoverage)
      main.append(h('h2', null, t('pc.title')), h('p', { class: 'lede' }, t('pc.lede')));
      if (!Array.isArray(ac.permissionCoverage)) main.append(h('p', { class: 'muted small' }, t('pc.rerun')));
      else {
        const pc = ac.permissionCoverage;
        const st = ac.permissionSourceState || {};
        const sum = ac.summary || {};
        const pcCls = s => s === 'Unused' ? 'tag warn' : s === 'Used' ? 'tag' : 'tag muted';
        const pcRank = { Unused: 0, NotMeasurable: 1, Used: 2 };
        main.append(h('p', { class: 'muted small' },
          t('pc.src', ['actions', 'alerts', 'audit'].map(k => `${t(`pcsrc.${k}`)}: ${code('pcst', st[k] || 'off')}`).join(' · ')), h('br'),
          t('pc.summary', num(sum.unusedPermissions), num(sum.peopleWithUnusedPermissions), num(sum.notMeasurablePermissions))));
        main.append(dataTable({
          name: 'access-perm-coverage', rows: pc,
          sort: (a, b) => (pcRank[a.status] ?? 9) - (pcRank[b.status] ?? 9) || String(a.upn).localeCompare(String(b.upn)) || Number(!!b.highImpact) - Number(!!a.highImpact) || String(a.permission).localeCompare(String(b.permission)),
          search: r => `${r.upn} ${r.displayName || ''} ${r.permission} ${arr(r.roles).join(' ')}`,
          filters: [
            { label: t('r.person'), options: [...new Set(pc.map(r => r.upn))].sort(), test: (r, v) => r.upn === v },
            { label: t('pu.permission'), options: [...new Set(pc.map(r => r.permission))].sort(), test: (r, v) => r.permission === v },
            { label: t('pc.status'), options: ['Unused', 'NotMeasurable', 'Used'], optionLabel: s => code('pcs', s), test: (r, v) => r.status === v },
            { type: 'check', label: t('pc.onlyUnused'), test: r => r.status === 'Unused' },
            { type: 'check', label: t('r.onlyPriv'), test: r => r.highImpact === true }],
          columns: [
            { title: t('r.person'), cell: r => h('span', null, r.displayName || r.upn, h('br'), h('span', { class: 'muted small' }, r.upn)), text: r => r.upn },
            { title: t('pu.permission'), cell: r => h('span', null, r.permission, r.highImpact ? [' ', h('span', { class: 'tag' }, t('r.privileged'))] : null), text: r => r.permission },
            { title: t('pc.status'), cell: r => h('span', { class: pcCls(r.status) }, code('pcs', r.status)), text: r => code('pcs', r.status) },
            { title: t('pc.reason'), cell: r => h('span', { class: 'small' }, code('pcr', r.reason)), text: r => code('pcr', r.reason) },
            { title: t('pc.via'), cell: r => h('span', null, arr(r.roles).join(', '), h('br'), h('span', { class: 'muted small' }, arr(r.states).map(s => code('rs', s)).join(', '))), text: r => arr(r.roles).join(', ') },
            { title: t('r.lastUsed'), text: r => r.lastUsed ? fmtDay(r.lastUsed) : '–' }],
          empty: t('pc.none')
        }));
      }

      const pu = arr(ac.permissionUsage);
      const srcs = arr(ac.permissionSources);
      main.append(h('h2', null, t('pu.title')), h('p', { class: 'lede' }, t('pu.lede')),
        h('p', { class: 'muted small' }, srcs.length ? t('pu.sources', srcs.join(', ')) : '', srcs.includes('Audit log') ? null : [' ', t('pu.noAudit')]));
      main.append(dataTable({
        name: 'access-perm-usage', rows: pu, sort: (a, b) => String(a.upn).localeCompare(String(b.upn)) || String(b.last).localeCompare(String(a.last)),
        search: r => `${r.upn} ${r.permission} ${arr(r.actions).map(x => x.action).join(' ')}`,
        filters: [
          { label: t('r.person'), options: [...new Set(pu.map(r => r.upn))].sort(), test: (r, v) => r.upn === v },
          { label: t('pu.permission'), options: [...new Set(pu.map(r => r.permission))].sort(), test: (r, v) => r.permission === v }],
        columns: [
          { title: t('r.person'), text: r => r.upn },
          { title: t('pu.permission'), text: r => r.permission },
          { title: t('pu.actions'), cell: r => h('span', { class: 'small' }, arr(r.actions).map(x => `${x.action} ×${x.count}`).join(', ')), text: r => arr(r.actions).map(x => `${x.action} x${x.count}`).join(', ') },
          { title: t('pu.count'), text: r => String(r.count) },
          { title: t('pu.first'), text: r => fmtDate(r.first) },
          { title: t('pu.last'), text: r => fmtDate(r.last) },
          { title: t('pu.source'), text: r => r.source }],
        empty: srcs.length ? t('pu.none') : t('pu.noSources')
      }));
      const byp = arr(ac.bypass);
      if (byp.length) {
        main.append(h('h2', null, t('r.bypass')), h('p', { class: 'lede' }, t('r.bypass.lede')));
        main.append(dataTable({
          name: 'access-bypass', rows: byp, sort: (a, b) => String(a.level).localeCompare(String(b.level)) || String(a.displayName).localeCompare(String(b.displayName)),
          search: r => `${r.displayName} ${r.upn} ${r.role}`,
          columns: [
            { title: t('r.person'), text: r => r.upn || r.displayName },
            { title: t('r.role'), text: r => r.role },
            { title: t('r.level'), cell: r => h('span', { class: r.level === 'High' ? 'tag warn' : 'tag' }, code('lvl', r.level)), text: r => code('lvl', r.level) },
            { title: t('r.path'), text: r => assignText(r.via) },
            { title: t('r.lastUsed'), text: r => r.lastUsed ? fmtDay(r.lastUsed) : code('au', 'Unknown') }]
        }));
      }
      // Sign-in reality: Conditional Access versus successful sign-ins (backend: Get-GapsioSignInReality)
      main.append(h('h2', { id: 'signins' }, t('si.title')));
      const ss = ac.signInSummary;
      if (!ss) main.append(h('p', { class: 'muted small' }, t('si.rerun')));
      else {
        // Stage 1 (hunting) and stage 2 (Graph sign-in logs) are available independently; older snapshots lack stage 2
        const huntOk = ss.state === 'ok', stage2 = !!ss.deviceCodeState, dcOk = ss.deviceCodeState === 'ok';
        const si = arr(ac.signIns);
        const kinds = ['devicecode', 'legacy', 'risky', 'noca', 'singlefactor'];
        main.append(h('p', { class: 'lede' }, t('si.lede', ss.days || 30)));
        if (huntOk) main.append(h('p', { class: 'muted small' }, t('si.summary', num(ss.legacyAccounts), num(ss.riskyAccounts), num(ss.noCaAccounts), num(ss.singleFactorAccounts), num(ss.privilegedAccounts)), ss.truncated ? [h('br'), t('si.truncated')] : null));
        else main.append(h('p', { class: 'muted small' }, t(ss.state === 'off' ? 'si.off' : 'si.unavailable')));
        if (dcOk) main.append(h('p', { class: 'muted small' }, t('si.dc', num(ss.deviceCodeAccounts), num(ss.deviceCodeSignIns), num(ss.deviceCodePrivileged)), ss.deviceCodeTruncated ? [h('br'), t('si.dcTruncated')] : null));
        else if (stage2) main.append(h('p', { class: 'muted small' }, t('si.logUnavailable')));
        if (huntOk || dcOk || si.length) main.append(dataTable({
          name: 'access-signins', rows: si,
          sort: (a, b) => Number(!!b.privileged) - Number(!!a.privileged) || kinds.indexOf(a.kind) - kinds.indexOf(b.kind) || (b.signIns || 0) - (a.signIns || 0),
          search: r => `${r.upn} ${arr(r.apps).join(' ')} ${arr(r.clients).join(' ')} ${arr(r.privilegedRoles).join(' ')}`,
          filters: [
            { label: t('si.kind'), options: kinds.filter(k => si.some(r => r.kind === k)), optionLabel: k => code('sik', k), test: (r, v) => r.kind === v },
            { type: 'check', label: t('si.onlyPriv'), test: r => r.privileged === true }],
          columns: [
            { title: t('r.person'), cell: r => h('span', null, r.upn, r.privileged ? [' ', h('span', { class: 'tag warn' }, t('si.privileged'))] : null, arr(r.privilegedRoles).length ? [h('br'), h('span', { class: 'muted small' }, arr(r.privilegedRoles).join(', '))] : null), text: r => r.upn },
            { title: t('si.kind'), cell: r => h('span', { class: r.kind === 'legacy' || r.kind === 'risky' || r.privileged ? 'tag warn' : 'tag' }, code('sik', r.kind)), text: r => code('sik', r.kind) },
            { title: t('si.signIns'), text: r => num(r.signIns) },
            { title: t('si.apps'), cell: r => h('span', { class: 'small' }, arr(r.apps).join(', '), arr(r.clients).length ? [h('br'), h('span', { class: 'muted' }, arr(r.clients).join(', '))] : null), text: r => `${arr(r.apps).join(', ')} ${arr(r.clients).join(', ')}` },
            { title: t('si.countries'), text: r => arr(r.countries).join(', ') },
            { title: t('si.last'), text: r => r.lastSeen ? fmtDay(r.lastSeen) : '–' }],
          empty: t('si.none')
        }));
        if (stage2) {
          const pm = arr(ac.privilegedMethods);
          const prs = ['no', 'unknown', 'nosignin', 'yes'];
          main.append(h('h3', null, t('si.pm.title')), h('p', { class: 'muted small' }, t('si.pm.lede', ss.days || 30)));
          if (ss.methodsState === 'none') main.append(h('p', { class: 'muted small' }, t('si.pm.none')));
          else {
            main.append(h('p', { class: 'muted small' }, t('si.pm.summary', num(ss.privilegedTotal), num(ss.privilegedPhishingResistant), num(ss.privilegedNotPhishingResistant), num(ss.privilegedNoSignIn), num(ss.privilegedUnknown))));
            main.append(dataTable({
              name: 'access-signin-methods', rows: pm,
              sort: (a, b) => prs.indexOf(a.phishingResistant) - prs.indexOf(b.phishingResistant) || String(a.upn).localeCompare(String(b.upn)),
              search: r => `${r.upn} ${r.displayName || ''} ${arr(r.roles).join(' ')} ${arr(r.methods).join(' ')}`,
              filters: [
                { label: t('si.pm.pr'), options: prs.filter(k => pm.some(r => r.phishingResistant === k)), optionLabel: k => code('sipr', k), test: (r, v) => r.phishingResistant === v },
                { type: 'check', label: t('si.pm.onlyWeak'), test: r => r.phishingResistant === 'no' }],
              columns: [
                { title: t('r.person'), cell: r => h('span', null, r.upn, r.displayName ? [h('br'), h('span', { class: 'muted small' }, r.displayName)] : null), text: r => r.upn },
                { title: t('si.pm.roles'), cell: r => h('span', { class: 'small' }, arr(r.roles).join(', ')), text: r => arr(r.roles).join(', ') },
                { title: t('si.pm.methods'), cell: r => h('span', { class: 'small' }, arr(r.methods).join(', ') || '–', arr(r.weakMethods).length ? [h('br'), h('span', { class: 'muted' }, t('si.pm.weak', arr(r.weakMethods).join(', ')))] : null), text: r => arr(r.methods).join(', ') },
                { title: t('si.pm.pr'), cell: r => h('span', { class: r.phishingResistant === 'no' ? 'tag warn' : 'tag' }, code('sipr', r.phishingResistant)), text: r => code('sipr', r.phishingResistant) },
                { title: t('si.signIns'), text: r => r.phishingResistant === 'unknown' && !r.signIns ? '–' : num(r.signIns) },
                { title: t('si.last'), text: r => r.lastSignIn ? fmtDay(r.lastSignIn) : '–' }],
              empty: t('si.pm.none')
            }));
          }
        }
      }
      const aud = arr(ac.audiences);
      if (aud.length) {
        main.append(h('h2', null, t('r.open')), h('p', { class: 'lede' }, t('r.open.lede')));
        main.append(dataTable({
          name: 'open-packages', rows: aud, search: r => `${r.accessPackage} ${r.policy}`,
          columns: [
            { title: t('r.package'), text: r => r.accessPackage },
            { title: t('r.policy'), text: r => r.policy },
            { title: t('r.who'), text: r => code('aud', r.audience) },
            { title: t('r.grants'), text: r => arr(r.grants).map(g => `${g.role} (${code('rs', g.state)})`).join(', ') }]
        }));
      }
      main.append(warningsBlock(ac.warnings) || '');
    },

    async licensing(main, params) {
      main.append(h('h1', null, t('v.licensing')));
      let li; try { li = await loadLicensing(); } catch (e) { main.append(noData(e, 'licensing')); return; }
      const s = li.summary || {};
      main.append(h('p', { class: 'lede' }, t('li.lede', s.observedDays || 30)));
      if (li.detail === 'aggregate') main.append(h('p', { class: 'muted small' }, t('li.aggregate')));
      const active = params.get('tab') || 'overview';
      main.append(tabs('licensing', [['overview', t('li.tab.overview')], ['mde', t('li.sec.mde')], ['mdo', t('li.sec.mdo')]], active));
      const fact = (b, sub, cls) => h('div', { class: `fact${cls ? ` ${cls}` : ''}` }, h('b', null, b), h('span', null, sub));
      const skus = arr(li.skus);
      const mdeSkus = skus.filter(r => !r.product || r.product === 'MDE');
      const mdoSkus = skus.filter(r => r.product === 'MDO');
      const mdoUsers = arr(li.mdoUsers);
      const skuTable = (rows, name, withProduct) => dataTable({
        name, rows, sort: (a, b) => String(a.product || 'MDE').localeCompare(String(b.product || 'MDE')) || String(a.tier).localeCompare(String(b.tier)) || String(a.skuName || a.skuPartNumber).localeCompare(String(b.skuName || b.skuPartNumber)),
        search: r => `${r.skuName || ''} ${r.skuPartNumber} ${r.tier} ${r.product || ''}`,
        columns: [
          withProduct ? { title: t('li.product'), text: r => code('lp', r.product || 'MDE') } : null,
          { title: t('li.sku'), cell: r => h('span', { title: r.skuPartNumber }, r.skuName || r.skuPartNumber, r.skuName && r.skuName !== r.skuPartNumber ? h('div', { class: 'muted mono small' }, r.skuPartNumber) : null), text: r => r.skuName || r.skuPartNumber },
          { title: t('li.tier'), text: r => r.isServer ? t('li.tier.Server') : code('li.tier', r.tier) },
          { title: t('li.enabled'), text: r => num(r.enabled) },
          { title: t('li.consumed'), cell: r => h('span', { class: r.consumed > r.enabled ? 'state bad' : '' }, `${num(r.consumed)}${r.consumed > r.enabled ? ` · ${t('li.over')}` : ''}`), text: r => num(r.consumed) },
          { title: t('li.free'), text: r => num(Math.max(0, (r.enabled || 0) - (r.consumed || 0))) }].filter(Boolean),
        empty: t('li.none')
      });
      const findings = arr(li.findings);
      const caveatsBlock = () => { const cav = arr(li.caveats); return cav.length ? h('details', { class: 'warnings' }, h('summary', null, t('li.caveats')), h('ul', null, cav.map(c => h('li', null, tx(c))))) : null; };

      if (active === 'overview') {
        // One card per product: what is bought, what is assigned, who holds it.
        const card = (title, href, rows, note) => h('a', { class: 'lic-card', href }, h('h3', null, title),
          h('div', { class: 'lic-rows' }, rows.filter(Boolean).map(([k, v, cls]) => h('div', { class: 'lic-row' }, h('span', null, k), h('b', { class: cls || '' }, v)))),
          note ? h('p', { class: 'muted small' }, note) : null);
        const pct = (c, e) => e ? ` (${Math.round(c / e * 100)} %)` : '';
        main.append(h('div', { class: 'lic-cards' },
          card(t('li.sec.mde'), '#/licensing?tab=mde', [
            s.p2Enabled || s.p2Consumed ? [t('li.tier.P2'), `${num(s.p2Consumed)} / ${num(s.p2Enabled)}${pct(s.p2Consumed, s.p2Enabled)}`, s.p2Consumed > s.p2Enabled ? 'bad' : ''] : null,
            s.p1Enabled || s.p1Consumed ? [t('li.tier.P1'), `${num(s.p1Consumed)} / ${num(s.p1Enabled)}${pct(s.p1Consumed, s.p1Enabled)}`, s.p1Consumed > s.p1Enabled ? 'bad' : ''] : null,
            s.mdbEnabled || s.mdbConsumed ? [t('li.tier.MDB'), `${num(s.mdbConsumed)} / ${num(s.mdbEnabled)}${pct(s.mdbConsumed, s.mdbEnabled)}`, s.mdbConsumed > s.mdbEnabled ? 'bad' : ''] : null,
            [t('li.licensedUsers'), num(s.licensedUsers)],
            [t('li.clients'), num(s.clients)],
            [t('li.clientsUnlicensed'), num(s.clientsUnlicensed), s.clientsUnlicensed ? 'bad' : ''],
            [t('li.servers'), num(s.servers)]], t('li.ov.mde.note')),
          card(t('li.sec.mdo'), '#/licensing?tab=mdo', (mdoSkus.length || mdoUsers.length) ? [
            s.mdoP2Enabled || s.mdoP2Consumed ? [t('li.tier.P2'), `${num(s.mdoP2Consumed)} / ${num(s.mdoP2Enabled)}${pct(s.mdoP2Consumed, s.mdoP2Enabled)}`, s.mdoP2Consumed > s.mdoP2Enabled ? 'bad' : ''] : null,
            s.mdoP1Enabled || s.mdoP1Consumed ? [t('li.tier.P1'), `${num(s.mdoP1Consumed)} / ${num(s.mdoP1Enabled)}${pct(s.mdoP1Consumed, s.mdoP1Enabled)}`, s.mdoP1Consumed > s.mdoP1Enabled ? 'bad' : ''] : null,
            [t('li.mdoUsers'), num(s.mdoUsers)],
            s.mdoUsersDisabled ? [t('li.mdoDisabled'), num(s.mdoUsersDisabled), 'warn'] : null,
            s.mdoUsersWithoutMde ? [t('li.mdoWithoutMde'), num(s.mdoUsersWithoutMde)] : null] : [[t('li.mdo.none'), '']], t('li.ov.mdo.note'))));
        main.append(h('h2', null, t('li.skus')), h('p', { class: 'lede' }, t('li.skus.lede')));
        main.append(skuTable(skus, 'lic-skus-all', true));
        if (findings.length) {
          main.append(h('h2', null, t('v.findings')));
          main.append(dataTable({
            name: 'lic-findings', rows: findings, sort: (a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity), search: r => `${tx(r.title)} ${tx(r.detail)}`,
            columns: [
              { title: t('f.severity'), cell: r => sevCell(r.severity), text: r => code('sev', r.severity) },
              { title: t('f.finding'), text: r => tx(r.title) }],
            detail: r => dl([[t('f.description'), tx(r.detail)], [t('f.recommendation'), tx(r.recommendation)]]),
            empty: t('f.none')
          }));
        }
        main.append(caveatsBlock() || '', warningsBlock(li.warnings) || '');
        return;
      }

      if (active === 'mdo') {
        main.append(h('p', { class: 'lede' }, t('li.mdo.lede')));
        if (!mdoSkus.length && !mdoUsers.length) { main.append(h('p', { class: 'muted' }, t('li.mdo.none'))); return; }
        main.append(h('div', { class: 'facts' },
          fact(`${num(s.mdoP2Consumed)} / ${num(s.mdoP2Enabled)}`, `${t('li.tier.P2')} · ${t('li.consumed').toLowerCase()} / ${t('li.enabled').toLowerCase()}`),
          s.mdoP1Enabled || s.mdoP1Consumed ? fact(`${num(s.mdoP1Consumed)} / ${num(s.mdoP1Enabled)}`, `${t('li.tier.P1')} · ${t('li.consumed').toLowerCase()} / ${t('li.enabled').toLowerCase()}`) : null,
          fact(num(s.mdoUsers), t('li.mdoUsers')), fact(num(s.mdoUsersP2), t('li.mdoUsersP2')), s.mdoUsersP1 ? fact(num(s.mdoUsersP1), t('li.mdoUsersP1')) : null,
          s.mdoUsersDisabled ? fact(num(s.mdoUsersDisabled), t('li.mdoDisabled')) : null,
          s.mdoUsersWithoutMde ? fact(num(s.mdoUsersWithoutMde), t('li.mdoWithoutMde')) : null, s.mdeUsersWithoutMdo ? fact(num(s.mdeUsersWithoutMdo), t('li.mdeWithoutMdo')) : null));
        main.append(h('h2', null, t('li.skus')));
        main.append(skuTable(mdoSkus, 'lic-mdo-skus', false));
        main.append(h('h2', null, t('li.mdoUserTable')));
        main.append(dataTable({
          name: 'lic-mdo-users', rows: mdoUsers, sort: (a, b) => String(b.tier).localeCompare(String(a.tier)) || String(a.upn).localeCompare(String(b.upn)),
          search: r => `${r.upn} ${r.displayName || ''} ${r.tier} ${r.mdeTier || ''}`,
          filters: [
            { label: t('li.tier'), options: [...new Set(mdoUsers.map(r => r.tier))].sort(), optionLabel: v => code('li.tier', v), test: (r, v) => r.tier === v },
            { type: 'check', label: t('li.mdoWithoutMde'), test: r => !r.mdeTier }],
          columns: [
            { title: t('li.user'), cell: r => h('span', null, r.displayName || r.upn, r.displayName && r.upn !== r.displayName ? [h('br'), h('span', { class: 'muted small' }, r.upn)] : null), text: r => r.upn },
            { title: t('li.tier'), text: r => code('li.tier', r.tier) },
            { title: t('li.mdeTier'), cell: r => h('span', { class: r.mdeTier ? '' : 'muted' }, r.mdeTier ? code('li.tier', r.mdeTier) : '–'), text: r => r.mdeTier ? code('li.tier', r.mdeTier) : '' },
            { title: t('li.state'), cell: r => h('span', { class: `state ${r.state === 'InUse' ? 'good' : 'warn'}` }, code('lu', r.state)), text: r => code('lu', r.state) }],
          empty: t('li.none')
        }));
        main.append(caveatsBlock() || '');
        return;
      }

      // ---- Defender for Endpoint ----
      main.append(h('p', { class: 'muted small' }, t('li.window', s.observedDays || 30, s.devicesPerUser || 5)));
      main.append(h('div', { class: 'facts' },
        fact(num(s.licensedUsers), t('li.licensedUsers')), fact(num(s.clients), t('li.clients')),
        fact(num(s.clientsLicensed), code('ls', 'Licensed')), fact(num(s.clientsUnlicensed), t('li.clientsUnlicensed')), fact(num(s.clientsNoUserPersonal !== undefined ? s.clientsNoUserPersonal : s.clientsNoUser), t(s.clientsNoUserPersonal !== undefined ? 'li.clientsNoUserPersonal' : 'li.clientsNoUser')),
        s.clientsShared !== undefined ? fact(num((s.clientsShared || 0) + (s.clientsKiosk || 0) + (s.clientsVdi || 0)), t('li.clientsShared')) : null,
        s.serviceAccounts ? fact(num(s.serviceAccounts), t('li.svcAccounts')) : null,
        fact(num(s.usersNoDevice), t('li.usersNoDevice')), fact(num(s.usersOverLimit), t('li.usersOver', s.devicesPerUser || 5)),
        s.clientsP1Only ? fact(num(s.clientsP1Only), t('li.p1only')) : null, fact(num(s.servers), t('li.servers'))));

      // Purchased plans (MDE)
      main.append(h('h2', null, t('li.skus')));
      main.append(skuTable(mdeSkus, 'lic-skus', false));

      // Client devices
      const devs = arr(li.devices);
      const confText = d => code('lc', d.confidence || 'None');
      const usersCell = d => arr(d.users).length ? h('span', null, arr(d.users).map((u, i) => [i ? ', ' : null, h('span', { class: u.tier ? '' : 'muted' }, u.upn || u.displayName || '–', u.tier ? ` (${code('li.tier', u.tier)})` : '')])) : h('span', { class: 'muted' }, '–');
      main.append(h('h2', null, t('li.devices')), h('p', { class: 'lede' }, t('li.devices.lede')));
      main.append(dataTable({
        name: 'lic-devices', rows: devs, sort: (a, b) => (['Unlicensed', 'NoUser', 'Licensed'].indexOf(a.state) - ['Unlicensed', 'NoUser', 'Licensed'].indexOf(b.state)) || String(a.deviceName).localeCompare(String(b.deviceName)),
        search: r => `${r.deviceName} ${r.os || ''} ${r.deviceGroup || ''} ${arr(r.users).map(u => u.upn).join(' ')} ${r.licensedBy || ''} ${r.usage || ''}`,
        filters: [
          { label: t('li.state'), options: [...new Set(devs.map(r => r.state))].sort(), optionLabel: v => code('ls', v), test: (r, v) => r.state === v },
          { label: t('li.usage'), options: [...new Set(devs.map(r => r.usage || 'Personal'))].sort(), optionLabel: v => code('lg', v), test: (r, v) => (r.usage || 'Personal') === v },
          { label: t('d.platform'), options: [...new Set(devs.map(r => r.os).filter(Boolean))].sort(), test: (r, v) => r.os === v },
          { type: 'check', label: t('li.onlyUnlicensed'), test: r => r.state !== 'Licensed' }],
        columns: [
          { title: t('d.device'), cell: r => deviceLink(r.deviceId, r.deviceName), text: r => r.deviceName },
          { title: t('d.platform'), text: r => r.os },
          { title: t('li.state'), cell: r => h('span', { class: `state ${r.state === 'Licensed' ? 'good' : r.state === 'Unlicensed' ? 'bad' : 'warn'}` }, code('ls', r.state)), text: r => code('ls', r.state) },
          { title: t('li.usage'), cell: r => h('span', { class: (r.usage || 'Personal') === 'Personal' ? 'muted' : 'state warn', title: arr(r.usageReasons).join('\n') }, code('lg', r.usage || 'Personal')), text: r => code('lg', r.usage || 'Personal') },
          { title: t('li.tier'), text: r => r.tier ? code('li.tier', r.tier) : '–' },
          { title: t('li.users'), cell: usersCell, text: r => arr(r.users).map(u => u.upn).join(', ') },
          { title: t('li.confidence'), text: confText },
          { title: t('d.lastSeen'), text: r => fmtDate(r.lastSeen) }],
        detail: r => dl([[t('li.licensedBy'), r.licensedBy || null], [t('li.usage.why'), arr(r.usageReasons).length ? list(arr(r.usageReasons)) : null], [t('li.distinctUsers'), r.distinctUsers !== undefined ? num(r.distinctUsers) : null],
          [t('li.serviceAccounts'), arr(r.serviceAccounts).length ? list(arr(r.serviceAccounts)) : null], [t('li.model'), r.model || null], [t('d.group'), r.deviceGroup || null], [t('d.aad'), r.aadDeviceId ? h('span', { class: 'mono small' }, r.aadDeviceId) : null]]),
        empty: t('li.none')
      }));

      // Licensed users
      const users = arr(li.users);
      main.append(h('h2', null, t('li.userTable')), h('p', { class: 'lede' }, t('li.userTable.lede')));
      main.append(dataTable({
        name: 'lic-users', rows: users, sort: (a, b) => (b.deviceCount || 0) - (a.deviceCount || 0) || String(a.upn).localeCompare(String(b.upn)),
        search: r => `${r.upn} ${r.displayName || ''} ${r.tier} ${arr(r.devices).join(' ')}`,
        filters: [
          { label: t('li.tier'), options: [...new Set(users.map(r => r.tier))].sort(), optionLabel: v => code('li.tier', v), test: (r, v) => r.tier === v },
          { label: t('li.state'), options: [...new Set(users.map(r => r.state))].sort(), optionLabel: v => v === 'OverLimit' ? t('lu.OverLimit', s.devicesPerUser || 5) : code('lu', v), test: (r, v) => r.state === v },
          { type: 'check', label: t('li.onlyNoDevice'), test: r => r.state === 'NoDevice' }],
        columns: [
          { title: t('li.user'), cell: r => h('span', null, r.displayName || r.upn, r.displayName && r.upn !== r.displayName ? [h('br'), h('span', { class: 'muted small' }, r.upn)] : null), text: r => r.upn },
          { title: t('li.tier'), text: r => code('li.tier', r.tier) },
          { title: t('li.state'), cell: r => h('span', { class: `state ${r.state === 'InUse' ? 'good' : r.state === 'OverLimit' ? 'bad' : 'warn'}` }, r.state === 'OverLimit' ? t('lu.OverLimit', s.devicesPerUser || 5) : code('lu', r.state)), text: r => code('lu', r.state) },
          { title: t('li.deviceCount'), text: r => num(r.deviceCount || 0) },
          { title: t('li.sharedDeviceCount'), cell: r => h('span', { class: r.sharedDeviceCount ? '' : 'muted', title: t('li.sharedDevices.hint') }, num(r.sharedDeviceCount || 0)), text: r => num(r.sharedDeviceCount || 0) }],
        detail: r => dl([[t('li.deviceCount'), arr(r.devices).length ? list(arr(r.devices)) : null], [t('li.sharedDeviceCount'), arr(r.sharedDevices).length ? list(arr(r.sharedDevices)) : null]]),
        empty: t('li.none')
      }));

      // Servers (separate licensing)
      const srv = arr(li.servers);
      if (srv.length) {
        main.append(h('h2', null, t('li.serversTable')), h('p', { class: 'lede' }, t('li.servers.lede')));
        main.append(dataTable({
          name: 'lic-servers', rows: srv, sort: (a, b) => String(a.deviceName).localeCompare(String(b.deviceName)), search: r => `${r.deviceName} ${r.os || ''} ${r.deviceGroup || ''}`,
          columns: [
            { title: t('d.device'), cell: r => deviceLink(r.deviceId, r.deviceName), text: r => r.deviceName },
            { title: t('d.platform'), text: r => r.os }, { title: t('d.group'), text: r => r.deviceGroup || '–' }, { title: t('d.lastSeen'), text: r => fmtDate(r.lastSeen) }]
        }));
      }
      main.append(caveatsBlock() || '', warningsBlock(li.warnings) || '');
    },

    async whocan(main, params) {
      main.append(h('h1', null, t('v.whocan')), h('p', { class: 'lede' }, t('w.lede')));
      let ac; try { ac = await loadAccess(); } catch (e) { main.append(noData(e, 'access')); return; }
      const input = h('input', { type: 'search', placeholder: t('w.input'), 'aria-label': t('w.input'), value: params.get('q') || '' });
      const out = h('div');
      const covers = (action, q) => {
        const a = action.toLowerCase();
        if (a.includes(q)) return true;
        const base = a.replace(/\/(allproperties\/)?alltasks$/, '/');
        return q.startsWith('microsoft.') && base.endsWith('/') && q.startsWith(base);
      };
      // All rows: unified RBAC entitlements + Entra roles that bypass unified RBAC (role id "entra:<name>")
      const all = [...arr(ac.entitlements),
        ...arr(ac.bypass).map(b => ({ ...b, roleId: `entra:${b.role}`, role: `${b.role} (Entra)`, entra: true }))];
      // Role list for multi-select: every unified RBAC role (also unassigned ones) + Entra bypass roles in use
      const roleList = [...arr(ac.roles).map(r => ({ id: r.id, name: r.name, actions: arr(r.actions), entra: false })),
        // all Entra roles that bypass unified RBAC – also unassigned ones (older snapshots: only the ones in use)
        ...[...new Set([...arr(ac.bypassRoles).map(b => `entra:${b.name}`), ...all.filter(r => r.entra).map(r => r.roleId)])]
          .map(id => ({ id, name: `${id.slice(6)} (Entra)`, actions: [], entra: true }))]
        .sort((a, b) => (a.entra - b.entra) || a.name.localeCompare(b.name));
      const count = id => new Set(all.filter(r => r.roleId === id).map(r => r.principalId)).size;
      const selected = new Set((params.get('roles') || '').split(',').filter(Boolean));
      let personSel = null;

      // People picker with autocomplete (users and groups behind the assignments)
      const people = new Map();
      for (const r of all) if (r.principalId && !people.has(r.principalId)) people.set(r.principalId, { id: r.principalId, name: r.displayName || r.upn || r.principalId, upn: r.upn || '', type: r.principalType || 'user' });
      const sugg = h('div', { class: 'ac-list', role: 'listbox' });
      const pick = p => { personSel = p; input.value = p.name; sugg.replaceChildren(); run(); };
      input.setAttribute('autocomplete', 'off');
      input.addEventListener('input', () => {
        personSel = null;
        const q = input.value.trim().toLowerCase();
        sugg.replaceChildren();
        if (q.length >= 1) {
          const hits = [...people.values()].filter(p => `${p.name} ${p.upn}`.toLowerCase().includes(q)).slice(0, 8);
          for (const p of hits) sugg.append(h('button', { type: 'button', class: 'ac-item', role: 'option', onclick: () => pick(p) },
            h('span', { class: `chip-type chip-${p.type}` }, p.type === 'group' ? t('w.group') : t('w.user')), ' ', h('strong', null, p.name), p.upn ? h('span', { class: 'muted small' }, ` ${p.upn}`) : null));
        }
        clearTimeout(run._t); run._t = setTimeout(run, 200);
      });
      input.addEventListener('keydown', e => { if (e.key === 'Enter') { const f = sugg.querySelector('.ac-item'); if (f) { e.preventDefault(); f.click(); } } if (e.key === 'Escape') sugg.replaceChildren(); });

      // Role chips (multi-select)
      const chips = h('div', { class: 'role-chips' });
      const drawChips = () => chips.replaceChildren(
        ...roleList.map(r => h('button', {
          type: 'button', class: `role-chip${selected.has(r.id) ? ' on' : ''}${r.entra ? ' entra' : ''}`, 'aria-pressed': String(selected.has(r.id)),
          title: r.actions.slice(0, 12).join('\n'),
          onclick: () => { selected.has(r.id) ? selected.delete(r.id) : selected.add(r.id); drawChips(); run(); }
        }, r.name, h('span', { class: 'role-chip-n' }, String(count(r.id))))),
        selected.size ? h('button', { type: 'button', class: 'link', onclick: () => { selected.clear(); drawChips(); run(); } }, t('w.clear')) : '');
      drawChips();

      main.append(h('div', { class: 'toolbar ac' }, input, sugg), h('h3', null, t('w.pickRoles')), chips, out);

      function run() {
        const q = input.value.trim().toLowerCase();
        out.replaceChildren();
        // Free text that is not a person: match role names / permissions (e.g. "liveresponse", "microsoft.xdr/...")
        const textRoles = !personSel && q.length >= 3 ? roleList.filter(r => r.name.toLowerCase().includes(q) || r.actions.some(a => covers(a, q)) || (r.entra && q.startsWith('microsoft.'))) : [];
        const textPeople = !personSel && q.length >= 2 ? new Set([...people.values()].filter(p => `${p.name} ${p.upn}`.toLowerCase().includes(q)).map(p => p.id)) : new Set();
        const roleIds = new Set([...selected, ...textRoles.map(r => r.id)]);
        if (!roleIds.size && !personSel && !textPeople.size) {
          out.append(h('div', { class: 'empty' }, q.length ? t('w.noRole') : t('w.start'))); return;
        }
        const rows = all.filter(r => {
          const roleOk = !roleIds.size || roleIds.has(r.roleId);
          const personOk = personSel ? r.principalId === personSel.id : (textPeople.size && !selected.size && !textRoles.length ? textPeople.has(r.principalId) : true);
          return roleOk && personOk;
        });
        if (textRoles.length && !selected.size) out.append(h('p', null, t('w.roles', textRoles.map(r => r.name).join(', '))));
        if (rows.some(r => r.entra)) out.append(h('p', { class: 'muted' }, t('w.bypass')));
        const kinds = r => r.entra ? 'Entra' : /PIM/i.test(r.via || '') || r.state === 'Eligible' ? 'PIM' : /Access package/i.test(r.via || '') ? 'Access package' : /^Group/i.test(r.via || '') ? t('w.group') : t('w.direct');
        out.append(dataTable({
          name: 'who-can', rows, sort: (a, b) => String(a.displayName).localeCompare(String(b.displayName)) || String(a.role).localeCompare(String(b.role)),
          search: r => `${r.displayName} ${r.upn} ${r.role} ${r.via}`,
          filters: [
            { label: t('r.state'), options: [...new Set(rows.map(r => r.state))].sort(), optionLabel: s => code('rs', s), test: (r, v) => r.state === v },
            { label: t('w.kind'), options: [...new Set(rows.map(kinds))].sort(), test: (r, v) => kinds(r) === v }],
          columns: [
            { title: t('r.person'), cell: r => h('span', null, r.displayName || r.principalId, h('br'), h('span', { class: 'muted small' }, r.upn || r.principalType)), text: r => r.upn || r.displayName },
            { title: t('r.role'), text: r => r.role },
            { title: t('r.state'), text: r => code('rs', r.state) },
            { title: t('w.kind'), text: kinds },
            { title: t('r.path'), cell: r => h('span', null, assignText(r.via), r.assignment ? [h('br'), h('span', { class: 'muted small' }, r.assignment)] : null), text: r => assignText(r.via) },
            { title: t('r.ends'), text: r => r.end ? fmtDate(r.end) : (r.state === 'Active' ? t('w.permanent') : '–') }],
          empty: t('w.nobody')
        }));
      }
      run();
    },

    async mine(main) {
      main.append(h('h1', null, t('v.mine')), h('p', { class: 'lede' }, t('m.lede')));
      let m; try { m = state.mine || (state.mine = await api('access/me')); } catch (e) { main.append(noData(e, 'access')); return; }
      const ents = arr(m.entitlements);
      const tenant = m.tenantId || (state.me && state.me.tenantId) || '';
      const pimUrl = 'https://portal.azure.com/#view/Microsoft_Azure_PIMCommon/ActivationMenuBlade/~/aadmigratedroles';
      const myAccess = id => `https://myaccess.microsoft.com/@${encodeURIComponent(tenant)}#/access-packages/${encodeURIComponent(id || '')}`;
      const group = (title, intro, items, action) => h('section', null, h('h2', null, title), h('p', { class: 'muted' }, intro),
        items.length ? h('div', null, items.map(e => h('div', { class: 'right' }, h('span', { class: 'role' }, e.role, e.privileged === true ? [' ', h('span', { class: 'tag' }, t('r.privileged'))] : null), h('span', { class: 'via' }, `${assignText(e.via)}${e.scope ? ` · ${e.scope}` : ''}${e.end ? t('m.until', fmtDay(e.end)) : ''}`), action ? action(e) : null)))
          : h('p', { class: 'empty' }, t('m.none')));
      main.append(h('div', { class: 'rights' },
        group(t('m.active'), t('m.active.i'), ents.filter(e => e.state === 'Active' || e.state === 'Activated')),
        group(t('m.pim'), t('m.pim.i'), ents.filter(e => e.state === 'Eligible'), () => h('a', { href: pimUrl, target: '_blank', rel: 'noopener' }, t('m.activate'))),
        group(t('m.req'), t('m.req.i'), ents.filter(e => e.state === 'Requestable'), e => h('a', { href: myAccess(e.accessPackageId), target: '_blank', rel: 'noopener' }, t('m.request'))),
        arr(m.audiences).length ? h('section', null, h('h2', null, t('m.all')), h('p', { class: 'muted' }, t('m.all.i')),
          h('div', null, arr(m.audiences).map(a => h('div', { class: 'right' }, h('span', { class: 'role' }, a.accessPackage), h('span', { class: 'via' }, arr(a.grants).map(g => `${g.role} (${code('rs', g.state)})`).join(', ')), h('a', { href: myAccess(a.accessPackageId), target: '_blank', rel: 'noopener' }, t('m.request')))))) : null));
      main.append(h('p', { class: 'muted small' }, t('m.asof', fmtDate(m.generatedAt))));
    },

    async digest(main) {
      main.append(h('h1', null, t('v.digest')), h('p', { class: 'lede' }, t('dg.lede')), h('p', { class: 'muted small' }, t('dg.source')));
      let dg; try { dg = await loadDigest(); } catch (e) { main.append(noData(e, 'digest')); return; }
      const s = dg.summary || {};
      if (dg.status === 'unavailable') main.append(h('div', { class: 'card' }, dg.dataFrom ? t('dg.unavailable', fmtDate(dg.dataFrom)) : t('dg.unavailable.never')));
      const fact = (b, sub) => h('div', { class: 'fact' }, h('b', null, b), h('span', null, sub));
      main.append(h('div', { class: 'facts' }, fact(num(s.items), t('dg.f.items')), fact(num(s.new7d), t('dg.f.new')), fact(num(s.deadlines), t('dg.f.deadlines')),
        fact(s.nextDeadline ? fmtDay(s.nextDeadline) : '–', t('dg.f.next')), fact(num(s.overdue), t('dg.f.overdue')), fact(num(s.majorChanges), t('dg.f.major'))));
      const items = arr(dg.items);
      const rank = { High: 0, Medium: 1, Low: 2, Info: 3 };
      const actionText = (r) => r.action === 'ActBy' ? `${t('dga.ActBy', fmtDay(r.actBy))} (${r.daysLeft === 0 ? t('dg.today') : t('dg.days', r.daysLeft)})` : r.action === 'Overdue' ? t('dga.Overdue', fmtDay(r.actBy)) : code('dga', r.action);
      const tags = (r) => [r.isNew ? ['dg.tag.new', 'tag'] : null, r.isUpdated ? ['dg.tag.updated', 'tag'] : null, r.retirement ? ['dg.tag.retirement', 'tag warn'] : (r.isMajorChange ? ['dg.tag.major', 'tag warn'] : null)].filter(Boolean);
      // Texts from Microsoft keep their line breaks (lists) – one paragraph per line
      const para = (text) => text ? h('div', null, String(text).split('\n').map(l => h('p', { class: 'small', style: 'margin:2px 0' }, l))) : null;
      main.append(dataTable({
        name: 'digest', rows: items, sort: (a, b) => (rank[a.priority] - rank[b.priority]) || String(a.actBy || '9999').localeCompare(String(b.actBy || '9999')) || String(b.published || '').localeCompare(String(a.published || '')),
        search: r => `${r.id} ${r.title} ${arr(r.services).join(' ')} ${arr(r.tags).join(' ')} ${r.summary || ''} ${r.todo || ''}`,
        filters: [
          { label: t('dg.filter.action'), options: ['ActBy', 'Overdue', 'Plan', 'Check', 'Info'].filter(a => items.some(r => r.action === a)), optionLabel: a => t(`dga.f.${a}`), test: (r, v) => r.action === v },
          { label: t('dg.filter.area'), options: [...new Set(items.map(r => r.area).filter(Boolean))].sort(), test: (r, v) => r.area === v },
          { type: 'check', label: t('dg.filter.recent'), test: r => r.isNew === true || r.isUpdated === true }],
        columns: [
          { title: t('dg.col.priority'), cell: r => h('span', { class: `sev sev-${r.priority === 'Info' ? 'Low' : r.priority}` }, code('dgp', r.priority)), text: r => code('dgp', r.priority) },
          { title: t('dg.col.action'), cell: r => h('span', { class: r.action === 'ActBy' && r.daysLeft <= 14 ? 'state bad' : (r.action === 'ActBy' || r.action === 'Overdue') ? 'state warn' : '' }, actionText(r)), text: r => actionText(r) },
          { title: t('dg.col.post'), cell: r => h('span', null, r.title || '–', tags(r).map(x => h('span', { class: x[1] }, t(x[0]))), h('br'), h('span', { class: 'muted small mono' }, r.id || '')), text: r => `${r.id} ${r.title}` },
          { title: t('dg.col.product'), cell: r => h('span', null, r.area || '–', h('br'), h('span', { class: 'muted small' }, arr(r.services).slice(0, 2).join(', '))), text: r => `${r.area} ${arr(r.services).join(', ')}` },
          { title: t('dg.col.published'), text: r => fmtDay(r.published) }],
        detail: r => dl([[t('dg.d.todo'), para(r.todo)], [t('dg.d.when'), para(r.when)], [t('dg.d.impact'), para(r.impact)], [t('dg.d.summary'), para(r.summary)],
          [t('dg.d.services'), arr(r.services).join(', ') || null], [t('dg.d.tags'), arr(r.tags).join(', ') || null], [t('dg.d.roadmap'), arr(r.roadmapIds).join(', ') || null], [t('dg.d.updated'), r.updated ? fmtDate(r.updated) : null],
          [t('dv.links'), /^https:\/\/admin\.microsoft\.com\//.test(r.url || '') ? h('a', { href: r.url, target: '_blank', rel: 'noopener noreferrer' }, t('dg.d.open')) : null]]),
        empty: t('dg.none')
      }));
      const wb = warningsBlock(dg.warnings); if (wb) main.append(wb);
    },

    async tenant(main) {
      main.append(h('h1', null, t('v.tenant')), h('p', { class: 'lede' }, t('tb.lede')), h('p', { class: 'muted small' }, t('tb.source')));
      let tn; try { tn = await loadTenant(); } catch (e) { main.append(noData(e, 'tenant')); return; }
      const s = tn.summary || {}, ss = tn.secureScore || {};
      const fact = (b, sub) => h('div', { class: 'fact' }, h('b', null, b), h('span', null, sub));
      main.append(h('div', { class: 'facts' }, fact(num(s.pass), t('tb.f.pass')), fact(num(s.fail), t('tb.f.fail')), fact(num(s.unknown), t('tb.f.unknown')),
        ss.status === 'ok' ? fact(`${num(ss.percent)} %`, `${t('tb.f.score')} · ${t('tb.f.points', num(ss.currentScore), num(ss.maxScore))}`) : null,
        ss.status === 'ok' && ss.trendDelta !== null && ss.trendDelta !== undefined ? fact(`${ss.trendDelta > 0 ? '+' : ''}${num(ss.trendDelta)}`, t('tb.f.delta', num(ss.trendDays))) : null,
        ss.status === 'ok' && arr(ss.thirdParty).length ? fact(num(ss.thirdPartyPoints), t('tb.f.thirdParty')) : null));

      const checks = arr(tn.checks);
      const resRank = { Fail: 0, Unknown: 1, Pass: 2 };
      const resCell = (r) => h('span', { class: `state ${r.result === 'Pass' ? 'good' : r.result === 'Fail' ? 'bad' : 'warn'}` }, code('tbr', r.result));
      const refs = (r) => [r.references && r.references.cis ? `CIS ${r.references.cis}` : null, r.references && r.references.scuba ? r.references.scuba : null].filter(Boolean).join(' · ') || '–';
      main.append(h('h2', null, t('tb.checks')), dataTable({
        name: 'tenant', rows: checks, sort: (a, b) => (resRank[a.result] - resRank[b.result]) || (sevRank(a.severity) - sevRank(b.severity)),
        search: r => `${r.checkId} ${tx(r.title)} ${tx(r.evidence)} ${refs(r)}`,
        filters: [
          { label: t('tb.filter.result'), options: ['Fail', 'Unknown', 'Pass'].filter(v => checks.some(r => r.result === v)), optionLabel: v => code('tbr', v), test: (r, v) => r.result === v },
          { label: t('tb.filter.area'), options: [...new Set(checks.map(r => r.area).filter(Boolean))], optionLabel: v => code('tba', v), test: (r, v) => r.area === v }],
        columns: [
          { title: t('tb.col.result'), cell: resCell, text: r => code('tbr', r.result) },
          { title: t('tb.col.check'), cell: r => h('span', null, tx(r.title), h('br'), h('span', { class: 'muted small' }, tx(r.evidence))), text: r => `${tx(r.title)} – ${tx(r.evidence)}` },
          { title: t('tb.col.area'), text: r => code('tba', r.area) },
          { title: t('tb.col.refs'), text: refs },
          { title: t('tb.col.severity'), cell: r => sevCell(r.severity), text: r => code('sev', r.severity) }],
        detail: r => dl([[t('tb.d.evidence'), tx(r.evidence)], [t('tb.d.rationale'), tx(r.rationale)], [t('tb.d.fix'), tx(r.fix)], [t('tb.d.id'), h('span', { class: 'mono' }, r.checkId || '')],
          [t('tb.d.learn'), /^https:\/\/learn\.microsoft\.com\//.test(r.learnUrl || '') ? h('a', { href: r.learnUrl, target: '_blank', rel: 'noopener noreferrer' }, r.learnUrl) : null]]),
        empty: t('tb.none')
      }));

      main.append(h('h2', null, t('tb.ss')));
      if (ss.status === 'unavailable') main.append(h('div', { class: 'card' }, t('tb.ss.unavailable', ss.error || t('unknown.error'))));
      else if (ss.status !== 'ok') main.append(h('div', { class: 'card' }, t('tb.ss.empty')));
      else {
        const hist = arr(ss.history);
        if (hist.length > 1) {
          main.append(columnChart({
            width: Math.min(contentWidth(), 900), title: t('tb.ss.trend', hist.length),
            buckets: hist.map(x => ({ id: x.date, label: dayShort(x.date), title: `${dayLong(x.date)} · ${t('tb.f.points', num(x.score), num(x.maxScore))}`, values: { percent: Number(x.percent) || 0 } })),
            keys: [{ id: 'percent', label: t('tb.ss.percent'), color: 'var(--sev-ok)' }]
          }));
        }
        const avg = arr(ss.averages).filter(a => a && a.basis);
        if (avg.length) main.append(h('p', { class: 'muted small' }, t('tb.ss.averages', avg.map(a => `${code('tbb', a.basis)} ${num(a.averageScore)}`).join(' · '))));
        const ctlCols = (extra) => [
          { title: t('tb.ss.col.control'), cell: r => h('span', null, r.title || r.controlName, h('br'), h('span', { class: 'muted small' }, [r.category, r.service].filter(Boolean).join(' · '))), text: r => `${r.title} ${r.category || ''} ${r.service || ''}` },
          { title: t('tb.ss.col.points'), text: r => `${num(r.score)} / ${num(r.maxScore)}` },
          ...extra,
          { title: t('tb.ss.col.action'), cell: r => /^https:\/\//.test(r.actionUrl || '') ? h('a', { href: r.actionUrl, target: '_blank', rel: 'noopener noreferrer' }, t('tb.ss.open')) : '–', text: r => r.actionUrl || '' }];
        main.append(h('h3', null, t('tb.ss.top')), dataTable({
          name: 'tenant-securescore', rows: arr(ss.topControls), search: r => `${r.title} ${r.controlName} ${r.category}`,
          columns: ctlCols([
            { title: t('tb.ss.col.open'), text: r => num(Math.round(((Number(r.maxScore) || 0) - (Number(r.score) || 0)) * 100) / 100) },
            { title: t('tb.ss.col.cost'), text: r => r.implementationCost || '–' },
            { title: t('tb.ss.col.impact'), text: r => r.userImpact || '–' }]),
          empty: t('tb.ss.none')
        }));
        if (arr(ss.thirdParty).length) {
          main.append(h('h3', null, t('tb.ss.thirdParty')), h('p', { class: 'muted small' }, t('tb.ss.thirdParty.note')), dataTable({
            name: 'tenant-thirdparty', rows: arr(ss.thirdParty), search: r => `${r.title} ${r.stateBy || ''} ${r.stateComment || ''}`,
            columns: ctlCols([{ title: t('tb.ss.col.by'), cell: r => h('span', null, r.stateBy || '–', h('br'), h('span', { class: 'muted small' }, r.stateAt ? fmtDate(r.stateAt) : '')), text: r => `${r.stateBy || ''} ${r.stateAt || ''}` }])
          }));
        }
        if (arr(ss.ignored).length) {
          main.append(h('h3', null, t('tb.ss.ignored')), dataTable({
            name: 'tenant-ignored', rows: arr(ss.ignored), search: r => `${r.title} ${r.stateBy || ''} ${r.stateComment || ''}`,
            columns: ctlCols([{ title: t('tb.ss.col.by'), cell: r => h('span', null, r.stateBy || '–', h('br'), h('span', { class: 'muted small' }, r.stateComment || '')), text: r => `${r.stateBy || ''} ${r.stateComment || ''}` }])
          }));
        }
      }
      const wb = warningsBlock(tn.warnings); if (wb) main.append(wb);
    },

    async fleet(main) {
      main.append(h('h1', null, t('v.fleet')), h('p', { class: 'lede' }, t('fl.lede')));
      let f; try { f = await api('fleet'); } catch (e) { main.append(noData(e, 'all')); return; }
      const rows = arr(f.tenants);
      const unlicensed = rows.filter(r => !r.license || !['Valid', 'ExpiringSoon'].includes(r.license.status));
      const tile = (n, label, cls) => h('div', { class: `fleet-kpi${cls && n ? ` ${cls}` : ''}` }, h('b', null, num(n)), h('span', null, label));
      main.append(h('div', { class: 'fleet-kpis' },
        tile(rows.length, t('fl.tenants')),
        tile(rows.filter(r => r.findings && r.findings.Critical > 0).length, t('fl.critical'), 'bad'),
        tile(rows.filter(r => arr(r.stale).length || r.error).length, t('fl.stale'), 'warn'),
        tile(unlicensed.length, t('fl.unlicensed'), 'warn')),
        h('div', { class: 'toolbar' }, h('span', { class: 'spacer' }),
          h('button', { type: 'button', class: 'primary', onclick: async (e) => {
            const btn = e.currentTarget; btn.disabled = true;
            try { const r = await api('run?module=all&fleet=1', { method: 'POST' }); toast(window.GAPSIO_DEMO ? r.message : t('fl.run.queued', num(r.tenants || 1))); }
            catch (err) { toast(t('run.failed', err.message)); }
            finally { setTimeout(() => { btn.disabled = false; }, 4000); }
          } }, t('fl.run.all'))));
      const sevBadges = (c) => h('span', { class: 'fleet-sev' }, SEV.map(s => h('span', { class: `sev sev-${s}${c && c[s] ? '' : ' zero'}`, title: code('sev', s) }, num(c && c[s]))));
      const dataCell = (r) => r.error ? h('span', { class: 'state bad', title: r.error }, t('fl.error', r.error))
        : !r.lastRun ? h('span', { class: 'state warn' }, t('fl.never'))
          : arr(r.stale).length ? h('span', { class: 'state warn', title: t('fl.stale.help', f.staleHours || 48) }, t('fl.stale.mods', arr(r.stale).join(', ')))
            : h('span', { class: 'state good' }, t('fl.ok'));
      const licCell = (r) => !r.license ? h('span', { class: 'muted' }, '–') : h('span', { class: `state ${r.license.status === 'Valid' ? 'good' : r.license.status === 'ExpiringSoon' ? 'warn' : 'bad'}` }, licenseShort(r.license));
      const score = (r) => r.findings ? r.findings.Critical * 1e6 + r.findings.High * 1e3 + r.findings.Medium : 0;
      main.append(dataTable({
        name: 'gapsio-tenants', rows,
        search: (r) => `${tenantName(r)} ${r.id}`,
        sort: (a, b) => score(b) - score(a) || tenantName(a).localeCompare(tenantName(b)),
        columns: [
          { title: t('fl.c.name'), cell: (r) => h('span', null, h('strong', null, tenantName(r)), h('br'), h('span', { class: 'mono muted' }, r.id)), text: (r) => tenantName(r) },
          { title: t('fl.c.open'), cell: (r) => sevBadges(r.findings), csv: (r) => SEV.map(s => `${s} ${(r.findings && r.findings[s]) || 0}`).join(', ') },
          { title: t('fl.c.last'), cell: (r) => r.lastRun ? fmtDate(r.lastRun) : '–', csv: (r) => r.lastRun || '' },
          { title: t('fl.c.status'), cell: dataCell, csv: (r) => r.error ? `error: ${r.error}` : arr(r.stale).join(' ') || 'current' },
          { title: t('fl.c.lic'), cell: licCell, csv: (r) => r.license ? r.license.status : '' },
          { title: '', cell: (r) => h('button', { type: 'button', onclick: (e) => { e.stopPropagation(); switchTenant(r.id, '#/overview'); } }, t('fl.open')), csv: () => '' }
        ],
        empty: t('fl.none')
      }));
    },

    async license(main) {
      main.append(h('h1', null, t('v.license')), h('p', { class: 'lede' }, t('lic.lede', num(communityRows() || 10))));
      if (state.me && state.me.assistantNeedsLicense) main.append(h('div', { class: 'card' }, t('lic.assistant')));
      let l; try { l = await api('license'); } catch (e) { main.append(noData(e, 'endpoint')); return; }
      const st = h('span', { class: `state ${l.status === 'Valid' ? 'good' : l.status === 'ExpiringSoon' || l.status === 'None' ? 'warn' : 'bad'}` }, code('lic.st', l.status));
      main.append(h('div', { class: 'detail card' }, dl([
        [t('lic.status'), h('span', null, st, l.daysLeft !== null && l.daysLeft !== undefined && l.daysLeft >= 0 && l.status !== 'Expired' ? h('span', { class: 'muted' }, ` · ${t('lic.days', l.daysLeft)}`) : null)],
        [t('lic.customer'), l.customer], [t('lic.plan'), l.plan ? code('lic.plan', l.plan) : null], [t('lic.expires'), l.expires ? fmtDay(l.expires) : null],
        [t('lic.id'), l.licenseId ? h('span', { class: 'mono' }, l.licenseId) : null], [t('lic.tenant'), l.tenantId ? h('span', { class: 'mono' }, l.tenantId) : (state.me.tenantId || null)],
        [t('lic.source'), l.source === 'Portal' ? t('lic.src.Portal', l.setBy || '–', fmtDate(l.setAt)) : l.source ? t('lic.src.AppSetting') : null]])));
      const ta = h('textarea', { rows: '4', spellcheck: 'false', autocomplete: 'off', class: 'mono', placeholder: 'GP1.…', 'aria-label': t('lic.key') });
      const form = h('form', { class: 'license-form' }, h('label', null, t('lic.key'), ta),
        h('div', { class: 'accept-actions' }, h('button', { type: 'submit', class: 'primary' }, t('lic.save')), h('a', { class: 'btn', href: 'https://gapsio.cloud/#pricing', target: '_blank', rel: 'noopener noreferrer' }, t('lic.buy'))));
      form.addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
          const r = await api('license', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ key: ta.value.trim() }) });
          if (r && r.status) { state.me.license = { status: r.status, plan: r.plan, customer: r.customer, expires: r.expires, daysLeft: r.daysLeft }; renderChrome(); }
          toast(r && r.message ? r.message : t('lic.saved')); route();
        } catch (err) { toast(t('error', err.message)); }
      });
      main.append(h('h2', null, t('lic.enter')), form);
    },

    async weeklyreport(main) {
      main.append(h('h1', null, t('v.weeklyreport')), h('p', { class: 'lede' }, t('wr.lede')));
      const rl = lang === 'de' ? 'de' : 'en';
      let d; try { d = await api(`report?lang=${rl}`); } catch (e) { main.append(noData(e, 'endpoint')); return; }
      const st = (d && d.status) || {};
      const last = st.last || null;
      const onOff = st.configured ? (st.valid ? h('span', { class: 'state good' }, t('wr.on')) : h('span', { class: 'state bad' }, t('wr.invalid'))) : h('span', { class: 'state warn' }, t('wr.off'));
      const lastCell = last ? h('span', null, h('span', { class: `state ${last.result === 'sent' ? 'good' : 'bad'}` }, t(`wr.res.${last.result === 'sent' ? 'sent' : 'failed'}`)),
        h('span', { class: 'muted' }, ` · ${fmtDate(last.at)} · ${last.trigger === 'test' ? t('wr.trig.test', last.by || '–') : t('wr.trig.schedule')}${last.error ? ` · ${last.error}` : ''}`)) : t('wr.never');
      main.append(h('div', { class: 'detail card' }, dl([
        [t('wr.status'), onOff], [t('wr.target'), st.configured ? t(`wr.src.${st.source === 'notify' ? 'notify' : 'report'}`) : null],
        [t('wr.schedule'), st.schedule ? h('span', { class: 'mono' }, st.schedule) : null], [t('wr.lang'), LANGS[st.lang] || st.lang],
        [t('wr.last'), lastCell], [t('wr.lastSched'), last && last.lastScheduledAt ? fmtDate(last.lastScheduledAt) : null]])));
      if (!st.configured) main.append(h('div', { class: 'card' }, t('wr.off.hint')));
      else {
        const btn = h('button', { type: 'button', class: 'primary', disabled: st.valid ? null : 'disabled' }, t('wr.send'));
        btn.addEventListener('click', async () => {
          btn.disabled = true;
          try { const r = await api('report/send', { method: 'POST' }); toast(window.GAPSIO_DEMO ? r.message : t('wr.sent')); if (!window.GAPSIO_DEMO) route(); }
          catch (err) { toast(t('error', err.message)); }
          finally { setTimeout(() => { btn.disabled = false; }, 4000); }
        });
        main.append(h('div', { class: 'accept-actions' }, btn), h('p', { class: 'muted small' }, t('wr.once', st.minHours || 20)));
      }
      const p = d && d.preview;
      if (!p) return;
      main.append(h('h2', null, t('wr.preview')), h('p', { class: 'muted' }, `${p.period ? p.period.text : ''} · ${t('wr.preview.hint')}`));
      const att = arr(p.attention);
      main.append(h('div', { class: 'card' }, h('h3', null, t('wr.attention')), att.length ? h('ul', null, att.map(a => h('li', null, a))) : h('p', { class: 'muted' }, t('wr.none'))));
      const tot = p.totals || {};
      const sevs = ['Critical', 'High', 'Medium', 'Low'];
      const prevText = tot.previous ? sevs.map(s => `${code('sev', s)} ${num(tot.previous[s] || 0)}`).join(' · ') : null;
      main.append(h('div', { class: 'detail card' }, h('h3', null, t('wr.open')), dl([
        ...sevs.map(s => [sevCell(s), h('span', null, num((tot.open && tot.open[s]) || 0), tot.delta ? h('span', { class: 'muted' }, ` (${tot.delta[s] > 0 ? '+' : ''}${tot.delta[s]})`) : null)]),
        [t('wr.vs', (p.period && p.period.days) || 7), prevText],
        [t('wr.new'), num(tot.new || 0)], [t('wr.resolved'), num(tot.resolved || 0)], [t('wr.unassigned'), num(tot.unassignedHigh || 0)], [t('wr.warnings'), num(tot.warnings || 0)]])));
      const row = (cells, head) => h('tr', null, cells.map(c => h(head ? 'th' : 'td', head ? { scope: 'col' } : null, c)));
      const cnt = (o) => o ? sevs.map(s => o[s] || 0).join('/') : '–';
      main.append(h('div', { class: 'card' }, h('table', null,
        h('thead', null, row([t('wr.module'), `${t('wr.open')} (C/H/M/L)`, `${t('wr.new')}/${t('wr.resolved')}`, t('wr.lastRun')], true)),
        h('tbody', null, arr(p.modules).map(m => row([m.name || m.module, cnt(m.open), `${m.new || 0}/${m.resolved || 0}`,
          m.stale ? h('span', { class: 'state bad' }, `${m.lastRun ? fmtDate(m.lastRun) : t('wr.never')} · ${t('wr.stale', p.staleHours || 48)}`) : fmtDate(m.lastRun)]))))));
      if (arr(p.top).length) {
        main.append(h('h3', null, t('wr.top')), h('div', { class: 'card' }, h('table', null,
          h('thead', null, row([t('f.severity'), t('wr.module'), t('f.finding'), t('wr.assignee')], true)),
          h('tbody', null, arr(p.top).map(f => row([sevCell(f.severity), f.moduleName || f.module, f.title, f.assignee || '–']))))));
      }
      const acc = p.acceptances || {};
      [['expiring', t('wr.expiring', acc.expiringDays || 14)], ['expired', t('wr.expired')]].forEach(([k, title]) => {
        if (!arr(acc[k]).length) return;
        main.append(h('h3', null, title), h('div', { class: 'card' }, h('table', null,
          h('thead', null, row([t('f.finding'), t('wr.module'), t('wr.owner'), t('wr.expires')], true)),
          h('tbody', null, arr(acc[k]).map(a => row([a.title, code('mod', a.module), a.owner || '–', fmtDay(a.expires)]))))));
      });
      arr(p.notes).forEach(n => main.append(h('p', { class: 'muted' }, n)));
    },

    async changes(main, params) {
      main.append(h('h1', null, t('v.changes')), h('p', { class: 'lede' }, t('ch.lede')));
      const withHistory = modules().filter(id => id !== 'purviewpreview');   // the Purview preview keeps no change history
      const mod = withHistory.includes(params.get('module')) ? params.get('module') : 'endpoint';
      main.append(h('div', { class: 'tabs', role: 'tablist' }, withHistory.map(id => h('button', { class: 'tab', role: 'tab', type: 'button', 'aria-selected': String(id === mod), onclick: () => { location.hash = `#/changes?module=${id}`; } }, code('mod', id)))));
      let rows; try { rows = state.changes[mod] || (state.changes[mod] = await api(`changes?module=${mod}`)); } catch (e) { main.append(noData(e, mod)); return; }
      rows = arr(rows);
      const area = (r) => code('coll', r.collection);
      const days = [...new Set(rows.map(r => dayKey(r.at)).filter(Boolean))].sort().reverse();
      const table = dataTable({
        name: `changes-${mod}`, rows,
        search: r => `${tx(r.label)} ${r.before || ''} ${r.after || ''}`,
        filters: [
          { label: t('ch.day'), options: days, optionLabel: dayShort, test: (r, v) => dayKey(r.at) === v },
          { label: t('ch.kind'), options: ['Added', 'Changed', 'Removed'], optionLabel: c => code('ch', c), test: (r, v) => r.change === v },
          { label: t('ch.area'), options: [...new Set(rows.map(r => r.collection))].sort(), optionLabel: c => code('coll', c), test: (r, v) => r.collection === v }],
        rowClass: r => `chg-row chg-row-${r.change}`,
        columns: [
          { title: t('col.time'), text: r => fmtDate(r.at) },
          { title: t('ch.kind'), cell: changeKind, text: r => code('ch', r.change) },
          { title: t('ch.area'), text: area },
          { title: t('ch.what'), text: r => tx(r.label) },
          { title: t('ch.before'), cell: r => changeCells(r).before, text: r => r.before || '–' },
          { title: t('ch.after'), cell: r => changeCells(r).after, text: r => r.after || '–' }],
        empty: t('ch.none')
      });
      if (rows.length) {
        // Changes per day: from the first change (at least 14, at most 90 days)
        const first = days.length ? days[days.length - 1] : dayKey(new Date());
        const span = Math.min(90, Math.max(14, Math.round((Date.now() - new Date(`${first}T12:00:00`)) / 864e5) + 1));
        const byDay = {};
        for (const r of rows) {
          const k = dayKey(r.at); if (!k) continue;
          const b = byDay[k] || (byDay[k] = { values: {}, areas: {} });
          b.values[r.change] = (b.values[r.change] || 0) + 1;
          b.areas[r.collection] = (b.areas[r.collection] || 0) + 1;
        }
        const buckets = lastDays(span).map(k => ({
          id: k, label: dayShort(k), title: dayLong(k), values: (byDay[k] || {}).values || {},
          items: Object.entries((byDay[k] || {}).areas || {}).sort((a, b) => b[1] - a[1]).map(([c, n]) => `${code('coll', c)}: ${num(n)}`)
        }));
        const daySel = table.querySelector('select');
        main.append(columnChart({
          width: Math.max(480, contentWidth() - 30), title: t('ch.chart'), buckets, keys: DRIFT_KEYS(), note: t('ch.chart.hint'),
          onSelect: b => { daySel.value = b.id; daySel.dispatchEvent(new Event('change')); table.scrollIntoView({ behavior: 'smooth', block: 'start' }); }
        }));
      }
      main.append(table);
      if (params.get('day') && days.includes(params.get('day'))) { const sel = table.querySelector('select'); sel.value = params.get('day'); sel.dispatchEvent(new Event('change')); }
    }
  };

  const NAV = [
    { group: 'nav.fleet', admin: true, fleet: true, items: ['fleet'] },
    { group: 'nav.endpoint', admin: true, items: ['overview', 'findings', 'exclusions', 'asr', 'devices', 'vulnerabilities', 'baseline', 'conflicts', 'devicecontrol', 'disruption', 'detections'] },
    { group: 'nav.office', admin: true, module: 'officepreview', items: ['officepreview', 'officeantiphish', 'officepolicymap', 'officebaseline', 'officechanges', 'officequarantine', 'officeteams', 'officeworkloads'] },
    { group: 'nav.purview', admin: true, module: 'purviewpreview', items: ['purview', 'purviewdevices', 'purviewlicensing', 'purviewaccess', 'purviewhunting'] },
    { group: 'nav.agents', admin: true, module: 'agents', items: ['agents', 'agentca'] },
    { group: 'nav.access', admin: true, module: 'access', items: ['access', 'whocan'] },
    { group: 'nav.licensing', admin: true, module: 'licensing', items: ['licensing'] },
    { group: 'nav.digest', admin: true, module: 'digest', items: ['digest'] },
    { group: 'nav.tenant', admin: true, module: 'tenant', items: ['tenant'] },
    { group: 'nav.everyone', admin: false, module: 'access', items: ['mine'] },
    { group: 'nav.history', admin: true, items: ['changes', 'accepted', 'evidence', 'report'] },
    { group: 'nav.settings', admin: true, items: ['license', 'weeklyreport'] }
  ];
  const VIEW_MODULE = {
    agents: 'agents', agentca: 'agents',
    access: 'access', whocan: 'access', mine: 'access',
    licensing: 'licensing', digest: 'digest', tenant: 'tenant',
    officepreview: 'officepreview', officeantiphish: 'officepreview', officepolicymap: 'officepreview', officebaseline: 'officepreview', officechanges: 'officepreview', officequarantine: 'officepreview', officeteams: 'officepreview', officeworkloads: 'officepreview',
    purview: 'purviewpreview', purviewdevices: 'purviewpreview', purviewlicensing: 'purviewpreview', purviewaccess: 'purviewpreview', purviewhunting: 'purviewpreview'
  };
  const NAV_ALIAS = { device: 'devices' };
  let navCollapsed = {};
  try { navCollapsed = JSON.parse(localStorage.getItem('gapsio-nav') || '{}') || {}; } catch { navCollapsed = {}; }
  const navGroupOf = (view) => { const v = NAV_ALIAS[view] || view; const g = NAV.find(g => g.items.includes(v)); return g ? g.group : null; };

  function renderNav() {
    const isAdmin = state.me && state.me.isAdmin;
    const active = navGroupOf(state.view);
    const groups = NAV.filter(g => (isAdmin || !g.admin) && (!g.module || hasMod(g.module)) && (!g.fleet || hasFleet()));
    $('#nav').replaceChildren(...groups.map(g => {
      const open = g.group === active || !navCollapsed[g.group];
      const btn = h('button', { type: 'button', class: 'nav-group-title', 'aria-expanded': String(open), onclick: () => { navCollapsed[g.group] = open; try { localStorage.setItem('gapsio-nav', JSON.stringify(navCollapsed)); } catch { /* ignore */ } renderNav(); } },
        h('span', null, t(g.group)), h('span', { class: 'chev', 'aria-hidden': 'true' }, '›'));
      const links = g.items.map(id => h('a', { class: 'nav-link', href: `#/${id}`, 'data-view': id, onclick: () => closeDrawer() }, t(`v.${id}`)));
      if (state.view && (NAV_ALIAS[state.view] || state.view) && g.items.includes(NAV_ALIAS[state.view] || state.view)) links.forEach(a => { if (a.dataset.view === (NAV_ALIAS[state.view] || state.view)) a.setAttribute('aria-current', 'page'); });
      return h('div', { class: `nav-group${open ? '' : ' collapsed'}` }, btn, h('div', { class: 'nav-items' }, links));
    }));
  }
  function closeDrawer() { document.body.classList.remove('nav-open'); const b = $('#menu-btn'); if (b) b.setAttribute('aria-expanded', 'false'); }
  function toggleDrawer() { const open = document.body.classList.toggle('nav-open'); const b = $('#menu-btn'); if (b) b.setAttribute('aria-expanded', String(open)); }

  async function runNow(module, btn) {
    if (btn) btn.disabled = true;
    try {
      const r = await api(`run?module=${module}`, { method: 'POST' });
      toast(window.GAPSIO_DEMO ? r.message : t('run.started'));
    } catch (e) {
      const detail = e.status && !new RegExp(`\\b${e.status}\\b`).test(e.message || '') ? `${e.message} (HTTP ${e.status})` : e.message;
      toast(e.status === 403 && !/Gapsio.Admin/.test(e.message) ? t('run.403') : t('run.failed', detail));
    }
    finally { if (btn) setTimeout(() => { btn.disabled = false; }, 4000); }
  }

  function setLang(l) {
    lang = LANGS[l] ? l : 'en';
    try { localStorage.setItem('gapsio-lang', lang); } catch { /* storage not available */ }
    document.documentElement.lang = lang;
    renderChrome();
    route();
  }

  function renderChrome() {
    const isAdmin = state.me && state.me.isAdmin;
    document.documentElement.lang = lang;
    const skip = document.querySelector('.skip'); if (skip) skip.textContent = lang === 'de' ? 'Zum Inhalt springen' : 'Skip to content';
    renderNav();
    const mb = $('#menu-btn'); if (mb) { mb.setAttribute('aria-label', t('nav.menu')); mb.onclick = toggleDrawer; }
    const sc = $('#scrim'); if (sc) sc.onclick = closeDrawer;
    $('#who').replaceChildren(h('strong', null, state.me.displayName || state.me.upn || t('signed.in')), h('span', null, isAdmin ? t('role.admin') : t('role.user')), h('br'), h('a', { href: '/.auth/logout', style: 'color:#A9D9DE' }, t('signout')));
    const up = state.me.update;
    $('#who').append(h('div', { class: 'version' }, state.me.version ? t('version', state.me.version) : null,
      isAdmin && up && up.available && /^https:\/\/github\.com\//.test(up.url || '') ? h('a', { class: 'update-link', href: up.url, target: '_blank', rel: 'noopener noreferrer' }, t('update.available', up.latest)) : null,
      isAdmin && state.me.license ? h('a', { class: `license-link lic-${state.me.license.status}`, href: '#/license' }, t('lic.side', licenseShort(state.me.license))) : null));
    renderNotice();
    renderAssistant();
    const langSel = h('select', { 'aria-label': t('language'), onchange: (e) => setLang(e.target.value) }, Object.entries(LANGS).map(([k, v]) => { const o = h('option', { value: k }, v); if (k === lang) o.selected = true; return o; }));
    const actions = $('#actions');
    actions.replaceChildren(h('label', { class: 'lang-switch' }, t('language'), langSel));
    if (hasFleet()) {
      const current = state.me.tenantId;
      const tenantSel = h('select', { 'aria-label': t('tenant'), onchange: (e) => switchTenant(e.target.value) },
        tenants().map(x => { const o = h('option', { value: x.id }, tenantName(x)); if (x.id === current) o.selected = true; return o; }));
      actions.prepend(h('label', { class: 'lang-switch tenant-switch' }, t('tenant'), tenantSel));
    }
    if (isAdmin) {
      actions.append(
        h('button', { type: 'button', onclick: async () => { resetData(); await route(); toast(t('reloaded')); } }, t('reload')),
        h('button', { type: 'button', class: 'primary', onclick: (e) => runNow('all', e.currentTarget) }, t('run.now')));
    }
  }

  const licenseShort = (l) => l.status === 'Valid' ? `${code('lic.plan', l.plan)} · ${fmtDay(l.expires)}` : code('lic.st', l.status);

  // ---------- Assistant (optional, GAPSIO_ASSISTANT) ----------
  const ai = { history: [], open: false, busy: false };
  function renderAssistant() {
    let fab = $('#ai-fab'), panel = $('#ai-panel');
    const enabled = state.me && state.me.isAdmin && state.me.assistant && !window.GAPSIO_DEMO;
    if (!enabled) { if (fab) fab.remove(); if (panel) panel.remove(); return; }
    if (!fab) {
      fab = h('button', { id: 'ai-fab', type: 'button', class: 'ai-fab', onclick: () => { ai.open = !ai.open; renderAssistant(); if (ai.open) { const i = $('#ai-input'); if (i) i.focus(); } } }, '✦');
      document.body.append(fab);
    }
    fab.setAttribute('aria-label', t('ai.open')); fab.title = t('ai.open'); fab.setAttribute('aria-expanded', String(ai.open));
    if (!ai.open) { if (panel) panel.remove(); return; }
    if (!panel) { panel = h('section', { id: 'ai-panel', class: 'ai-panel', role: 'dialog', 'aria-label': t('ai.title') }); document.body.append(panel); }
    const log = h('div', { class: 'ai-log', 'aria-live': 'polite' },
      h('p', { class: 'ai-msg ai-sys' }, t('ai.intro')),
      ai.history.map(m => h('div', { class: `ai-msg ai-${m.role}` }, h('p', null, m.content),
        m.links && m.links.length ? h('div', { class: 'ai-links' }, m.links.map(l => h('a', { href: l.view, onclick: () => { ai.open = false; renderAssistant(); } }, l.label))) : null,
        (m.sources && m.sources.length) || (m.tools && m.tools.length) ? h('p', { class: 'ai-meta muted' },
          m.tools && m.tools.length ? `${t('ai.tools')}: ${m.tools.map(x => x.name).join(', ')}` : '',
          m.sources && m.sources.length ? `${m.tools && m.tools.length ? ' · ' : ''}${t('ai.sources')}: ${m.sources.join('; ')}` : '') : null)),
      ai.busy ? h('p', { class: 'ai-msg ai-assistant muted' }, t('ai.thinking')) : null);
    const input = h('textarea', { id: 'ai-input', rows: 2, placeholder: t('ai.placeholder'), maxlength: 2000, disabled: ai.busy || null,
      onkeydown: (e) => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); askAssistant(); } } });
    const form = h('form', { class: 'ai-form', onsubmit: (e) => { e.preventDefault(); askAssistant(); } }, input,
      h('div', { class: 'ai-actions' },
        h('button', { type: 'button', class: 'quiet', onclick: () => { ai.history = []; renderAssistant(); } }, t('ai.clear')),
        h('button', { type: 'submit', class: 'primary', disabled: ai.busy || null }, t('ai.send'))));
    panel.replaceChildren(
      h('header', null, h('strong', null, t('ai.title')), h('button', { type: 'button', class: 'quiet', 'aria-label': t('ai.close'), onclick: () => { ai.open = false; renderAssistant(); } }, '×')),
      log, form, h('p', { class: 'ai-foot muted' }, t('ai.disclaimer')));
    log.scrollTop = log.scrollHeight;
  }
  async function askAssistant() {
    const input = $('#ai-input'); const q = input && input.value.trim();
    if (!q || ai.busy) return;
    // A failed attempt is shown but not sent back as conversation: neither the error text nor the question it belongs to
    const hist = ai.history.filter((m, i, all) => !m.failed && !(m.role === 'user' && all[i + 1] && all[i + 1].failed)).map(m => ({ role: m.role, content: m.content }));
    ai.history.push({ role: 'user', content: q }); ai.busy = true; renderAssistant();
    try {
      const r = await api('assistant', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ question: q, history: hist.slice(-6), lang }) });
      ai.history.push({ role: 'assistant', content: r.answer || '', links: arr(r.links), sources: arr(r.sources), tools: arr(r.tools) });
    } catch (e) { ai.history.push({ role: 'assistant', content: t('ai.failed', e.message), failed: true }); }
    finally { ai.busy = false; renderAssistant(); const i = $('#ai-input'); if (i) i.focus(); }
  }
  function renderNotice() {
    const bar = $('#notice'); if (!bar) return;
    if (window.GAPSIO_DEMO) {
      bar.className = 'notice-bar demo-bar';
      bar.replaceChildren(
        h('span', null, t('demo.notice')),
        h('span', { class: 'demo-links' },
          h('a', { href: 'https://gapsio.cloud/docs/', target: '_blank', rel: 'noopener noreferrer' }, t('demo.docs')),
          h('a', { href: 'https://github.com/dominikhoefling/gapsio', target: '_blank', rel: 'noopener noreferrer' }, t('demo.github')),
          h('a', { href: 'https://gapsio.cloud/#pricing', target: '_blank', rel: 'noopener noreferrer' }, t('demo.site'))));
      bar.hidden = false;
      return;
    }
    const l = state.me && state.me.isAdmin && state.me.license;
    if (!l || l.status === 'Valid') { bar.hidden = true; bar.replaceChildren(); return; }
    const text = l.status === 'ExpiringSoon' ? t('lic.n.ExpiringSoon', l.daysLeft) : l.status === 'Expired' ? t('lic.n.Expired', fmtDay(l.expires)) : t(`lic.n.${l.status}`, num(communityRows() || 10));
    bar.className = `notice-bar lic-${l.status}`;
    bar.replaceChildren(h('span', null, text), ' ', h('a', { href: '#/license' }, t('lic.n.action')));
    bar.hidden = false;
  }

  function updateMeta() {
    const ts = [state.endpoint, state.agents, state.access, state.mine, state.licensing, state.officePreview, state.purview, state.digest, state.tenant]
      .map(x => x && x.generatedAt).filter(Boolean).sort().pop();
    $('#meta').textContent = ts ? t('data.as.of', fmtDate(ts)) : 'Gapsio';
  }

  async function route() {
    const raw = location.hash.replace(/^#\/?/, '');
    const [name, query] = raw.split('?');
    const isAdmin = state.me && state.me.isAdmin;
    const fallback = isAdmin ? 'overview' : (hasMod('access') ? 'mine' : 'noaccess');
    let view = name || fallback;
    if (!views[view] || (!isAdmin && view !== 'mine') || (VIEW_MODULE[view] && !hasMod(VIEW_MODULE[view])) || (view === 'fleet' && !hasFleet())) view = fallback;
    state.view = view;
    renderNav();
    closeDrawer();
    const main = $('#main');
    main.replaceChildren(h('p', { class: 'muted' }, t('loading')));
    const frag = h('div');
    try { await views[view](frag, new URLSearchParams(query || '')); }
    catch (e) { frag.append(h('div', { class: 'empty' }, t('error', e.message))); }
    main.replaceChildren(...frag.childNodes);
    main.focus({ preventScroll: true });
    updateMeta();
  }

  async function init() {
    document.documentElement.lang = lang;
    $('#meta').textContent = t('loading');
    // Deep link from a notification of a customer tenant: /?tenant=<id>#/findings
    const linked = new URLSearchParams(location.search).get('tenant');
    if (linked && /^[0-9a-f-]{36}$/i.test(linked)) { setTenantSelection(linked.toLowerCase()); history.replaceState(null, '', location.pathname + location.hash); }
    try { state.me = await api('me'); }
    catch (e) { $('#main').replaceChildren(h('div', { class: 'empty' }, t('signin.failed', e.message))); return; }
    syncTenant();
    renderChrome();
    window.addEventListener('hashchange', route);
    window.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeDrawer(); });
    await route();
  }
  init();
})();
