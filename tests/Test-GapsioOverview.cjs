const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');

class Node {
  constructor(tag = '', text = '') {
    this.tag = tag;
    this.text = text;
    this.childNodes = [];
    this.attributes = {};
    this.style = {};
    this.events = {};
  }
  append(...children) { this.childNodes.push(...children); }
  setAttribute(key, value) { this.attributes[key] = value; }
  addEventListener(key, handler) { this.events[key] = handler; }
  get textContent() { return this.text + this.childNodes.map(child => child.textContent).join(''); }
}

const source = readFileSync(join(__dirname, '../src/functionapp/www/app.js'), 'utf8');
const init = '  init();\n})();';
assert.ok(source.includes(init), 'Portal initialization boundary exists');
const modules = ['endpoint', 'agents', 'access', 'licensing', 'officepreview', 'purviewpreview', 'digest', 'tenant'];
const nodes = root => [root, ...root.childNodes.flatMap(nodes)];
const byClass = (root, name) => nodes(root).filter(node => (node.className || '').split(' ').includes(name));

async function overview({ enabled = modules, failures = {}, findings = {}, accepted = [], language = 'en' } = {}) {
  const requests = [];
  const context = vm.createContext({
    Node,
    navigator: { language },
    localStorage: { getItem: () => null },
    window: {},
    document: {
      createElement: tag => new Node(tag),
      createTextNode: text => new Node('', text),
      querySelector: () => null
    },
    fetch: async url => {
      const module = url.replace(/^api\//, '');
      requests.push(module);
      if (failures[module] === 'network') throw new Error('Network unavailable');
      const status = failures[module] || 200;
      let body = { summary: {}, findings: findings[module] || [] };
      if (module === 'acceptances') body = { acceptances: accepted };
      if (module === 'assignments') body = { assignments: [] };
      if (module === 'runs') body = [];
      if (status !== 200) body = { message: `HTTP ${status}` };
      return { ok: status === 200, status, json: async () => body };
    }
  });
  // Execute the actual portal and DOM helpers without booting the surrounding page.
  vm.runInContext(source.replace(init, '  globalThis.portal = { views, state, code };\n})();'), context);
  context.portal.state.me = { isAdmin: true, modules: enabled };
  const main = new Node('main');
  await context.portal.views.overview(main);
  return { main, requests, code: context.portal.code };
}

for (const module of modules) {
  test(`Overview qualifies totals when ${module} is unavailable`, async () => {
    const { main, code } = await overview({ failures: { [module]: 404 } });
    const statement = byClass(main, 'ward-statement')[0].textContent;
    assert.match(statement, /0 open finding\(s\).*Incomplete assessment/);
    assert.ok(statement.includes(code('mod', module)));
    assert.doesNotMatch(main.textContent, /The ward line is closed/);
    const notices = byClass(main, 'empty');
    assert.equal(notices.length, 1);
    assert.match(notices[0].textContent, /There is no data for this area yet/);
    assert.equal(nodes(notices[0]).filter(node => node.tag === 'button').length, 1);
    const line = byClass(main, 'ward-line')[0];
    assert.match(line.attributes['aria-label'], /Incomplete assessment/);
    assert.match(line.childNodes[0].style.cssText, /--muted/);
    assert.doesNotMatch(line.childNodes[0].style.cssText, /--sev-ok/);
  });
}

test('Overview preserves server and network errors with module-specific notices', async () => {
  const { main } = await overview({ failures: { officepreview: 500, purviewpreview: 'network' } });
  const notices = byClass(main, 'empty');
  assert.equal(notices.length, 2);
  assert.match(notices[0].textContent, /Data could not be loaded: HTTP 500/);
  assert.match(notices[1].textContent, /Data could not be loaded: Network unavailable/);
});

test('Overview shows all module notices and no assessment when every load fails', async () => {
  const { main } = await overview({ failures: Object.fromEntries(modules.map(module => [module, 404])) });
  assert.equal(byClass(main, 'empty').length, modules.length);
  assert.equal(byClass(main, 'ward').length, 0);
});

test('Disabled modules are not requested and do not prevent the existing all-clear', async () => {
  const { main, requests } = await overview({ enabled: ['endpoint'] });
  assert.deepEqual(requests.filter(request => modules.includes(request)), ['endpoint']);
  assert.match(byClass(main, 'ward-statement')[0].textContent, /No open findings. The ward line is closed/);
  assert.match(byClass(main, 'ward-line')[0].childNodes[0].style.cssText, /--sev-ok/);
  assert.equal(byClass(main, 'empty').length, 0);
});

test('Partial totals still count loaded module findings and exclude accepted risks', async () => {
  const { main } = await overview({
    failures: { officepreview: 404 },
    findings: {
      endpoint: [{ key: 'ep', severity: 'High' }],
      purviewpreview: [{ key: 'pv', severity: 'Medium' }],
      agents: [{ key: 'ag', severity: 'Low' }]
    },
    accepted: [{ key: 'ag', active: true }]
  });
  assert.match(byClass(main, 'ward-statement')[0].textContent, /^2 open finding\(s\).*Incomplete assessment/);
  assert.equal(byClass(main, 'ward-line')[0].childNodes.length, 2);
});

test('Incomplete assessment and unavailable data are localized in German', async () => {
  const { main } = await overview({ failures: { purviewpreview: 404 }, language: 'de' });
  assert.match(byClass(main, 'ward-statement')[0].textContent, /Unvollständige Bewertung/);
  assert.match(byClass(main, 'empty')[0].textContent, /Für diesen Bereich liegen noch keine Daten vor/);
  assert.doesNotMatch(main.textContent, /Die Verteidigungslinie ist geschlossen/);
});
