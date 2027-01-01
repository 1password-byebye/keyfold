import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');
const texts = JSON.parse(read('../ui/locales/en.json'));

function rows(pending) {
  const context = vm.createContext({
    window: {
      KeyfoldIcons: { IDENTITY_GLYPH: {}, VAULT_GLYPH: {}, icon() {}, hydrate() {} },
      KeyfoldI18n: { init: () => new Promise(() => {}), t: key => texts[key] ?? assert.fail(`no text for ${key}`) },
      addEventListener() {},
    },
    document: {
      querySelector() {}, querySelectorAll: () => [], addEventListener() {},
      getElementById: () => ({ addEventListener() {}, replaceChildren() {}, classList: { contains: () => true, add() {}, remove() {}, toggle() {} } }),
    },
    setTimeout() {}, clearTimeout() {}, setInterval() {}, pending,
  });
  vm.runInContext(read('../ui/app.js'), context);
  return vm.runInContext('cliPromptRows(pending)', context);
}

const change = (field, before, after, extra = {}) => ({ field, before, after, secret: false, cleared: false, ...extra });

test('An edit shows each field with its old and new value, and never a secret', () => {
  const html = rows({
    targetVaults: ['Work'], targetItems: ['GitHub', 'alice'], agentName: 'bot', terminalHint: 'zsh',
    changes: [
      change('username', 'alice', 'bob'),
      change('port', '6432', '5432', { cleared: true }),
      change('databaseName', 'orders', '', { cleared: true }),
      change('password', '', '', { secret: true }),
      change('notes', '', '', { secret: true, cleared: true }),
    ],
  });
  const lines = html.replace(/<\/dd>/g, '\n').replace(/<\/dt>/g, ': ').replace(/<[^>]+>/g, '').trim().split('\n');
  const row = (key, value) => `${texts[key]}: ${value}`;
  assert.deepEqual(lines, [
    row('cli.fieldSession', 'bot'),
    row('cli.fieldVault', 'Work'),
    row('cli.fieldTarget', 'GitHub · alice'),
    row('cli.field.username', 'alice → bob'),
    row('cli.field.port', '6432 → 5432'),
    row('cli.field.databaseName', `orders → ${texts['cli.changeCleared']}`),
    row('cli.field.password', texts['cli.changeSecret']),
    row('cli.field.notes', texts['cli.changeCleared']),
    row('cli.fieldSource', 'zsh'),
  ]);
});

test('A new item is named once, with everything that is saved', () => {
  const html = rows({
    op: 'save_item', targetVaults: ['Work'], targetItems: ['GitHub'], terminalHint: 'zsh',
    changes: [change('domains', '', 'github.com'), change('title', '', 'GitHub')],
  });
  assert.deepEqual([...html.matchAll(/<dt>([^<]+)<\/dt>/g)].map(([, name]) => name),
    ['cli.fieldVault', 'cli.field.domains', 'cli.field.title', 'cli.fieldSource'].map(key => texts[key]));
});

test('A long name does not push what follows out of sight, and is shown in full when nothing follows', () => {
  const request = { agentName: 'bot', targetVaults: ['Work'], targetItems: ['GitHub'] };
  const short = pending => [...rows(pending).matchAll(/class="cli-name">([^<]+)</g)].map(([, name]) => name);
  assert.deepEqual(short({ ...request, changes: [change('username', 'alice', 'bob')] }), ['bot', 'Work', 'GitHub']);
  assert.deepEqual(short(request), ['bot']);
  assert.match(read('../ui/styles.css'), /\.cli-name \{[^}]*-webkit-line-clamp: 2;/);
});

test('Text from the command line cannot add markup to the approval prompt', () => {
  const evil = '<img src=x onerror=alert(1)>';
  const html = rows({
    proposedSessionName: evil, proposedCapabilities: [evil], targetVaults: [evil], targetItems: [evil],
    changes: [change('title', evil, evil)], commandPreview: evil, terminalHint: evil, clientCwd: evil, clientPid: evil,
  });
  assert.equal(html.includes('<img'), false);
  assert.equal(html.split('&lt;img').length - 1, 10);
});

test('Every field that an edit can change has a name', () => {
  const fields = ['title', 'domains', 'username', 'password', 'notes', 'envPrefix', 'provider', 'endpoint', 'host',
    'port', 'dbEngine', 'databaseName'];
  for (const field of fields) assert.match(rows({ changes: [change(field, 'a', 'b')] }), /<dt>[^<]+<\/dt>/);
});
