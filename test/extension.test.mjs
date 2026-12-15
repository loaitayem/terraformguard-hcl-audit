import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { setTimeout } from 'node:timers/promises';
import test from 'node:test';
import { activate } from '../src/extension.js';
import { PolarLicenseClient } from '../src/core/license.js';
import { allFlags, awsKey, base, fakeBenefit, fakeOrg, licenseKey, resource, validGrant, variable } from './fixtures.mjs';

class Uri {
  constructor(file) { this.path = file; }
  toString() { return this.path; }
  static joinPath(uri, next) { return new Uri(path.posix.join(uri.path, next)); }
  static parse(value) { return new Uri(value); }
}

function document(source, file = '/workspace/project/main.tf', isUntitled = false) {
  return {
    source, uri: new Uri(file), version: 1, languageId: 'terraform', isUntitled,
    getText() { return this.source; },
    get lineCount() { return this.source.split(/\r\n|\r|\n/).length; },
    lineAt(line) { return { text: this.source.split(/\r\n|\r|\n/)[line] }; },
  };
}

const contextFixture = t => (source, options = {}) => {
  const registered = new Map();
  const diagnostics = new Map();
  const opened = [];
  const notices = [];
  const watches = [];
  const eventHandlers = {};
  const active = options.document ?? document(source);
  const docs = [active, ...(options.open ?? [])];
  const files = options.files ?? new Map();
  const values = new Map();
  const context = {
    subscriptions: [],
    secrets: {
      get: async key => values.get(key),
      store: async (key, value) => values.set(key, value),
      delete: async key => values.delete(key),
    },
  };
  const disposable = () => ({ dispose() {} });
  const event = name => callback => {
    eventHandlers[name] = callback;
    return disposable();
  };
  const api = {
    Uri,
    RelativePattern: class { constructor(baseDir, pattern) { Object.assign(this, { baseDir, pattern }); } },
    Diagnostic: class { constructor(range, message, severity) { Object.assign(this, { range, message, severity }); } },
    Range: class { constructor(...coordinates) { this.coordinates = coordinates; } },
    DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2, Hint: 3 },
    languages: {
      createDiagnosticCollection: () => ({
        set: (uri, list) => diagnostics.set(uri.toString(), list),
        delete: uri => diagnostics.delete(uri.toString()), clear: () => diagnostics.clear(), dispose() {},
      }),
    },
    workspace: {
      textDocuments: docs,
      getWorkspaceFolder: () => options.workspace !== false,
      findFiles: async pattern => [...files.keys()].map(name => new Uri(name))
        .filter(uri => Uri.joinPath(uri, '..').path === pattern.baseDir.path && /\.tf$/i.test(uri.path)),
      fs: {
        stat: async uri => ({ size: Buffer.byteLength(files.get(uri.path)) }),
        readFile: async uri => Buffer.from(files.get(uri.path)),
      },
      onDidOpenTextDocument: event('open'),
      onDidChangeTextDocument: event('change'),
      onDidCloseTextDocument: event('close'),
      createFileSystemWatcher: glob => {
        watches.push(glob);
        return { ...disposable(), onDidCreate: event('fileCreate'), onDidChange: event('fileChange'), onDidDelete: event('fileDelete') };
      },
      openTextDocument: async options => options,
    },
    window: {
      activeTextEditor: { document: active },
      showWarningMessage: async msg => notices.push(msg),
      showInformationMessage: async msg => notices.push(msg),
      showQuickPick: options.pick ?? (async choices => choices[0]),
      showTextDocument: async doc => opened.push(doc),
      showInputBox: async expected => {
        assert.equal(expected.password, true);
        return options.key ?? licenseKey;
      },
    },
    commands: { registerCommand: (name, callback) => {
      registered.set(name, callback);
      return disposable();
    } },
    env: { openExternal: async () => assert.fail('Unexpected external browser action') },
  };
  activate(context, api, options.license);
  t.after(() => context.subscriptions.forEach(d => d.dispose()));
  return { app: api, active, context, notices, opened, diagnostics, values, watches, eventHandlers, registered,
    run: name => registered.get('terraformguard.' + name)() };
};

const client = post => new PolarLicenseClient({ organizationId: fakeOrg, benefitId: fakeBenefit, post });
const granted = async () => ({ status: 200, grant: validGrant });
const until = async predicate => {
  for (let i = 0; i < 75; i++) {
    if (predicate()) return;
    await setTimeout(20);
  }
  assert.fail('Expected VS Code diagnostic update');
};

test('production activation registers manifest commands and local diagnostics', async t => {
  t.mock.method(globalThis, 'fetch', async () => assert.fail('Free activation must stay offline'));
  const h = contextFixture(t)(base + resource('aws_instance'));
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  assert.deepEqual([...h.registered.keys()].sort(), pkg.contributes.commands.map(item => item.command).sort());
  assert.deepEqual(h.watches, ['**/*.{tf,tfvars}']);
  await h.run('auditActive');
  await until(() => h.diagnostics.has(h.active.uri.path));
  const [finding] = h.diagnostics.get(h.active.uri.path);
  assert.equal(finding.code, 'TG-006');
  assert.equal(finding.severity, 1);
  assert.match(h.notices.at(-1), /85\/100 \(B\).*1 finding/);
});
test('editor updates clear outdated diagnostics and closes remove documents', async t => {
  const h = contextFixture(t)(base + resource('aws_kms_key'));
  await until(() => h.diagnostics.get(h.active.uri.path)?.some(f => f.code === 'TG-013'));
  h.active.source = base + resource('aws_kms_key', 'enable_key_rotation = true');
  h.active.version++;
  h.eventHandlers.change({ document: h.active, contentChanges: [{}] });
  await until(() => h.diagnostics.get(h.active.uri.path)?.length === 0);
  h.app.workspace.textDocuments.splice(0);
  h.eventHandlers.close(h.active);
  assert.equal(h.diagnostics.has(h.active.uri.path), false);
});
test('workspace command correlates disk resources and live sibling edits', async t => {
  const fs = new Map([['/workspace/project/security.tf', resource('aws_s3_bucket_public_access_block',
    'bucket = aws_s3_bucket.example.id', ...allFlags)]]);
  const h = contextFixture(t)(base + resource('aws_s3_bucket'), { files: fs });
  await h.run('auditActive');
  await until(() => h.diagnostics.has(h.active.uri.path));
  assert.ok(!h.diagnostics.get(h.active.uri.path).some(f => f.code === 'TG-003'));
  fs.clear();
  h.eventHandlers.fileDelete();
  await until(() => h.diagnostics.get(h.active.uri.path)?.some(f => f.code === 'TG-003'));
  const live = document(resource('aws_s3_bucket_public_access_block', 'bucket = aws_s3_bucket.example.id', ...allFlags),
    '/workspace/project/security.tf');
  h.app.workspace.textDocuments.push(live);
  h.eventHandlers.open(live);
  await until(() => !h.diagnostics.get(h.active.uri.path)?.some(f => f.code === 'TG-003'));
});
test('workspace reports oversized siblings and withholds Pro patches with partial input', async t => {
  const files = new Map([['/workspace/project/oversized.tf', 'x'.repeat(1048577)]]);
  const h = contextFixture(t)(base + variable('ssh_secret'), { files, license: client(granted) });
  await h.run('enterLicense');
  await h.run('previewFixDiff');
  assert.equal(h.opened.length, 0);
  assert.ok(h.notices.some(s => /skipped 1/.test(s)));
  assert.ok(h.notices.some(s => /withheld fixes/.test(s)));
});
test('standalone and untitled Terraform var files are audited', async t => {
  const doc = document('secret = "' + awsKey + '"', 'Untitled-1', true);
  doc.languageId = 'terraform-vars';
  const h = contextFixture(t)(null, { document: doc, workspace: false });
  await h.run('auditActive');
  await until(() => h.diagnostics.has(doc.uri.path));
  assert.deepEqual(h.diagnostics.get(doc.uri.path).map(f => f.code), ['TG-007']);
});
test('unconfigured production Pro commands are closed and offline', async t => {
  t.mock.method(globalThis, 'fetch', async () => assert.fail('Placeholder build must stay offline'));
  const h = contextFixture(t)(variable('ssh_secret'));
  for (const name of ['enterLicense', 'buyPro', 'previewFixDiff', 'exportReport']) await h.run(name);
  assert.equal(h.values.size, 0);
  assert.equal(h.opened.length, 0);
  assert.equal(h.notices.filter(msg => /unavailable/.test(msg)).length, 4);
});
test('configured Pro gates diffs and exports and revocation removes the saved key', async t => {
  let requests = 0;
  const h = contextFixture(t)(base + variable('db_password', 'default = "' + awsKey + '"'), {
    license: client(async () => { requests++; return granted(); }),
  });
  await h.run('exportReport');
  assert.equal(requests, 0);
  await h.run('enterLicense');
  await h.run('previewFixDiff');
  await h.run('exportReport');
  assert.equal(requests, 3);
  assert.deepEqual(h.opened.map(doc => doc.language), ['diff', 'json']);
  assert.ok(h.opened.every(doc => !doc.content.includes(awsKey) && !doc.content.includes(licenseKey)));
  await h.run('clearLicense');
  await h.run('previewFixDiff');
  assert.equal(h.opened.length, 2);
  assert.equal(h.values.size, 0);
  assert.equal(requests, 3);
});
test('license removed during export prompt cannot authorize output', async t => {
  let completePrompt;
  const pick = () => new Promise(resolve => { completePrompt = resolve; });
  const h = contextFixture(t)(base, { license: client(granted), pick });
  await h.run('enterLicense');
  const exporting = h.run('exportReport');
  await until(() => Boolean(completePrompt));
  await h.run('clearLicense');
  completePrompt('Markdown');
  await exporting;
  assert.equal(h.opened.length, 0);
});
test('Pro access expires on connection failure and source auditing remains usable', async t => {
  let first = true;
  const h = contextFixture(t)(base + resource('aws_instance'), {
    license: client(async () => {
      if (!first) throw new Error('offline');
      first = false;
      return granted();
    }),
  });
  await h.run('enterLicense');
  await h.run('exportReport');
  await h.run('auditActive');
  assert.equal(h.opened.length, 0);
  assert.ok(h.notices.some(s => /currently validated license/.test(s)));
  assert.ok(h.notices.some(s => /posture 85/.test(s)));
});
