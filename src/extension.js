'use strict';

const { auditFiles } = require('./core/auditor');
const { planFixes, exportSarif, exportCsv, exportMarkdown } = require('./core/pro-features');
const { PolarLicenseClient, checkFeatureAccess } = require('./core/license');

const KEY = 'terraformguard.polarLicense';
const MAX_FILE = 1024 * 1024;
const MAX_MODULE = 8 * MAX_FILE;
const MAX_FILES = 256;
const filePattern = /\.(?:tf|tfvars)$/i;
const plainReport = 'TerraformGuard audits .tf and .tfvars files.';
const unavailableReport = 'TerraformGuard could not scan the current file.';
const isTerraform = doc => doc && (filePattern.test(doc.uri.path) ||
  doc.isUntitled && ['terraform', 'terraform-vars'].includes(doc.languageId));

function activate(context, api = require('vscode'), license = new PolarLicenseClient()) {
  const { workspace, window, commands } = api;
  const diagnostics = api.languages.createDiagnosticCollection('terraformguard');
  const level = {
    error: api.DiagnosticSeverity.Error, critical: api.DiagnosticSeverity.Error, high: api.DiagnosticSeverity.Warning,
    medium: api.DiagnosticSeverity.Warning, low: api.DiagnosticSeverity.Information,
  };
  let timer;
  let revision = 0;
  let licenseRevision = 0;
  let keyWrites = Promise.resolve();
  const decoder = new TextDecoder('utf-8', { fatal: true });

  function queueKeyChange(operation) {
    const write = keyWrites.then(operation);
    keyWrites = write.catch(() => {});
    return write;
  }

  async function snapshot(doc, includeVars = []) {
    const text = doc.getText();
    if (Buffer.byteLength(text) > MAX_FILE) return null;
    const main = { source: text, path: doc.uri.path, uri: doc.uri };
    if (doc.isUntitled || !workspace.getWorkspaceFolder(doc.uri)) {
      if (!filePattern.test(main.path)) main.path = doc.languageId === 'terraform-vars' ? 'input.tfvars' : 'input.tf';
      return { inputs: [main], skipped: 0 };
    }
    const dir = api.Uri.joinPath(doc.uri, '..');
    let files = [];
    let skipped = 0;
    try {
      files = await workspace.findFiles(new api.RelativePattern(dir, '*.tf'), null, MAX_FILES + 1);
    } catch { skipped++; }
    const parent = uri => api.Uri.joinPath(uri, '..').toString();
    const siblings = [...files, ...includeVars.filter(d => parent(d.uri) === dir.toString()).map(d => d.uri)];
    const uris = new Map([[doc.uri.toString(), doc.uri]]);
    for (const uri of siblings) if (filePattern.test(uri.path)) uris.set(uri.toString(), uri);
    const opened = new Map(workspace.textDocuments.map(item => [item.uri.toString(), item]));
    const inputs = [main];
    let budget = MAX_MODULE - Buffer.byteLength(text);
    for (const key of [...uris.keys()].sort()) {
      if (key === doc.uri.toString()) continue;
      if (inputs.length >= MAX_FILES) { skipped++; continue; }
      const uri = uris.get(key);
      try {
        let source;
        const open = opened.get(key);
        if (open) source = open.getText();
        else {
          const { size } = await workspace.fs.stat(uri);
          if (size > MAX_FILE || size > budget) { skipped++; continue; }
          source = decoder.decode(await workspace.fs.readFile(uri));
        }
        const bytes = Buffer.byteLength(source);
        if (bytes > MAX_FILE || bytes > budget) { skipped++; continue; }
        budget -= bytes;
        inputs.push({ source, path: uri.path, uri });
      } catch { skipped++; }
    }
    return { inputs: inputs.sort((a, b) => a.uri.path < b.uri.path ? -1 : a.uri.path > b.uri.path ? 1 : 0), skipped };
  }

  function applyDiagnostics(doc, findings) {
    const items = findings.map(finding => {
      const line = Math.max(0, Math.min(doc.lineCount - 1, finding.line - 1));
      const length = doc.lineAt(line).text.length;
      const start = Math.max(0, Math.min(length, finding.column - 1));
      const diagnostic = new api.Diagnostic(new api.Range(line, start, line, Math.min(length, start + 1)),
        finding.message, level[finding.severity]);
      diagnostic.code = finding.id;
      diagnostic.source = 'TerraformGuard';
      return diagnostic;
    });
    diagnostics.set(doc.uri, items);
  }

  function scheduleDiagnostics() {
    clearTimeout(timer);
    const current = ++revision;
    timer = setTimeout(async () => {
      const docs = workspace.textDocuments.filter(isTerraform);
      const groups = new Map();
      for (const doc of docs) {
        const group = doc.isUntitled ? doc.uri.toString() : api.Uri.joinPath(doc.uri, '..').toString();
        if (!groups.has(group)) groups.set(group, []);
        groups.get(group).push(doc);
      }
      try {
        for (const group of groups.values()) {
          const versions = new Map(group.map(doc => [doc, doc.version]));
          const main = group.find(doc => Buffer.byteLength(doc.getText()) <= MAX_FILE);
          const scanned = main && await snapshot(main, group);
          if (current !== revision) return;
          const findings = scanned ? auditFiles(scanned.inputs).findings : [];
          const byUri = new Map(scanned?.inputs.map(({ uri }, i) => [uri.toString(), i]));
          for (const doc of group) {
            if (doc.version !== versions.get(doc)) continue;
            applyDiagnostics(doc, findings.filter(f => f.fileIndex === byUri.get(doc.uri.toString())));
          }
        }
      } catch {
        if (current === revision) diagnostics.clear();
      }
    }, 200);
  }

  function stillAllowed(feature, permit) {
    return permit?.revision === licenseRevision && checkFeatureAccess(feature, permit.state).allowed;
  }

  async function allowed(feature) {
    if (!license.configured()) {
      await window.showWarningMessage('TerraformGuard Pro licensing is unavailable in this build.');
      return false;
    }
    const revisionAtStart = licenseRevision;
    try {
      await keyWrites;
      const key = await context.secrets.get(KEY);
      if (key) {
        const state = await license.validate(key);
        const permit = { revision: revisionAtStart, state };
        if (stillAllowed(feature, permit)) return permit;
      }
    } catch { /* Deny if storage or validation fails. */ }
    await window.showWarningMessage('TerraformGuard Pro requires a currently validated license.');
    return false;
  }

  function active() {
    const doc = window.activeTextEditor?.document;
    if (isTerraform(doc)) return doc;
    void window.showInformationMessage(plainReport);
    return null;
  }

  async function scanActive(doc) {
    const scanned = await snapshot(doc);
    if (!scanned) { await window.showWarningMessage(unavailableReport); return null; }
    if (scanned.skipped) await window.showWarningMessage('TerraformGuard skipped ' + scanned.skipped + ' sibling file(s).');
    return { ...scanned, result: auditFiles(scanned.inputs) };
  }

  function command(name, handler) {
    return commands.registerCommand('terraformguard.' + name, async () => {
      try { await handler(); }
      catch { await window.showWarningMessage('TerraformGuard could not complete the command.'); }
    });
  }

  const watcher = workspace.createFileSystemWatcher('**/*.{tf,tfvars}');
  context.subscriptions.push(
    diagnostics, watcher,
    watcher.onDidCreate(scheduleDiagnostics), watcher.onDidChange(scheduleDiagnostics), watcher.onDidDelete(scheduleDiagnostics),
    workspace.onDidOpenTextDocument(doc => { if (isTerraform(doc)) scheduleDiagnostics(); }),
    workspace.onDidChangeTextDocument(event => { if (isTerraform(event.document) && event.contentChanges.length) scheduleDiagnostics(); }),
    workspace.onDidCloseTextDocument(doc => { diagnostics.delete(doc.uri); if (isTerraform(doc)) scheduleDiagnostics(); }),
    { dispose() { clearTimeout(timer); revision++; licenseRevision++; } },
    command('auditActive', async () => {
      const doc = active();
      if (!doc) return;
      const scanned = await scanActive(doc);
      if (!scanned) return;
      scheduleDiagnostics();
      const { score, grade, findings, fileCount } = scanned.result;
      await window.showInformationMessage('TerraformGuard posture ' + score + '/100 (' + grade + ') · ' +
        findings.length + ' finding(s) across ' + fileCount + ' file(s).');
    }),
    command('previewFixDiff', async () => {
      const doc = active();
      if (!doc) return;
      const permit = await allowed('previewFixDiff');
      if (!permit) return;
      const scanned = await scanActive(doc);
      if (!scanned || !stillAllowed('previewFixDiff', permit)) return;
      if (scanned.result.syntaxErrors || scanned.skipped) {
        await window.showWarningMessage('TerraformGuard withheld fixes until the module can be parsed in full.');
        return;
      }
      const current = scanned.inputs.find(input => input.uri.toString() === doc.uri.toString());
      const plan = planFixes(current.source, current.path, scanned.inputs.filter(input => input !== current));
      if (!plan.diff) { await window.showInformationMessage('TerraformGuard found no safe insertions.'); return; }
      await window.showTextDocument(await workspace.openTextDocument({ language: 'diff', content: plan.diff }));
    }),
    command('exportReport', async () => {
      const doc = active();
      if (!doc) return;
      const permit = await allowed('exportReport');
      if (!permit) return;
      const format = await window.showQuickPick(['SARIF', 'CSV', 'Markdown'], { placeHolder: 'Export format' });
      const formats = { SARIF: ['json', exportSarif], CSV: ['plaintext', exportCsv], Markdown: ['markdown', exportMarkdown] };
      if (!Object.hasOwn(formats, format) || !stillAllowed('exportReport', permit)) return;
      const scanned = await scanActive(doc);
      if (!scanned || !stillAllowed('exportReport', permit)) return;
      const [language, render] = formats[format];
      await window.showTextDocument(await workspace.openTextDocument({ language, content: render(scanned.result) }));
    }),
    command('enterLicense', async () => {
      if (!license.configured()) {
        await window.showWarningMessage('TerraformGuard Pro licensing is unavailable in this build.');
        return;
      }
      const key = await window.showInputBox({ title: 'TerraformGuard Pro license', password: true, ignoreFocusOut: true });
      if (!key) return;
      const attempt = ++licenseRevision;
      const state = await license.validate(key);
      if (attempt !== licenseRevision) return;
      if (!checkFeatureAccess('exportReport', state).allowed) {
        await window.showWarningMessage('TerraformGuard could not validate that license.');
        return;
      }
      await queueKeyChange(() => attempt === licenseRevision ? context.secrets.store(KEY, key.trim()) : undefined);
      if (attempt === licenseRevision) await window.showInformationMessage('TerraformGuard Pro license validated.');
    }),
    command('clearLicense', async () => {
      licenseRevision++;
      await queueKeyChange(() => context.secrets.delete(KEY));
      await window.showInformationMessage('TerraformGuard Pro license removed.');
    }),
    command('buyPro', async () => {
      if (!license.configured() || !license.checkoutUrl) {
        await window.showWarningMessage('TerraformGuard Pro checkout is unavailable in this build.');
        return;
      }
      await api.env.openExternal(api.Uri.parse(license.checkoutUrl));
    }),
  );
  scheduleDiagnostics();
}

module.exports = { activate };
