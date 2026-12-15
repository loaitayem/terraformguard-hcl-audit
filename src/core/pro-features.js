'use strict';

const { createHash } = require('node:crypto');
const { analyze, RULES } = require('./auditor');
const { parseHcl } = require('./hcl-parser');

const INSERTIONS = Object.freeze({
  sensitive: 'sensitive = true',
  rotation: 'enable_key_rotation = true',
});

function planFixes(source, filename = 'input.tf', siblings = []) {
  const { result, edits } = analyze([{ source, path: filename }, ...siblings]);
  if (result.syntaxErrors) return { diff: '', edits: [], withheld: 'syntax_errors' };
  const insertions = [];
  for (const { fileIndex, id, close, name } of edits) {
    if (fileIndex !== 0) continue;
    const start = close.start - close.column + 1;
    const indent = source.slice(start, close.start);
    if (close.line < 2 || !/^[ \t]*$/.test(indent)) continue;
    const eol = source.slice(start - 2, start) === '\r\n' ? '\r\n' : source[start - 1];
    if (eol === '\r') continue;
    insertions.push({ id, line: close.line, start, text: indent + '  ' + INSERTIONS[name], eol });
  }
  insertions.sort((a, b) => a.start - b.start);
  let patched = source;
  for (const edit of insertions.toReversed()) patched = patched.slice(0, edit.start) + edit.text + edit.eol + patched.slice(edit.start);
  if (insertions.length && parseHcl(patched).errors.length) return { diff: '', edits: [], withheld: 'invalid_preview' };
  if (!insertions.length) return { diff: '', edits: [], withheld: null };
  const hunks = insertions.map((edit, i) => '@@ -' + (edit.line - 1) + ',0 +' + (edit.line + i) +
    ',1 @@\n+' + edit.text + edit.eol);
  return {
    diff: '--- a/input.tf\n+++ b/input.tf\n' + hunks.join(''),
    edits: insertions.map(({ id, line }) => ({ id, line })),
    withheld: null,
  };
}

const SARIF_SCHEMA = 'https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0-rtm.5.json';
const SARIF_LEVEL = { error: 'error', critical: 'error', high: 'error', medium: 'warning', low: 'note' };
const artifactName = f => 'input-' + (f.fileIndex + 1) + (f.fileType === 'tfvars' ? '.tfvars' : '.tf');

function exportSarif(result) {
  const ruleIds = [...new Set(result.findings.map(f => f.id))].sort();
  const rules = ruleIds.map(id => ({
    id, name: id.replace('-', ''), shortDescription: { text: RULES[id].title },
    defaultConfiguration: { level: SARIF_LEVEL[RULES[id].severity] },
  }));
  return JSON.stringify({
    $schema: SARIF_SCHEMA,
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'TerraformGuard', version: '1.0.0', rules } },
      results: result.findings.map((f, i) => {
        const uri = artifactName(f);
        const fingerprint = createHash('sha256').update(JSON.stringify([
          f.id, uri, f.line, f.column, f.ordinal ?? i,
        ])).digest('hex');
        return {
          ruleId: f.id, ruleIndex: ruleIds.indexOf(f.id), level: SARIF_LEVEL[f.severity],
          message: { text: f.message },
          locations: [{ physicalLocation: {
            artifactLocation: { uri }, region: { startLine: f.line, startColumn: f.column },
          } }],
          partialFingerprints: { terraformGuardFindingV1: fingerprint },
        };
      }),
    }],
  }, null, 2) + '\n';
}

function csvCell(value) {
  let str = String(value ?? '');
  if (/^[\t\r\n]|^[\s\uFEFF]*[=+@-]/u.test(str)) str = "'" + str;
  return '"' + str.replaceAll('"', '""') + '"';
}

function exportCsv(result) {
  const rows = [['Rule', 'Severity', 'File', 'Line', 'Column', 'Finding'],
    ...result.findings.map(f => [f.id, f.severity, artifactName(f), f.line, f.column, f.message])];
  return rows.map(row => row.map(csvCell).join(',')).join('\r\n') + '\r\n';
}

function markdownCell(value) {
  return String(value ?? '').replace(/[\r\n]+/g, ' ').replace(/[\\&<>\[\]()*_#!|~+.-]/g, ch =>
    '&#' + ch.codePointAt(0) + ';').replace(/\x60/g, '&#96;');
}

function exportMarkdown(result) {
  const rows = result.findings.map(f => [f.id, f.severity, artifactName(f), f.line, f.column, f.message]);
  return [
    '# TerraformGuard report', '',
    'Posture score **' + result.score + '/100 (' + result.grade + ')**',
    '',
    '| Rule | Severity | File | Line | Column | Finding |',
    '| --- | --- | --- | --- | --- | --- |',
    ...rows.map(row => '| ' + row.map(markdownCell).join(' | ') + ' |'),
    '',
  ].join('\n');
}

module.exports = { planFixes, exportSarif, exportCsv, exportMarkdown, csvCell, markdownCell };
