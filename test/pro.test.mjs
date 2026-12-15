import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import test from 'node:test';
import { audit, auditFiles } from '../src/core/auditor.js';
import { csvCell, exportCsv, exportMarkdown, exportSarif, markdownCell, planFixes } from '../src/core/pro-features.js';
import { awsKey, base, gitKey, resource, secret, variable } from './fixtures.mjs';

function applyHunks(source, diff) {
  const lines = source.match(/[^\r\n]*(?:\r\n|\n|$)/g).filter(Boolean);
  const hunks = [...diff.matchAll(/^@@ -(\d+),0 \+(\d+),1 @@\n\+([^\n]*)\n/gm)];
  assert.ok(hunks.length);
  for (const [, oldLine, newLine, inserted] of hunks) {
    assert.equal(Number(newLine), Number(oldLine) + hunks.indexOf(hunks.find(hunk => hunk[2] === newLine)) + 1);
    lines.splice(Number(newLine) - 1, 0, inserted + '\n');
  }
  return lines.join('');
}

test('Pro patch is insertion-only, valid HCL, idempotent and redacted', () => {
  const source = base + resource('aws_kms_key', 'tags = { tracked = "' + awsKey + '" }') +
    variable('admin_password', 'default = "' + secret + '"');
  const plan = planFixes(source, 'personal-' + gitKey + '.tf');
  assert.equal(plan.withheld, null);
  assert.deepEqual(plan.edits.map(e => e.id), ['TG-013', 'TG-015']);
  assert.deepEqual(plan.diff.split('\n').filter(l => l.startsWith('-')), ['--- a/input.tf']);
  assert.ok(![secret, awsKey, gitKey].some(value => plan.diff.includes(value)));
  const patched = applyHunks(source, plan.diff);
  assert.equal(audit(patched).syntaxErrors, 0);
  assert.deepEqual(planFixes(patched), { diff: '', edits: [], withheld: null });
  assert.ok(audit(patched).findings.some(f => f.id === 'TG-007'));
});

test('diff is standard zero-context unified patch under git apply --numstat', () => {
  const text = resource('aws_kms_key') + variable('secret');
  const { diff } = planFixes(text);
  const run = spawnSync('git', ['apply', '--numstat', '--unidiff-zero', '-'], { input: diff, encoding: 'utf8' });
  assert.equal(run.status, 0, run.stderr);
  assert.equal(run.stdout, '2\t0\tinput.tf\n');
});
test('patch preserves CRLF and existing indents', () => {
  const source = 'variable "account_token" {\r\n\t# example\r\n\t}\r\n';
  const { diff } = planFixes(source);
  assert.match(diff, /\+\t  sensitive = true\r\n/);
  assert.equal(audit(applyHunks(source, diff)).syntaxErrors, 0);
});
test('patch declines existing false values, inline blocks and lone CR', () => {
  for (const text of [
    variable('token', 'sensitive = false'),
    'variable "token" {}',
    'variable "token" {\r}\r',
    resource('aws_kms_key', 'enable_key_rotation = false'),
    resource('aws_kms_key', 'customer_master_key_spec = "RSA_2048"'),
    resource('aws_kms_key', 'key_usage = "SIGN_VERIFY"'),
    resource('aws_kms_key', 'origin = var.origin'),
    resource('aws_kms_key', 'custom_key_store_id = "store"'),
  ]) assert.equal(planFixes(text).diff, '', text);
});
test('patch declines an in-use variable and checks references in sibling files', () => {
  const text = variable('admin_password');
  const usage = 'output "can_change_sensitivity" { value = "' + '$' + '{var.admin_password}" }';
  assert.equal(planFixes(text + usage).diff, '');
  assert.equal(planFixes(text, 'm/main.tf', [{ path: 'm/output.tf', source: usage }]).diff, '');
  assert.ok(planFixes(text, 'm/main.tf', [{ path: 'other/output.tf', source: usage }]).diff);
});
test('patch withheld anywhere in the scanned module on syntax errors', () => {
  assert.deepEqual(planFixes(variable('secret') + 'x = "unterminated'),
    { diff: '', edits: [], withheld: 'syntax_errors' });
  assert.equal(planFixes(variable('secret'), 'm/main.tf', [{ path: 'm/bad.tf', source: 'x = [' }]).withheld, 'syntax_errors');
});
test('patch does not add suppressed finding edits', () =>
  assert.equal(planFixes('# tfguard-disable-file TG-015\n' + variable('secret')).diff, ''));
test('patch is withheld for .tfvars resource declarations by the syntax check', () =>
  assert.equal(planFixes(resource('aws_kms_key'), 'override.tfvars').withheld, 'syntax_errors'));

const oneLineCredentials = ['lookup = ["' + awsKey + '", "' + gitKey + '"]\n', 'password = "' + secret + '"\n'].join('');
test('SARIF flags two secrets on one line with stable distinct fingerprints', () => {
  const result = audit(oneLineCredentials, gitKey + '.tfvars');
  const report = JSON.parse(exportSarif(result));
  const [run] = report.runs;
  assert.equal(report.version, '2.1.0');
  assert.equal(run.results.length, 3);
  assert.deepEqual(run.results.map(r => r.locations[0].physicalLocation.region.startLine), [1, 1, 2]);
  assert.deepEqual(run.results.map(r => r.locations[0].physicalLocation.artifactLocation.uri), Array(3).fill('input-1.tfvars'));
  assert.equal(new Set(run.results.map(r => r.partialFingerprints.terraformGuardFindingV1)).size, 3);
  assert.equal(exportSarif(result), exportSarif(result));
});
test('SARIF same coordinates and ID have distinct ordinal fingerprints', () => {
  const result = audit('password = "' + secret + '"');
  result.findings.push({ ...result.findings[0], ordinal: 1 });
  const fingerprints = JSON.parse(exportSarif(result)).runs[0].results.map(r => r.partialFingerprints.terraformGuardFindingV1);
  assert.equal(new Set(fingerprints).size, 2);
});
test('aliases differ across files and every export is source-value free', () => {
  const result = auditFiles([
    { path: awsKey + '.tf', source: oneLineCredentials },
    { path: gitKey + '.tfvars', source: oneLineCredentials },
  ]);
  const report = JSON.parse(exportSarif(result));
  assert.equal(new Set(report.runs[0].results.map(r => r.partialFingerprints.terraformGuardFindingV1)).size, 6);
  for (const text of [JSON.stringify(result), exportSarif(result), exportCsv(result), exportMarkdown(result)]) {
    assert.ok(![awsKey, gitKey, secret].some(value => text.includes(value)));
  }
});
test('malformed secrets never appear in TG-000 or exporters', () => {
  const result = audit('password = "' + secret);
  assert.equal(result.syntaxErrors, 1);
  for (const output of [JSON.stringify(result), exportSarif(result), exportCsv(result), exportMarkdown(result)]) {
    assert.ok(!output.includes(secret));
  }
});
for (const formula of ['=SUM(A1)', '+1', '-12', '@SUM(A1)', '\tprelude', '\rNEW', '\nNEW', '  =1', '\uFEFF@x']) {
  test('CSV neutralizes formula prefix ' + JSON.stringify(formula), () => assert.equal(csvCell(formula), '"\'' + formula + '"'));
}
test('CSV quotes RFC 4180 embedded double quotes and newlines', () => {
  assert.equal(csvCell('a,"b"\r\nc'), '"a,""b""\r\nc"');
  const report = exportCsv(audit('password = "test"'));
  assert.equal(report.split('\r\n').length, 3);
  assert.ok(report.endsWith('\r\n'));
});
test('Markdown escapes table, code, HTML, links and newline boundaries', () => {
  const input = '|<script>[text](url)\x60\nx&\\';
  const result = markdownCell(input);
  assert.equal(result, '&#124;&#60;script&#62;&#91;text&#93;&#40;url&#41;&#96; x&#38;&#92;');
  assert.doesNotMatch(exportMarkdown(audit('password = "test"')), /password = /);
});
