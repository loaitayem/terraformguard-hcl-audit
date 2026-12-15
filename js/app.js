import {
  RULES, audit, parseHcl, planFixes, exportSarif, exportCsv, exportMarkdown,
} from './terraformguard-engine.js';
import { presets } from './presets.js';

const byId = (id) => document.getElementById(id);
const source = byId('source');
const preset = byId('preset');
const fileType = byId('file-type');
const severity = byId('severity');
const rule = byId('rule');
const search = byId('search');
const findings = byId('findings');
const inputLimit = 1024 * 1024;
const displayLimit = 500;

let result = null;
let auditTimer;
let readVersion = 0;

const reports = [
  ['sarif', 'sarif', 'application/sarif+json', exportSarif],
  ['csv', 'csv', 'text/csv', exportCsv],
  ['markdown', 'md', 'text/markdown', exportMarkdown],
];

function element(tag, text) {
  const node = document.createElement(tag);
  node.textContent = text;
  return node;
}

function addOption(select, value, text) {
  const option = element('option', text);
  option.value = value;
  select.append(option);
}

const titleCase = (text) => text[0].toUpperCase() + text.slice(1);
for (const item of presets) addOption(preset, item.id, item.label);
for (const value of new Set(Object.values(RULES).map((item) => item.severity))) {
  addOption(severity, value, titleCase(value));
}
for (const [id, entry] of Object.entries(RULES)) addOption(rule, id, id + ' · ' + entry.title);

function drawFindings() {
  const term = search.value.trim().toLowerCase();
  const rows = document.createDocumentFragment();
  let shown = 0;
  for (const entry of result?.findings ?? []) {
    const { id, title, message, severity: level, line, column } = entry;
    if (severity.value && severity.value !== level || rule.value && rule.value !== id) continue;
    if (![id, title, message, level].join(' ').toLowerCase().includes(term)) continue;
    shown++;
    if (shown > displayLimit) continue;
    const row = document.createElement('tr');
    row.dataset.rule = id;
    row.dataset.severity = level;
    const detail = element('td', '');
    detail.append(element('strong', title), element('span', message));
    row.append(element('td', id), element('td', titleCase(level)), element('td', line + ' / ' + column), detail);
    rows.append(row);
  }
  findings.replaceChildren(rows);
  byId('filter-status').textContent = shown > displayLimit
    ? 'Showing ' + displayLimit + ' of ' + shown + ' matches. Downloads include all findings.'
    : result?.findings.length && !shown ? 'No findings match these filters.' : '';
}

function showAudit(next, message, diff = '') {
  result = next;
  byId('score').textContent = next?.score ?? '—';
  byId('grade').textContent = byId('grade').dataset.grade = next?.grade ?? '—';
  byId('count').textContent = next?.findings.length ?? '—';
  byId('audit-status').textContent = message;
  byId('diff').textContent = diff;
  byId('export-status').textContent = '';
  for (const [id] of reports) byId(id).disabled = !next;
  drawFindings();
}

function runAudit() {
  clearTimeout(auditTimer);
  const hcl = source.value;
  if (new TextEncoder().encode(hcl).length > inputLimit) {
    showAudit(null, 'Use Terraform input of 1 MiB or less.');
    return;
  }
  const filename = 'input.' + fileType.value;
  const next = audit(hcl, filename);
  if (!next.findings.length && !parseHcl(hcl).items.length) {
    showAudit(null, 'Add Terraform HCL or variable values to see a score.');
    return;
  }
  if (next.syntaxErrors) {
    showAudit(next, 'Check the TG-000 syntax findings before using this score.', 'Fix syntax issues to see hardening suggestions.');
    return;
  }
  const preview = next.findings.some(({ id }) => id === 'TG-013' || id === 'TG-015')
    ? planFixes(hcl, filename).diff : '';
  showAudit(next, next.findings.length ? '1 file reviewed.' : '1 file reviewed with zero findings.',
    preview || 'No safe hardening additions to preview.');
}

function clearPreset() {
  preset.value = '';
  byId('preset-description').textContent = '';
}

function usePreset() {
  readVersion++;
  byId('file-status').textContent = '';
  const active = presets.find((item) => item.id === preset.value);
  if (active) {
    source.value = active.hcl;
    fileType.value = 'tf';
  }
  byId('preset-description').textContent = active?.summary ?? '';
  severity.value = rule.value = search.value = '';
  runAudit();
}

function readFile(files) {
  if (!files.length) return;
  const version = ++readVersion;
  const status = byId('file-status');
  const [file] = files;
  const extension = /\.(tf|tfvars)$/i.exec(file.name)?.[1]?.toLowerCase();
  if (files.length !== 1 || !extension || file.size > inputLimit) {
    status.textContent = 'Choose one .tf or .tfvars file of 1 MiB or less.';
    return;
  }
  const reader = new FileReader();
  status.textContent = 'Reading local file…';
  reader.addEventListener('load', () => {
    if (version !== readVersion) return;
    source.value = reader.result;
    fileType.value = extension;
    clearPreset();
    status.textContent = 'Opened locally: ' + file.name;
    runAudit();
  });
  reader.addEventListener('error', () => {
    if (version === readVersion) status.textContent = 'Could not read the local file.';
  });
  reader.readAsText(file);
}

preset.addEventListener('change', usePreset);
source.addEventListener('input', () => {
  readVersion++;
  clearPreset();
  byId('file-status').textContent = '';
  showAudit(null, 'Auditing…');
  clearTimeout(auditTimer);
  auditTimer = setTimeout(runAudit, 140);
});
fileType.addEventListener('change', () => {
  readVersion++;
  clearPreset();
  byId('file-status').textContent = '';
  runAudit();
});
byId('terraform-file').addEventListener('change', (event) => {
  readFile(event.target.files);
  event.target.value = '';
});
for (const type of ['dragover', 'dragleave', 'drop']) {
  source.addEventListener(type, (event) => {
    if (!event.dataTransfer.types.includes('Files')) return;
    event.preventDefault();
    source.classList.toggle('dragging', type === 'dragover');
    if (type === 'drop') readFile(event.dataTransfer.files);
  });
}
for (const select of [severity, rule]) select.addEventListener('change', drawFindings);
search.addEventListener('input', drawFindings);

for (const [id, extension, type, format] of reports) {
  byId(id).addEventListener('click', () => {
    if (!result) return;
    const filename = 'terraformguard-audit.' + extension;
    const url = URL.createObjectURL(new Blob([format(result)], { type }));
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    byId('export-status').textContent = 'Download started for ' + filename + '.';
  });
}

const probePath = new URL('./egress-probe', location.href).href;
const egressButton = byId('verify-egress');
const egressStatus = byId('egress-status');
let probeTimer;

function endProbe(message) {
  clearTimeout(probeTimer);
  egressStatus.textContent = message;
  egressButton.disabled = false;
}

document.addEventListener('securitypolicyviolation', (event) => {
  if (egressButton.disabled && event.disposition === 'enforce' &&
      event.effectiveDirective === 'connect-src' && event.blockedURI === probePath) {
    endProbe('Blocked by the browser (connect-src).');
  }
});

egressButton.addEventListener('click', async () => {
  egressButton.disabled = true;
  egressStatus.textContent = 'Testing with an empty request…';
  probeTimer = setTimeout(() => endProbe('The browser did not confirm a CSP block.'), 4000);
  try {
    await fetch('./egress-probe', { cache: 'no-store', credentials: 'omit' });
    endProbe('The request was allowed. Network isolation failed.');
  } catch {
    // Only the browser's enforced securitypolicyviolation confirms isolation.
  }
});

preset.value = presets[0].id;
usePreset();
