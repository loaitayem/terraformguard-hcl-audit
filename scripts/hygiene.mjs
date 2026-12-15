import { execFileSync } from 'node:child_process';
import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const problems = [];
const commonChecks = [
  [/\/(?:U[s]ers|h[o]me)\//, 'absolute home path'],
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----/, 'private key'],
  [/\b(?:sk_live|ghp_|gho_|AKIA|xox[bp]-)[A-Za-z0-9_-]{10,}/, 'secret-like token'],
  [/\b(?:e[v]al|new\s+Functio[n])\s*\(/, 'dynamic code'],
];
const runtimeChecks = [
  [/(?:require\(\s*|from\s+)['"](?:node:)?(?:https?|net|tls|dgram|child_process)['"]/, 'process or network module'],
  [/\b(?:fetch|WebSocket|XMLHttpRequest)\s*\(/, 'network call'],
];

function inspect(dir) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const filename = path.join(dir, entry.name);
    const relative = path.relative(root, filename).split(path.sep).join('/');
    if (entry.name === 'node_modules') problems.push('node_modules present at ' + relative);
    if (entry.isSymbolicLink()) problems.push('symlink present at ' + relative);
    if (entry.isDirectory()) {
      inspect(filename);
      continue;
    }
    if (!/\.(?:m?js|json|md|txt)$/.test(entry.name) && entry.name !== 'LICENSE') continue;
    const contents = readFileSync(filename, 'utf8');
    if (relative !== 'scripts/hygiene.mjs') {
      for (const [pattern, label] of commonChecks) if (pattern.test(contents)) problems.push(label + ' in ' + relative);
    }
    if (relative.startsWith('src/') && relative !== 'src/core/license.js') {
      for (const [pattern, label] of runtimeChecks) if (pattern.test(contents)) problems.push(label + ' in ' + relative);
    }
  }
}

inspect(root);
const pkg = JSON.parse(readFileSync(path.join(root, 'package.json'), 'utf8'));
for (const field of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies', 'bundledDependencies', 'bundleDependencies']) {
  if (Object.keys(pkg[field] ?? {}).length) problems.push('unexpected npm ' + field);
}
const kb = Number(execFileSync('du', ['-sk', root], { encoding: 'utf8' }).trim().split(/\s+/)[0]);
if (!Number.isFinite(kb) || kb >= 280) problems.push('disk usage exceeds the <280 KiB budget');
if (problems.length) {
  console.error('HYGIENE_FAIL\n' + problems.join('\n'));
  process.exitCode = 1;
} else {
  console.log('HYGIENE_CLEAN (' + kb + ' KiB, 0 node_modules, 0 npm dependencies)');
}
