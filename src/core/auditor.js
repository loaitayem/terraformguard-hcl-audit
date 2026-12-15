'use strict';

const path = require('node:path');
const { parseHcl } = require('./hcl-parser');

const RULES = Object.freeze(Object.fromEntries([
  ['error', 'Malformed HCL syntax'],
  ['critical', 'Public ingress on sensitive ports'],
  ['critical', 'Overly broad IAM permissions'],
  ['critical', 'S3 public access guardrails'],
  ['high', 'Storage encryption disabled'],
  ['critical', 'Public database access'],
  ['high', 'EC2 instance metadata tokens optional'],
  ['critical', 'Hardcoded credential'],
  ['medium', 'Unbounded Terraform or provider version'],
  ['high', 'Unsafe Terraform state backend'],
  ['medium', 'Database recovery guardrails'],
  ['high', 'Weak transport security'],
  ['medium', 'Missing storage or audit trail controls'],
  ['medium', 'KMS rotation disabled or omitted'],
  ['low', 'Network egress or flow logging guardrails'],
  ['high', 'Sensitive variable lacks redaction'],
].map(([severity, title], i) => ['TG-' + String(i).padStart(3, '0'), Object.freeze({ severity, title })])));

const value = node => ['bool', 'num', 'string', 'null'].includes(node?.kind) ? node.value : undefined;
const label = (block, i = 0) => block.labels[i]?.value;
const blocks = (block, type) => block.items.filter(item => item.kind === 'block' && item.type === type);
const attr = (block, name) => block.items.find(item => item.kind === 'attribute' && item.name === name)?.expr;
const get = (block, name) => value(attr(block, name));
const entries = node => node?.kind === 'object' ? node.entries : [];
const field = (node, name) => entries(node).find(entry => entry.name === name)?.value;
const asList = node => node?.kind === 'list' ? node.children : node ? [node] : [];
const values = node => asList(node).map(value);
const configs = (block, name) => [...blocks(block, name), ...asList(attr(block, name)).filter(n => n.kind === 'object')];
const read = (config, name) => config.kind === 'block' ? attr(config, name) : field(config, name);
const readValue = (config, name) => value(read(config, name));
const strings = node => values(node).filter(v => typeof v === 'string');
const publicCidr = node => strings(node).some(v => ['0.0.0.0/0', '::/0', '0:0:0:0:0:0:0:0/0'].includes(v.trim()));
const allProtocol = protocol => [-1, '-1', 'all', '*'].includes(protocol);
const sensitivePorts = [22, 3389, 3306, 5432, 27017, 6379];
const litEq = (node, expected) => value(node) === expected;
const accessFlags = ['block_public_acls', 'block_public_policy', 'restrict_public_buckets', 'ignore_public_acls'];
const encryptionResources = new Set(['aws_ebs_volume', 'aws_db_instance', 'aws_rds_cluster', 'aws_efs_file_system']);
const rds = new Set(['aws_db_instance', 'aws_rds_cluster']);
const groups = new Set(['aws_security_group', 'aws_default_security_group']);
const sensitiveName = /password|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|client[_-]?credential/i;
const credentialWord = /(?:^|[_-])(?:password|passwd|passphrase|secret|token|credential|credentials|api[_-]?key|private[_-]?key|access[_-]?key)(?:$|[_-])/i;
const indirectName = /(?:^|[_-])(?:file|path|arn|id|name|ref|reference|version|length|enabled|type)$/i;
const knownSecret = /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\b(?:gh[pousr]_|github_pat_|xox[baprs]-|sk_live_)[\w-]{16,}|-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----/;
const referenceText = /^(?:var|local|data)\.[\w.-]+(?:\[[^\]]+\])?$/;

function isCredential(key) {
  const normalized = String(key ?? '').replace(/([a-z0-9])([A-Z])/g, '$1_$2');
  return credentialWord.test(normalized) && !indirectName.test(normalized);
}

function secretInJson(text) {
  if (!/^\s*[{[]/.test(text)) return false;
  let root;
  try { root = JSON.parse(text); } catch { return false; }
  const pending = [{ value: root, credential: false }];
  while (pending.length) {
    const item = pending.pop();
    if (typeof item.value === 'string' && item.credential && item.value.trim() && !referenceText.test(item.value.trim())) return true;
    if (Array.isArray(item.value)) {
      for (const v of item.value) pending.push({ value: v, credential: item.credential });
    } else if (item.value && typeof item.value === 'object') {
      for (const [key, v] of Object.entries(item.value)) {
        if (knownSecret.test(key)) return true;
        pending.push({ value: v, credential: isCredential(key) });
      }
    }
  }
  return false;
}

function scanSecrets(root, sensitive, emit) {
  const pending = [{ node: root, credential: sensitive }];
  const message = 'Remove the literal credential and load it from a protected source.';
  while (pending.length) {
    const { node, credential } = pending.pop();
    if (node.kind === 'string') {
      const text = node.value;
      if (knownSecret.test(text) || secretInJson(text) || credential && text.trim() && !referenceText.test(text.trim())) emit(node, message);
      continue;
    }
    if (node.kind === 'template') {
      for (const part of node.literals) {
        const text = part.value.trim();
        if (knownSecret.test(part.value) || credential && text && !referenceText.test(text)) emit(part, message);
      }
    }
    for (const entry of node.entries ?? []) {
      pending.push({ node: entry.key, credential: false }, { node: entry.value, credential: isCredential(entry.name) });
    }
    for (const child of node.children ?? []) {
      if (child) pending.push({ node: child,
        credential: credential && (node.kind === 'list' || node.kind === 'template' || node.kind === 'call' && node.name === 'sensitive') });
    }
  }
}

function auditSecrets(body, report) {
  for (const item of body.items) {
    if (item.kind === 'block') {
      for (const token of item.labels) scanSecrets(token, false, report);
      auditSecrets(item, report);
    } else {
      const sensitiveDefault = item.name === 'default' && body.type === 'variable' &&
        sensitiveName.test(label(body)) && !indirectName.test(label(body));
      if (knownSecret.test(item.name)) report(item, 'Remove the literal credential and load it from a protected source.');
      scanSecrets(item.expr, isCredential(item.name) || sensitiveDefault, report);
    }
  }
}

function versionBound(node) {
  const spec = value(node);
  if (typeof spec !== 'string' || !spec.trim()) return false;
  const atoms = spec.split(',').map(part => /^\s*(<=|>=|!=|~>|=|<|>)?\s*\d+(?:\.\d+){0,2}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?\s*$/.exec(part));
  return atoms.every(Boolean) && atoms.some(atom => [undefined, '=', '~>', '<', '<='].includes(atom[1]));
}

function integerPort(port) {
  return typeof port === 'string' && /^-?\d+$/.test(port.trim()) ? Number(port.trim()) : port;
}

function sensitiveRange(first, last = first) {
  const start = integerPort(first);
  const end = integerPort(last);
  if (start === -1 || start === 0 && end === 0) return true;
  return Number.isInteger(start) && Number.isInteger(end) && sensitivePorts.some(port => start <= port && port <= end);
}

function portSpec(port) {
  if (port === '*') return true;
  const match = /^(-?\d+)(?:\s*-\s*(\d+))?$/.exec(String(port).trim());
  return Boolean(match && sensitiveRange(Number(match[1]), Number(match[2] ?? match[1])));
}

function awsPublic(rule) {
  return ['cidr_blocks', 'ipv6_cidr_blocks', 'cidr_ipv4', 'cidr_ipv6'].some(key => publicCidr(read(rule, key)));
}

function unrestrictedEgress(rule) {
  const protocol = readValue(rule, 'protocol') ?? readValue(rule, 'ip_protocol');
  return allProtocol(protocol) || integerPort(readValue(rule, 'from_port')) === 0 &&
    integerPort(readValue(rule, 'to_port')) === 65535;
}

function awsSensitive(rule) {
  const protocol = readValue(rule, 'protocol') ?? readValue(rule, 'ip_protocol');
  return allProtocol(protocol) || !['icmp', 'icmpv6', '58', '1'].includes(protocol) &&
    sensitiveRange(readValue(rule, 'from_port'), readValue(rule, 'to_port'));
}

function worldIngress(block, type) {
  if (groups.has(type)) return configs(block, 'ingress').filter(rule => awsPublic(rule) && awsSensitive(rule));
  if (type === 'aws_vpc_security_group_ingress_rule' || type === 'aws_security_group_rule' && get(block, 'type') === 'ingress') {
    return awsPublic(block) && awsSensitive(block) ? [block] : [];
  }
  if (type === 'google_compute_firewall' && !['EGRESS', 'DENY'].includes(get(block, 'direction')) &&
      (publicCidr(attr(block, 'source_ranges')) || !attr(block, 'source_ranges') &&
      !attr(block, 'source_tags') && !attr(block, 'source_service_accounts'))) {
    return configs(block, 'allow').filter(rule => {
      const protocol = readValue(rule, 'protocol');
      return allProtocol(protocol) || ['tcp', 'udp', 'sctp', '6', '17', '132'].includes(protocol) &&
        (!read(rule, 'ports') || values(read(rule, 'ports')).some(portSpec));
    });
  }
  const azure = type === 'azurerm_network_security_group' ? configs(block, 'security_rule') :
    type === 'azurerm_network_security_rule' ? [block] : [];
  return azure.filter(rule => {
    const sources = ['source_address_prefix', 'source_address_prefixes'].map(key => read(rule, key));
    return /^inbound$/i.test(readValue(rule, 'direction')) && /^allow$/i.test(readValue(rule, 'access')) &&
      sources.some(node => publicCidr(node) || strings(node).some(s => /^(?:\*|internet)$/i.test(s))) &&
      ['destination_port_range', 'destination_port_ranges'].some(key => values(read(rule, key)).some(portSpec));
  });
}

function wildcardPolicy(action, resource, effect, principal = []) {
  if (typeof effect === 'string' && effect.toLowerCase() === 'deny') return false;
  return [...action, ...resource].some(x => typeof x === 'string' && x.includes('*')) ||
    /^allow$/i.test(effect) && principal.includes('*');
}

function hclPolicy(node) {
  if (node?.kind === 'call' && node.name === 'jsonencode' && node.children.length === 1) node = node.children[0];
  return asList(field(node, 'Statement')).some(statement => {
    const principal = field(statement, 'Principal');
    const principals = principal?.kind === 'object' ? entries(principal).flatMap(entry => values(entry.value)) : values(principal);
    return wildcardPolicy(values(field(statement, 'Action')), values(field(statement, 'Resource')),
      value(field(statement, 'Effect')), principals);
  });
}

function jsonPolicy(node) {
  const text = value(node);
  if (typeof text !== 'string') return false;
  try {
    const doc = JSON.parse(text);
    return [doc?.Statement].flat().some(s => {
      const principal = s?.Principal;
      const principals = principal && typeof principal === 'object' ? Object.values(principal).flat() : [principal];
      return wildcardPolicy([s?.Action].flat(), [s?.Resource].flat(), s?.Effect, principals);
    });
  } catch { return false; }
}

function s3Acl(block) {
  return ['public-read', 'public-read-write', 'authenticated-read'].includes(get(block, 'acl'));
}

function attachmentIdentity(node, type) {
  if (node?.kind === 'string') return 'literal:' + node.value;
  if (node?.kind === 'ref' && node.path[0] === type && ['id', 'bucket'].includes(node.path.at(-1)) &&
      (node.path.length === 3 || node.path.length === 4 && Number.isInteger(node.path[2]))) {
    return 'ref:' + JSON.stringify(node.path.slice(0, -1));
  }
  return undefined;
}

function resourceIdentities(block, type, name) {
  const ids = [attachmentIdentity(attr(block, name), type)];
  if (!attr(block, 'count') && !attr(block, 'for_each')) ids.push('ref:' + JSON.stringify([type, label(block, 1)]));
  return ids.filter(Boolean);
}

function attachments(resources, type, key) {
  const index = new Map();
  for (const block of resources) {
    if (label(block) !== type) continue;
    const id = attachmentIdentity(attr(block, key), key === 'vpc_id' ? 'aws_vpc' : 'aws_s3_bucket');
    if (!id || attr(block, 'count') || attr(block, 'for_each')) continue;
    if (index.has(id)) index.set(id, null);
    else index.set(id, block);
  }
  return index;
}

function secureAttachment(index, ids, check) {
  const matches = new Set(ids.filter(id => index.has(id)).map(id => index.get(id)));
  return matches.size === 1 && [...matches].every(block => block && check(block));
}

function suppression(doc, source) {
  const file = new Set();
  const next = new Map();
  const lineOffsets = [0];
  for (const match of source.matchAll(/\r\n|\r|\n/g)) lineOffsets.push(match.index + match[0].length);
  for (const comment of doc.comments) {
    const match = /^(?:#|\/\/)\s*tfguard-disable-(file|next-line)\s+(.+?)\s*$/.exec(comment.value);
    if (!match || source.slice(lineOffsets[comment.line - 1], comment.start).trim()) continue;
    const set = match[1] === 'file' ? file : next.get(comment.line + 1) ?? new Set();
    for (const id of match[2].split(/[,\s]+/)) if (Object.hasOwn(RULES, id) && id !== 'TG-000') set.add(id);
    if (match[1] === 'next-line') next.set(comment.line + 1, set);
  }
  return (id, line) => id !== 'TG-000' && (file.has(id) || next.get(line)?.has(id));
}

function weakTls(policy) {
  if (typeof policy !== 'string') return false;
  return /^(?:SSLv3|TLSv1(?:\.0|\.1)?(?:_|$))/i.test(policy) ||
    /(?:TLS(?:13)?-1-[01](?:-|$)|^ELBSecurityPolicy-(?:2015|2016|2017)-|^ELBSecurityPolicy-FS-(?:2018|2019)-)/i.test(policy);
}

function documentedEgress(rule, comments) {
  return (comments.get(rule.line - 1) ?? []).some(comment => /\begress\b/i.test(comment.value) && !/tfguard-disable-/.test(comment.value)) ||
    (comments.get(rule.line) ?? []).some(comment => /\begress\b/i.test(comment.value) && !/tfguard-disable-/.test(comment.value));
}

function checkBlock(block, env, emit) {
  const type = label(block);
  const at = (id, detail, node = block, fix) => emit(id, node, detail, fix);
  if (block.type === 'variable' && sensitiveName.test(type) && get(block, 'sensitive') !== true) {
    at('TG-015', 'Declare the variable sensitive to redact it in normal Terraform output.', block,
      !attr(block, 'sensitive') ? 'sensitive' : undefined);
  }
  if (block.type === 'terraform') {
    if (!versionBound(attr(block, 'required_version'))) at('TG-008', 'Set an upper-bounded or exact Terraform version constraint.');
    for (const provider of blocks(block, 'required_providers')) {
      for (const item of provider.items) {
        if (item.kind === 'attribute' && !versionBound(item.expr.kind === 'object' ? field(item.expr, 'version') : item.expr)) {
          at('TG-008', 'Set an upper-bounded or exact provider version constraint.', item);
        }
      }
    }
    for (const backend of blocks(block, 'backend')) {
      if (label(backend) === 'local') at('TG-009', 'Use a protected remote state backend for shared infrastructure.', backend);
      if (label(backend) === 's3' && (get(backend, 'encrypt') !== true ||
          typeof get(backend, 'dynamodb_table') !== 'string' || !get(backend, 'dynamodb_table').trim())) {
        at('TG-009', 'Configure S3 state encryption and a DynamoDB locking table.', backend);
      }
    }
  }
  if (block.type === 'provider' && !env.declaredProviders.has(type) && !versionBound(attr(block, 'version'))) {
    at('TG-008', 'Declare a bounded provider version in required_providers.');
  }
  if (!['resource', 'data'].includes(block.type)) return;
  if (type === 'aws_iam_policy_document') {
    for (const statement of blocks(block, 'statement')) {
      if (wildcardPolicy(values(attr(statement, 'actions')), values(attr(statement, 'resources')), get(statement, 'effect') ?? 'Allow',
          blocks(statement, 'principals').flatMap(p => values(attr(p, 'identifiers'))))) {
        at('TG-002', 'Limit allowed IAM actions and resources to the required scope.', statement);
      }
    }
  }
  if (block.type === 'data' && type === 'google_iam_policy') {
    for (const binding of blocks(block, 'binding')) {
      if (['roles/owner', 'roles/editor'].includes(get(binding, 'role'))) at('TG-002', 'Grant only the required project role.', binding);
    }
  }
  if (block.type !== 'resource') return;
  for (const rule of worldIngress(block, type)) at('TG-001', 'Restrict sensitive ingress to approved sources.', rule);
  const policy = attr(block, 'policy');
  if ((['aws_iam_policy', 'aws_iam_role_policy'].includes(type) && (hclPolicy(policy) || jsonPolicy(policy))) ||
      /^google_project_iam_(?:member|binding|policy)$/.test(type) &&
      (['roles/owner', 'roles/editor'].includes(get(block, 'role')) ||
        /^google_project_iam_policy$/.test(type) && broadGcpPolicy(attr(block, 'policy_data')))) {
    at('TG-002', 'Grant only the required actions, resources or roles.');
  }
  if (type === 'aws_s3_bucket' || type === 'aws_s3_bucket_acl') {
    if (s3Acl(block)) at('TG-003', 'Replace the public or broadly authenticated bucket ACL.');
  }
  if (type === 'aws_s3_bucket_public_access_block' && !accessFlags.every(key => get(block, key) === true)) {
    at('TG-003', 'Set all four S3 public access block flags to true.');
  }
  if (type === 'aws_s3_bucket') {
    const ids = resourceIdentities(block, type, 'bucket');
    const attached = ids.some(id => env.accessBlocks.has(id));
    if (!attached) at('TG-003', 'Declare a public access block for this bucket with all four flags true.');
    else if (!secureAttachment(env.accessBlocks, ids, () => true)) at('TG-003', 'Resolve ambiguous public access block declarations for this bucket.');
    const versioned = configs(block, 'versioning').some(c => readValue(c, 'enabled') === true) ||
      secureAttachment(env.versioning, ids, versioningEnabled);
    const logged = configs(block, 'logging').some(c => Boolean(read(c, 'target_bucket'))) ||
      secureAttachment(env.logging, ids, b => Boolean(attr(b, 'target_bucket')));
    if (!versioned || !logged) at('TG-012', 'Enable S3 bucket versioning and server access logging.');
  }
  if (encryptionResources.has(type)) {
    const key = rds.has(type) ? 'storage_encrypted' : 'encrypted';
    const encryption = attr(block, key);
    const alternate = get(block, key === 'encrypted' ? 'storage_encrypted' : 'encrypted');
    if (!encryption || value(encryption) === false || alternate === false) {
      at('TG-004', 'Enable encryption for storage and database data at rest.');
    }
  }
  if (rds.has(type) || ['azurerm_sql_server', 'azurerm_mssql_server'].includes(type)) {
    if (get(block, 'publicly_accessible') === true || get(block, 'public_network_access_enabled') === true) {
      at('TG-005', 'Disable public access and use an approved private network path.');
    }
  }
  if (['aws_instance', 'aws_launch_template'].includes(type)) {
    const metadata = configs(block, 'metadata_options');
    if (metadata.length !== 1 || readValue(metadata[0], 'http_tokens') !== 'required') {
      at('TG-006', 'Require metadata service tokens in metadata_options.');
    }
  }
  if (rds.has(type)) {
    const deletion = attr(block, 'deletion_protection');
    const backup = attr(block, 'backup_retention_period');
    const skipFinalSnapshot = get(block, 'skip_final_snapshot');
    if (!deletion || value(deletion) === false || value(backup) === 0 ||
        type === 'aws_db_instance' && !backup || skipFinalSnapshot === true) {
      at('TG-010', 'Review deletion protection, backup retention and final snapshots before production use.');
    }
  }
  if (type === 'aws_lb_listener') {
    const redirect = configs(block, 'default_action').some(action => readValue(action, 'type') === 'redirect' &&
      (action.kind === 'block' ? configs(action, 'redirect') : asList(field(action, 'redirect')))
        .some(config => /^https$/i.test(readValue(config, 'protocol'))));
    if (weakTls(get(block, 'ssl_policy')) || /^http$/i.test(get(block, 'protocol')) && !redirect) {
      at('TG-011', 'Use a TLS 1.2 or later policy or redirect HTTP to HTTPS.');
    }
  }
  if (type === 'aws_cloudfront_distribution') {
    const viewers = configs(block, 'viewer_certificate');
    if (weakTls(get(block, 'minimum_protocol_version')) || viewers.some(v =>
      weakTls(readValue(v, 'minimum_protocol_version')) || readValue(v, 'cloudfront_default_certificate') === true)) {
      at('TG-011', 'Use a viewer certificate and policy that require TLS 1.2 or later.');
    }
  }
  if (type === 'aws_s3_bucket_versioning' && !versioningEnabled(block)) {
    at('TG-012', 'Set S3 versioning status to Enabled.');
  }
  if (type === 'aws_cloudtrail' && (get(block, 'enable_logging') === false ||
      get(block, 'enable_log_file_validation') !== true || get(block, 'is_multi_region_trail') !== true)) {
    at('TG-012', 'Enable CloudTrail logging, log file validation and multi-region coverage.');
  }
  if (type === 'aws_kms_key' && get(block, 'enable_key_rotation') !== true) {
    const supported = (key, expected) => !attr(block, key) || litEq(attr(block, key), expected);
    const fix = !attr(block, 'enable_key_rotation') && supported('customer_master_key_spec', 'SYMMETRIC_DEFAULT') &&
      supported('key_usage', 'ENCRYPT_DECRYPT') && supported('origin', 'AWS_KMS') && !attr(block, 'custom_key_store_id') ? 'rotation' : undefined;
    at('TG-013', 'Enable automatic rotation where the KMS key type supports it.', block, fix);
  }
  if (groups.has(type)) {
    const ingress = configs(block, 'ingress');
    const egress = configs(block, 'egress');
    if (type === 'aws_default_security_group' && (ingress.length || egress.length)) {
      at('TG-014', 'Keep the default security group free of ingress and egress rules.');
    } else {
      for (const rule of egress) if (awsPublic(rule) && unrestrictedEgress(rule) && !documentedEgress(rule, env.comments)) {
        at('TG-014', 'Limit public egress to required protocols and ports or document an approved egress exception.', rule);
      }
    }
  }
  if ((type === 'aws_vpc_security_group_egress_rule' || type === 'aws_security_group_rule' && get(block, 'type') === 'egress') &&
      awsPublic(block) && unrestrictedEgress(block) && !documentedEgress(block, env.comments)) {
    at('TG-014', 'Limit public egress to required protocols and ports or document an approved egress exception.');
  }
  if (type === 'aws_vpc' && !secureAttachment(env.flowLogs, resourceIdentities(block, type, 'id'), () => true)) {
    at('TG-014', 'Declare VPC flow logs for network visibility.');
  }
}

function versioningEnabled(block) {
  const configurations = configs(block, 'versioning_configuration');
  return configurations.length === 1 && readValue(configurations[0], 'status') === 'Enabled';
}

function broadGcpPolicy(node) {
  if (node?.kind === 'call' && node.name === 'jsonencode' && node.children.length === 1) node = node.children[0];
  const role = r => ['roles/owner', 'roles/editor'].includes(r);
  if (asList(field(node, 'bindings')).some(binding => role(value(field(binding, 'role'))))) return true;
  try {
    const bindings = JSON.parse(value(node))?.bindings;
    return Array.isArray(bindings) && bindings.some(binding => role(binding?.role));
  } catch { return false; }
}

function posture(findings) {
  const weight = { error: 51, critical: 25, high: 15, medium: 8, low: 3 };
  const score = Math.max(0, 100 - findings.reduce((sum, f) => sum + weight[f.severity], 0));
  return { score, grade: score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 70 ? 'C' : score >= 60 ? 'D' : 'F' };
}

function variableReferences(items) {
  const references = new Set();
  const remaining = [...items];
  for (let node; (node = remaining.pop());) {
    if (node.kind === 'ref' && node.path[0] === 'var' && typeof node.path[1] === 'string') references.add(node.path[1]);
    if (node.expr) remaining.push(node.expr);
    for (const item of node.items ?? []) remaining.push(item);
    for (const child of node.children ?? []) if (child) remaining.push(child);
    for (const entry of node.entries ?? []) remaining.push(entry.key, entry.value);
  }
  return references;
}

const terraformLabelCounts = new Map([
  ['resource', 2], ['data', 2], ['ephemeral', 2], ['variable', 1], ['output', 1],
  ['module', 1], ['provider', 1], ['terraform', 0], ['locals', 0],
]);

function rootIssue(items, vars) {
  for (const item of items) {
    if (item.kind !== 'block') continue;
    if (vars) return { ...item, message: 'Variable values files accept attribute assignments only' };
    const expected = terraformLabelCounts.get(item.type);
    if (expected !== undefined && item.labels.length !== expected) return { ...item, message: 'Unexpected number of Terraform block labels' };
  }
  return null;
}

function analyze(files) {
  const findings = [];
  const edits = [];
  const modules = new Map();
  files.forEach((input, fileIndex) => {
    const source = input.source;
    const doc = parseHcl(source);
    const vars = /\.tfvars$/i.test(input.path ?? '');
    const issue = rootIssue(doc.items, vars);
    if (issue) {
      const { line, column, message } = issue;
      doc.items = [];
      doc.errors.push({ line, column, message });
    }
    const file = { source, doc, fileIndex, vars };
    const group = path.posix.dirname(String(input.path ?? 'input.tf').replace(/\\/g, '/'));
    if (!modules.has(group)) modules.set(group, []);
    modules.get(group).push(file);
  });
  for (const module of modules.values()) {
    const roots = module.filter(file => !file.vars).flatMap(file => file.doc.items);
    const references = variableReferences(roots);
    const resources = roots.filter(b => b.kind === 'block' && b.type === 'resource');
    const terraform = roots.filter(b => b.kind === 'block' && b.type === 'terraform');
    const declaredProviders = new Set(terraform.flatMap(t => blocks(t, 'required_providers'))
      .flatMap(b => b.items.filter(a => a.kind === 'attribute').map(a => a.name)));
    const env = {
      accessBlocks: attachments(resources, 'aws_s3_bucket_public_access_block', 'bucket'),
      versioning: attachments(resources, 'aws_s3_bucket_versioning', 'bucket'),
      logging: attachments(resources, 'aws_s3_bucket_logging', 'bucket'),
      flowLogs: attachments(resources, 'aws_flow_log', 'vpc_id'), declaredProviders,
    };
    const implicitProviders = new Set(resources.map(b => label(b)?.split('_')[0]).filter(p => p && p !== 'terraform'));
    for (const doc of roots.filter(b => b.kind === 'block' && b.type === 'data')) {
      const inferred = label(doc)?.split('_')[0];
      if (inferred && inferred !== 'terraform') implicitProviders.add(inferred);
    }
    const providerBlocks = new Set(roots.filter(b => b.kind === 'block' && b.type === 'provider').map(b => label(b)));
    const missingProvider = [...implicitProviders].some(p => !declaredProviders.has(p) && !providerBlocks.has(p));
    const firstConfig = module.find(file => !file.vars && file.doc.items.some(item => item.kind === 'block'));
    for (const { doc, fileIndex, source, vars } of module) {
      const ignored = suppression(doc, typeof source === 'string' ? source : '');
      const reported = new Set();
      let ordinal = 0;
      const emit = (id, node, message, fix) => {
        const { line, column } = node;
        const key = JSON.stringify([id, line, column, message]);
        if (ignored(id, line) || reported.has(key)) return;
        reported.add(key);
        findings.push({ id, ...RULES[id], line, column, fileIndex, fileType: vars ? 'tfvars' : 'tf', ordinal: ordinal++, message });
        if (fix && (fix !== 'sensitive' || !references.has(label(node)))) edits.push({ fileIndex, id, name: fix, close: node.close });
      };
      for (const error of doc.errors) emit('TG-000', error, error.message);
      if (!terraform.length && firstConfig?.fileIndex === fileIndex) {
        emit('TG-008', { line: 1, column: 1 }, 'Declare an upper-bounded or exact Terraform version in a terraform block.');
      }
      if (missingProvider && firstConfig?.fileIndex === fileIndex) {
        emit('TG-008', { line: 1, column: 1 }, 'Declare bounded versions in required_providers for the providers used by this module.');
      }
      const comments = new Map();
      for (const comment of doc.comments) {
        if (!comments.has(comment.line)) comments.set(comment.line, []);
        comments.get(comment.line).push(comment);
      }
      if (!vars) for (const block of doc.items) if (block.kind === 'block') checkBlock(block, { ...env, comments }, emit);
      auditSecrets(doc, (node, message) => emit('TG-007', node, message));
    }
  }
  findings.sort((a, b) => a.fileIndex - b.fileIndex || a.line - b.line || a.column - b.column ||
    a.id.localeCompare(b.id) || a.ordinal - b.ordinal);
  const syntaxErrors = findings.filter(f => f.id === 'TG-000').length;
  return { result: { ...posture(findings), syntaxErrors, fileCount: files.length, findings }, edits };
}

const auditFiles = files => analyze(files).result;
const audit = (source, filename = 'input.tf') => auditFiles([{ source, path: filename }]);

module.exports = { audit, auditFiles, analyze, RULES };
