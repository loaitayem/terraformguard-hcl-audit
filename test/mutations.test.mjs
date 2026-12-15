import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { compileFunction } from 'node:vm';
import { audit } from '../src/core/auditor.js';
import { allFlags, awsKey, block, egress, fakeBenefit, fakeOrg, iam, ingress, licenseKey, resource, secret, terraform, validGrant, variable } from './fixtures.mjs';

function load(name, before, after) {
  const url = new URL('../src/core/' + name + '.js', import.meta.url);
  let source = readFileSync(url, 'utf8');
  if (before) {
    assert.equal(source.split(before).length, 2, 'Replace exactly one production expression');
    source = source.replace(before, () => after);
  }
  const module = { exports: {} };
  compileFunction(source, ['require', 'module'], { filename: fileURLToPath(url) })(createRequire(url), module);
  return module.exports;
}

const hits = (id, text, filename) => mod => mod.audit(text, filename).findings.some(f => f.id === id);
const misses = (id, text, filename) => mod => !hits(id, text, filename)(mod);
const versions = version => terraform('required_version = "' + version + '"');
const securedImds = resource('aws_instance', block('metadata_options', 'http_tokens = "required"'));
const s3State = (...body) => terraform(block('backend "s3"', ...body));
const rds = (...body) => resource('aws_rds_cluster', ...body);
const parseClean = text => mod => mod.parseHcl(text).errors.length === 0;
const parseBad = text => mod => !parseClean(text)(mod);
const licenseDenied = grant => async ({ PolarLicenseClient }) => {
  const client = new PolarLicenseClient({
    organizationId: fakeOrg, benefitId: fakeBenefit, now: () => 1800000000000,
    post: async () => ({ status: 200, grant }),
  });
  return !(await client.validate(licenseKey)).valid;
};
const families = {
  auditor: [
    ['always report syntax', 'for (const error of doc.errors) emit', 'for (const error of []) emit',
      hits('TG-000', '# tfguard-disable-file TG-000\nbad = [')],
    ['SSH in sensitive port set', '[22, 3389, 3306', '[3389, 3306',
      hits('TG-001', resource('aws_security_group', ingress('0.0.0.0/0', 22)))],
    ['RDP in sensitive port set', '[22, 3389, 3306', '[22, 3306',
      hits('TG-001', resource('aws_security_group', ingress('0.0.0.0/0', 3389)))],
    ['Redis in sensitive port set', '27017, 6379]', '27017]',
      hits('TG-001', resource('aws_security_group', ingress('0.0.0.0/0', 6379)))],
    ['IPv6 world CIDR', "'0.0.0.0/0', '::/0', '0:0:0:0:0:0:0:0/0'", "'0.0.0.0/0', '0:0:0:0:0:0:0:0/0'",
      hits('TG-001', resource('aws_security_group', ingress('::/0', 5432)))],
    ['sensitive ranges include inclusive upper bound', 'port <= end', 'port < end',
      hits('TG-001', resource('aws_security_group', ingress('0.0.0.0/0', 3000, 3306)))],
    ['IAM action prefixes matter', "x.includes('*')", "x === '*'",
      hits('TG-002', iam('{ Effect = "Allow", Action = "s3:*", Resource = "arn:example:bucket" }'))],
    ['Deny is not an allow grant', "effect.toLowerCase() === 'deny'", "effect.toLowerCase() === 'allow'",
      misses('TG-002', iam('{ Effect = "Deny", Action = "*", Resource = "*" }'))],
    ['GCP editor role', "['roles/owner', 'roles/editor'].includes(get(block, 'role'))", "['roles/owner'].includes(get(block, 'role'))",
      hits('TG-002', resource('google_project_iam_member', 'role = "roles/editor"'))],
    ['explicit public-write ACL', "'public-read', 'public-read-write', 'authenticated-read'", "'public-read', 'authenticated-read'",
      hits('TG-003', resource('aws_s3_bucket_acl', 'acl = "public-read-write"'))],
    ['all four access flags', 'accessFlags.every(key', 'accessFlags.some(key',
      hits('TG-003', resource('aws_s3_bucket_public_access_block', ...allFlags.slice(1)))],
    ['conditional attachment leaves a gap', "if (!id || attr(block, 'count') || attr(block, 'for_each')) continue;",
      'if (!id) continue;',
      hits('TG-003', resource('aws_s3_bucket', 'bucket = "guarded"') +
        resource('aws_s3_bucket_public_access_block', 'bucket = "guarded"', 'count = 0', ...allFlags))],
    ['storage encryption equality', 'value(encryption) === false', 'value(encryption) === true',
      hits('TG-004', rds('storage_encrypted = false'))],
    ['EFS encryption scope', "'aws_rds_cluster', 'aws_efs_file_system'", "'aws_rds_cluster'",
      hits('TG-004', resource('aws_efs_file_system', 'encrypted = false'))],
    ['Azure public endpoint switch', "get(block, 'public_network_access_enabled') === true", "get(block, 'public_network_access_enabled') === false",
      hits('TG-005', resource('azurerm_sql_server', 'public_network_access_enabled = true'))],
    ['metadata requires tokens', "readValue(metadata[0], 'http_tokens') !== 'required'", "readValue(metadata[0], 'http_tokens') === 'required'",
      misses('TG-006', securedImds)],
    ['metadata options absent', 'metadata.length !== 1 || ', 'metadata.length === 1 && ',
      hits('TG-006', resource('aws_launch_template'))],
    ['known AWS signature independent of attribute name', '(?:AKIA|ASIA)', '(?:ASIA)',
      hits('TG-007', 'neutral = "' + awsKey + '"')],
    ['avoid indirect credential names', ' && !indirectName.test(normalized)', '',
      misses('TG-007', 'client_secret_name = "example"', 'values.tfvars')],
    ['variable defaults inherit sensitivity', " && body.type === 'variable'", " && body.type === 'output'",
      hits('TG-007', variable('admin_password', 'default = "' + secret + '"'))],
    ['finding message omits credential', 'emit(node, message);', 'emit(node, node.value);',
      mod => !JSON.stringify(mod.audit('password = "' + secret + '"')).includes(secret)],
    ['version upper bound required', "[undefined, '=', '~>', '<', '<=']", "[undefined, '=', '~>', '<', '<=', '>=']",
      hits('TG-008', versions('>= 1.5.0'))],
    ['pessimistic version accepted', "[undefined, '=', '~>', '<', '<=']", "[undefined, '=', '<', '<=']",
      misses('TG-008', versions('~> 1.5'))],
    ['S3 backend encryption', "get(backend, 'encrypt') !== true ||", "false ||",
      hits('TG-009', s3State('dynamodb_table = "locks"'))],
    ['S3 backend state locking', "typeof get(backend, 'dynamodb_table') !== 'string' || !get(backend, 'dynamodb_table').trim()", 'false',
      hits('TG-009', s3State('encrypt = true'))],
    ['local state backend coverage', "label(backend) === 'local'", "label(backend) === 'remote'",
      hits('TG-009', terraform(block('backend "local"', 'path = "local.tfstate"')))],
    ['RDS zero retention', 'value(backup) === 0', 'value(backup) < 0',
      hits('TG-010', rds('deletion_protection = true', 'backup_retention_period = 0'))],
    ['RDS final snapshot', 'skipFinalSnapshot === true', 'skipFinalSnapshot === false',
      hits('TG-010', rds('deletion_protection = true', 'backup_retention_period = 14', 'skip_final_snapshot = true'))],
    ['old load balancer TLS policy', '2015|2016|2017', '2015|2017',
      hits('TG-011', resource('aws_lb_listener', 'ssl_policy = "ELBSecurityPolicy-2016-08"'))],
    ['redirect requires HTTPS', '/^https$/i.test(readValue(config,', '/^http$/i.test(readValue(config,',
      misses('TG-011', resource('aws_lb_listener', 'protocol = "HTTP"', block('default_action',
        'type = "redirect"', block('redirect', 'protocol = "HTTPS"'))))],
    ['disabled CloudTrail', "get(block, 'enable_logging') === false ||", 'false ||',
      hits('TG-012', resource('aws_cloudtrail', 'enable_logging = false', 'enable_log_file_validation = true',
        'is_multi_region_trail = true'))],
    ['suspended S3 versioning', "readValue(configurations[0], 'status') === 'Enabled'", "readValue(configurations[0], 'status') !== 'Disabled'",
      hits('TG-012', resource('aws_s3_bucket_versioning', block('versioning_configuration', 'status = "Suspended"')))],
    ['KMS omitted rotation', "type === 'aws_kms_key' && get(block, 'enable_key_rotation') !== true", "type === 'aws_kms_key' && get(block, 'enable_key_rotation') === false",
      hits('TG-013', resource('aws_kms_key'))],
    ['unrestricted egress', "!documentedEgress(rule, env.comments)", 'false',
      hits('TG-014', egress())],
    ['egress exceptions', "!documentedEgress(rule, env.comments)", 'true',
      misses('TG-014', egress('# egress approved by network owner'))],
    ['VPC flow log coverage', "type === 'aws_vpc' && !secureAttachment", "type === 'aws_vpc' && secureAttachment",
      hits('TG-014', resource('aws_vpc'))],
    ['file suppression', 'file.has(id) || ', '',
      misses('TG-013', '# tfguard-disable-file TG-013\n' + resource('aws_kms_key'))],
    ['next-line suppression', 'next.get(line)?.has(id)', 'next.get(line + 1)?.has(id)',
      misses('TG-014', egress('# tfguard-disable-next-line TG-014'))],
    ['sensitivity must be true', "get(block, 'sensitive') !== true", "get(block, 'sensitive') === undefined",
      hits('TG-015', variable('api_token', 'sensitive = false'))],
  ],
  'hcl-parser': [
    ['quoted string must close', 'if (!closed) throw', 'if (false) throw', parseBad('x = "unterminated')],
    ['recognize HCL line comments', "ch === '#' || pair === '//'", "ch === '#' || pair === '/_'", parseClean('// a\nx = 1')],
    ['recognize heredoc before comparison operator', "pair === '<<'", "pair === '>>'", parseClean('x = <<EOF\nbrace }\nEOF\n')],
    ['heredoc terminator on its own line', 'if (marker === delimiter)', 'if (marker.startsWith(delimiter))',
      parseBad('x = <<EOF\nEOFprefix\n')],
    ['reject duplicate body attributes', 'if (names.has(name.value)) throw', 'if (false) throw', parseBad('x = 1\nx = 2\n')],
    ['validate closing template directive', "if (scopes.length) throw", "if (false) throw",
      parseBad('x = "%{ if true }still in directive"')],
  ],
  'pro-features': [
    ['withhold syntax failures', "if (result.syntaxErrors) return", "if (false) return",
      mod => mod.planFixes('x = [').withheld === 'syntax_errors'],
    ['no original source is emitted in the diff', "diff: '--- a/input.tf\\n+++ b/input.tf\\n' + hunks.join(''),",
      "diff: '--- a/input.tf\\n+++ b/input.tf\\n' + hunks.join('') + source,",
      mod => !mod.planFixes(variable('admin_password', 'default = "' + secret + '"')).diff.includes(secret)],
    ['distinct same-location SARIF fingerprints', 'f.ordinal ?? i,', '0,',
      mod => {
        const result = audit('password = "' + secret + '"');
        result.findings.push({ ...result.findings[0], ordinal: 7 });
        return new Set(JSON.parse(mod.exportSarif(result)).runs[0].results
          .map(f => f.partialFingerprints.terraformGuardFindingV1)).size === 2;
      }],
    ['CSV formula protection', "str = \"'\" + str;", "str = str;",
      mod => mod.csvCell('=1') === '"\'=1"'],
    ['CSV RFC 4180 double quotes', "str.replaceAll('\"', '\"\"')", 'str',
      mod => mod.csvCell('a"b') === '"a""b"'],
    ['Markdown pipes escaped', 'ch.codePointAt(0)', '0',
      mod => mod.markdownCell('|') === '&#124;'],
  ],
  license: [
    ['Polar organization binding', 'grant.organization_id.toLowerCase() !== this.organizationId', 'false',
      licenseDenied({ ...validGrant, organization_id: fakeBenefit })],
    ['Polar benefit binding', 'grant.benefit_id.toLowerCase() !== this.benefitId', 'false',
      licenseDenied({ ...validGrant, benefit_id: fakeOrg })],
    ['Polar expiration equality closes access', '!(expiresAt > now)', 'expiresAt < now',
      licenseDenied({ ...validGrant, expires_at: new Date(1800000000000).toISOString() })],
    ['Polar disabled grant denied', 'grant.disabled !== false && grant.disabled !== undefined', 'false',
      licenseDenied({ ...validGrant, disabled: true })],
  ],
};

for (const [module, cases] of Object.entries(families)) {
  for (const [name, from, to, check] of cases) {
    test('MUTATION KILLED: ' + name, async () => {
      assert.equal(await check(load(module)), true, 'Baseline must satisfy its assertion');
      assert.equal(await check(load(module, from, to)), false, 'Mutant must violate the same assertion');
    });
  }
}
