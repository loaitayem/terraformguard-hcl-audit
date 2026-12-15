import assert from 'node:assert/strict';
import test from 'node:test';
import { audit, auditFiles, RULES } from '../src/core/auditor.js';
import { allFlags, awsKey, base, block, egress, flags, gitKey, iam, ingress, resource, secret, terraform, variable } from './fixtures.mjs';

const positive = (id, source, name = 'input.tf') => {
  const result = audit(source, name);
  assert.equal(result.syntaxErrors, id === 'TG-000' ? 1 : 0, JSON.stringify(result.findings));
  assert.ok(result.findings.some(f => f.id === id), JSON.stringify(result.findings));
};
const negative = (id, source, name = 'input.tf') => {
  const result = audit(source, name);
  assert.equal(result.syntaxErrors, 0, JSON.stringify(result.findings));
  assert.ok(!result.findings.some(f => f.id === id), JSON.stringify(result.findings));
};
for (const [id, config] of Object.entries(RULES)) test(id + ' metadata', () => {
  assert.match(id, /^TG-\d{3}$/);
  assert.ok(['error', 'critical', 'high', 'medium', 'low'].includes(config.severity));
  assert.ok(config.title.length > 10);
});
test('exactly 16 documented rule IDs', () => assert.equal(Object.keys(RULES).length, 16));

for (const port of [22, 3389, 3306, 5432, 27017, 6379, -1, 0]) test('TG-001 AWS sensitive port ' + port, () =>
  positive('TG-001', resource('aws_security_group', ingress('0.0.0.0/0', port))));
for (const [name, source] of [
  ['IPv6 range', resource('aws_security_group', ingress('::/0', 3000, 3500))],
  ['standalone', resource('aws_vpc_security_group_ingress_rule', 'cidr_ipv4 = "0.0.0.0/0"', 'ip_protocol = "-1"')],
  ['classic standalone', resource('aws_security_group_rule', 'type = "ingress"', 'ipv6_cidr_blocks = ["::/0"]', 'protocol = "-1"')],
  ['GCP ranges', resource('google_compute_firewall', 'source_ranges = ["0.0.0.0/0"]', block('allow', 'protocol = "tcp"', 'ports = ["3000-3500"]'))],
  ['GCP implicit sources and ports', resource('google_compute_firewall', block('allow', 'protocol = "tcp"'))],
  ['Azure inbound', resource('azurerm_network_security_rule', 'direction = "Inbound"', 'access = "Allow"',
    'source_address_prefix = "Internet"', 'destination_port_ranges = ["3306", "3389-3390"]')],
  ['AWS inline attribute rules', resource('aws_security_group', 'ingress = [{ from_port = 22, to_port = 22, cidr_blocks = ["0.0.0.0/0"], protocol = "tcp" }]')],
]) test('TG-001 ' + name, () => positive('TG-001', source));
for (const [name, source] of [
  ['private CIDR', resource('aws_security_group', ingress('10.0.0.0/8', 22))],
  ['443 public', resource('aws_security_group', ingress('0.0.0.0/0', 443))],
  ['ICMP type 0', resource('aws_security_group', ingress('0.0.0.0/0', 0, 0, 'icmp'))],
  ['GCP target egress', resource('google_compute_firewall', 'direction = "EGRESS"', block('allow', 'protocol = "tcp"'))],
  ['GCP named source', resource('google_compute_firewall', 'source_tags = ["private"]', block('allow', 'protocol = "tcp"'))],
  ['Azure denied', resource('azurerm_network_security_rule', 'direction = "Inbound"', 'access = "Deny"',
    'source_address_prefix = "*"', 'destination_port_range = "22"')],
]) test('TG-001 no finding for ' + name, () => negative('TG-001', source));

const quote = JSON.stringify;
const json = data => 'policy = ' + quote(JSON.stringify(data));
for (const [name, source] of [
  ['jsonencode action', iam('{ Effect = "Allow", Action = "*", Resource = "arn:example:r1" }')],
  ['jsonencode resources', iam('{ Action = ["s3:GetObject"], Resource = ["*"] }')],
  ['action prefix wildcard', iam('{ Action = "s3:*", Resource = "arn:example:r1", Effect = "Allow" }')],
  ['heredoc action', resource('aws_iam_role_policy', 'policy = <<-POLICY\n{"Statement": [{"Action":"*", "Effect":"Allow"}]}\nPOLICY')],
  ['quoted JSON object', resource('aws_iam_policy', json({ Statement: { Action: '*', Resource: 'arn:example:resource' } }))],
  ['IAM data document', block('data "aws_iam_policy_document" "x"', block('statement', 'actions = ["*"]', 'resources = ["arn:example"]'))],
  ['GCP roles/owner', resource('google_project_iam_member', 'role = "roles/owner"')],
  ['GCP roles/editor', resource('google_project_iam_binding', 'role = "roles/editor"')],
  ['GCP inline policy', resource('google_project_iam_policy', 'policy_data = jsonencode({ bindings = [{ role = "roles/owner" }] })')],
  ['GCP policy data block', block('data "google_iam_policy" "x"', block('binding', 'role = "roles/editor"'))],
]) test('TG-002 ' + name, () => positive('TG-002', source));
test('TG-002 Deny wildcard', () => negative('TG-002', iam('{ Effect = "Deny", Action = "*", Resource = "*" }')));
test('TG-002 precise permissions', () => negative('TG-002', iam('{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:example:r1" }')));
test('TG-002 allowed wildcard principal', () => positive('TG-002',
  iam('{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = "*" } }')));
test('TG-002 narrow GCP role', () => negative('TG-002', resource('google_project_iam_member', 'role = "roles/viewer"')));

for (const flag of flags) test('TG-003 false or omitted ' + flag, () => {
  positive('TG-003', resource('aws_s3_bucket_public_access_block', ...allFlags.filter(line => !line.startsWith(flag))));
  positive('TG-003', resource('aws_s3_bucket_public_access_block', ...allFlags.map(line => line.startsWith(flag) ? flag + ' = false' : line)));
});
test('TG-003 public-read-write ACL', () => positive('TG-003', resource('aws_s3_bucket_acl', 'acl = "public-read-write"')));
test('TG-003 missing public access block', () => positive('TG-003', resource('aws_s3_bucket')));
test('TG-003 all access flags true', () => negative('TG-003', resource('aws_s3_bucket_public_access_block', ...allFlags)));
test('TG-003 cross-file direct reference respects module boundaries', () => {
  const bucket = { path: 'm/s3.tf', source: resource('aws_s3_bucket', 'bucket = "guarded"') };
  const guard = { path: 'm/guard.tf', source: resource('aws_s3_bucket_public_access_block', 'bucket = aws_s3_bucket.example.id', ...allFlags) };
  assert.ok(!auditFiles([bucket, guard]).findings.some(f => f.id === 'TG-003'));
  assert.ok(auditFiles([bucket, { ...guard, path: 'other/guard.tf' }]).findings.some(f => f.id === 'TG-003'));
});
test('TG-003 cross-file literal identity', () => negative('TG-003', resource('aws_s3_bucket', 'bucket = "guarded"') +
  resource('aws_s3_bucket_public_access_block', 'bucket = "guarded"', ...allFlags)));
test('TG-003 conditional attachment cannot establish coverage', () => positive('TG-003', resource('aws_s3_bucket', 'bucket = "a"') +
  resource('aws_s3_bucket_public_access_block', 'bucket = "a"', 'count = 0', ...allFlags)));

for (const type of ['aws_ebs_volume', 'aws_db_instance', 'aws_rds_cluster', 'aws_efs_file_system']) {
  test('TG-004 ' + type, () => {
    const prop = /db_instance|rds_cluster/.test(type) ? 'storage_encrypted' : 'encrypted';
    positive('TG-004', resource(type, prop + ' = false'));
    negative('TG-004', resource(type, prop + ' = true'));
    negative('TG-004', resource(type, prop + ' = var.encrypted'));
  });
}
for (const type of ['aws_db_instance', 'aws_rds_cluster', 'azurerm_sql_server', 'azurerm_mssql_server']) {
  test('TG-005 ' + type, () => {
    const prop = type.startsWith('aws') ? 'publicly_accessible' : 'public_network_access_enabled';
    positive('TG-005', resource(type, prop + ' = true'));
    negative('TG-005', resource(type, prop + ' = false'));
  });
}
for (const type of ['aws_instance', 'aws_launch_template']) test('TG-006 ' + type, () => {
  positive('TG-006', resource(type));
  positive('TG-006', resource(type, block('metadata_options', 'http_tokens = "optional"')));
  negative('TG-006', resource(type, block('metadata_options', 'http_tokens = "required"')));
});

for (const key of ['db_password', 'api_token', 'client_secret', 'secret_access_key', 'MY_API_KEY', 'sshPrivateKey']) {
  test('TG-007 literal ' + key, () => positive('TG-007', key + ' = ' + quote(secret), 'input.tfvars'));
}
for (const name of ['PASSWORD_FILE', 'db_secret_arn', 'TOKEN_ID', 'API_KEY_NAME', 'clientSecretName', 'secret_path', 'private_key_ref']) {
  test('TG-007 reference attribute ' + name, () => negative('TG-007', name + ' = ' + quote(secret), 'input.tfvars'));
}
for (const expr of ['var.password', 'data.aws_secretsmanager_secret_version.example.secret_string',
  'local.password', '"$' + '{var.password}"', 'secretmanager_secret_version.latest.secret_data', '""', 'null', '"var.password"']) {
  test('TG-007 no credential for ' + expr, () => negative('TG-007', 'password = ' + expr, 'input.tfvars'));
}
for (const key of [awsKey, gitKey]) {
  test('TG-007 detects known neutral literal without echo', () => {
    const source = 'neutral = ' + quote(key);
    positive('TG-007', source);
    assert.ok(!JSON.stringify(audit(source)).includes(key));
  });
}
test('TG-007 detects credential default', () => positive('TG-007', variable('database_password', 'default = ' + quote(secret))));
test('TG-007 credential-like identifier as tag name avoids echo', () => positive('TG-007', 'tags = {"' + gitKey + '" = "arbitrary"}'));
test('TG-007 finds JSON credential properties inside heredoc', () =>
  positive('TG-007', resource('aws_iam_role_policy', 'policy = <<-POLICY\n' + JSON.stringify({ build_password: secret }) + '\nPOLICY')));
test('TG-007 finds credentials under container object keys', () =>
  positive('TG-007', 'environment = { database_password = ' + quote(secret) + ' }'));
test('TG-007 keyword in HCL comment does not emit a finding', () => negative('TG-007', '# password = ' + quote(secret)));
test('TG-007 long flat expression can be audited', () => negative('TG-007', 'count = ' + '1 + '.repeat(12000) + '1'));

for (const constraint of ['1.5.2', '= 1.5.2', '~> 1.5', '>= 1.4, < 2.0', '<= 1.8', '= 1.0.0-beta1', '~> 5.33.0']) {
  test('TG-008 allows ' + constraint, () => negative('TG-008', terraform('required_version = ' + quote(constraint))));
}
for (const constraint of ['', '>= 1.4', '*', '1.*', '>= 1.0, != 1.5.0', '1.2 || 2.0', 'garbage']) {
  test('TG-008 flags ' + constraint, () => positive('TG-008', terraform('required_version = ' + quote(constraint))));
}
test('TG-008 absent required version', () => positive('TG-008', terraform('')));
test('TG-008 provider object without version', () => positive('TG-008', terraform('required_version = "~> 1.8"',
  block('required_providers', 'aws = { source = "hashicorp/aws" }'))));
test('TG-008 absent required providers inferred from resource', () => {
  assert.equal(audit(terraform('required_version = "~> 1.8"') + resource('aws_vpc')).findings.filter(f => f.id === 'TG-008').length, 1);
});
test('TG-008 approved constraints in separate module file', () => {
  const result = auditFiles([{ path: 'module/main.tf', source: resource('aws_instance') }, { path: 'module/versions.tf', source: base }]);
  assert.ok(result.findings.every(f => f.id !== 'TG-008'));
});

const backend = (type, ...settings) => terraform(block('backend "' + type + '"', ...settings));
test('TG-009 local backend', () => positive('TG-009', backend('local', 'path = "terraform.tfstate"')));
test('TG-009 S3 missing encryption', () => positive('TG-009', backend('s3', 'dynamodb_table = "locks"')));
test('TG-009 S3 missing locking', () => positive('TG-009', backend('s3', 'encrypt = true')));
test('TG-009 S3 empty locking', () => positive('TG-009', backend('s3', 'encrypt = true', 'dynamodb_table = ""')));
test('TG-009 S3 encryption and locking', () => negative('TG-009', backend('s3', 'encrypt = true', 'dynamodb_table = "locks"')));
test('TG-009 generic remote backend', () => negative('TG-009', backend('remote', 'organization = "example"')));

for (const config of ['deletion_protection = false', 'backup_retention_period = 0', 'skip_final_snapshot = true']) {
  test('TG-010 ' + config, () => positive('TG-010', resource('aws_db_instance', config)));
}
test('TG-010 protected database', () => negative('TG-010', resource('aws_rds_cluster',
  'deletion_protection = true', 'backup_retention_period = 14', 'skip_final_snapshot = false')));

for (const policy of ['ELBSecurityPolicy-2016-08', 'ELBSecurityPolicy-TLS-1-1-2017-01', 'TLSv1', 'TLSv1.1_2016']) {
  test('TG-011 weak policy ' + policy, () => positive('TG-011', resource('aws_lb_listener', 'ssl_policy = ' + quote(policy))));
}
test('TG-011 HTTP without redirect', () => positive('TG-011', resource('aws_lb_listener', 'protocol = "HTTP"',
  block('default_action', 'type = "forward"'))));
test('TG-011 HTTP redirects to HTTPS', () => negative('TG-011', resource('aws_lb_listener', 'protocol = "HTTP"',
  block('default_action', 'type = "redirect"', block('redirect', 'protocol = "HTTPS"')))));
test('TG-011 TLS 1.2 listener', () => negative('TG-011', resource('aws_lb_listener', 'protocol = "HTTPS"',
  'ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"')));
test('TG-011 CloudFront viewer', () => positive('TG-011', resource('aws_cloudfront_distribution',
  block('viewer_certificate', 'minimum_protocol_version = "TLSv1.1_2016"'))));
test('TG-011 modern CloudFront viewer', () => negative('TG-011', resource('aws_cloudfront_distribution',
  block('viewer_certificate', 'minimum_protocol_version = "TLSv1.2_2021"'))));

for (const status of ['Disabled', 'Suspended']) test('TG-012 versioning ' + status, () => positive('TG-012',
  resource('aws_s3_bucket_versioning', block('versioning_configuration', 'status = ' + quote(status)))));
test('TG-012 CloudTrail explicitly disabled', () => positive('TG-012', resource('aws_cloudtrail',
  'enable_logging = false', 'enable_log_file_validation = true', 'is_multi_region_trail = true')));
test('TG-012 CloudTrail missing validation', () => positive('TG-012', resource('aws_cloudtrail', 'is_multi_region_trail = true')));
test('TG-012 CloudTrail complete', () => negative('TG-012', resource('aws_cloudtrail',
  'enable_logging = true', 'enable_log_file_validation = true', 'is_multi_region_trail = true')));
test('TG-012 S3 requires versioning and logging', () => {
  const bucket = resource('aws_s3_bucket');
  const ver = resource('aws_s3_bucket_versioning', 'bucket = aws_s3_bucket.example.id',
    block('versioning_configuration', 'status = "Enabled"'));
  const logs = resource('aws_s3_bucket_logging', 'bucket = aws_s3_bucket.example.id', 'target_bucket = "sink"');
  positive('TG-012', bucket + ver);
  negative('TG-012', bucket + ver + logs);
});
test('TG-013 missing and disabled', () => {
  positive('TG-013', resource('aws_kms_key'));
  positive('TG-013', resource('aws_kms_key', 'enable_key_rotation = false'));
  negative('TG-013', resource('aws_kms_key', 'enable_key_rotation = true'));
});
test('TG-014 open egress and exclusion comment', () => {
  positive('TG-014', egress());
  negative('TG-014', egress('# egress approved for inspection appliance'));
});
test('TG-014 default rules', () => positive('TG-014', resource('aws_default_security_group', ingress('10.0.0.0/8', 443))));
test('TG-014 missing VPC flow logs', () => positive('TG-014', resource('aws_vpc')));
test('TG-014 flow log attachment', () => negative('TG-014', resource('aws_vpc') +
  resource('aws_flow_log', 'vpc_id = aws_vpc.example.id')));
for (const name of ['admin_password', 'app_secret', 'access_token', 'secret_api_key', 'ssh_private_key']) {
  test('TG-015 ' + name, () => {
    positive('TG-015', variable(name, 'sensitive = false'));
    negative('TG-015', variable(name, 'sensitive = true'));
  });
}
test('TG-015 ordinary variable', () => negative('TG-015', variable('availability_zone')));
test('next-line suppression is physical and scoped', () => {
  negative('TG-014', egress('# tfguard-disable-next-line TG-014'));
  positive('TG-014', egress('# tfguard-disable-next-line TG-014\n'));
  positive('TG-014', egress('# tfguard-disable-next-line TG-013'));
});
test('file directives do not silence malformed syntax', () => {
  positive('TG-000', '# tfguard-disable-file TG-000\nx = "missing end');
  positive('TG-000', '# tfguard-disable-next-line TG-000\nx = "missing end');
});
test('file directives suppress multiple listed rules', () => {
  const source = '// tfguard-disable-file TG-008, TG-013\n' + resource('aws_kms_key');
  negative('TG-008', source);
  negative('TG-013', source);
});
test('heredoc text and trailing comment are not directives', () => {
  positive('TG-013', 'message = <<EOF\n# tfguard-disable-file TG-013\nEOF\n' + resource('aws_kms_key'));
  positive('TG-013', 'message = 1 # tfguard-disable-file TG-013\n' + resource('aws_kms_key'));
});
test('scores and grades reflect severity', () => {
  const clean = audit(base);
  assert.deepEqual([clean.score, clean.grade], [100, 'A']);
  const risky = audit(base + resource('aws_kms_key') + resource('aws_efs_file_system', 'encrypted = false'));
  assert.deepEqual([risky.score, risky.grade], [77, 'C']);
  assert.deepEqual([audit('x = "').score, audit('x = "').grade], [49, 'F']);
  assert.equal(audit(('password = "different"\n').replace('password', 'x') +
    [1, 2, 3, 4, 5].map(n => 'password_' + n + ' = "value"\n').join('')).score, 0);
});
