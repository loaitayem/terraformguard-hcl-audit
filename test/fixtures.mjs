export const block = (head, ...body) => head + ' {\n' + body.map(line => '  ' + line.replaceAll('\n', '\n  ')).join('\n') + '\n}\n';
export const resource = (type, ...body) => block('resource "' + type + '" "example"', ...body);
export const variable = (name, ...body) => block('variable "' + name + '"', ...body);
export const terraform = (...body) => block('terraform', ...body);
export const base = terraform(
  'required_version = "~> 1.8"',
  block('required_providers',
    'aws = { source = "hashicorp/aws", version = "~> 5.0" }',
    'google = { source = "hashicorp/google", version = "~> 6.0" }',
    'azurerm = { source = "hashicorp/azurerm", version = "~> 4.0" }').trimEnd(),
);
export const secret = 'individual fixture credential 93';
export const awsKey = 'AK' + 'IA' + '0123456789ABCDEF';
export const gitKey = 'gh' + 'p_' + '0123456789abcdefghijklmn';
export const flags = ['block_public_acls', 'block_public_policy', 'restrict_public_buckets', 'ignore_public_acls'];
export const allFlags = flags.map(key => key + ' = true');

export const ingress = (source, low, high = low, protocol = 'tcp') => block('ingress',
  'from_port = ' + low, 'to_port = ' + high, 'protocol = ' + JSON.stringify(protocol),
  (source.includes(':') ? 'ipv6_cidr_blocks' : 'cidr_blocks') + ' = [' + JSON.stringify(source) + ']').trimEnd();
export const egress = (...extras) => resource('aws_security_group', ...extras, block('egress',
  'protocol = "-1"', 'cidr_blocks = ["0.0.0.0/0"]').trimEnd());
export const iam = statement => resource('aws_iam_policy', 'policy = jsonencode({ Statement = [' + statement + '] })');
export const point = { line: 1, column: 1 };
export const fakeOrg = '023e4567-e89b-12d3-a456-426614174000';
export const fakeBenefit = '123e4567-e89b-12d3-a456-426614174000';
export const licenseKey = 'demo-license-fixture';
export const validGrant = { status: 'granted', organization_id: fakeOrg, benefit_id: fakeBenefit, expires_at: null };
