import assert from 'node:assert/strict';
import test from 'node:test';
import { parseHcl } from '../src/core/hcl-parser.js';

const dollar = '$';
const good = [
  ['', 0], ['# comment', 0], ['// comment', 0], ['/* comment\n{} */', 0],
  ['\uFEFFx = true\r\n# trailing', 1], ['x = false\ry = true\r', 2],
  ['x = null', 1], ['x = -1.5e-3', 1], ['x = 1E+9', 1], ['x = ""', 1],
  ['resource "aws_instance" "demo" {}', 1], ['module test { source = "./demo" }', 1],
  ['labels = { for = true, true = false, "test-key": 1, }', 1],
  ['value = { ("computed-" + var.name) = local.value }', 1],
  ['items = [1,\n2,\n3,]', 1], ['value = (1 +\n 2) * 3', 1],
  ['value = var.x["a"][0].some_attr', 1], ['value = var.x[*].id', 1],
  ['value = var.x.*.id', 1], ['value = var.x.0.id', 1],
  ['value = data.aws_iam_policy_document.x.json', 1],
  ['value = local.items != null && length(local.items) > 1 ? 1 : 0', 1],
  ['value = {for k, v in var.map : k => v... if v != null}', 1],
  ['value = [for v in var.items : v.name if v.enabled]', 1],
  ['value = [for, 2]', 1], ['value = merge(local.maps...)', 1],
  ['value = provider::terraform::encode_tfvars({ a = 1 })', 1],
  ['path = "' + dollar + '{upper("VALUE")}"', 1],
  ['path = "' + dollar + '{ { x = "}"}["x"] }"', 1],
  ['value = "%{~ if true ~}a%{ else }b%{ endif ~}"', 1],
  ['value = "%{ for k, v in local.map }' + dollar + '{v}%{ endfor }"', 1],
  ['value = "' + dollar + dollar + '{unclosed %%{literal # }"', 1],
  ['value = "\\u0041\\U0001F680\\n\\t\\r\\\\\\""', 1],
  ['αριθμός = 1', 1], ['override_json = <<EOF\n{"a":"{","b":"}"}\nEOF', 1],
  ['override_json = <<-JSON\r\n  {\r\n  "a": "}"\r\n  }\r\n  JSON\r\n', 1],
  ['x = <<-EOF\n  ' + dollar + '{var.valid}\n  EOF\ny = 1', 2],
  ['x = [<<EOF\ntext\nEOF\n, "tail"]', 1],
  ['x = {a = <<EOF\ntext\nEOF\nb = 3}', 1],
  ['locals {\n  network = {a=1\n  b=2}\n}\n', 1],
  ['locals {\n  x = 1 /* multi\n  line */ + 2\n}\n', 1],
  ['x = 1 # trailing { " }\ny = 2 // trailing\n', 2],
  ['dynamic "ingress" {\n for_each = local.data\n content {\n  port = ingress.value.port\n }\n}\n', 1],
  ['x = [\n  foo(1,\n    2,\n  )\n]', 1],
];

for (const [index, [text, count]] of good.entries()) test('HCL valid ' + index, () => {
  const result = parseHcl(text);
  assert.deepEqual(result.errors, []);
  assert.equal(result.items.length, count);
});

const bad = [
  ['}\n', 1], ['x {\n y = 1\n', 1], ['# comment\nx {\n y = 1\n', 2],
  ['x = "open\n', 1], ['\n\nx = "open', 3], ['x = "\\z"', 1],
  ['x = "\\uXYZ1"', 1], ['x = "\\U00110000"', 1], ['x = "\\uD800"', 1],
  ['x = <<EOF\nstill open\n', 1], ['x = <<', 1], ['x = <<EOF\r\n EOFsuffix\n', 1],
  ['\n/* no close', 2], ['x = [1, 2\n', 2], ['x = { a = 1\n', 1],
  ['x = { a 1 }', 1], ['x = { a = 1 b = 2 }', 1], ['x = [1 2]', 1],
  ['x = (1 + 2', 1], ['x = foo(1 2)', 1], ['x = foo(1...', 1],
  ['x = var.x[0', 1], ['x = var.', 1], ['x = 1 +', 1], ['x = 1 ? 2', 1],
  ['x = 1 & 2', 1], ['x = .5', 1], ['x = 🛑', 1], ['x =\n', 1],
  ['x = "' + dollar + '{var.x"', 1], ['x = "%{ else }"', 1],
  ['x = "%{ if true }"', 1], ['x = "%{ for k var.v }%{ endfor }"', 1],
  ['x = "%{ if true }%{ else }%{ else }%{ endif }"', 1],
  ['x = { for k, in var.items : k => k }', 1], ['x = [for k of var.items : k]', 1],
  ['x = { for k in var.items : k }', 1],
  ['x = { for k in var.items : k = > k }', 1],
  ['x {\n a = 1 }', 2],
  ['module "bad"\n', 1], ['123 "bad" {}', 1], ['x \n{\n}\n', 1],
  ['x { nested {} }', 1], ['x { a = 1 b = 2 }', 1], ['x { a = 1\n}\n', 1],
  ['x = true\ny = 0\nx = false', 3],
  ['x {} y {}', 1],
];
for (const [index, [text, line]] of bad.entries()) test('HCL invalid ' + index, () => {
  const result = parseHcl(text);
  assert.equal(result.errors.length, 1);
  assert.equal(result.errors[0].line, line);
  assert.ok(result.errors[0].column >= 1);
});

test('precise ranges, nested attributes and comment kinds', () => {
  const result = parseHcl('# a\r\nresource "demo" "a" {\r\n  inner {\r\n    x = <<-EOF\r\n      {"x":"}"}\r\n    EOF\r\n  }\r\n}\r\n');
  const outer = result.items[0];
  const inner = outer.items[0];
  const item = inner.items[0];
  assert.deepEqual([outer.line, outer.close.line, inner.line, inner.close.line, item.line, item.expr.line], [2, 8, 3, 7, 4, 4]);
  assert.deepEqual([item.column, item.expr.column, result.comments[0].line], [5, 9, 1]);
  assert.equal(item.expr.value, '  {"x":"}"}\r\n');
});

test('unknown nested delimiters do not break following Terraform', () => {
  const result = parseHcl('x = "' + dollar + '{format("%s", {value = "} #"}["value"])}"\ny = 1');
  assert.equal(result.items[1].line, 2);
  assert.equal(result.comments.length, 0);
});

test('deterministic hostile input fuzz and truncation cannot throw', () => {
  let seed = 19726;
  const chars = '{}[]=|#"/\t\r\n.abcdefghijklmnopqrstuvwxyz012+-ü🛑';
  for (let sample = 0; sample < 1500; sample++) {
    let text = '';
    for (let n = 0; n < sample % 127; n++) {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      text += chars[seed % chars.length];
    }
    const result = parseHcl(text);
    assert.ok(result.errors.length <= 1);
  }
  const fixture = 'locals {\n inner = <<-EOF\n {"a": "' + dollar + '{local.demo}"}\n EOF\n }\n';
  for (let size = 0; size < fixture.length; size++) assert.doesNotThrow(() => parseHcl(fixture.slice(0, size)));
  assert.equal(parseHcl('x = ' + '['.repeat(10000)).errors.length, 1);
  assert.equal(parseHcl('x = ' + ('"' + dollar + '{').repeat(800)).errors.length, 1);
  assert.equal(parseHcl('x = ' + '!'.repeat(10000) + 'true').errors.length, 0);
});

test('non-string programmatic input produces a safe syntax error', () => {
  assert.deepEqual(parseHcl(null).errors, [{ line: 1, column: 1, message: 'Expected Terraform text' }]);
});
