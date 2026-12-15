import assert from 'node:assert/strict';
import test from 'node:test';
import { checkFeatureAccess, checkoutLink, PolarLicenseClient, postJson, VALIDATE_URL } from '../src/core/license.js';
import { fakeBenefit, fakeOrg, licenseKey, validGrant } from './fixtures.mjs';

const nominal = 1800000000000;
const start = extras => new PolarLicenseClient({
  organizationId: fakeOrg, benefitId: fakeBenefit, now: () => nominal,
  post: async () => ({ status: 200, grant: validGrant }), ...extras,
});

test('default placeholders make zero network calls', async () => {
  let calls = 0;
  const client = new PolarLicenseClient({ post: async () => { calls++; } });
  assert.equal(client.checkoutUrl, null);
  assert.equal((await client.validate(licenseKey)).reason, 'misconfigured');
  assert.equal(calls, 0);
});
test('matching grant enables Pro and sends only the key and identities', async () => {
  let request;
  const client = start({ post: async (...args) => {
    request = args;
    return { status: 200, grant: validGrant };
  } });
  const state = await client.validate('  ' + licenseKey + '  ');
  assert.deepEqual(request, [VALIDATE_URL, { key: licenseKey, organization_id: fakeOrg, benefit_id: fakeBenefit }]);
  assert.deepEqual(checkFeatureAccess('exportReport', state, nominal), { allowed: true, tier: 'pro' });
  assert.doesNotMatch(JSON.stringify(state), new RegExp(licenseKey));
});
for (const [name, status, grant] of [
  ['unauthorized', 401, validGrant], ['forbidden', 403, validGrant], ['rate limited', 429, validGrant],
  ['upstream failure', 503, validGrant], ['redirect', 302, validGrant], ['wrong success code', 201, validGrant],
  ['missing grant', 200, undefined], ['unknown status', 200, { ...validGrant, status: 'expired' }],
  ['disabled grant', 200, { ...validGrant, disabled: true }],
  ['invalid disabled representation', 200, { ...validGrant, disabled: 'false' }],
  ['wrong organization', 200, { ...validGrant, organization_id: fakeBenefit }],
  ['wrong benefit', 200, { ...validGrant, benefit_id: fakeOrg }],
  ['missing benefit', 200, { ...validGrant, benefit_id: undefined }],
  ['non-string benefit', 200, { ...validGrant, benefit_id: { id: fakeBenefit } }],
  ['expired grant', 200, { ...validGrant, expires_at: new Date(nominal).toISOString() }],
  ['invalid expiry', 200, { ...validGrant, expires_at: 'tomorrow' }],
  ['missing expiry', 200, { ...validGrant, expires_at: undefined }],
]) test('Polar denies ' + name, async () => {
  const state = await start({ post: async () => ({ status, grant }) }).validate(licenseKey);
  assert.equal(state.valid, false);
  assert.equal(checkFeatureAccess('exportReport', state, nominal).allowed, false);
  assert.equal(checkFeatureAccess('auditActive', state, nominal).allowed, true);
});
test('key rejected locally before a network request', async () => {
  const client = start({ post: async () => assert.fail('request made') });
  for (const key of [null, '', 'tiny', 'x'.repeat(4097)]) assert.equal((await client.validate(key)).reason, 'invalid_key');
});
test('transport failure closes access even after an earlier valid grant', async () => {
  let calls = 0;
  const client = start({ post: async () => {
    if (calls++) throw Error(licenseKey);
    return { status: 200, grant: validGrant };
  } });
  assert.equal((await client.validate(licenseKey)).valid, true);
  const refused = await client.validate(licenseKey);
  assert.deepEqual(refused, { valid: false, tier: 'free', reason: 'validation_unavailable' });
});
test('feature and expiration are checked at use time', async () => {
  const client = start({ post: async () => ({
    status: 200, grant: { ...validGrant, expires_at: new Date(nominal + 1000).toISOString() },
  }) });
  const state = await client.validate(licenseKey);
  assert.equal(checkFeatureAccess('previewFixDiff', state, nominal + 999).allowed, true);
  assert.equal(checkFeatureAccess('previewFixDiff', state, nominal + 1000).allowed, false);
  assert.equal(checkFeatureAccess('anythingElse', state, nominal).allowed, false);
  assert.equal(checkFeatureAccess('exportReport', { valid: true, tier: 'pro', reason: 'network_error' }, nominal).allowed, false);
});
for (const link of ['https://polar.sh/checkout/PLACEHOLDER', 'http://polar.sh/checkout/live',
  'https://polar.sh.example.test/checkout/live', 'https://polar.sh@evil.example/checkout/live',
  'https://alice@polar.sh/checkout/live', 'https://polar.sh/checkout/live?extra=1', 'https://polar.sh/checkout/live#fragment']) {
  test('Polar refuses checkout ' + link, () => assert.equal(checkoutLink(link), null));
}
test('Polar allows a configured checkout', () => assert.equal(checkoutLink('https://polar.sh/checkout/abcd'),
  'https://polar.sh/checkout/abcd'));
test('real transport uses a fixed timeout, no redirect, bounded body and a narrow request contract', async t => {
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    assert.equal(url, VALIDATE_URL);
    assert.equal(options.redirect, 'error');
    assert.ok(options.signal instanceof AbortSignal);
    assert.equal(options.method, 'POST');
    assert.deepEqual(JSON.parse(options.body), { key: licenseKey });
    return new Response(JSON.stringify(validGrant), { status: 200 });
  });
  assert.deepEqual(await postJson(VALIDATE_URL, { key: licenseKey }), { status: 200, grant: validGrant });
});
test('real transport rejects oversized response before JSON parse', async t => {
  t.mock.method(globalThis, 'fetch', async () => new Response('x'.repeat(65537), { status: 200 }));
  assert.deepEqual(await postJson(VALIDATE_URL, { key: licenseKey }), { status: 200 });
});
test('real transport cancels non-200 response reads', async t => {
  t.mock.method(globalThis, 'fetch', async () => new Response('ignored body', { status: 401 }));
  assert.deepEqual(await postJson(VALIDATE_URL, { key: licenseKey }), { status: 401 });
});
