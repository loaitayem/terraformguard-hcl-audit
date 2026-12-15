'use strict';

const POLAR_ORG_ID = 'POLAR_ORG_ID_PLACEHOLDER';
const POLAR_CHECKOUT = 'https://polar.sh/checkout/POLAR_CHECKOUT_PLACEHOLDER';
const POLAR_BENEFIT_ID = 'POLAR_BENEFIT_ID_PLACEHOLDER';
const VALIDATE_URL = 'https://api.polar.sh/v1/customer-portal/license-keys/validate';
const FREE_FEATURES = Object.freeze(['auditActive', 'diagnostics', 'postureScore']);
const PRO_FEATURES = Object.freeze(['previewFixDiff', 'exportReport']);
const UUID = /^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/i;

async function postJson(url, request) {
  const response = await fetch(url, {
    method: 'POST', redirect: 'error',
    headers: { 'content-type': 'application/json', accept: 'application/json' },
    body: JSON.stringify(request), signal: AbortSignal.timeout(10000),
  });
  if (response.status !== 200 || !response.body) {
    await response.body?.cancel();
    return { status: response.status };
  }
  const reader = response.body.getReader();
  const chunks = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > 65536) {
        await reader.cancel();
        return { status: response.status };
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  return { status: response.status, grant: JSON.parse(Buffer.concat(chunks).toString('utf8')) };
}

function checkoutLink(link) {
  try {
    const url = new URL(link);
    if (url.origin === 'https://polar.sh' && !url.username && !url.password &&
        !url.hash && !url.search && /^\/checkout\/[a-z\d_-]+$/i.test(url.pathname) &&
        !/placeholder/i.test(url.pathname)) return url.href;
  } catch { /* Leave the checkout disabled. */ }
  return null;
}

const deny = reason => ({ valid: false, tier: 'free', reason });

class PolarLicenseClient {
  constructor({ organizationId = POLAR_ORG_ID, benefitId = POLAR_BENEFIT_ID,
    checkoutUrl = POLAR_CHECKOUT, post = postJson, now = Date.now } = {}) {
    this.organizationId = String(organizationId ?? '').trim().toLowerCase();
    this.benefitId = String(benefitId ?? '').trim().toLowerCase();
    this.checkoutUrl = checkoutLink(checkoutUrl);
    this.post = post;
    this.now = now;
  }

  configured() {
    return UUID.test(this.organizationId) && UUID.test(this.benefitId);
  }

  async validate(key) {
    if (!this.configured()) return deny('misconfigured');
    if (typeof key !== 'string' || key.trim().length < 6 || key.length > 4096) return deny('invalid_key');
    try {
      const { status, grant } = await this.post(VALIDATE_URL, {
        key: key.trim(), organization_id: this.organizationId, benefit_id: this.benefitId,
      });
      if (status !== 200 || grant?.status !== 'granted' || grant.disabled !== false && grant.disabled !== undefined ||
          typeof grant.organization_id !== 'string' || grant.organization_id.toLowerCase() !== this.organizationId ||
          typeof grant.benefit_id !== 'string' || grant.benefit_id.toLowerCase() !== this.benefitId) return deny('denied');
      const now = this.now();
      const expiresAt = grant.expires_at === null ? null :
        typeof grant.expires_at === 'string' && /^\d{4}-\d\d-\d\dT/.test(grant.expires_at) ? Date.parse(grant.expires_at) : NaN;
      if (!Number.isFinite(now) || expiresAt !== null && !(expiresAt > now)) return deny('expired_or_invalid');
      return { valid: true, tier: 'pro', reason: 'granted', expiresAt };
    } catch {
      return deny('validation_unavailable');
    }
  }
}

function checkFeatureAccess(feature, state, now = Date.now()) {
  if (FREE_FEATURES.includes(feature)) return { allowed: true, tier: 'free' };
  if (PRO_FEATURES.includes(feature) && state?.valid === true && state.tier === 'pro' &&
      state.reason === 'granted' && Number.isFinite(now) &&
      (state.expiresAt === null || Number.isFinite(state.expiresAt) && state.expiresAt > now)) return { allowed: true, tier: 'pro' };
  return { allowed: false, tier: 'free' };
}

module.exports = { POLAR_ORG_ID, POLAR_CHECKOUT, POLAR_BENEFIT_ID, VALIDATE_URL, FREE_FEATURES, PRO_FEATURES,
  PolarLicenseClient, checkFeatureAccess, checkoutLink, postJson };
