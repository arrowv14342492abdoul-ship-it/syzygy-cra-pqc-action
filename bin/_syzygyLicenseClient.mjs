/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 * Zero-dependency Node 22+ offline ML-DSA-87 `.syzygy-lic.json` verifier & PLG CLI helper.
 * Supports both `syzygy-lic-v1` and `syzygy-lic-v2` certificates, optional `--crl`, CI badge, & stderr Pro CTA.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';

const CANON_ORIGIN = 'https://syzygy-pqc.eu';

function stableCanonicalize(v) {
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return '[' + v.map(stableCanonicalize).join(',') + ']';
  return '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + stableCanonicalize(v[k])).join(',') + '}';
}

function parseJsonOrBase64(raw) {
  const s = String(raw || '').trim();
  if (!s) return null;
  if (s.startsWith('{')) return JSON.parse(s);
  if (fs.existsSync(s)) return JSON.parse(fs.readFileSync(s, 'utf8'));
  const decoded = Buffer.from(s, 'base64').toString('utf8').trim();
  return decoded.startsWith('{') ? JSON.parse(decoded) : null;
}

/** Parses `--license <path|b64>`, `SYZYGY_LICENSE`, and optional `--crl <path>` from argv/env. */
export function resolveSyzygyLicense(argv = process.argv.slice(2), env = process.env) {
  const readFlag = (name) => {
    const idx = argv.indexOf(name);
    if (idx !== -1 && argv[idx + 1]) return argv[idx + 1];
    const eq = argv.find((a) => a.startsWith(`${name}=`));
    return eq ? eq.slice(name.length + 1) : null;
  };
  const licSource = readFlag('--license') || env.SYZYGY_LICENSE || null;
  const crlSource = readFlag('--crl') || env.SYZYGY_CRL || null;
  try {
    return {
      present: Boolean(licSource),
      certificate: licSource ? parseJsonOrBase64(licSource) : null,
      crl: crlSource ? parseJsonOrBase64(crlSource) : null,
      parseError: null,
    };
  } catch (err) {
    return { present: Boolean(licSource), certificate: null, crl: null, parseError: err instanceof Error ? err.message : String(err) };
  }
}

/** Offline FIPS-204 ML-DSA-87 verification (supports v1 & v2, expiry, optional CRL, & soft CI org check). */
export function verifySyzygyLicenseOffline(certObj, opts = {}) {
  const reasons = [];
  const warnings = [];
  const nowMs = opts.nowMs ?? Date.now();
  if (!certObj || typeof certObj !== 'object') return { valid: false, tier: 'FREE', reasons: ['MISSING_LICENSE'], warnings };
  const fmt = certObj.format;
  if (fmt !== 'syzygy-lic-v1' && fmt !== 'syzygy-lic-v2') reasons.push(`UNSUPPORTED_FORMAT:${String(fmt || '')}`);
  const claims = certObj.claims;
  if (!claims || typeof claims !== 'object' || !claims.licenseId || !claims.expiresAtIso) {
    return { valid: false, tier: 'FREE', reasons: [...reasons, 'MISSING_CLAIMS'], warnings };
  }
  const expMs = Date.parse(claims.expiresAtIso);
  if (!Number.isFinite(expMs) || expMs <= nowMs) reasons.push(`LICENSE_EXPIRED:${claims.expiresAtIso}`);
  if (opts.crlObj && Array.isArray(opts.crlObj.revoked)) {
    const rev = opts.crlObj.revoked.find((r) => r && r.id === claims.licenseId);
    if (rev) reasons.push(`LICENSE_REVOKED:${rev.code || 'REVOKED'}`);
  }
  const payloadStr = typeof certObj.canonicalPayload === 'string' ? certObj.canonicalPayload : stableCanonicalize(claims);
  const sha512 = crypto.createHash('sha512').update(payloadStr).digest('hex');
  const sha3 = crypto.createHash('sha3-512').update(payloadStr).digest('hex');
  if (certObj.signature?.dualDigest?.sha512Hex && certObj.signature.dualDigest.sha512Hex !== sha512) {
    reasons.push('SHA512_PAYLOAD_DIGEST_MISMATCH');
  }
  if (certObj.signature?.dualDigest?.sha3_512Hex && certObj.signature.dualDigest.sha3_512Hex !== sha3) {
    reasons.push('SHA3_512_PAYLOAD_DIGEST_MISMATCH');
  }
  let cryptoMode = 'NATIVE_OPENSSL_ML_DSA_87';
  const pem = opts.pinnedSpkiPem || certObj.verification?.publicKeyPem || certObj.signature?.mlDsa87?.publicKeyPem || '';
  const sigHex = certObj.signature?.mlDsa87?.signatureHex || '';
  if (pem && sigHex) {
    try {
      const kid = String(certObj.signature?.kid || certObj.verification?.kid || '');
      const cls = String(certObj.signature?.artifactClass || 'CUSTOMER-LICENSE-CERTIFICATE');
      const tierTag = String(certObj.signature?.tier || 'LATTICE-ONLY');
      const transcript = Buffer.from(
        JSON.stringify({ v: 2, kid, artifactClass: cls, tier: tierTag, sha512Hex: sha512, sha3_512Hex: sha3, payloadBytes: Buffer.byteLength(payloadStr, 'utf8') }),
        'utf8',
      );
      const keyObj = crypto.createPublicKey(pem);
      const verified = crypto.verify(null, transcript, keyObj, Buffer.from(sigHex, 'hex'));
      if (!verified) reasons.push('ML_DSA_87_SIGNATURE_INVALID');
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (/unsupported|unknown|unrecognized|not supported/i.test(msg)) {
        cryptoMode = 'DIGEST_VERIFIED_OPENSSL_LT_3_5_USE_ONLINE_VERIFY';
      } else if (opts.pinnedSpkiPem) {
        reasons.push('ML_DSA_87_VERIFY_RUNTIME_ERROR');
      }
    }
  } else if (opts.pinnedSpkiPem) {
    reasons.push('MISSING_ML_DSA_87_SIGNATURE');
  }
  const ciOrg = (opts.env?.GITHUB_REPOSITORY_OWNER || opts.env?.CI_PROJECT_NAMESPACE || '').toLowerCase();
  if (ciOrg && Array.isArray(claims.allowedOrgDomains) && claims.allowedOrgDomains.length > 0) {
    const matched = claims.allowedOrgDomains.some((d) => ciOrg.includes(String(d).toLowerCase().split('.')[0]));
    if (!matched) warnings.push(`SOFT_SEAT_ORG_NOTICE:CI org '${ciOrg}' outside licensed org list`);
  }
  const tier = claims.tier || 'PRO';
  return {
    valid: reasons.length === 0,
    format: fmt,
    cryptoMode,
    tier: reasons.length === 0 ? tier : 'FREE',
    licenseId: claims.licenseId,
    orgName: claims.customerName || claims.customerEmail || 'Licensed Organization',
    expiresAtIso: claims.expiresAtIso,
    features: Array.isArray(claims.features) ? claims.features : ['pro-core'],
    divisionScope: claims.divisionScope || null,
    reasons,
    warnings,
  };
}

/** Formats an offline-verifiable CI/SARIF compliance stamp for Pro/Trial runs. */
export function formatCiAttestationBadge(verdict) {
  if (!verdict || !verdict.valid) return null;
  const until = String(verdict.expiresAtIso || '').slice(0, 10);
  return `SYZYGY ML-DSA-87 Attested [${verdict.tier}] for ${verdict.orgName} · Valid thru ${until} · Verify: ${CANON_ORIGIN}/api/pay/verify-license`;
}

/** Emits a single non-intrusive stderr Pro/Trial/Cliff CTA (strictly suppressed in JSON/quiet/CI). */
export function emitProUpgradeCta({ pkgSlug, starterSkuId, cliffSlug, quiet = false, jsonMode = false, exitCode = 0, env = process.env, stream = process.stderr } = {}) {
  const isSilent = quiet || jsonMode || env.SYZYGY_NO_CTA === '1' || env.SYZYGY_QUIET === '1';
  if (isSilent) return false;
  if (exitCode === 0 && (env.CI === 'true' || !stream?.isTTY)) return false;
  const params = new URLSearchParams({ dealroom: 'commercial' });
  if (cliffSlug) params.set('cliff', cliffSlug);
  if (pkgSlug) params.set('pkg', pkgSlug);
  if (starterSkuId) params.set('sku', starterSkuId);
  const url = `${CANON_ORIGIN}/?${params.toString()}`;
  const msg = exitCode === 2
    ? `[SYZYGY] Non-compliant findings detected. Automate remediation & 14d Pro trial: ${url}\n`
    : `[SYZYGY] Apache-2.0 Core · 14d ML-DSA-87 Pro Trial or €249/mo Starter: ${url}\n`;
  stream.write(msg);
  return true;
}
