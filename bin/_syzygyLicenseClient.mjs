/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * SYZYGY Offline Fail-Closed Pinned FIPS-204 ML-DSA-87 `.syzygy-lic.json` & `syzygy-crl-v1` Verifier.
 * Zero external dependencies (`node:crypto` + `node:fs` only).
 *
 * Security Invariants (Wave 89 Track 89-A S1 Hardening):
 *   - Pins SYZYGY's production ML-DSA-87 SPKI public key (`syz-lic-mldsa87-21348af9b210c175`) by default.
 *   - Fails CLOSED (`valid: false`, `tier: 'FREE'`) on missing signature, `canonicalPayload` tampering,
 *     embedded public-key mismatch (unless explicit `opts.allowCustomPin === true`), expired/forged CRL,
 *     invalid `ML-DSA-87` signature, or Node `< 24.7` native `'ml-dsa-87'` unavailability without an
 *     `opts.verifyMlDsa87(transcriptBytes, sigBytes, rawPubKeyBytes)` callback (wired by `@noble/post-quantum`).
 *   - Uses `crypto.timingSafeEqual` for all digest and public-key comparisons.
 *   - Enforces exact/dot-subdomain CI org boundary matching (defeating `my-acme-evil` spoofing).
 */

import crypto from 'node:crypto';
import fs from 'node:fs';

export const CANON_ORIGIN = 'https://syzygy-pqc.eu';
export const LICENSE_ARTIFACT_CLASS = 'SYZYGY-CUSTOMER-LICENSE-V1';
export const CRL_ARTIFACT_CLASS = 'SYZYGY-LICENSE-CRL-V1';
export const ML_DSA_87_PUBLIC_KEY_BYTES = 2592;
export const ML_DSA_87_SIGNATURE_BYTES = 4627;

/** Standard 22-byte ASN.1 DER SubjectPublicKeyInfo header for OID 2.16.840.1.101.3.4.3.19 (ML-DSA-87). */
export const ML_DSA_87_SPKI_DER_PREFIX_HEX = '30820a32300b060960864801650304031303820a2100';

export const DEFAULT_SYZYGY_PINNED_KID = 'syz-lic-mldsa87-21348af9b210c175';
export const DEFAULT_SYZYGY_PINNED_FINGERPRINT_SHA512 =
  '21348af9b210c175a2887d1070b8c72ab879064b64ddb5127c24d30fdaa1ecd4189dff1704f04eff30829ab6f2ec0c823493ade8252ef81cb21dd3f6b835b043';

/** Pinned production SYZYGY ML-DSA-87 license & CRL issuer SPKI PEM (`https://syzygy-pqc.eu/api/pay/license-pubkey`). */
export const DEFAULT_SYZYGY_PINNED_SPKI_PEM = [
  '-----BEGIN PUBLIC KEY-----',
  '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',
  'krEvs0pTS/AAbrZsXlPsyQvMgD9tiQ==',
  '-----END PUBLIC KEY-----',
  '',
].join('\n');

function pemToDerBuffer(spkiPem) {
  const clean = String(spkiPem || '')
    .replace(/-----BEGIN PUBLIC KEY-----/g, '')
    .replace(/-----END PUBLIC KEY-----/g, '')
    .replace(/\s+/g, '');
  if (!clean || !/^[A-Za-z0-9+/=]+$/.test(clean)) return null;
  const der = Buffer.from(clean, 'base64');
  return der.length > 0 ? der : null;
}

/** Extracts raw 2,592-byte FIPS-204 ML-DSA-87 public key from an SPKI PEM (`@noble/post-quantum` compatible). */
export function spkiPemToRawMlDsa87Bytes(spkiPem) {
  const der = pemToDerBuffer(spkiPem);
  if (!der || der.length !== 22 + ML_DSA_87_PUBLIC_KEY_BYTES) return null;
  const prefixHex = der.subarray(0, 22).toString('hex');
  if (prefixHex !== ML_DSA_87_SPKI_DER_PREFIX_HEX) return null;
  return new Uint8Array(der.subarray(22));
}

/** Extracts lowercase 5,184-char hex of raw 2,592-byte ML-DSA-87 public key from an SPKI PEM. */
export function spkiPemToRawMlDsa87Hex(spkiPem) {
  const raw = spkiPemToRawMlDsa87Bytes(spkiPem);
  return raw ? Buffer.from(raw).toString('hex') : null;
}

/** Wraps a raw 2,592-byte ML-DSA-87 public key into a standard ASN.1 SPKI PEM string. */
export function rawMlDsa87BytesToSpkiPem(rawBytes) {
  const buf = Buffer.from(rawBytes);
  if (buf.length !== ML_DSA_87_PUBLIC_KEY_BYTES) {
    throw new RangeError(`Expected ${ML_DSA_87_PUBLIC_KEY_BYTES}-byte ML-DSA-87 public key, got ${buf.length}`);
  }
  const der = Buffer.concat([Buffer.from(ML_DSA_87_SPKI_DER_PREFIX_HEX, 'hex'), buf]);
  const b64 = der.toString('base64');
  const lines = b64.match(/.{1,64}/g) || [];
  return `-----BEGIN PUBLIC KEY-----\n${lines.join('\n')}\n-----END PUBLIC KEY-----\n`;
}

export const DEFAULT_SYZYGY_PINNED_RAW_HEX = spkiPemToRawMlDsa87Hex(DEFAULT_SYZYGY_PINNED_SPKI_PEM);

function canonicalizeValue(v) {
  if (Array.isArray(v)) return v.map(canonicalizeValue);
  if (v && typeof v === 'object') {
    const out = {};
    for (const k of Object.keys(v).sort()) {
      if (v[k] !== undefined) out[k] = canonicalizeValue(v[k]);
    }
    return out;
  }
  return v;
}

/** Deterministic sorted-key JSON canonicalizer matching `canonicalizeLicenseClaims` in `customerLicenseVault.ts`. */
export function stableCanonicalize(v) {
  return JSON.stringify(canonicalizeValue(v));
}

function timingSafeBufferEqual(a, b) {
  if (!Buffer.isBuffer(a) || !Buffer.isBuffer(b) || a.length !== b.length || a.length === 0) return false;
  return crypto.timingSafeEqual(a, b);
}

function timingSafeStringEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const ba = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  if (ba.length !== bb.length) return false;
  return ba.length === 0 ? true : crypto.timingSafeEqual(ba, bb);
}

function timingSafeHexEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const na = a.trim().toLowerCase();
  const nb = b.trim().toLowerCase();
  if (!/^[0-9a-f]+$/.test(na) || na.length !== nb.length || na.length % 2 !== 0) return false;
  return crypto.timingSafeEqual(Buffer.from(na, 'hex'), Buffer.from(nb, 'hex'));
}

/** Computes SYZYGY v2 domain-separated dual digest and signing transcript (`sovereignCryptoV2.ts` parity). */
export function buildDualSigV2Transcript(payloadStr, { kid, artifactClass, tier = 'LATTICE-ONLY' }) {
  const payloadBuf = Buffer.isBuffer(payloadStr) ? payloadStr : Buffer.from(String(payloadStr), 'utf8');
  const domain = `DUAL-SIG-V2:${artifactClass}`;
  const sha512Hex = crypto.createHash('sha512').update(`SYZYGY-V2-SHA2:${domain}:`, 'utf8').update(payloadBuf).digest('hex');
  const sha3_512Hex = crypto.createHash('sha3-512').update(`SYZYGY-V2-SHA3:${domain}:`, 'utf8').update(payloadBuf).digest('hex');
  const combinedHex = `${sha512Hex}${sha3_512Hex}`;
  const transcript = Buffer.concat([
    Buffer.from(`SYZYGY-DUAL-PQC-V2|${tier}|${kid}|${artifactClass}|${combinedHex}|`, 'utf8'),
    payloadBuf,
  ]);
  return { domain, sha512Hex, sha3_512Hex, combinedHex, transcript };
}

function resolveEffectivePin(opts = {}) {
  const defaultDer = pemToDerBuffer(DEFAULT_SYZYGY_PINNED_SPKI_PEM);
  if (!opts.pinnedSpkiPem) {
    return { ok: true, pem: DEFAULT_SYZYGY_PINNED_SPKI_PEM, der: defaultDer, raw: spkiPemToRawMlDsa87Bytes(DEFAULT_SYZYGY_PINNED_SPKI_PEM) };
  }
  const customDer = pemToDerBuffer(opts.pinnedSpkiPem);
  if (!customDer) return { ok: false, reason: 'INVALID_PINNED_SPKI_PEM' };
  const matchesDefault = timingSafeBufferEqual(customDer, defaultDer);
  if (!matchesDefault && opts.allowCustomPin !== true) {
    return { ok: false, reason: 'CUSTOM_PIN_REQUIRES_ALLOW_CUSTOM_PIN' };
  }
  const raw = spkiPemToRawMlDsa87Bytes(opts.pinnedSpkiPem);
  if (!raw) return { ok: false, reason: 'INVALID_ML_DSA_87_SPKI_HEADER' };
  return { ok: true, pem: opts.pinnedSpkiPem, der: customDer, raw };
}

function verifyMlDsa87Signature(transcriptBuf, sigBytes, pin, opts = {}) {
  if (!Buffer.isBuffer(sigBytes) || sigBytes.length !== ML_DSA_87_SIGNATURE_BYTES) {
    return { verified: false, mode: 'REJECTED', reason: 'INVALID_ML_DSA_87_SIGNATURE_LENGTH' };
  }
  if (typeof opts.verifyMlDsa87 === 'function') {
    try {
      const ok = Boolean(opts.verifyMlDsa87(new Uint8Array(transcriptBuf), new Uint8Array(sigBytes), new Uint8Array(pin.raw)));
      return ok
        ? { verified: true, mode: 'CALLBACK_ML_DSA_87', reason: null }
        : { verified: false, mode: 'CALLBACK_ML_DSA_87', reason: 'ML_DSA_87_SIGNATURE_INVALID' };
    } catch {
      return { verified: false, mode: 'CALLBACK_ML_DSA_87', reason: 'ML_DSA_87_CALLBACK_ERROR' };
    }
  }
  try {
    const keyObj = crypto.createPublicKey(pin.pem);
    const ok = crypto.verify(null, transcriptBuf, keyObj, sigBytes);
    return ok
      ? { verified: true, mode: 'NATIVE_OPENSSL_ML_DSA_87', reason: null }
      : { verified: false, mode: 'NATIVE_OPENSSL_ML_DSA_87', reason: 'ML_DSA_87_SIGNATURE_INVALID' };
  } catch (err) {
    const code = err && typeof err === 'object' ? String(err.code || '') : '';
    const msg = err instanceof Error ? err.message : String(err);
    if (code === 'ERR_INVALID_ARG_VALUE' || /unsupported|unknown|unrecognized|not supported|error:0308010c/i.test(msg)) {
      return { verified: false, mode: 'FAIL_CLOSED_UNSUPPORTED_RUNTIME', reason: 'ML_DSA_87_NATIVE_UNSUPPORTED_PROVIDE_VERIFY_CALLBACK' };
    }
    return { verified: false, mode: 'FAIL_CLOSED_RUNTIME_ERROR', reason: 'ML_DSA_87_VERIFY_RUNTIME_ERROR' };
  }
}

/** Exact or DNS dot-subdomain boundary match (strictly blocks `my-acme-evil` spoofing `acme.com`). */
export function matchesAllowedOrgBoundary(ciOrgRaw, allowedOrgDomains) {
  const ciOrg = String(ciOrgRaw || '').trim().toLowerCase();
  if (!ciOrg || !Array.isArray(allowedOrgDomains) || allowedOrgDomains.length === 0) return true;
  for (const rawEntry of allowedOrgDomains) {
    const entry = String(rawEntry || '').trim().toLowerCase().replace(/^@/, '');
    if (!entry) continue;
    const label = entry.includes('.') ? entry.split('.')[0] : entry;
    if (ciOrg === entry || ciOrg === label || ciOrg.endsWith(`.${entry}`)) {
      return true;
    }
  }
  return false;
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
    const certificate = licSource ? parseJsonOrBase64(licSource) : null;
    if (licSource && !certificate) {
      return { present: true, certificate: null, crl: null, parseError: 'UNREADABLE_OR_INVALID_LICENSE_SOURCE' };
    }
    const crl = crlSource ? parseJsonOrBase64(crlSource) : null;
    if (crlSource && !crl) {
      return { present: Boolean(licSource), certificate, crl: null, parseError: 'UNREADABLE_OR_INVALID_CRL_SOURCE' };
    }
    return {
      present: Boolean(licSource),
      certificate,
      crl,
      parseError: null,
    };
  } catch (err) {
    return { present: Boolean(licSource), certificate: null, crl: null, parseError: err instanceof Error ? err.message : String(err) };
  }
}

/** Fail-closed offline verification of a signed `syzygy-crl-v1` revocation list. */
export function verifySyzygyCrlOffline(crlObj, opts = {}) {
  const reasons = [];
  const nowMs = opts.nowMs ?? Date.now();
  if (!crlObj || typeof crlObj !== 'object') {
    return { valid: false, reasons: ['MISSING_CRL'], revokedIds: new Set() };
  }
  if (crlObj.format !== 'syzygy-crl-v1') reasons.push(`UNSUPPORTED_CRL_FORMAT:${String(crlObj.format || '')}`);
  const nextUpdateMs = Date.parse(crlObj.nextUpdateIso);
  if (!Number.isFinite(nextUpdateMs) || nextUpdateMs <= nowMs) reasons.push(`CRL_EXPIRED:${String(crlObj.nextUpdateIso || '')}`);
  if (!Array.isArray(crlObj.revoked)) reasons.push('MALFORMED_CRL_REVOKED_LIST');
  if (typeof crlObj.kid !== 'string' || !crlObj.kid.trim()) reasons.push('MISSING_CRL_KID');
  if (typeof crlObj.sigB64 !== 'string' || !crlObj.sigB64.trim()) reasons.push('MISSING_CRL_SIGNATURE');

  const pin = resolveEffectivePin(opts);
  if (!pin.ok) reasons.push(pin.reason);

  let cryptoMode = 'REJECTED';
  if (reasons.length === 0) {
    const canonicalCrlBody = JSON.stringify({
      format: crlObj.format,
      issuedAtIso: crlObj.issuedAtIso,
      nextUpdateIso: crlObj.nextUpdateIso,
      count: crlObj.count,
      revoked: crlObj.revoked,
    });
    const { transcript } = buildDualSigV2Transcript(canonicalCrlBody, {
      kid: crlObj.kid,
      artifactClass: CRL_ARTIFACT_CLASS,
      tier: 'LATTICE-ONLY',
    });
    const sigBytes = Buffer.from(crlObj.sigB64, 'base64');
    const sigRes = verifyMlDsa87Signature(transcript, sigBytes, pin, opts);
    cryptoMode = sigRes.mode;
    if (!sigRes.verified) reasons.push(`CRL_${sigRes.reason || 'SIGNATURE_INVALID'}`);
  }

  const revokedIds = new Set(
    reasons.length === 0 && Array.isArray(crlObj.revoked)
      ? crlObj.revoked.filter((r) => r && typeof r.id === 'string').map((r) => r.id)
      : [],
  );
  return { valid: reasons.length === 0, cryptoMode, reasons, revokedIds };
}

/** Fail-closed offline FIPS-204 ML-DSA-87 verification of `syzygy-lic-v1` / `syzygy-lic-v2`. */
export function verifySyzygyLicenseOffline(certObj, opts = {}) {
  const reasons = [];
  const warnings = [];
  const nowMs = opts.nowMs ?? Date.now();
  if (!certObj || typeof certObj !== 'object') {
    return { valid: false, tier: 'FREE', cryptoMode: 'REJECTED', reasons: ['MISSING_LICENSE'], warnings };
  }
  const fmt = certObj.format;
  if (fmt !== 'syzygy-lic-v1' && fmt !== 'syzygy-lic-v2') {
    reasons.push(`UNSUPPORTED_FORMAT:${String(fmt || '')}`);
  }
  const claims = certObj.claims;
  if (!claims || typeof claims !== 'object' || !claims.licenseId || !claims.expiresAtIso) {
    return { valid: false, tier: 'FREE', cryptoMode: 'REJECTED', reasons: [...reasons, 'MISSING_CLAIMS'], warnings };
  }

  const expMs = Date.parse(claims.expiresAtIso);
  if (!Number.isFinite(expMs) || expMs <= nowMs) {
    reasons.push(`LICENSE_EXPIRED:${String(claims.expiresAtIso)}`);
  }

  // Always verify canonicalPayload against re-canonicalized claims (blocks claim smuggling)
  const expectedCanonical = stableCanonicalize(claims);
  if (typeof certObj.canonicalPayload === 'string' && !timingSafeStringEqual(certObj.canonicalPayload, expectedCanonical)) {
    reasons.push('CANONICAL_PAYLOAD_CLAIMS_MISMATCH');
  }

  // Resolve pinned production trust anchor (fail-closed on unapproved custom pins)
  const pin = resolveEffectivePin(opts);
  if (!pin.ok) reasons.push(pin.reason);

  // Require real signature envelope & enforce embedded public key pin match
  const sigObj = certObj.signature;
  const sigHex = typeof sigObj?.mlDsa87?.signatureHex === 'string' ? sigObj.mlDsa87.signatureHex.trim() : '';
  if (!sigObj || typeof sigObj !== 'object' || !sigHex) {
    reasons.push('MISSING_ML_DSA_87_SIGNATURE');
  }

  if (pin.ok) {
    for (const embeddedPem of [certObj.verification?.publicKeyPem, sigObj?.mlDsa87?.publicKeyPem]) {
      if (typeof embeddedPem === 'string' && embeddedPem.trim()) {
        const embDer = pemToDerBuffer(embeddedPem);
        if (!embDer || !timingSafeBufferEqual(embDer, pin.der)) {
          reasons.push('EMBEDDED_PUBKEY_PIN_MISMATCH');
        }
      }
    }
  }

  const kid = String(sigObj?.kid || certObj.verification?.kid || '').trim();
  const artifactClass = String(sigObj?.artifactClass || LICENSE_ARTIFACT_CLASS);
  const sigTier = String(sigObj?.tier || 'LATTICE-ONLY');
  if (!kid) reasons.push('MISSING_SIGNATURE_KID');

  // Constant-time dual-family digest verification (SHA-512 || SHA3-512)
  const { sha512Hex, sha3_512Hex, combinedHex, transcript } = buildDualSigV2Transcript(expectedCanonical, {
    kid,
    artifactClass,
    tier: sigTier,
  });
  const dualDigest = sigObj?.dualDigest;
  if (!dualDigest || typeof dualDigest !== 'object' || !dualDigest.sha512Hex || !dualDigest.sha3_512Hex) {
    reasons.push('MISSING_DUAL_DIGEST');
  } else {
    if (!timingSafeHexEqual(dualDigest.sha512Hex, sha512Hex)) reasons.push('SHA512_PAYLOAD_DIGEST_MISMATCH');
    if (!timingSafeHexEqual(dualDigest.sha3_512Hex, sha3_512Hex)) reasons.push('SHA3_512_PAYLOAD_DIGEST_MISMATCH');
    if (dualDigest.combinedHex && !timingSafeHexEqual(dualDigest.combinedHex, combinedHex)) {
      reasons.push('COMBINED_DIGEST_MISMATCH');
    }
  }

  // Cryptographic FIPS-204 ML-DSA-87 verification (fail-closed if unsupported without callback)
  let cryptoMode = 'REJECTED';
  if (pin.ok && sigHex && kid) {
    if (!/^[0-9a-f]+$/i.test(sigHex) || sigHex.length !== ML_DSA_87_SIGNATURE_BYTES * 2) {
      reasons.push('INVALID_ML_DSA_87_SIGNATURE_HEX');
    } else {
      const sigRes = verifyMlDsa87Signature(transcript, Buffer.from(sigHex, 'hex'), pin, opts);
      cryptoMode = sigRes.mode;
      if (!sigRes.verified) reasons.push(sigRes.reason || 'ML_DSA_87_SIGNATURE_INVALID');
    }
  }

  // Fail-closed signed CRL verification whenever crlObj is supplied
  if (opts.crlObj !== undefined && opts.crlObj !== null) {
    const crlVerdict = verifySyzygyCrlOffline(opts.crlObj, opts);
    if (!crlVerdict.valid) {
      reasons.push(...crlVerdict.reasons);
    } else if (crlVerdict.revokedIds.has(claims.licenseId)) {
      const entry = opts.crlObj.revoked.find((r) => r && r.id === claims.licenseId);
      reasons.push(`LICENSE_REVOKED:${entry?.code || 'REVOKED'}`);
    }
  }

  // Exact/dot-subdomain CI org boundary check (strictly blocks `my-acme-evil` spoofing `acme.com`)
  const ciOrg = String(opts.env?.GITHUB_REPOSITORY_OWNER || opts.env?.CI_PROJECT_NAMESPACE || '').trim().toLowerCase();
  let orgMatched = true;
  if (ciOrg && Array.isArray(claims.allowedOrgDomains) && claims.allowedOrgDomains.length > 0) {
    orgMatched = matchesAllowedOrgBoundary(ciOrg, claims.allowedOrgDomains);
    if (!orgMatched) {
      const strictOrg = opts.enforceOrgMatch === true || claims.seatPolicy?.mode === 'STRICT_CI_ENV';
      if (strictOrg) {
        reasons.push(`CI_ORG_DOMAIN_MISMATCH:${ciOrg}`);
      } else {
        warnings.push(`SOFT_SEAT_ORG_NOTICE:CI org '${ciOrg}' outside licensed org boundary`);
      }
    }
  }

  const valid = reasons.length === 0;
  const tier = valid ? (claims.tier || 'PRO') : 'FREE';
  return {
    valid,
    format: fmt,
    cryptoMode,
    tier,
    licenseId: claims.licenseId,
    orgName: claims.customerName || claims.customerEmail || 'Licensed Organization',
    expiresAtIso: claims.expiresAtIso,
    features: valid && Array.isArray(claims.features) ? claims.features : [],
    divisionScope: claims.divisionScope || null,
    orgMatched,
    reasons,
    warnings,
  };
}

/** Formats an offline-verifiable CI/SARIF compliance stamp for valid Pro/Trial runs. */
export function formatCiAttestationBadge(verdict) {
  if (!verdict || !verdict.valid) return null;
  const until = String(verdict.expiresAtIso || '').slice(0, 10);
  return `SYZYGY ML-DSA-87 Attested [${verdict.tier}] for ${verdict.orgName} · Valid thru ${until} · Verify: ${CANON_ORIGIN}/api/pay/verify-license`;
}

/** Emits a single non-intrusive stderr Pro/Trial/Cliff CTA (never on upsell-suppressed, JSON, quiet, or usage errors). */
export function emitProUpgradeCta({
  pkgSlug,
  starterSkuId,
  cliffSlug,
  quiet = false,
  jsonMode = false,
  suppressUpsell = false,
  isUsageError = false,
  findingsDetected = true,
  exitCode = 0,
  env = process.env,
  stream = process.stderr,
} = {}) {
  const isSilent =
    suppressUpsell ||
    isUsageError ||
    quiet ||
    jsonMode ||
    env.SYZYGY_NO_CTA === '1' ||
    env.SYZYGY_QUIET === '1';
  if (isSilent) return false;
  // Never emit commercial upsells on CLI argument/usage errors (exitCode 1, 64, or exitCode 2 without findings)
  if (exitCode === 1 || exitCode === 64 || (exitCode === 2 && !findingsDetected)) return false;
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
