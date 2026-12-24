/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/cra-pqc-action — EU CRA (Regulation (EU) 2024/2847) & Post-Quantum CBOM Scanner
 *
 * Zero-exfiltration static cryptographic scanner, CycloneDX 1.6 SBOM+CBOM generator,
 * EU CRA statutory readiness scorer, and FIPS 204 ML-DSA-87 PR badge signer.
 * Depends ONLY on `@noble/post-quantum` and Node.js 22 built-ins.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';

export const PACKAGE_NAME = '@syzygy-pqc/cra-pqc-action';
export const PACKAGE_VERSION = '1.0.0';
export const SYZYGY_SCANNER_URL = 'https://syzygy-pqc.eu/?scan=domain';
export const ML_DSA_87_SIGNATURE_BYTES = 4627;
export const ML_DSA_87_PUBLIC_KEY_BYTES = 2592;

const MAX_SCAN_FILE_BYTES = 512 * 1024;
const IGNORED_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  'coverage',
  '.next',
  '.nuxt',
  '.turbo',
  '.cache',
  'target',
  'vendor',
  '__pycache__',
]);

const SCANNABLE_EXTENSIONS = new Set([
  '.js',
  '.mjs',
  '.cjs',
  '.ts',
  '.tsx',
  '.jsx',
  '.py',
  '.go',
  '.rs',
  '.java',
  '.kt',
  '.c',
  '.h',
  '.cpp',
  '.hpp',
  '.cs',
  '.rb',
  '.php',
  '.swift',
  '.sh',
  '.bash',
  '.yaml',
  '.yml',
  '.toml',
  '.conf',
  '.cnf',
  '.ini',
  '.env',
  '.tf',
  '.hcl',
  '.pem',
]);

// ============================================================================
// 1. Quantum-Vulnerable & PQC-Hardened Cryptographic Detection Rules
// ============================================================================

export const QUANTUM_VULN_RULES = Object.freeze([
  {
    id: 'CRA-PQC-001',
    primitive: 'RSA',
    family: 'Integer Factorization (Classical Asymmetric)',
    category: 'ASYMMETRIC',
    severity: 'CRITICAL',
    cwe: 'CWE-327',
    quantumThreat: 'SHOR_POLYNOMIAL_BREAK',
    nistIr8547Status: 'NIST IR 8547 (Oct 27, 2026): Deprecate <=2030, Disallow <=2035; NSA CNSA 2.0: Disallowed for new NSS Jan 1, 2027',
    cnsa20Remediation: 'Replace with FIPS 204 ML-DSA-87 (signatures) and FIPS 203 ML-KEM-1024 + HQC-256 combiner (key establishment)',
    euCraMapping: 'EU CRA Annex I §1(2)(e) — State-of-the-Art Confidentiality & Integrity',
    cycloneDxPrimitive: 'pke',
    classicalSecurityLevel: 112,
    nistQuantumSecurityLevel: 0,
    oid: '1.2.840.113549.1.1.1',
    patterns: [
      /\b(?:RSA(?:[-_ ]?(?:OAEP|PSS|SHA\d+|1024|2048|3072|4096))?|RS(?:256|384|512)|PS(?:256|384|512)|genrsa|NodeRSA)\b/i,
      /generateKeyPair(?:Sync)?\s*\(\s*['"`]rsa(?:-pss)?['"`]/i,
      /BEGIN\s+RSA\s+(?:PRIVATE|PUBLIC)\s+KEY/i,
    ],
  },
  {
    id: 'CRA-PQC-002',
    primitive: 'PKCS1',
    family: 'RSA PKCS#1 v1.5 Padding',
    category: 'PADDING_SCHEME',
    severity: 'CRITICAL',
    cwe: 'CWE-780',
    quantumThreat: 'PADDING_ORACLE_AND_SHOR',
    nistIr8547Status: 'Disallowed immediately (Bleichenbacher / Marvin padding-oracle + Shor vulnerability; NIST SP 800-131A)',
    cnsa20Remediation: 'Eliminate PKCS#1 v1.5 padding; migrate to FIPS 203 ML-KEM-1024 + HKDF-SHA-512 + AES-256-GCM',
    euCraMapping: 'EU CRA Annex I §1(2)(a) & §1(2)(e) — No Known Exploitable Vulnerabilities',
    cycloneDxPrimitive: 'other',
    classicalSecurityLevel: 0,
    nistQuantumSecurityLevel: 0,
    oid: '1.2.840.113549.1.1.5',
    patterns: [
      /\b(?:RSA_PKCS1(?:_OAEP)?_PADDING|PKCS#?1(?:\s*v?1\.5)?|pkcs1_v15|PKCS1v15)\b/i,
    ],
  },
  {
    id: 'CRA-PQC-003',
    primitive: 'ECDSA',
    family: 'Elliptic Curve Discrete Logarithm (NIST Curves)',
    category: 'ASYMMETRIC_SIGN',
    severity: 'HIGH',
    cwe: 'CWE-327',
    quantumThreat: 'SHOR_ECDLP_BREAK',
    nistIr8547Status: 'NIST IR 8547 (Oct 27, 2026): Deprecate <=2030, Disallow <=2035; CNSA 2.0 prefers ML-DSA-87 / SLH-DSA-256s',
    cnsa20Remediation: 'Migrate signatures to FIPS 204 ML-DSA-87 paired with FIPS 205 SLH-DSA-256s stateless hash fallback',
    euCraMapping: 'EU CRA Annex I §1(2)(e) — Cryptographic Agility & Quantum-Safe Signing',
    cycloneDxPrimitive: 'signature',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    oid: '1.2.840.10045.2.1',
    patterns: [
      /\b(?:ECDSA|ES(?:256|384|512)|prime256v1|secp256r1|secp384r1|secp521r1|nistp256|nistp384)\b/i,
      /generateKeyPair(?:Sync)?\s*\(\s*['"`]ec['"`]/i,
    ],
  },
  {
    id: 'CRA-PQC-004',
    primitive: 'Ed25519',
    family: 'Edwards-Curve Discrete Logarithm (EdDSA)',
    category: 'ASYMMETRIC_SIGN',
    severity: 'HIGH',
    cwe: 'CWE-327',
    quantumThreat: 'SHOR_ECDLP_BREAK',
    nistIr8547Status: 'NIST IR 8547 (Oct 27, 2026): Quantum-vulnerable classical signature; transition to FIPS 204/205',
    cnsa20Remediation: 'Upgrade to FIPS 204 ML-DSA-87 (4,627 B) or hybrid Dual-PQC ML-DSA-87 + SLH-DSA-256s',
    euCraMapping: 'EU CRA Annex I §1(2)(e) — Post-Quantum Code & Artifact Authenticity',
    cycloneDxPrimitive: 'signature',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    oid: '1.3.101.112',
    patterns: [
      /\b(?:Ed25519|Ed448|EdDSA)\b/i,
      /generateKeyPair(?:Sync)?\s*\(\s*['"`]ed(?:25519|448)['"`]/i,
    ],
  },
  {
    id: 'CRA-PQC-005',
    primitive: 'secp256k1',
    family: 'Koblitz Elliptic Curve (secp256k1)',
    category: 'ASYMMETRIC_SIGN',
    severity: 'CRITICAL',
    cwe: 'CWE-327',
    quantumThreat: 'SHOR_ECDLP_BREAK',
    nistIr8547Status: 'Non-FIPS curve & quantum-vulnerable to Shor ECDLP; disallowed for CNSA 2.0 / EU sovereign systems',
    cnsa20Remediation: 'Replace secp256k1 signing with FIPS 204 ML-DSA-87 + FIPS 205 SLH-DSA-256s',
    euCraMapping: 'EU CRA Annex I §1(2)(e) — Standardized Quantum-Resistant Signatures',
    cycloneDxPrimitive: 'signature',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    oid: '1.3.132.0.10',
    patterns: [/\bsecp256k1\b/i],
  },
  {
    id: 'CRA-PQC-006',
    primitive: 'DH',
    family: 'Finite-Field Diffie-Hellman (FFDHE)',
    category: 'ASYMMETRIC_KEX',
    severity: 'CRITICAL',
    cwe: 'CWE-327',
    quantumThreat: 'SHOR_HNDL_BREAK',
    nistIr8547Status: 'NIST IR 8547 (Oct 27, 2026): Vulnerable to Harvest-Now-Decrypt-Later (HNDL); Deprecate <=2030, Disallow <=2035',
    cnsa20Remediation: 'Replace FFDHE/DH with FIPS 203 ML-KEM-1024 (with HQC-256 non-lattice backup combiner)',
    euCraMapping: 'EU CRA Annex I §1(2)(d)-(e) — Long-Term Confidentiality Against HNDL',
    cycloneDxPrimitive: 'key-agree',
    classicalSecurityLevel: 112,
    nistQuantumSecurityLevel: 0,
    oid: '1.2.840.113549.1.3.1',
    patterns: [
      /\b(?:createDiffieHellman(?:Group)?|DiffieHellman|DHE_RSA|DHE_DSS|FFDHE\d+|dhparam|modp(?:14|15|16))\b/i,
    ],
  },
  {
    id: 'CRA-PQC-007',
    primitive: 'ECDH',
    family: 'Classical-Only Elliptic Curve Diffie-Hellman',
    category: 'ASYMMETRIC_KEX',
    severity: 'HIGH',
    cwe: 'CWE-327',
    quantumThreat: 'SHOR_HNDL_BREAK',
    nistIr8547Status: 'NIST IR 8547 (Oct 27, 2026): Classical-only ECDH exposed to HNDL; mandate PQ hybrid or ML-KEM-1024',
    cnsa20Remediation: 'Upgrade to PQ TLS 1.3 X25519MLKEM768 / SecP384r1MLKEM1024 or FIPS 203 ML-KEM-1024 + HQC-256',
    euCraMapping: 'EU CRA Annex I §1(2)(d)-(e) — HNDL-Resilient Key Exchange',
    cycloneDxPrimitive: 'key-agree',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    oid: '1.3.132.1.12',
    patterns: [/\b(?:createECDH|ECDHE?(?:[-_](?:RSA|ECDSA))?|X25519|X448)\b/i],
    excludePattern: /\b(?:X25519MLKEM\d+|SecP\d+r1MLKEM\d+|ML[-_]?KEM[-_]?\d+\s*\+\s*X(?:25519|448)|MLKEM\d+)\b/i,
  },
  {
    id: 'CRA-PQC-008',
    primitive: 'SHA-1',
    family: 'Broken Cryptographic Hash (SHA-1)',
    category: 'BROKEN_HASH',
    severity: 'CRITICAL',
    cwe: 'CWE-328',
    quantumThreat: 'CLASSICAL_COLLISION_BROKEN',
    nistIr8547Status: 'Disallowed by NIST SP 800-131A since 2013 (SHAttered chosen-prefix collisions); strictly forbidden in CNSA 2.0',
    cnsa20Remediation: 'Replace immediately with domain-separated SHA-512 || SHA3-512 (FIPS 180-4 + FIPS 202)',
    euCraMapping: 'EU CRA Annex I §1(2)(a) & §1(2)(e) — Eliminate Known Broken Primitives',
    cycloneDxPrimitive: 'hash',
    classicalSecurityLevel: 63,
    nistQuantumSecurityLevel: 0,
    oid: '1.3.14.3.2.26',
    patterns: [
      /createHash\s*\(\s*['"`]sha-?1['"`]\s*\)/i,
      /\b(?:SHA-?1|sha1WithRSA|HMAC-?SHA-?1|hmac-sha1)\b(?!\d)/i,
    ],
  },
  {
    id: 'CRA-PQC-009',
    primitive: 'MD5',
    family: 'Broken Cryptographic Hash (MD5)',
    category: 'BROKEN_HASH',
    severity: 'CRITICAL',
    cwe: 'CWE-328',
    quantumThreat: 'CLASSICAL_COLLISION_BROKEN',
    nistIr8547Status: 'Cryptographically broken (practical collisions in seconds); disallowed across EU CRA, NIS2, and CNSA 2.0',
    cnsa20Remediation: 'Replace immediately with SHA-512 || SHA3-512 (or SHA-384 minimum for CNSA 2.0)',
    euCraMapping: 'EU CRA Annex I §1(2)(a) & §1(2)(e) — Eliminate Known Broken Primitives',
    cycloneDxPrimitive: 'hash',
    classicalSecurityLevel: 18,
    nistQuantumSecurityLevel: 0,
    oid: '1.2.840.113549.2.5',
    patterns: [
      /createHash\s*\(\s*['"`]md5['"`]\s*\)/i,
      /\b(?:MD5|md5WithRSA|HMAC-?MD5)\b/i,
    ],
  },
  {
    id: 'CRA-PQC-010',
    primitive: '3DES',
    family: 'Triple-DES 64-bit Block Cipher (Sweet32)',
    category: 'BROKEN_SYMMETRIC',
    severity: 'CRITICAL',
    cwe: 'CWE-327',
    quantumThreat: 'CLASSICAL_BLOCK_BROKEN',
    nistIr8547Status: 'Disallowed by NIST SP 800-131A Rev 2 after 2023 (Sweet32 64-bit birthday collision + Grover)',
    cnsa20Remediation: 'Replace immediately with AES-256-GCM (CNSA 2.0 compliant, 128-bit post-quantum Grover margin)',
    euCraMapping: 'EU CRA Annex I §1(2)(d)-(e) — Authenticated 256-bit Encryption',
    cycloneDxPrimitive: 'block-cipher',
    classicalSecurityLevel: 112,
    nistQuantumSecurityLevel: 0,
    oid: '1.2.840.113549.3.7',
    patterns: [
      /\b(?:3DES|TripleDES|TRIPLE[-_]?DES|des-ede3(?:-cbc|-cfb|-ofb)?|DES-CBC3|DESede)\b/i,
    ],
  },
]);

export const PQC_SAFE_RULES = Object.freeze([
  {
    primitive: 'ML-KEM-1024',
    standard: 'NIST FIPS 203',
    family: 'Module-Lattice KEM (Category 5)',
    cycloneDxPrimitive: 'kem',
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    oid: '2.16.840.1.101.3.4.4.3',
    pattern: /\b(?:ML[-_]?KEM[-_]?1024|ml_kem1024|MLKEM1024|SecP384r1MLKEM1024)\b/i,
  },
  {
    primitive: 'ML-KEM-768',
    standard: 'NIST FIPS 203',
    family: 'Module-Lattice KEM (Category 3 / Hybrid TLS 1.3)',
    cycloneDxPrimitive: 'kem',
    classicalSecurityLevel: 192,
    nistQuantumSecurityLevel: 3,
    oid: '2.16.840.1.101.3.4.4.2',
    pattern: /\b(?:ML[-_]?KEM[-_]?768|ml_kem768|X25519MLKEM768)\b/i,
  },
  {
    primitive: 'HQC-256',
    standard: 'NIST March 2025 Non-Lattice KEM Selection (Pre-FIPS)',
    family: 'Code-Based Quasi-Cyclic KEM (Category 5 Backup)',
    cycloneDxPrimitive: 'kem',
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    oid: '1.3.6.1.4.1.2.267.14.256',
    pattern: /\b(?:HQC[-_]?256|hqc_256)\b/i,
  },
  {
    primitive: 'ML-DSA-87',
    standard: 'NIST FIPS 204',
    family: 'Module-Lattice Signature (Category 5)',
    cycloneDxPrimitive: 'signature',
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    oid: '2.16.840.1.101.3.4.3.19',
    pattern: /\b(?:ML[-_]?DSA[-_]?87|ml_dsa87)\b/i,
  },
  {
    primitive: 'SLH-DSA-256s',
    standard: 'NIST FIPS 205',
    family: 'Stateless Hash-Based Signature (Zero-Lattice Category 5)',
    cycloneDxPrimitive: 'signature',
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    oid: '2.16.840.1.101.3.4.3.26',
    pattern: /\b(?:SLH[-_]?DSA[-_]?(?:SHAKE[-_]?)?(?:SHA2[-_]?)?256[sf]|slh_dsa_(?:shake|sha2)_256[sf])\b/i,
  },
  {
    primitive: 'AES-256-GCM',
    standard: 'NIST FIPS 197 / SP 800-38D (CNSA 2.0)',
    family: 'Authenticated 256-bit Symmetric Cipher',
    cycloneDxPrimitive: 'ae',
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    oid: '2.16.840.1.101.3.4.1.46',
    pattern: /\baes[-_]?256[-_]?gcm\b/i,
  },
  {
    primitive: 'SHA-512',
    standard: 'NIST FIPS 180-4 (CNSA 2.0)',
    family: 'Merkle-Damgard 512-bit Hash',
    cycloneDxPrimitive: 'hash',
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    oid: '2.16.840.1.101.3.4.2.3',
    pattern: /\bsha[-_]?512\b/i,
  },
  {
    primitive: 'SHA3-512',
    standard: 'NIST FIPS 202 (Keccak Sponge)',
    family: 'Sponge 512-bit Hash (Dual-Family Combiner)',
    cycloneDxPrimitive: 'hash',
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    oid: '2.16.840.1.101.3.4.2.10',
    pattern: /\bsha3[-_]?512\b/i,
  },
]);

const VULNERABLE_NPM_DEPS = Object.freeze({
  'node-rsa': { primitive: 'RSA', severity: 'CRITICAL', remediation: 'Replace node-rsa with @noble/post-quantum (ML-KEM-1024 / ML-DSA-87)' },
  md5: { primitive: 'MD5', severity: 'CRITICAL', remediation: 'Remove md5 package; use Node crypto SHA-512 || SHA3-512' },
  sha1: { primitive: 'SHA-1', severity: 'CRITICAL', remediation: 'Remove sha1 package; use Node crypto SHA-512 || SHA3-512' },
  elliptic: { primitive: 'ECDSA', severity: 'HIGH', remediation: 'Replace elliptic (classical ECDSA/secp256k1) with @noble/post-quantum ML-DSA-87' },
  secp256k1: { primitive: 'secp256k1', severity: 'CRITICAL', remediation: 'Transition off secp256k1 to FIPS 204 ML-DSA-87 + FIPS 205 SLH-DSA-256s' },
  'node-forge': { primitive: 'RSA', severity: 'HIGH', remediation: 'Audit node-forge RSA/PKCS1 usage and migrate key exchange & signing to FIPS 203/204' },
  jsrsasign: { primitive: 'RSA', severity: 'HIGH', remediation: 'Migrate jsrsasign classical RSA/ECDSA tokens to FIPS 204 ML-DSA-87' },
  tweetnacl: { primitive: 'Ed25519', severity: 'HIGH', remediation: 'Pair/replace classical Ed25519/X25519 with FIPS 203 ML-KEM-1024 & FIPS 204 ML-DSA-87' },
});

// ============================================================================
// 2. Cryptographic Helpers (Dual-Hash SHA-512 || SHA3-512 & FIPS 204 ML-DSA-87)
// ============================================================================

function toB64Url(buf) {
  return Buffer.from(buf).toString('base64url');
}

function fromB64Url(str) {
  return Buffer.from(String(str), 'base64url');
}

export function dualHashV2(input, domain = 'CRA-PQC-ACTION-V1') {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
  const sha512Hex = crypto
    .createHash('sha512')
    .update(Buffer.from(`SYZYGY-V2-SHA2:${domain}:`, 'utf8'))
    .update(buf)
    .digest('hex');
  const sha3_512Hex = crypto
    .createHash('sha3-512')
    .update(Buffer.from(`SYZYGY-V2-SHA3:${domain}:`, 'utf8'))
    .update(buf)
    .digest('hex');
  return {
    algorithm: 'SHA-512||SHA3-512',
    domain,
    sha512Hex,
    sha3_512Hex,
    combinedHex: `${sha512Hex}${sha3_512Hex}`,
  };
}

export function generateSigningKeypair(seed32) {
  const seed = seed32 ? new Uint8Array(seed32) : new Uint8Array(crypto.randomBytes(32));
  const { publicKey, secretKey } = ml_dsa87.keygen(seed);
  const kid = `cra-mldsa87-${crypto.createHash('sha512').update(publicKey).digest('hex').slice(0, 12)}`;
  return {
    kid,
    algorithm: 'FIPS-204-ML-DSA-87',
    publicKey: new Uint8Array(publicKey),
    secretKey: new Uint8Array(secretKey),
    publicKeyBytes: publicKey.length,
    secretKeyBytes: secretKey.length,
  };
}

export function signComplianceVerdict(verdictPayload, keypair) {
  const signer = keypair || generateSigningKeypair();
  const canonicalJson = JSON.stringify(verdictPayload);
  const transcriptDigest = dualHashV2(canonicalJson, 'SYZ-CRA-PQC-VERDICT-V1');
  const msgBytes = Buffer.from(transcriptDigest.combinedHex, 'utf8');
  const signature = ml_dsa87.sign(msgBytes, signer.secretKey);
  if (signature.length !== ML_DSA_87_SIGNATURE_BYTES) {
    throw new Error(`FIPS 204 ML-DSA-87 invariant mismatch: got ${signature.length} B`);
  }
  return {
    algorithm: 'FIPS-204-ML-DSA-87',
    library: '@noble/post-quantum',
    kid: signer.kid,
    publicKeyB64Url: toB64Url(signer.publicKey),
    publicKeyBytes: signer.publicKey.length,
    signatureB64Url: toB64Url(signature),
    signatureBytes: signature.length,
    signatureSha256Prefix: crypto.createHash('sha256').update(signature).digest('hex').slice(0, 16),
    transcriptDigest,
    signedAtIso: new Date().toISOString(),
  };
}

export function verifyComplianceVerdict(verdictPayload, attestation) {
  if (!verdictPayload || !attestation || attestation.algorithm !== 'FIPS-204-ML-DSA-87') {
    return { valid: false, mlDsa87Valid: false, dualHashValid: false, reason: 'INVALID_ATTESTATION_ENVELOPE' };
  }
  try {
    const canonicalJson = JSON.stringify(verdictPayload);
    const expected = dualHashV2(canonicalJson, attestation.transcriptDigest?.domain || 'SYZ-CRA-PQC-VERDICT-V1');
    const actualHex = String(attestation.transcriptDigest?.combinedHex || '');
    const expectedBuf = Buffer.from(expected.combinedHex, 'utf8');
    const actualBuf = Buffer.from(actualHex, 'utf8');
    const dualHashValid =
      expectedBuf.length === actualBuf.length && crypto.timingSafeEqual(expectedBuf, actualBuf);

    const sigBytes = new Uint8Array(fromB64Url(attestation.signatureB64Url));
    const pubBytes = new Uint8Array(fromB64Url(attestation.publicKeyB64Url));
    if (sigBytes.length !== ML_DSA_87_SIGNATURE_BYTES || pubBytes.length !== ML_DSA_87_PUBLIC_KEY_BYTES) {
      return { valid: false, mlDsa87Valid: false, dualHashValid, reason: 'INVALID_FIPS204_KEY_OR_SIG_LENGTH' };
    }
    const mlDsa87Valid = ml_dsa87.verify(sigBytes, Buffer.from(expected.combinedHex, 'utf8'), pubBytes);
    const valid = dualHashValid && mlDsa87Valid;
    return {
      valid,
      mlDsa87Valid,
      dualHashValid,
      reason: valid ? 'VERIFIED_FIPS204_ML_DSA_87' : !dualHashValid ? 'TRANSCRIPT_DIGEST_MISMATCH' : 'ML_DSA_87_SIGNATURE_INVALID',
    };
  } catch (err) {
    return {
      valid: false,
      mlDsa87Valid: false,
      dualHashValid: false,
      reason: `VERIFY_ERROR:${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

// ============================================================================
// 3. Static Source-Code & Dependency Scanner
// ============================================================================

function isPureCodeComment(line) {
  const trimmed = line.trim();
  if (!trimmed) return true;
  if (/^(?:\/\/|\/\*|\*)/.test(trimmed)) {
    // Still catch PEM headers or openssl CLI commands inside comments if present
    if (/BEGIN\s+(?:RSA|EC)\s+|openssl\s+genrsa|openssl\s+dhparam/i.test(trimmed)) {
      return false;
    }
    return true;
  }
  return false;
}

export function scanSourceText(code, filename = 'snippet.ts') {
  const findings = [];
  const pqcAssets = [];
  const lines = String(code || '').split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const lineText = lines[i];
    const lineNumber = i + 1;
    if (isPureCodeComment(lineText)) continue;

    for (const rule of QUANTUM_VULN_RULES) {
      if (rule.excludePattern && rule.excludePattern.test(lineText)) {
        continue;
      }
      let matchedText = null;
      let column = 1;
      for (const re of rule.patterns) {
        const m = re.exec(lineText);
        if (m) {
          matchedText = m[0];
          column = (m.index ?? 0) + 1;
          break;
        }
      }
      if (matchedText) {
        findings.push({
          ruleId: rule.id,
          primitive: rule.primitive,
          family: rule.family,
          category: rule.category,
          severity: rule.severity,
          cwe: rule.cwe,
          quantumThreat: rule.quantumThreat,
          file: filename,
          line: lineNumber,
          column,
          matchedIndicator: matchedText,
          excerpt: lineText.trim().slice(0, 140),
          nistIr8547Status: rule.nistIr8547Status,
          cnsa20Remediation: rule.cnsa20Remediation,
          euCraMapping: rule.euCraMapping,
        });
      }
    }

    for (const safeRule of PQC_SAFE_RULES) {
      const m = safeRule.pattern.exec(lineText);
      if (m) {
        pqcAssets.push({
          primitive: safeRule.primitive,
          standard: safeRule.standard,
          family: safeRule.family,
          file: filename,
          line: lineNumber,
          matchedIndicator: m[0],
          classicalSecurityLevel: safeRule.classicalSecurityLevel,
          nistQuantumSecurityLevel: safeRule.nistQuantumSecurityLevel,
          oid: safeRule.oid,
        });
      }
    }
  }

  return { findings, pqcAssets, linesScanned: lines.length };
}

function scanPackageJsonDeps(pkg, manifestPath = 'package.json') {
  const findings = [];
  const pqcDeps = [];
  if (!pkg || typeof pkg !== 'object') return { findings, pqcDeps };

  const allDeps = {
    ...(pkg.dependencies && typeof pkg.dependencies === 'object' ? pkg.dependencies : {}),
    ...(pkg.devDependencies && typeof pkg.devDependencies === 'object' ? pkg.devDependencies : {}),
  };

  for (const [depName, depVersion] of Object.entries(allDeps)) {
    const lower = depName.toLowerCase();
    if (Object.prototype.hasOwnProperty.call(VULNERABLE_NPM_DEPS, lower)) {
      const spec = VULNERABLE_NPM_DEPS[lower];
      findings.push({
        ruleId: 'CRA-DEP-001',
        primitive: spec.primitive,
        family: `Classical Crypto Dependency (${depName}@${depVersion})`,
        category: 'DEPENDENCY',
        severity: spec.severity,
        cwe: 'CWE-1104',
        quantumThreat: 'QUANTUM_VULNERABLE_DEPENDENCY',
        file: manifestPath,
        line: 1,
        column: 1,
        matchedIndicator: `${depName}@${depVersion}`,
        excerpt: `"${depName}": "${depVersion}"`,
        nistIr8547Status: 'NIST IR 8547 (Oct 27, 2026): Third-party dependency exposes classical-only cryptography',
        cnsa20Remediation: spec.remediation,
        euCraMapping: 'EU CRA Annex I §1(2)(a) & Art. 13(5) — Third-Party Component Due Diligence',
      });
    }
    if (lower === '@noble/post-quantum' || lower.startsWith('@syzygy-pqc/') || lower.includes('liboqs')) {
      pqcDeps.push({ name: depName, version: String(depVersion) });
    }
  }

  return { findings, pqcDeps };
}

function buildNpmPurl(pkgName, versionRange) {
  const cleanVersion = String(versionRange || '0.0.0').replace(/^[\^~>=<\s]+/, '').trim() || '0.0.0';
  if (pkgName.startsWith('@')) {
    const [scope, name] = pkgName.split('/');
    return `pkg:npm/${encodeURIComponent(scope)}/${encodeURIComponent(name || '')}@${encodeURIComponent(cleanVersion)}`;
  }
  return `pkg:npm/${encodeURIComponent(pkgName)}@${encodeURIComponent(cleanVersion)}`;
}

// ============================================================================
// 4. CycloneDX 1.6 SBOM + CBOM Generator
// ============================================================================

export function generateCycloneDx16Cbom({
  projectName = 'scanned-target',
  projectVersion = '1.0.0',
  packageJson = null,
  findings = [],
  pqcAssets = [],
  scanTarget = '.',
}) {
  const nowIso = new Date().toISOString();
  const rootRef = `pkg:generic/${encodeURIComponent(projectName)}@${encodeURIComponent(projectVersion)}`;
  const components = [];
  const dependsOn = [];

  // Software SBOM components from package.json
  const deps = packageJson?.dependencies && typeof packageJson.dependencies === 'object' ? packageJson.dependencies : {};
  const devDeps =
    packageJson?.devDependencies && typeof packageJson.devDependencies === 'object' ? packageJson.devDependencies : {};

  for (const [depName, depVer] of Object.entries(deps)) {
    const purl = buildNpmPurl(depName, depVer);
    components.push({
      type: 'library',
      'bom-ref': purl,
      name: depName,
      version: String(depVer).replace(/^[\^~>=<\s]+/, '') || '0.0.0',
      scope: 'required',
      purl,
    });
    dependsOn.push(purl);
  }

  for (const [depName, depVer] of Object.entries(devDeps)) {
    const purl = buildNpmPurl(depName, depVer);
    components.push({
      type: 'library',
      'bom-ref': purl,
      name: depName,
      version: String(depVer).replace(/^[\^~>=<\s]+/, '') || '0.0.0',
      scope: 'optional',
      purl,
    });
  }

  // Group vulnerable cryptographic assets into CycloneDX 1.6 cryptographic-asset entries
  const vulnByPrimitive = new Map();
  for (const f of findings) {
    if (!vulnByPrimitive.has(f.primitive)) {
      vulnByPrimitive.set(f.primitive, []);
    }
    vulnByPrimitive.get(f.primitive).push(f);
  }

  const vulnerabilities = [];
  for (const [primitive, list] of vulnByPrimitive.entries()) {
    const rule = QUANTUM_VULN_RULES.find((r) => r.primitive === primitive);
    const bomRef = `cbom:vuln:${primitive.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`;
    components.push({
      type: 'cryptographic-asset',
      'bom-ref': bomRef,
      name: primitive,
      description: `${list[0].family} — quantum-vulnerable primitive detected in ${list.length} location(s)`,
      cryptoProperties: {
        assetType: 'algorithm',
        oid: rule?.oid || undefined,
        algorithmProperties: {
          primitive: rule?.cycloneDxPrimitive || 'other',
          classicalSecurityLevel: rule?.classicalSecurityLevel ?? 0,
          nistQuantumSecurityLevel: 0,
          cryptoFunctions: [list[0].category.toLowerCase()],
        },
      },
      evidence: {
        occurrences: list.slice(0, 25).map((item) => ({
          location: item.file,
          line: item.line,
          additionalContext: item.matchedIndicator,
        })),
      },
      properties: [
        { name: 'syzygy:quantumPosture', value: 'VULNERABLE' },
        { name: 'syzygy:severity', value: list[0].severity },
        { name: 'syzygy:nistIr8547', value: list[0].nistIr8547Status },
        { name: 'syzygy:cnsa20Remediation', value: list[0].cnsa20Remediation },
      ],
    });
    dependsOn.push(bomRef);

    vulnerabilities.push({
      id: `SYZ-QUANTUM-${primitive.toUpperCase().replace(/[^A-Z0-9]+/g, '-')}`,
      source: { name: 'SYZYGY CRA-PQC Scanner (NIST IR 8547 / CNSA 2.0)', url: SYZYGY_SCANNER_URL },
      ratings: [
        {
          severity: list[0].severity.toLowerCase(),
          method: 'other',
        },
      ],
      cwes: [Number(String(list[0].cwe || 'CWE-327').replace(/\D+/g, '')) || 327],
      description: `${primitive} detected at ${list.length} occurrence(s). ${list[0].nistIr8547Status}`,
      recommendation: list[0].cnsa20Remediation,
      affects: [{ ref: bomRef }],
    });
  }

  // Group quantum-safe PQC assets
  const safeByPrimitive = new Map();
  for (const a of pqcAssets) {
    if (!safeByPrimitive.has(a.primitive)) {
      safeByPrimitive.set(a.primitive, []);
    }
    safeByPrimitive.get(a.primitive).push(a);
  }

  for (const [primitive, list] of safeByPrimitive.entries()) {
    const rule = PQC_SAFE_RULES.find((r) => r.primitive === primitive);
    const bomRef = `cbom:pqc:${primitive.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`;
    components.push({
      type: 'cryptographic-asset',
      'bom-ref': bomRef,
      name: primitive,
      description: `${list[0].standard} — ${list[0].family} (detected in ${list.length} location(s))`,
      cryptoProperties: {
        assetType: 'algorithm',
        oid: rule?.oid || list[0].oid,
        algorithmProperties: {
          primitive: rule?.cycloneDxPrimitive || 'other',
          classicalSecurityLevel: list[0].classicalSecurityLevel,
          nistQuantumSecurityLevel: list[0].nistQuantumSecurityLevel,
        },
      },
      evidence: {
        occurrences: list.slice(0, 25).map((item) => ({
          location: item.file,
          line: item.line,
          additionalContext: item.matchedIndicator,
        })),
      },
      properties: [
        { name: 'syzygy:quantumPosture', value: 'QUANTUM_SAFE' },
        { name: 'syzygy:standard', value: list[0].standard },
      ],
    });
    dependsOn.push(bomRef);
  }

  return {
    $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: nowIso,
      tools: {
        components: [
          {
            type: 'application',
            author: 'Syzygy Holdings B.V.',
            name: PACKAGE_NAME,
            version: PACKAGE_VERSION,
          },
        ],
      },
      component: {
        type: 'application',
        'bom-ref': rootRef,
        name: projectName,
        version: projectVersion,
        description: `CycloneDX 1.6 SBOM + CBOM generated for target: ${scanTarget}`,
      },
      properties: [
        { name: 'eu.cra.regulation', value: 'Regulation (EU) 2024/2847' },
        { name: 'nist.ir.8547.date', value: '2026-10-27' },
        { name: 'nsa.cnsa.2.0.deadline', value: '2027-01-01' },
      ],
    },
    components,
    dependencies: [{ ref: rootRef, dependsOn }],
    vulnerabilities,
  };
}

// ============================================================================
// 5. EU CRA (Regulation (EU) 2024/2847) Readiness Scorer
// ============================================================================

function daysUntil(isoDate) {
  return Math.ceil((Date.parse(isoDate) - Date.now()) / (24 * 60 * 60 * 1000));
}

export function scoreEuCraReadiness({
  findings = [],
  pqcAssets = [],
  hasPackageJson = false,
  hasSecurityMd = false,
  craMode = 'full',
  cbomAssetsCount = 0,
  isSnippetMode = false,
}) {
  const criticalCount = findings.filter((f) => f.severity === 'CRITICAL').length;
  const highCount = findings.filter((f) => f.severity === 'HIGH').length;
  const uniqueVulnPrimitives = [...new Set(findings.map((f) => f.primitive))];
  const uniquePqcPrimitives = [...new Set(pqcAssets.map((a) => a.primitive))];

  const hasBrokenClassic = findings.some((f) => ['SHA-1', 'MD5', '3DES', 'PKCS1'].includes(f.primitive));
  const hasPqcKemOrSig = uniquePqcPrimitives.some((p) =>
    ['ML-KEM-1024', 'ML-KEM-768', 'HQC-256', 'ML-DSA-87', 'SLH-DSA-256s'].includes(p),
  );
  const hasNonLatticeDiversity = uniquePqcPrimitives.some((p) => ['HQC-256', 'SLH-DSA-256s'].includes(p));

  // Pillar 1: Annex I Security-by-Design (0-100)
  let annexIScore = 100;
  annexIScore -= Math.min(60, criticalCount * 18);
  annexIScore -= Math.min(35, highCount * 11);
  if (hasBrokenClassic) annexIScore -= 15;
  if (hasPqcKemOrSig && findings.length === 0) annexIScore = Math.min(100, annexIScore + 5);
  annexIScore = Math.max(0, Math.min(100, Math.round(annexIScore)));

  // Pillar 2: Art. 14 Reporting Readiness (Live Sept 11, 2026) (0-100)
  let art14Score = 50; // Base for automated CycloneDX 1.6 CBOM generation
  if (cbomAssetsCount > 0 || hasPackageJson) art14Score += 20;
  if (hasSecurityMd || isSnippetMode) art14Score += 20;
  if (!hasBrokenClassic) art14Score += 10;
  art14Score = Math.max(0, Math.min(100, Math.round(art14Score)));

  // Pillar 3: Dec 11, 2027 CE-Mark Conformity Posture (0-100)
  let ceMarkScore = Math.round(annexIScore * 0.6 + art14Score * 0.25);
  if (hasPqcKemOrSig) ceMarkScore += 10;
  if (hasNonLatticeDiversity) ceMarkScore += 5;
  ceMarkScore = Math.max(0, Math.min(100, ceMarkScore));

  // Weighted aggregate based on craMode
  const normalizedMode = ['annex-i', 'art-14', 'ce-2027', 'full'].includes(craMode) ? craMode : 'full';
  let score;
  if (normalizedMode === 'annex-i') {
    score = annexIScore;
  } else if (normalizedMode === 'art-14') {
    score = art14Score;
  } else if (normalizedMode === 'ce-2027') {
    score = ceMarkScore;
  } else {
    score = Math.round(annexIScore * 0.45 + art14Score * 0.25 + ceMarkScore * 0.30);
  }

  let grade = 'F';
  if (score >= 95 && findings.length === 0) grade = 'A+';
  else if (score >= 85) grade = 'A';
  else if (score >= 70) grade = 'B';
  else if (score >= 55) grade = 'C';
  else if (score >= 40) grade = 'D';

  const statusOf = (s) => (s >= 80 ? 'COMPLIANT' : s >= 55 ? 'AT_RISK' : 'NON_COMPLIANT');

  return {
    regulation: 'Regulation (EU) 2024/2847 (EU Cyber Resilience Act)',
    craMode: normalizedMode,
    score,
    grade,
    overallStatus: statusOf(score),
    pillars: {
      annexISecurityByDesign: {
        score: annexIScore,
        status: statusOf(annexIScore),
        summary:
          findings.length === 0
            ? 'No broken or quantum-vulnerable classical primitives detected.'
            : `${findings.length} finding(s) across ${uniqueVulnPrimitives.join(', ')} violate Annex I §1(2)(e) state-of-the-art cryptography.`,
      },
      article14ReportingReadiness: {
        score: art14Score,
        status: statusOf(art14Score),
        activeSince: '2026-09-11',
        enisaReportingSla: '24h Early Warning / 72h CSIRT Vulnerability Notification',
        hasSecurityPolicy: hasSecurityMd,
        cbomMachineReadable: true,
        summary: hasSecurityMd || isSnippetMode
          ? 'CycloneDX 1.6 CBOM + vulnerability disclosure posture ready for ENISA Art. 14 24h/72h workflow.'
          : 'CycloneDX 1.6 CBOM emitted; add SECURITY.md coordinated disclosure policy for full Art. 14 compliance.',
      },
      ceMark2027Posture: {
        score: ceMarkScore,
        status: statusOf(ceMarkScore),
        mandatoryDeadline: '2027-12-11',
        daysUntilMandatory: daysUntil('2027-12-11T23:59:59Z'),
        cnsa20Deadline: '2027-01-01',
        daysUntilCnsa20: daysUntil('2027-01-01T00:00:00Z'),
        pqcPrimitivesDetected: uniquePqcPrimitives,
        nonLatticeBackupDetected: hasNonLatticeDiversity,
        summary:
          findings.length === 0 && hasPqcKemOrSig
            ? 'Repository demonstrates CNSA 2.0 / FIPS 203-204-205 readiness ahead of Dec 11, 2027 CE-mark enforcement.'
            : 'Remediate classical asymmetric & broken primitives and adopt crypto-agile FIPS 203/204/205 prior to Dec 11, 2027.',
      },
    },
  };
}

// ============================================================================
// 6. Markdown PR Compliance Badge Renderer
// ============================================================================

export function renderPrBadgeMarkdown(report) {
  const verdictIcon = report.verdict === 'PASS' ? 'PASS' : 'FAIL';
  const score = report.craReadiness.score;
  const grade = report.craReadiness.grade;
  const critHigh = report.summary.criticalCount + report.summary.highCount;
  const cbomCryptoCount = report.cbom.components.filter((c) => c.type === 'cryptographic-asset').length;
  const sigFp = report.attestation.signatureSha256Prefix;
  const kid = report.attestation.kid;

  const lines = [
    `### SYZYGY EU CRA & Post-Quantum Compliance Gate — **${verdictIcon}** (Score: **${score}/100 · Grade ${grade}**)`,
    ``,
    `| Control | Status | Details |`,
    `| :--- | :--- | :--- |`,
    `| **EU CRA Annex I (Security-by-Design)** | \`${report.craReadiness.pillars.annexISecurityByDesign.status}\` | ${report.craReadiness.pillars.annexISecurityByDesign.score}/100 (${report.summary.findingsCount} total / ${critHigh} CRITICAL+HIGH findings) |`,
    `| **EU CRA Art. 14 (Live Sept 11, 2026)** | \`${report.craReadiness.pillars.article14ReportingReadiness.status}\` | ${report.craReadiness.pillars.article14ReportingReadiness.score}/100 · CycloneDX 1.6 SBOM+CBOM (${cbomCryptoCount} crypto assets) |`,
    `| **EU CRA CE-Mark (Dec 11, 2027)** | \`${report.craReadiness.pillars.ceMark2027Posture.status}\` | ${report.craReadiness.pillars.ceMark2027Posture.score}/100 · PQC detected: ${report.summary.pqcPrimitivesDetected.join(', ') || 'None'} |`,
    `| **FIPS 204 ML-DSA-87 Verdict Seal** | \`SIGNED (4,627 B)\` | \`kid=${kid}\` · \`sha256:${sigFp}\` |`,
    ``,
  ];

  if (report.findings.length > 0) {
    lines.push(`#### Top Quantum-Vulnerable Findings (NIST IR 8547 / CNSA 2.0)`);
    lines.push(`| File:Line | Primitive | Severity | CNSA 2.0 Remediation |`);
    lines.push(`| :--- | :--- | :--- | :--- |`);
    for (const f of report.findings.slice(0, 12)) {
      lines.push(`| \`${f.file}:${f.line}\` | **${f.primitive}** (${f.cwe}) | \`${f.severity}\` | ${f.cnsa20Remediation} |`);
    }
    if (report.findings.length > 12) {
      lines.push(`_...and ${report.findings.length - 12} additional finding(s) in CycloneDX 1.6 CBOM._`);
    }
    lines.push(``);
  }

  lines.push(
    `> Verify live TLS 1.3 Post-Quantum domain & origin posture at **[syzygy-pqc.eu/?scan=domain](${SYZYGY_SCANNER_URL})** · Powered by \`${PACKAGE_NAME}@${PACKAGE_VERSION}\` (Apache-2.0)`,
  );

  return lines.join('\n');
}

// ============================================================================
// 7. High-Level Scan Orchestrators (Snippet & Directory)
// ============================================================================

function finalizeReport({
  targetLabel,
  filesScanned,
  linesScanned,
  findings,
  pqcAssets,
  packageJson,
  hasSecurityMd,
  craMode,
  failOnQuantumVuln,
  isSnippetMode,
  signingKeypair,
}) {
  const criticalCount = findings.filter((f) => f.severity === 'CRITICAL').length;
  const highCount = findings.filter((f) => f.severity === 'HIGH').length;
  const mediumCount = findings.filter((f) => f.severity === 'MEDIUM').length;
  const criticalHighCount = criticalCount + highCount;

  const projectName = packageJson?.name || path.basename(targetLabel) || 'scanned-project';
  const projectVersion = packageJson?.version || '1.0.0';

  const cbom = generateCycloneDx16Cbom({
    projectName,
    projectVersion,
    packageJson,
    findings,
    pqcAssets,
    scanTarget: targetLabel,
  });

  const cbomCryptoCount = cbom.components.filter((c) => c.type === 'cryptographic-asset').length;
  const craReadiness = scoreEuCraReadiness({
    findings,
    pqcAssets,
    hasPackageJson: Boolean(packageJson),
    hasSecurityMd,
    craMode,
    cbomAssetsCount: cbomCryptoCount,
    isSnippetMode,
  });

  const shouldFailCi = Boolean(failOnQuantumVuln) && criticalHighCount > 0;
  const verdict = criticalHighCount === 0 ? 'PASS' : 'FAIL';
  const recommendedExitCode = shouldFailCi ? 1 : 0;

  const summary = {
    filesScanned,
    linesScanned,
    findingsCount: findings.length,
    criticalCount,
    highCount,
    mediumCount,
    criticalHighCount,
    vulnerablePrimitivesDetected: [...new Set(findings.map((f) => f.primitive))],
    pqcPrimitivesDetected: [...new Set(pqcAssets.map((a) => a.primitive))],
    cbomTotalComponents: cbom.components.length,
    cbomCryptoAssets: cbomCryptoCount,
  };

  const cbomDigest = dualHashV2(JSON.stringify(cbom), 'SYZ-CRA-CBOM-V1');
  const verdictPayload = {
    schemaVersion: 'SYZ-CRA-PQC-VERDICT-1.0',
    tool: `${PACKAGE_NAME}@${PACKAGE_VERSION}`,
    target: targetLabel,
    verdict,
    craMode: craReadiness.craMode,
    craScore: craReadiness.score,
    craGrade: craReadiness.grade,
    findingsCount: summary.findingsCount,
    criticalHighCount: summary.criticalHighCount,
    vulnerablePrimitives: summary.vulnerablePrimitivesDetected,
    pqcPrimitives: summary.pqcPrimitivesDetected,
    cbomSpecVersion: cbom.specVersion,
    cbomSerialNumber: cbom.serialNumber,
    cbomDigestCombinedHex: cbomDigest.combinedHex,
    evaluatedAtIso: new Date().toISOString(),
  };

  const attestation = signComplianceVerdict(verdictPayload, signingKeypair);
  const verification = verifyComplianceVerdict(verdictPayload, attestation);

  const report = {
    ok: true,
    tool: PACKAGE_NAME,
    version: PACKAGE_VERSION,
    target: targetLabel,
    verdict,
    shouldFailCi,
    recommendedExitCode,
    summary,
    findings,
    pqcAssets,
    craReadiness,
    cbom,
    verdictPayload,
    attestation,
    verification,
    scannerUrl: SYZYGY_SCANNER_URL,
    prBadgeMarkdown: '',
  };

  report.prBadgeMarkdown = renderPrBadgeMarkdown(report);
  return report;
}

export function scanCodeSnippet(code, options = {}) {
  const filename = typeof options.filename === 'string' && options.filename.trim() ? options.filename.trim() : 'snippet.ts';
  const craMode = typeof options.craMode === 'string' ? options.craMode : 'full';
  const failOnQuantumVuln = options.failOnQuantumVuln !== undefined ? Boolean(options.failOnQuantumVuln) : true;
  const packageJson = options.packageJson && typeof options.packageJson === 'object' ? options.packageJson : null;

  const { findings: codeFindings, pqcAssets, linesScanned } = scanSourceText(code, filename);
  const depScan = scanPackageJsonDeps(packageJson, 'package.json');

  return finalizeReport({
    targetLabel: filename,
    filesScanned: 1,
    linesScanned,
    findings: [...codeFindings, ...depScan.findings],
    pqcAssets,
    packageJson,
    hasSecurityMd: Boolean(options.hasSecurityMd),
    craMode,
    failOnQuantumVuln,
    isSnippetMode: true,
    signingKeypair: options.signingKeypair,
  });
}

function collectScannableFiles(targetPath) {
  const stat = fs.statSync(targetPath);
  if (stat.isFile()) {
    return [targetPath];
  }
  const files = [];
  const stack = [targetPath];
  while (stack.length > 0) {
    const dir = stack.pop();
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (!IGNORED_DIRS.has(entry.name)) {
          stack.push(path.join(dir, entry.name));
        }
      } else if (entry.isFile()) {
        const full = path.join(dir, entry.name);
        const ext = path.extname(entry.name).toLowerCase();
        if (SCANNABLE_EXTENSIONS.has(ext) || entry.name === 'Dockerfile') {
          try {
            const fstat = fs.statSync(full);
            if (fstat.size <= MAX_SCAN_FILE_BYTES) {
              files.push(full);
            }
          } catch {
            // skip unreadable files
          }
        }
      }
    }
  }
  return files.sort();
}

export function scanDirectory(targetPath, options = {}) {
  const resolved = path.resolve(targetPath || '.');
  if (!fs.existsSync(resolved)) {
    throw new Error(`Scan target does not exist: ${resolved}`);
  }

  const craMode = typeof options.craMode === 'string' ? options.craMode : 'full';
  const failOnQuantumVuln = options.failOnQuantumVuln !== undefined ? Boolean(options.failOnQuantumVuln) : true;
  const stat = fs.statSync(resolved);
  const rootDir = stat.isDirectory() ? resolved : path.dirname(resolved);

  let packageJson = null;
  const pkgPath = path.join(rootDir, 'package.json');
  if (fs.existsSync(pkgPath)) {
    try {
      packageJson = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    } catch {
      packageJson = null;
    }
  }

  const hasSecurityMd =
    fs.existsSync(path.join(rootDir, 'SECURITY.md')) ||
    fs.existsSync(path.join(rootDir, '.github', 'SECURITY.md'));

  const files = collectScannableFiles(resolved);
  const findings = [];
  const pqcAssets = [];
  let linesScanned = 0;

  for (const fullFile of files) {
    const relFile = path.relative(rootDir, fullFile) || path.basename(fullFile);
    let content;
    try {
      content = fs.readFileSync(fullFile, 'utf8');
    } catch {
      continue;
    }
    if (content.includes('\u0000')) continue; // skip binary files
    const res = scanSourceText(content, relFile);
    findings.push(...res.findings);
    pqcAssets.push(...res.pqcAssets);
    linesScanned += res.linesScanned;
  }

  if (packageJson) {
    const depScan = scanPackageJsonDeps(packageJson, 'package.json');
    findings.push(...depScan.findings);
  }

  return finalizeReport({
    targetLabel: path.basename(resolved) || resolved,
    filesScanned: files.length,
    linesScanned,
    findings,
    pqcAssets,
    packageJson,
    hasSecurityMd,
    craMode,
    failOnQuantumVuln,
    isSnippetMode: false,
    signingKeypair: options.signingKeypair,
  });
}
