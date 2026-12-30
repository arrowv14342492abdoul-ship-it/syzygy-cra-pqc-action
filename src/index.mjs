/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/cra-pqc-action v1.1.0 — EU CRA (Regulation (EU) 2024/2847) & Post-Quantum CBOM Scanner
 *
 * Offline static cryptographic scanner, strict CycloneDX 1.6 SBOM+CBOM generator,
 * OASIS SARIF 2.1.0 exporter, EU CRA statutory readiness scorer, and FIPS 204 ML-DSA-87 PR badge signer.
 * Depends exclusively on `@noble/post-quantum` and Node.js 22+/24 built-ins.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';

export const PACKAGE_NAME = '@syzygy-pqc/cra-pqc-action';
export const PACKAGE_VERSION = '1.1.0';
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
  '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx',
  '.py', '.go', '.rs', '.java', '.kt',
  '.c', '.h', '.cpp', '.hpp', '.cs', '.rb', '.php', '.swift',
  '.sh', '.bash', '.yaml', '.yml', '.toml', '.conf', '.cnf', '.ini', '.env',
  '.tf', '.hcl', '.pem',
]);

const HASH_COMMENT_EXTENSIONS = new Set([
  '.py', '.rb', '.sh', '.bash', '.yaml', '.yml', '.toml',
  '.conf', '.cnf', '.ini', '.env', '.tf', '.hcl',
]);

// ============================================================================
// 1. Quantum-Vulnerable & PQC-Hardened Cryptographic Detection Rules
//    (Strict CycloneDX 1.6 cryptoFunctions enum + Verified NIST CSOR OIDs)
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
    nistIr8547Status: 'NIST IR 8547 (IPD Nov 12, 2024): Deprecate <=2030, Disallow <=2035; NSA CNSA 2.0 prefers PQC for new NSS Jan 1, 2027',
    cnsa20Remediation: 'Replace with FIPS 204 ML-DSA-87 (signatures) and FIPS 203 ML-KEM-1024 (key establishment; optional HQC-256 non-lattice backup)',
    euCraMapping: 'EU CRA (Reg (EU) 2024/2847) Annex I Part I point (2)(e) — State-of-the-Art Confidentiality & Integrity',
    cycloneDxPrimitive: 'pke',
    cycloneDxFunctions: ['encrypt', 'decrypt', 'sign', 'verify', 'keygen'],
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
    euCraMapping: 'EU CRA (Reg (EU) 2024/2847) Annex I Part I points (2)(a) & (2)(e) — No Known Exploitable Vulnerabilities',
    cycloneDxPrimitive: 'other',
    cycloneDxFunctions: ['encrypt', 'decrypt'],
    classicalSecurityLevel: 0,
    nistQuantumSecurityLevel: 0,
    oid: undefined, // Padding scheme has no standalone algorithm OID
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
    nistIr8547Status: 'NIST IR 8547 (IPD Nov 12, 2024): Deprecate <=2030, Disallow <=2035; NSA CNSA 2.0 requires ML-DSA-87 (and LMS/XMSS for firmware); FIPS 205 SLH-DSA-256s is an orthogonal NIST hash-based option',
    cnsa20Remediation: 'Migrate signatures to NSA CNSA 2.0 FIPS 204 ML-DSA-87 (optionally paired with orthogonal NIST FIPS 205 SLH-DSA-256s archival defense-in-depth)',
    euCraMapping: 'EU CRA (Reg (EU) 2024/2847) Annex I Part I point (2)(e) — Cryptographic Agility & Quantum-Safe Signing',
    cycloneDxPrimitive: 'signature',
    cycloneDxFunctions: ['sign', 'verify', 'keygen'],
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
    nistIr8547Status: 'NIST IR 8547 (IPD Nov 12, 2024): Quantum-vulnerable classical signature; transition to FIPS 204 ML-DSA-87 (CNSA 2.0) or orthogonal FIPS 205',
    cnsa20Remediation: 'Upgrade to FIPS 204 ML-DSA-87 (4,627 B, CNSA 2.0) with optional orthogonal FIPS 205 SLH-DSA-256s archival seal',
    euCraMapping: 'EU CRA (Reg (EU) 2024/2847) Annex I Part I point (2)(e) — Post-Quantum Code & Artifact Authenticity',
    cycloneDxPrimitive: 'signature',
    cycloneDxFunctions: ['sign', 'verify', 'keygen'],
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
    cnsa20Remediation: 'Replace secp256k1 signing with FIPS 204 ML-DSA-87 (CNSA 2.0) + optional orthogonal FIPS 205 SLH-DSA-256s',
    euCraMapping: 'EU CRA (Reg (EU) 2024/2847) Annex I Part I point (2)(e) — Standardized Quantum-Resistant Signatures',
    cycloneDxPrimitive: 'signature',
    cycloneDxFunctions: ['sign', 'verify', 'keygen'],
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
    nistIr8547Status: 'NIST IR 8547 (IPD Nov 12, 2024): Vulnerable to Harvest-Now-Decrypt-Later (HNDL); Deprecate <=2030, Disallow <=2035',
    cnsa20Remediation: 'Replace FFDHE/DH with FIPS 203 ML-KEM-1024 (CNSA 2.0; optional HQC-256 non-lattice backup)',
    euCraMapping: 'EU CRA (Reg (EU) 2024/2847) Annex I Part I points (2)(d)-(e) — Long-Term Confidentiality Against HNDL',
    cycloneDxPrimitive: 'key-agree',
    cycloneDxFunctions: ['keyderive', 'keygen'],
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
    nistIr8547Status: 'NIST IR 8547 (IPD Nov 12, 2024): Classical-only ECDH exposed to HNDL; mandate PQ hybrid or ML-KEM-1024',
    cnsa20Remediation: 'Upgrade to PQ TLS 1.3 X25519MLKEM768 / SecP384r1MLKEM1024 or FIPS 203 ML-KEM-1024',
    euCraMapping: 'EU CRA (Reg (EU) 2024/2847) Annex I Part I points (2)(d)-(e) — HNDL-Resilient Key Exchange',
    cycloneDxPrimitive: 'key-agree',
    cycloneDxFunctions: ['keyderive', 'keygen'],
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
    cnsa20Remediation: 'Replace immediately with SHA-384 / SHA-512 (CNSA 2.0) or domain-separated SHA-512 || SHA3-512',
    euCraMapping: 'EU CRA (Reg (EU) 2024/2847) Annex I Part I points (2)(a) & (2)(e) — Eliminate Known Broken Primitives',
    cycloneDxPrimitive: 'hash',
    cycloneDxFunctions: ['digest'],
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
    euCraMapping: 'EU CRA (Reg (EU) 2024/2847) Annex I Part I points (2)(a) & (2)(e) — Eliminate Known Broken Primitives',
    cycloneDxPrimitive: 'hash',
    cycloneDxFunctions: ['digest'],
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
    euCraMapping: 'EU CRA (Reg (EU) 2024/2847) Annex I Part I points (2)(d)-(e) — Authenticated 256-bit Encryption',
    cycloneDxPrimitive: 'block-cipher',
    cycloneDxFunctions: ['encrypt', 'decrypt'],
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
    suiteClassification: 'NSA_CNSA_2_0_APPROVED',
    family: 'Module-Lattice KEM (Category 5)',
    cycloneDxPrimitive: 'kem',
    cycloneDxFunctions: ['encapsulate', 'decapsulate', 'keygen'],
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    oid: '2.16.840.1.101.3.4.4.3',
    pattern: /\b(?:ML[-_]?KEM[-_]?1024|ml_kem1024|MLKEM1024|SecP384r1MLKEM1024)\b/i,
  },
  {
    primitive: 'ML-KEM-768',
    standard: 'NIST FIPS 203',
    suiteClassification: 'NIST_FIPS_203_CATEGORY_3',
    family: 'Module-Lattice KEM (Category 3 / Hybrid TLS 1.3)',
    cycloneDxPrimitive: 'kem',
    cycloneDxFunctions: ['encapsulate', 'decapsulate', 'keygen'],
    classicalSecurityLevel: 192,
    nistQuantumSecurityLevel: 3,
    oid: '2.16.840.1.101.3.4.4.2',
    pattern: /\b(?:ML[-_]?KEM[-_]?768|ml_kem768|X25519MLKEM768)\b/i,
  },
  {
    primitive: 'HQC-256',
    standard: 'NIST March 2025 Non-Lattice KEM Selection (Pre-FIPS; CSOR OID pending)',
    suiteClassification: 'NIST_PRE_FIPS_NON_LATTICE_BACKUP',
    family: 'Code-Based Quasi-Cyclic KEM (Category 5 Backup)',
    cycloneDxPrimitive: 'kem',
    cycloneDxFunctions: ['encapsulate', 'decapsulate', 'keygen'],
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    oid: undefined, // NIST CSOR OID not yet assigned
    pattern: /\b(?:HQC[-_]?256|hqc_256)\b/i,
  },
  {
    primitive: 'ML-DSA-87',
    standard: 'NIST FIPS 204',
    suiteClassification: 'NSA_CNSA_2_0_APPROVED',
    family: 'Module-Lattice Signature (Category 5)',
    cycloneDxPrimitive: 'signature',
    cycloneDxFunctions: ['sign', 'verify', 'keygen'],
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    oid: '2.16.840.1.101.3.4.3.19',
    pattern: /\b(?:ML[-_]?DSA[-_]?87|ml_dsa87)\b/i,
  },
  {
    primitive: 'SLH-DSA-SHA2-256s',
    standard: 'NIST FIPS 205 (Orthogonal Archival — Not NSA CNSA 2.0)',
    suiteClassification: 'NIST_FIPS_205_ORTHOGONAL_ARCHIVAL_NOT_CNSA_2_0',
    family: 'Stateless Hash-Based Signature (SHA-2 Category 5)',
    cycloneDxPrimitive: 'signature',
    cycloneDxFunctions: ['sign', 'verify', 'keygen'],
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    oid: '2.16.840.1.101.3.4.3.24',
    pattern: /\b(?:SLH[-_]?DSA[-_]?SHA2[-_]?256s|slh_dsa_sha2_256s)\b/i,
  },
  {
    primitive: 'SLH-DSA-SHAKE-256s',
    standard: 'NIST FIPS 205 (Orthogonal Archival — Not NSA CNSA 2.0)',
    suiteClassification: 'NIST_FIPS_205_ORTHOGONAL_ARCHIVAL_NOT_CNSA_2_0',
    family: 'Stateless Hash-Based Signature (SHAKE Category 5)',
    cycloneDxPrimitive: 'signature',
    cycloneDxFunctions: ['sign', 'verify', 'keygen'],
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    oid: '2.16.840.1.101.3.4.3.30',
    pattern: /\b(?:SLH[-_]?DSA[-_]?(?:SHAKE[-_]?)?256[sf]|slh_dsa_shake_256[sf])\b/i,
  },
  {
    primitive: 'AES-256-GCM',
    standard: 'NIST FIPS 197 / SP 800-38D (CNSA 2.0)',
    suiteClassification: 'NSA_CNSA_2_0_APPROVED',
    family: 'Authenticated 256-bit Symmetric Cipher',
    cycloneDxPrimitive: 'ae',
    cycloneDxFunctions: ['encrypt', 'decrypt'],
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    oid: '2.16.840.1.101.3.4.1.46',
    pattern: /\baes[-_]?256[-_]?gcm\b/i,
  },
  {
    primitive: 'SHA-512',
    standard: 'NIST FIPS 180-4 (CNSA 2.0)',
    suiteClassification: 'NSA_CNSA_2_0_APPROVED',
    family: 'Merkle-Damgard 512-bit Hash',
    cycloneDxPrimitive: 'hash',
    cycloneDxFunctions: ['digest'],
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    oid: '2.16.840.1.101.3.4.2.3',
    pattern: /\bsha[-_]?512\b/i,
  },
  {
    primitive: 'SHA3-512',
    standard: 'NIST FIPS 202 (Keccak Sponge)',
    suiteClassification: 'NIST_FIPS_202_DUAL_HASH_COMBINER',
    family: 'Sponge 512-bit Hash (Dual-Family Combiner)',
    cycloneDxPrimitive: 'hash',
    cycloneDxFunctions: ['digest'],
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
  secp256k1: { primitive: 'secp256k1', severity: 'CRITICAL', remediation: 'Transition off secp256k1 to FIPS 204 ML-DSA-87' },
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

/**
 * Parses a persistent 32-byte signing key seed from hex (64 chars) or base64/base64url.
 */
export function parseSigningKeySeed(rawSeed) {
  const clean = String(rawSeed || '').trim();
  if (!clean) return null;
  if (/^[0-9a-f]{64}$/i.test(clean)) {
    return new Uint8Array(Buffer.from(clean, 'hex'));
  }
  const b64u = Buffer.from(clean, 'base64url');
  if (b64u.length === 32) {
    return new Uint8Array(b64u);
  }
  throw new Error('Invalid signing key seed: expected 64-char hex or 32-byte base64url seed');
}

export function generateSigningKeypair(seed32, keyMode = undefined) {
  const isPersistent = Boolean(seed32);
  const seed = seed32 ? new Uint8Array(seed32) : new Uint8Array(crypto.randomBytes(32));
  const { publicKey, secretKey } = ml_dsa87.keygen(seed);
  const kid = `cra-mldsa87-${crypto.createHash('sha512').update(publicKey).digest('hex').slice(0, 12)}`;
  return {
    kid,
    keyMode: keyMode || (isPersistent ? 'PERSISTENT_ORG_KEY' : 'EPHEMERAL_RUNNER_KEY'),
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
    keyMode: signer.keyMode || 'EPHEMERAL_RUNNER_KEY',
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
// 3. Comment-Aware Static Source-Code & Dependency Scanner
// ============================================================================

function usesHashComments(filename) {
  const base = path.basename(String(filename || ''));
  if (base === 'Dockerfile' || base.startsWith('Dockerfile.')) return true;
  return HASH_COMMENT_EXTENSIONS.has(path.extname(base).toLowerCase());
}

/**
 * Strips trailing inline comments (`// ...` or `# ...` for hash-comment languages) outside
 * string literals so trailing comments cannot inject false positives OR bypass excludePattern!
 */
export function stripInlineComment(line, hashCommentLang = false) {
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  let escaped = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === '\\') {
      escaped = true;
      continue;
    }
    if (!inDouble && !inTemplate && ch === "'") {
      inSingle = !inSingle;
      continue;
    }
    if (!inSingle && !inTemplate && ch === '"') {
      inDouble = !inDouble;
      continue;
    }
    if (!inSingle && !inDouble && !hashCommentLang && ch === '`') {
      inTemplate = !inTemplate;
      continue;
    }
    if (!inSingle && !inDouble && !inTemplate) {
      if (!hashCommentLang && ch === '/' && line[i + 1] === '/') {
        return line.slice(0, i);
      }
      if (hashCommentLang && ch === '#') {
        return line.slice(0, i);
      }
    }
  }
  return line;
}

function isPureCodeComment(line, hashCommentLang) {
  const trimmed = line.trim();
  if (!trimmed) return true;
  const isSlashComment = /^(?:\/\/|\/\*|\*)/.test(trimmed);
  const isHashComment = hashCommentLang && trimmed.startsWith('#');
  if (isSlashComment || isHashComment) {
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
  const hashLang = usesHashComments(filename);

  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i];
    const lineNumber = i + 1;
    if (isPureCodeComment(rawLine, hashLang)) continue;

    // Strip trailing inline comments BEFORE matching patterns & excludePattern!
    const codeLine = stripInlineComment(rawLine, hashLang);
    if (!codeLine.trim()) continue;

    for (const rule of QUANTUM_VULN_RULES) {
      if (rule.excludePattern && rule.excludePattern.test(codeLine)) {
        continue;
      }
      let matchedText = null;
      let column = 1;
      for (const re of rule.patterns) {
        const m = re.exec(codeLine);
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
          excerpt: codeLine.trim().slice(0, 140),
          nistIr8547Status: rule.nistIr8547Status,
          cnsa20Remediation: rule.cnsa20Remediation,
          euCraMapping: rule.euCraMapping,
        });
      }
    }

    for (const safeRule of PQC_SAFE_RULES) {
      const m = safeRule.pattern.exec(codeLine);
      if (m) {
        pqcAssets.push({
          primitive: safeRule.primitive,
          standard: safeRule.standard,
          suiteClassification: safeRule.suiteClassification,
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
        nistIr8547Status: 'NIST IR 8547 (IPD Nov 12, 2024): Third-party dependency exposes classical-only cryptography',
        cnsa20Remediation: spec.remediation,
        euCraMapping: 'EU CRA (Reg (EU) 2024/2847) Annex I Part I point (2)(a) & Art. 13(5) — Third-Party Due Diligence',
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
// 4. Strict CycloneDX 1.6 SBOM + CBOM Generator & OASIS SARIF 2.1.0 Formatter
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

  const vulnByPrimitive = new Map();
  for (const f of findings) {
    if (!vulnByPrimitive.has(f.primitive)) vulnByPrimitive.set(f.primitive, []);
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
        ...(rule?.oid ? { oid: rule.oid } : {}),
        algorithmProperties: {
          primitive: rule?.cycloneDxPrimitive || 'other',
          classicalSecurityLevel: rule?.classicalSecurityLevel ?? 0,
          nistQuantumSecurityLevel: 0,
          cryptoFunctions: rule?.cycloneDxFunctions ? [...rule.cycloneDxFunctions] : ['other'],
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
      ratings: [{ severity: list[0].severity.toLowerCase(), method: 'other' }],
      cwes: [Number(String(list[0].cwe || 'CWE-327').replace(/\D+/g, '')) || 327],
      description: `${primitive} detected at ${list.length} occurrence(s). ${list[0].nistIr8547Status}`,
      recommendation: list[0].cnsa20Remediation,
      affects: [{ ref: bomRef }],
    });
  }

  const safeByPrimitive = new Map();
  for (const a of pqcAssets) {
    if (!safeByPrimitive.has(a.primitive)) safeByPrimitive.set(a.primitive, []);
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
        ...(rule?.oid ? { oid: rule.oid } : {}),
        algorithmProperties: {
          primitive: rule?.cycloneDxPrimitive || 'other',
          classicalSecurityLevel: list[0].classicalSecurityLevel,
          nistQuantumSecurityLevel: list[0].nistQuantumSecurityLevel,
          cryptoFunctions: rule?.cycloneDxFunctions ? [...rule.cycloneDxFunctions] : ['other'],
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
        { name: 'syzygy:suite-classification', value: rule?.suiteClassification || 'NIST_PQC' },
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
        { name: 'nist.ir.8547.ipd', value: '2024-11-12' },
        { name: 'nsa.cnsa.2.0.preference', value: '2027-01-01' },
      ],
    },
    components,
    dependencies: [{ ref: rootRef, dependsOn }],
    vulnerabilities,
  };
}

export function generateSarif210(report) {
  const sarifRules = [
    ...QUANTUM_VULN_RULES.map((r) => ({
      id: r.id,
      name: `QuantumVulnerable${r.primitive.replace(/[^A-Za-z0-9]/g, '')}`,
      shortDescription: { text: `${r.primitive} — ${r.family}` },
      fullDescription: { text: `${r.nistIr8547Status}. Remediation: ${r.cnsa20Remediation}` },
      defaultConfiguration: { level: r.severity === 'CRITICAL' || r.severity === 'HIGH' ? 'error' : 'warning' },
      properties: { severity: r.severity, cwe: r.cwe, euCraMapping: r.euCraMapping },
    })),
    {
      id: 'CRA-DEP-001',
      name: 'QuantumVulnerableDependency',
      shortDescription: { text: 'Classical-only cryptographic third-party dependency' },
      fullDescription: { text: 'EU CRA Annex I Part I point (2)(a) & Art. 13(5) third-party cryptographic due diligence.' },
      defaultConfiguration: { level: 'error' },
      properties: { severity: 'HIGH', cwe: 'CWE-1104' },
    },
  ];
  const ruleIndexMap = Object.fromEntries(sarifRules.map((r, i) => [r.id, i]));

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: PACKAGE_NAME,
            version: PACKAGE_VERSION,
            informationUri: 'https://github.com/arrowv14342492abdoul-ship-it/syzygy-cra-pqc-action',
            rules: sarifRules,
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            properties: {
              verdict: report.verdict,
              craMode: report.craReadiness?.craMode,
              craScore: report.craReadiness?.score,
              findingsCount: report.summary?.findingsCount ?? 0,
            },
          },
        ],
        results: (report.findings || []).map((f) => ({
          ruleId: f.ruleId,
          ruleIndex: ruleIndexMap[f.ruleId] ?? 0,
          level: f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'error' : 'warning',
          message: {
            text: `[${f.primitive} / ${f.cwe}] ${f.family} detected (${f.matchedIndicator}). ${f.cnsa20Remediation}`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: {
                  startLine: Math.max(1, Number(f.line) || 1),
                  startColumn: Math.max(1, Number(f.column) || 1),
                },
              },
            },
          ],
          properties: {
            severity: f.severity,
            euCraMapping: f.euCraMapping,
          },
        })),
      },
    ],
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
    ['ML-KEM-1024', 'ML-KEM-768', 'HQC-256', 'ML-DSA-87', 'SLH-DSA-SHAKE-256s', 'SLH-DSA-SHA2-256s'].includes(p),
  );
  const hasNonLatticeDiversity = uniquePqcPrimitives.some((p) =>
    ['HQC-256', 'SLH-DSA-SHAKE-256s', 'SLH-DSA-SHA2-256s'].includes(p),
  );

  // Pillar 1: Annex I Part I Security-by-Design (0-100)
  let annexIScore = 100;
  annexIScore -= Math.min(60, criticalCount * 18);
  annexIScore -= Math.min(35, highCount * 11);
  if (hasBrokenClassic) annexIScore -= 15;
  if (hasPqcKemOrSig && findings.length === 0) annexIScore = Math.min(100, annexIScore + 5);
  annexIScore = Math.max(0, Math.min(100, Math.round(annexIScore)));

  // Pillar 2: Art. 14 Reporting Readiness (Live Sept 11, 2026: 24h early warning / 72h notification / 14d-1m final report)
  let art14Score = 20; // Honest base: automated SBOM/CBOM pipeline only
  if (cbomAssetsCount > 0 || hasPackageJson) art14Score += 25;
  if (hasSecurityMd) art14Score += 35;
  else if (isSnippetMode && (cbomAssetsCount > 0 || hasPackageJson)) art14Score += 20;
  if (!hasBrokenClassic && findings.length === 0) art14Score += 20;
  else if (!hasBrokenClassic) art14Score += 10;
  art14Score = Math.max(0, Math.min(100, Math.round(art14Score)));

  // Pillar 3: Dec 11, 2027 CE-Mark Conformity Posture (0-100)
  let ceMarkScore = Math.round(annexIScore * 0.6 + art14Score * 0.25);
  if (hasPqcKemOrSig) ceMarkScore += 10;
  if (hasNonLatticeDiversity) ceMarkScore += 5;
  ceMarkScore = Math.max(0, Math.min(100, ceMarkScore));

  const normalizedMode = ['annex-i', 'art-14', 'ce-2027', 'full'].includes(craMode) ? craMode : 'full';
  let score;
  if (normalizedMode === 'annex-i') score = annexIScore;
  else if (normalizedMode === 'art-14') score = art14Score;
  else if (normalizedMode === 'ce-2027') score = ceMarkScore;
  else score = Math.round(annexIScore * 0.45 + art14Score * 0.25 + ceMarkScore * 0.30);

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
        legalBasis: 'Annex I Part I points (2)(a), (2)(d), (2)(e) & Part II point (1)',
        summary:
          findings.length === 0
            ? 'No broken or quantum-vulnerable classical primitives detected.'
            : `${findings.length} finding(s) across ${uniqueVulnPrimitives.join(', ')} violate EU CRA Annex I Part I point (2)(e) state-of-the-art cryptography.`,
      },
      article14ReportingReadiness: {
        score: art14Score,
        status: statusOf(art14Score),
        activeSince: '2026-09-11',
        chapterIvCabDate: '2026-06-11',
        enisaReportingSla: '24h Early Warning / 72h CSIRT Notification / 14d–1m Final Report',
        hasSecurityPolicy: hasSecurityMd,
        cbomMachineReadable: true,
        summary: hasSecurityMd
          ? 'CycloneDX 1.6 SBOM+CBOM + non-empty SECURITY.md disclosure policy ready for ENISA Art. 14 24h/72h workflow.'
          : 'Missing non-empty SECURITY.md coordinated vulnerability disclosure policy required for Art. 14 readiness.',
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
            : 'Remediate classical asymmetric & broken primitives and adopt crypto-agile FIPS 203/204 prior to Dec 11, 2027.',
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
  const keyMode = report.attestation.keyMode;

  const lines = [
    `### SYZYGY EU CRA & Post-Quantum Compliance Gate — **${verdictIcon}** (Score: **${score}/100 · Grade ${grade}**)`,
    ``,
    `| Control | Status | Details |`,
    `| :--- | :--- | :--- |`,
    `| **EU CRA Annex I Part I (Security-by-Design)** | \`${report.craReadiness.pillars.annexISecurityByDesign.status}\` | ${report.craReadiness.pillars.annexISecurityByDesign.score}/100 (${report.summary.findingsCount} total / ${critHigh} CRITICAL+HIGH) |`,
    `| **EU CRA Art. 14 (Live Sept 11, 2026)** | \`${report.craReadiness.pillars.article14ReportingReadiness.status}\` | ${report.craReadiness.pillars.article14ReportingReadiness.score}/100 · CycloneDX 1.6 CBOM (${cbomCryptoCount} crypto assets) |`,
    `| **EU CRA CE-Mark (Dec 11, 2027)** | \`${report.craReadiness.pillars.ceMark2027Posture.status}\` | ${report.craReadiness.pillars.ceMark2027Posture.score}/100 · PQC detected: ${report.summary.pqcPrimitivesDetected.join(', ') || 'None'} |`,
    `| **FIPS 204 ML-DSA-87 Verdict Seal** | \`SIGNED (4,627 B · ${keyMode})\` | \`kid=${kid}\` · \`sha256:${sigFp}\` |`,
    ``,
  ];

  if (report.findings.length > 0) {
    lines.push(`#### Top Quantum-Vulnerable Findings (NIST IR 8547 / CNSA 2.0)`);
    lines.push(`| File:Line | Primitive | Severity | Remediation |`);
    lines.push(`| :--- | :--- | :--- | :--- |`);
    for (const f of report.findings.slice(0, 12)) {
      lines.push(`| \`${f.file}:${f.line}\` | **${f.primitive}** (${f.cwe}) | \`${f.severity}\` | ${f.cnsa20Remediation} |`);
    }
    if (report.findings.length > 12) {
      lines.push(`_...and ${report.findings.length - 12} additional finding(s) in CycloneDX 1.6 CBOM & SARIF 2.1.0._`);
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

  // Enforce cra-mode strictly on verdict & CI exit code
  const mode = craReadiness.craMode;
  let modeFailed = criticalHighCount > 0;
  if (mode === 'art-14') {
    modeFailed = craReadiness.pillars.article14ReportingReadiness.score < 80;
  } else if (mode === 'ce-2027') {
    modeFailed = criticalHighCount > 0 || craReadiness.pillars.ceMark2027Posture.score < 75;
  }
  const verdict = modeFailed ? 'FAIL' : 'PASS';
  const shouldFailCi = Boolean(failOnQuantumVuln) && modeFailed;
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
    schemaVersion: 'SYZ-CRA-PQC-VERDICT-1.1',
    tool: `${PACKAGE_NAME}@${PACKAGE_VERSION}`,
    target: targetLabel,
    verdict,
    craMode: mode,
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

  report.sarif = generateSarif210(report);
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
  if (stat.isFile()) return [targetPath];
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
            if (fstat.size <= MAX_SCAN_FILE_BYTES) files.push(full);
          } catch {
            // skip unreadable files
          }
        }
      }
    }
  }
  return files.sort();
}

function hasSubstantiveSecurityPolicy(rootDir) {
  const candidates = [
    path.join(rootDir, 'SECURITY.md'),
    path.join(rootDir, '.github', 'SECURITY.md'),
  ];
  for (const p of candidates) {
    if (fs.existsSync(p)) {
      try {
        const text = fs.readFileSync(p, 'utf8').trim();
        if (text.length >= 20) return true;
      } catch {
        // ignore unreadable
      }
    }
  }
  return false;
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

  const hasSecurityMd = hasSubstantiveSecurityPolicy(rootDir);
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
    if (content.includes('\u0000')) continue;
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
