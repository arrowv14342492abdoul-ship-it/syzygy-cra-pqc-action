import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  ML_DSA_87_SIGNATURE_BYTES,
  SYZYGY_SCANNER_URL,
  scanCodeSnippet,
  scanDirectory,
  verifyComplianceVerdict,
} from '../src/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, '..', 'bin', 'cra-pqc-scan.mjs');

test('Detects all 10 quantum-vulnerable primitives with exact line numbers, NIST IR 8547 & CNSA 2.0 mappings', () => {
  const sample = [
    "import crypto from 'node:crypto';",
    "const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });",
    "const padding = crypto.constants.RSA_PKCS1_PADDING;",
    "const ecdsa = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });",
    "const ed = crypto.generateKeyPairSync('ed25519');",
    "const koblitz = 'secp256k1';",
    "const dh = crypto.createDiffieHellman(2048);",
    "const ecdh = crypto.createECDH('secp384r1');",
    "const s1 = crypto.createHash('sha1').update('a').digest('hex');",
    "const m5 = crypto.createHash('md5').update('a').digest('hex');",
    "const cipher = 'des-ede3-cbc';",
  ].join('\n');

  const report = scanCodeSnippet(sample, { filename: 'legacy-auth.ts', craMode: 'full' });
  const primitives = new Set(report.findings.map((f) => f.primitive));
  for (const expected of ['RSA', 'PKCS1', 'ECDSA', 'Ed25519', 'secp256k1', 'DH', 'ECDH', 'SHA-1', 'MD5', '3DES']) {
    assert.ok(primitives.has(expected), `Expected primitive ${expected} to be detected`);
  }

  const sha1Finding = report.findings.find((f) => f.primitive === 'SHA-1');
  assert.equal(sha1Finding?.line, 9);
  assert.ok(sha1Finding?.cnsa20Remediation.includes('SHA-512'));
  assert.equal(report.verdict, 'FAIL');
  assert.equal(report.shouldFailCi, true);
  assert.equal(report.recommendedExitCode, 1);
  assert.ok(report.craReadiness.score < 50);
});

test('Emits valid CycloneDX 1.6 SBOM+CBOM, signs with real FIPS 204 ML-DSA-87, and rejects tampering', () => {
  const snippet = [
    "import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';",
    "import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';",
    "export const suite = 'ML-KEM-1024 + HQC-256 + ML-DSA-87 + SLH-DSA-256s + AES-256-GCM + SHA-512 + SHA3-512';",
  ].join('\n');

  const report = scanCodeSnippet(snippet, {
    filename: 'sovereign-pqc.ts',
    packageJson: {
      name: 'demo-pqc-app',
      version: '2.1.0',
      dependencies: { '@noble/post-quantum': '^0.8.0' },
    },
    hasSecurityMd: true,
  });

  assert.equal(report.verdict, 'PASS');
  assert.equal(report.recommendedExitCode, 0);
  assert.ok(report.craReadiness.score >= 95);
  assert.equal(report.craReadiness.grade, 'A+');

  assert.equal(report.cbom.bomFormat, 'CycloneDX');
  assert.equal(report.cbom.specVersion, '1.6');
  assert.ok(report.cbom.components.some((c) => c.type === 'library' && c.name === '@noble/post-quantum'));
  assert.ok(report.cbom.components.some((c) => c.type === 'cryptographic-asset' && c.name === 'ML-KEM-1024'));
  assert.ok(report.cbom.components.some((c) => c.type === 'cryptographic-asset' && c.name === 'HQC-256'));

  assert.equal(report.attestation.algorithm, 'FIPS-204-ML-DSA-87');
  assert.equal(report.attestation.signatureBytes, ML_DSA_87_SIGNATURE_BYTES);
  assert.equal(report.verification.valid, true);

  const tampered = { ...report.verdictPayload, craScore: 12 };
  const verifyTampered = verifyComplianceVerdict(tampered, report.attestation);
  assert.equal(verifyTampered.valid, false);

  assert.ok(report.prBadgeMarkdown.includes(SYZYGY_SCANNER_URL));
  assert.ok(report.prBadgeMarkdown.includes('FIPS 204 ML-DSA-87'));
});

test('Hybrid PQ TLS 1.3 (X25519MLKEM768) is not falsely flagged as classical-only ECDH', () => {
  const snippet = "export const tlsGroups = 'X25519MLKEM768:SecP384r1MLKEM1024:ML-KEM-1024+X448';";
  const report = scanCodeSnippet(snippet, { filename: 'tls-hybrid.ts' });
  assert.equal(report.findings.length, 0);
  assert.equal(report.verdict, 'PASS');
});

test('CLI scan enforces exit code 1 on vulnerable dir and exit code 0 on PQC-hardened dir while writing CBOM', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-cra-cli-test-'));
  try {
    const vulnDir = path.join(tmpDir, 'vuln');
    const safeDir = path.join(tmpDir, 'safe');
    fs.mkdirSync(vulnDir);
    fs.mkdirSync(safeDir);
    fs.writeFileSync(path.join(vulnDir, 'bad.js'), "const h = crypto.createHash('md5').update('x').digest('hex');\n");
    fs.writeFileSync(path.join(safeDir, 'good.js'), "export const alg = 'ML-KEM-1024 + ML-DSA-87 + AES-256-GCM';\n");
    fs.writeFileSync(path.join(safeDir, 'SECURITY.md'), '# Security Policy\n');

    const cbomPath = path.join(tmpDir, 'out-cbom.json');

    let vulnExitedOne = false;
    try {
      execFileSync(process.execPath, [CLI_PATH, 'scan', vulnDir, '--fail-on-quantum-vuln=true', `--cbom-out=${cbomPath}`], {
        encoding: 'utf8',
        stdio: 'pipe',
      });
    } catch (err) {
      vulnExitedOne = err.status === 1;
    }
    assert.equal(vulnExitedOne, true, 'Expected CLI to exit with code 1 on vulnerable directory');
    assert.ok(fs.existsSync(cbomPath), 'Expected CycloneDX 1.6 CBOM file to be written');

    const safeOut = execFileSync(
      process.execPath,
      [CLI_PATH, 'scan', safeDir, '--fail-on-quantum-vuln=true', '--emit-cbom=false'],
      { encoding: 'utf8' },
    );
    assert.ok(safeOut.includes('Verdict: PASS'));
    assert.ok(safeOut.includes(SYZYGY_SCANNER_URL));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('scanDirectory detects vulnerable npm dependencies from package.json', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-cra-dep-test-'));
  try {
    fs.writeFileSync(
      path.join(tmpDir, 'package.json'),
      JSON.stringify({ name: 'dep-test', version: '1.0.0', dependencies: { 'node-rsa': '^1.1.1' } }),
    );
    const rep = scanDirectory(tmpDir, { failOnQuantumVuln: true });
    assert.ok(rep.findings.some((f) => f.ruleId === 'CRA-DEP-001' && f.primitive === 'RSA'));
    assert.equal(rep.verdict, 'FAIL');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
