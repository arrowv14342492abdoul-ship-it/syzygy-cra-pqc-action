/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * 28-Test Adversarial & Standards Compliance Suite for @syzygy-pqc/cra-pqc-action@1.1.0.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  ML_DSA_87_SIGNATURE_BYTES,
  PACKAGE_VERSION,
  PQC_SAFE_RULES,
  QUANTUM_VULN_RULES,
  SYZYGY_SCANNER_URL,
  generateSarif210,
  generateSigningKeypair,
  parseSigningKeySeed,
  scanCodeSnippet,
  scanDirectory,
  stripInlineComment,
  verifyComplianceVerdict,
} from '../src/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.resolve(PKG_ROOT, 'bin', 'cra-pqc-scan.mjs');
const DIST_ACTION_PATH = path.resolve(PKG_ROOT, 'dist', 'action.mjs');

const VALID_CDX16_CRYPTO_FUNCTIONS = new Set([
  'generate', 'keygen', 'encrypt', 'decrypt', 'digest', 'tag',
  'keyderive', 'sign', 'verify', 'encapsulate', 'decapsulate', 'other', 'unknown',
]);

test('01. Package version 1.1.0 and single audited dependency (@noble/post-quantum)', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(PKG_ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.version, '1.1.0');
  assert.equal(PACKAGE_VERSION, '1.1.0');
  assert.deepEqual(Object.keys(pkg.dependencies ?? {}), ['@noble/post-quantum']);
});

test('02. action.yml uses native node24 with pre-bundled dist/action.mjs and zero npm install', () => {
  const yml = fs.readFileSync(path.join(PKG_ROOT, 'action.yml'), 'utf8');
  assert.ok(yml.includes("using: 'node24'"));
  assert.ok(yml.includes("main: 'dist/action.mjs'"));
  assert.equal(yml.includes('npm '), false);
  assert.ok(fs.existsSync(DIST_ACTION_PATH), 'Expected pre-bundled dist/action.mjs');
});

test('03. Detects all 10 quantum-vulnerable primitives with exact line numbers & Annex I Part I citations', () => {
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
    assert.ok(primitives.has(expected), `Expected primitive ${expected}`);
  }
  assert.equal(report.findings.find((f) => f.primitive === 'SHA-1')?.line, 9);
  assert.ok(report.findings[0].euCraMapping.includes('Annex I Part I point (2)'));
  assert.equal(report.verdict, 'FAIL');
  assert.equal(report.recommendedExitCode, 1);
});

test('04. CycloneDX 1.6 cryptoFunctions strictly conforms to official schema enum', () => {
  const sample = [
    "const a = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });",
    "const b = crypto.constants.RSA_PKCS1_PADDING;",
    "const c = crypto.createDiffieHellman(2048);",
    "const d = crypto.createHash('md5').digest('hex');",
    "const e = 'des-ede3-cbc';",
  ].join('\n');
  const rep = scanCodeSnippet(sample, { filename: 'vuln.js' });
  const cryptoComps = rep.cbom.components.filter((c) => c.type === 'cryptographic-asset');
  assert.ok(cryptoComps.length >= 5);
  for (const comp of cryptoComps) {
    const funcs = comp.cryptoProperties?.algorithmProperties?.cryptoFunctions || [];
    assert.ok(funcs.length > 0);
    for (const fn of funcs) {
      assert.ok(VALID_CDX16_CRYPTO_FUNCTIONS.has(fn), `Illegal CycloneDX 1.6 cryptoFunction "${fn}" on ${comp.name}`);
    }
  }
});

test('05. NIST CSOR OIDs verified: SLH-DSA-SHAKE-256s=.30, SLH-DSA-SHA2-256s=.24, no fake IBM HQC or wrong PKCS1 OID', () => {
  const shake256s = PQC_SAFE_RULES.find((r) => r.primitive === 'SLH-DSA-SHAKE-256s');
  const sha2256s = PQC_SAFE_RULES.find((r) => r.primitive === 'SLH-DSA-SHA2-256s');
  const hqc = PQC_SAFE_RULES.find((r) => r.primitive === 'HQC-256');
  const pkcs1 = QUANTUM_VULN_RULES.find((r) => r.primitive === 'PKCS1');
  assert.equal(shake256s?.oid, '2.16.840.1.101.3.4.3.30');
  assert.equal(sha2256s?.oid, '2.16.840.1.101.3.4.3.24');
  assert.equal(hqc?.oid, undefined);
  assert.equal(pkcs1?.oid, undefined);
});

test('06. NSA CNSA 2.0 vs Orthogonal FIPS 205 SLH-DSA separation strictly enforced', () => {
  const ecdsaRule = QUANTUM_VULN_RULES.find((r) => r.id === 'CRA-PQC-003');
  assert.equal(ecdsaRule.nistIr8547Status.includes('CNSA 2.0 prefers ML-DSA-87 / SLH-DSA-256s'), false);
  const rep = scanCodeSnippet("const s = 'ML-DSA-87 + SLH-DSA-SHAKE-256s + SLH-DSA-SHA2-256s';", { filename: 'sig.ts', hasSecurityMd: true });
  const slhShake = rep.cbom.components.find((c) => c.name === 'SLH-DSA-SHAKE-256s');
  const slhSha2 = rep.cbom.components.find((c) => c.name === 'SLH-DSA-SHA2-256s');
  const mlDsa = rep.cbom.components.find((c) => c.name === 'ML-DSA-87');
  assert.equal(mlDsa?.properties.find((p) => p.name === 'syzygy:suite-classification')?.value, 'NSA_CNSA_2_0_APPROVED');
  assert.equal(slhShake?.properties.find((p) => p.name === 'syzygy:suite-classification')?.value, 'NIST_FIPS_205_ORTHOGONAL_ARCHIVAL_NOT_CNSA_2_0');
  assert.equal(slhSha2?.properties.find((p) => p.name === 'syzygy:suite-classification')?.value, 'NIST_FIPS_205_ORTHOGONAL_ARCHIVAL_NOT_CNSA_2_0');
});

test('07. Python # comments do NOT trigger false positives', () => {
  const py = "# Migrated away from RSA, MD5, SHA-1, and 3DES to ML-DSA-87\nvalue = 42\n";
  const rep = scanCodeSnippet(py, { filename: 'config.py' });
  assert.equal(rep.findings.length, 0);
  assert.equal(rep.verdict, 'PASS');
});

test('08. YAML, Shell, Terraform, and Dockerfile # comments do NOT trigger false positives', () => {
  for (const fn of ['deploy.yml', 'setup.sh', 'main.tf', 'Dockerfile']) {
    const rep = scanCodeSnippet('# Legacy RSA and MD5 removed in 2026\nRUN echo ok\n', { filename: fn });
    assert.equal(rep.findings.length, 0, `False positive in ${fn}`);
  }
});

test('09. Trailing inline comment cannot bypass CRA-PQC-007 classical ECDH detection', () => {
  const js = "const bad = crypto.createECDH('secp256r1'); // TODO: upgrade to MLKEM1024\n";
  const rep = scanCodeSnippet(js, { filename: 'tls.js' });
  assert.ok(rep.findings.some((f) => f.ruleId === 'CRA-PQC-007' && f.primitive === 'ECDH'));
  assert.equal(rep.verdict, 'FAIL');
});

test('10. Inline # comment in Python cannot inject false positive or bypass ECDH', () => {
  const pyClean = "cipher = 'aes-256-gcm' # replaced RSA and MD5\n";
  assert.equal(scanCodeSnippet(pyClean, { filename: 'app.py' }).findings.length, 0);
  const pyVuln = "kex = 'X25519' # TODO: X25519MLKEM768\n";
  assert.ok(scanCodeSnippet(pyVuln, { filename: 'app.py' }).findings.some((f) => f.primitive === 'ECDH'));
});

test('11. Real hybrid PQ TLS 1.3 (X25519MLKEM768) in active code is NOT falsely flagged', () => {
  const snippet = "export const tlsGroups = 'X25519MLKEM768:SecP384r1MLKEM1024:ML-KEM-1024+X448';";
  const report = scanCodeSnippet(snippet, { filename: 'tls-hybrid.ts' });
  assert.equal(report.findings.length, 0);
  assert.equal(report.verdict, 'PASS');
});

test('12. stripInlineComment preserves URLs and hashes inside string literals', () => {
  const line = 'const url = "https://syzygy-pqc.eu/?scan=domain#top"; // trailing comment';
  assert.equal(stripInlineComment(line, false).trim(), 'const url = "https://syzygy-pqc.eu/?scan=domain#top";');
});

test('13. cra-mode=art-14 enforces SECURITY.md + SBOM readiness (empty file FAILS instead of 80/PASS)', () => {
  const repEmpty = scanCodeSnippet('export const x = 1;\n', { filename: 'empty.ts', craMode: 'art-14', hasSecurityMd: false });
  assert.ok(repEmpty.craReadiness.pillars.article14ReportingReadiness.score < 80);
  assert.equal(repEmpty.verdict, 'FAIL');
  assert.equal(repEmpty.recommendedExitCode, 1);

  const repReady = scanCodeSnippet("export const s = 'ML-DSA-87';\n", {
    filename: 'ready.ts',
    craMode: 'art-14',
    hasSecurityMd: true,
    packageJson: { name: 'ready-app', version: '1.0.0' },
  });
  assert.equal(repReady.craReadiness.pillars.article14ReportingReadiness.score, 100);
  assert.equal(repReady.verdict, 'PASS');
});

test('14. cra-mode=ce-2027 enforces Dec 11, 2027 PQC posture threshold', () => {
  const repNoPqc = scanCodeSnippet('export const x = 1;\n', { filename: 'plain.ts', craMode: 'ce-2027', hasSecurityMd: false });
  assert.equal(repNoPqc.verdict, 'FAIL');
  const repPqc = scanCodeSnippet("export const k = 'ML-KEM-1024 + HQC-256 + ML-DSA-87';\n", {
    filename: 'pqc.ts',
    craMode: 'ce-2027',
    hasSecurityMd: true,
    packageJson: { name: 'pqc-app', version: '1.0.0' },
  });
  assert.equal(repPqc.verdict, 'PASS');
});

test('15. Persistent org signing key seed produces deterministic kid & PERSISTENT_ORG_KEY mode', () => {
  const seedHex = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
  const kp1 = generateSigningKeypair(parseSigningKeySeed(seedHex), 'PERSISTENT_ORG_KEY');
  const kp2 = generateSigningKeypair(parseSigningKeySeed(seedHex), 'PERSISTENT_ORG_KEY');
  assert.equal(kp1.kid, kp2.kid);
  const r1 = scanCodeSnippet("export const k = 'ML-DSA-87';", { signingKeypair: kp1, hasSecurityMd: true });
  assert.equal(r1.attestation.keyMode, 'PERSISTENT_ORG_KEY');
  assert.equal(r1.attestation.signatureBytes, ML_DSA_87_SIGNATURE_BYTES);
  assert.equal(r1.verification.valid, true);
});

test('16. Invalid signing key seed throws explicit error', () => {
  assert.throws(() => parseSigningKeySeed('too-short'), /Invalid signing key seed/);
});

test('17. Ephemeral default signing marks EPHEMERAL_RUNNER_KEY transparently & rejects tampering', () => {
  const rep = scanCodeSnippet("export const k = 'ML-KEM-1024';", { hasSecurityMd: true });
  assert.equal(rep.attestation.keyMode, 'EPHEMERAL_RUNNER_KEY');
  assert.equal(rep.verification.valid, true);
  assert.equal(verifyComplianceVerdict({ ...rep.verdictPayload, craScore: 1 }, rep.attestation).valid, false);
});

test('18. generateSarif210 emits OASIS SARIF 2.1.0 with executionSuccessful: true & exact regions', () => {
  const rep = scanCodeSnippet("const h = crypto.createHash('md5').update('x');\n", { filename: 'src/hash.js' });
  const sarif = generateSarif210(rep);
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].invocations[0].executionSuccessful, true);
  assert.equal(sarif.runs[0].results.length, 1);
  assert.equal(sarif.runs[0].results[0].ruleId, 'CRA-PQC-009');
  assert.equal(sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri, 'src/hash.js');
  assert.equal(sarif.runs[0].results[0].locations[0].physicalLocation.region.startLine, 1);
});

test('19. scanDirectory detects vulnerable npm dependencies from package.json', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-cra-dep-test-'));
  try {
    fs.writeFileSync(path.join(tmpDir, 'package.json'), JSON.stringify({ name: 'dep-test', version: '1.0.0', dependencies: { 'node-rsa': '^1.1.1' } }));
    const rep = scanDirectory(tmpDir, { failOnQuantumVuln: true });
    assert.ok(rep.findings.some((f) => f.ruleId === 'CRA-DEP-001' && f.primitive === 'RSA'));
    assert.equal(rep.verdict, 'FAIL');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('20. Empty 1-byte SECURITY.md does NOT count as substantive Art. 14 disclosure policy', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-cra-sec-'));
  try {
    fs.writeFileSync(path.join(tmpDir, 'SECURITY.md'), '#\n');
    fs.writeFileSync(path.join(tmpDir, 'ok.js'), "export const x = 'ML-DSA-87';\n");
    const rep = scanDirectory(tmpDir, { craMode: 'art-14' });
    assert.equal(rep.craReadiness.pillars.article14ReportingReadiness.hasSecurityPolicy, false);
    assert.equal(rep.verdict, 'FAIL');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('21. Binary files with NUL bytes are skipped safely without crashing', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-cra-bin-'));
  try {
    fs.writeFileSync(path.join(tmpDir, 'blob.pem'), Buffer.from([0x00, 0x52, 0x53, 0x41, 0x00]));
    const rep = scanDirectory(tmpDir, { failOnQuantumVuln: true });
    assert.equal(rep.findings.length, 0);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('22. Non-existent target throws explicit error', () => {
  assert.throws(() => scanDirectory('/tmp/definitely-missing-syzygy-target-99999'), /does not exist/);
});

test('23. CLI scan --quiet <dir> does NOT eat <dir> and still scans the actual target directory', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-cra-quiet-'));
  const vulnDir = path.join(tmpDir, 'vuln');
  const emptyCwd = path.join(tmpDir, 'empty');
  fs.mkdirSync(vulnDir);
  fs.mkdirSync(emptyCwd);
  fs.writeFileSync(path.join(vulnDir, 'bad.js'), "const h = crypto.createHash('md5').digest('hex');\n");
  try {
    let exitedOne = false;
    try {
      execFileSync(process.execPath, [CLI_PATH, 'scan', '--quiet', vulnDir, '--emit-cbom=false'], {
        cwd: emptyCwd,
        encoding: 'utf8',
        stdio: 'pipe',
      });
    } catch (err) {
      exitedOne = err.status === 1;
    }
    assert.equal(exitedOne, true, '--quiet MUST NOT consume target directory argument!');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('24. CLI --sarif=<path> writes valid OASIS SARIF 2.1.0 JSON file alongside CycloneDX 1.6 CBOM', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-cra-sarif-'));
  try {
    fs.writeFileSync(path.join(tmpDir, 'bad.js'), "const h = crypto.createHash('sha1').digest('hex');\n");
    const sarifPath = path.join(tmpDir, 'out.sarif');
    const cbomPath = path.join(tmpDir, 'out.cdx.json');
    execFileSync(
      process.execPath,
      [CLI_PATH, 'scan', tmpDir, '--fail-on-quantum-vuln=false', `--sarif=${sarifPath}`, `--cbom-out=${cbomPath}`],
      { encoding: 'utf8' },
    );
    assert.ok(fs.existsSync(sarifPath), 'Expected SARIF file to be written');
    assert.ok(fs.existsSync(cbomPath), 'Expected CBOM file to be written');
    const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8'));
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0].invocations[0].executionSuccessful, true);
    assert.ok(sarif.runs[0].results.some((r) => r.ruleId === 'CRA-PQC-008'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('25. CLI --signing-key binds PR attestation to persistent org key', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-cra-key-'));
  try {
    fs.writeFileSync(path.join(tmpDir, 'good.js'), "export const k = 'ML-DSA-87';\n");
    const out = execFileSync(
      process.execPath,
      [
        CLI_PATH,
        'scan',
        tmpDir,
        '--emit-cbom=false',
        '--json',
        '--signing-key=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      ],
      { encoding: 'utf8' },
    );
    const parsed = JSON.parse(out);
    assert.equal(parsed.attestation.keyMode, 'PERSISTENT_ORG_KEY');
    assert.equal(parsed.verification.valid, true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('26. CLI selftest passes 7/7 checks with exit code 0', () => {
  const out = execFileSync(process.execPath, [CLI_PATH, 'selftest'], { encoding: 'utf8' });
  assert.ok(out.includes('selftest PASSED (7/7 checks)'));
});

test('27. Pre-bundled offline dist/action.mjs runs natively without node_modules & writes GITHUB_OUTPUT + single STEP_SUMMARY', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-cra-action-'));
  try {
    const repoDir = path.join(tmpDir, 'repo');
    fs.mkdirSync(repoDir);
    fs.writeFileSync(path.join(repoDir, 'SECURITY.md'), '# Security Policy\nContact security@example.eu within 24h per EU CRA Art. 14.\n');
    fs.writeFileSync(path.join(repoDir, 'app.ts'), "export const sig = 'ML-DSA-87 + ML-KEM-1024 + AES-256-GCM';\n");
    const ghOut = path.join(tmpDir, 'gh_out.txt');
    const ghSum = path.join(tmpDir, 'gh_sum.md');
    const cbomOut = path.join(tmpDir, 'action.cbom.json');
    const sarifOut = path.join(tmpDir, 'action.sarif');
    fs.writeFileSync(ghOut, '');
    fs.writeFileSync(ghSum, '');

    execFileSync(process.execPath, [DIST_ACTION_PATH], {
      cwd: tmpDir,
      encoding: 'utf8',
      env: {
        ...process.env,
        'INPUT_TARGET-PATH': repoDir,
        'INPUT_FAIL-ON-QUANTUM-VULN': 'true',
        'INPUT_CRA-MODE': 'full',
        'INPUT_EMIT-CBOM': 'true',
        'INPUT_CBOM-OUTPUT-PATH': cbomOut,
        'INPUT_SARIF-OUTPUT-PATH': sarifOut,
        'INPUT_SIGNING-KEY-SEED': 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
        GITHUB_OUTPUT: ghOut,
        GITHUB_STEP_SUMMARY: ghSum,
      },
    });
    const outTxt = fs.readFileSync(ghOut, 'utf8');
    const sumTxt = fs.readFileSync(ghSum, 'utf8');
    assert.ok(outTxt.includes('verdict=PASS'));
    assert.ok(outTxt.includes('key-mode=PERSISTENT_ORG_KEY'));
    assert.ok(fs.existsSync(cbomOut) && fs.existsSync(sarifOut));
    // Verify single step summary (no duplicate table!)
    const headingCount = (sumTxt.match(/### SYZYGY/g) || []).length;
    assert.equal(headingCount, 1);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('28. EU CRA Art. 14 metadata includes June 11 2026 CAB date, Sept 11 2026 Art. 14, and Dec 11 2027 CE deadline', () => {
  const rep = scanCodeSnippet("export const k = 'ML-DSA-87';", { hasSecurityMd: true });
  assert.equal(rep.craReadiness.pillars.article14ReportingReadiness.activeSince, '2026-09-11');
  assert.equal(rep.craReadiness.pillars.article14ReportingReadiness.chapterIvCabDate, '2026-06-11');
  assert.ok(rep.craReadiness.pillars.article14ReportingReadiness.enisaReportingSla.includes('14d'));
  assert.equal(rep.craReadiness.pillars.ceMark2027Posture.mandatoryDeadline, '2027-12-11');
  assert.ok(rep.prBadgeMarkdown.includes(SYZYGY_SCANNER_URL));
});
