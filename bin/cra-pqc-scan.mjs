#!/usr/bin/env node
/* SYZYGY_W87_LICENSE_PLG_HOOK */
import {
  resolveSyzygyLicense as __syzResolveLic,
  verifySyzygyLicenseOffline as __syzVerifyLic,
  formatCiAttestationBadge as __syzFmtBadge,
  emitProUpgradeCta as __syzEmitCta,
} from './_syzygyLicenseClient.mjs';
try {
  const __syzArgv = process.argv.slice(2);
  const __syzJson = __syzArgv.includes('--json') || __syzArgv.includes('--sarif') || __syzArgv.some((a) => a.startsWith('--format=json') || a.startsWith('--format=sarif'));
  const __syzQuiet = __syzArgv.includes('--quiet') || process.env.SYZYGY_QUIET === '1';
  const __syzLic = __syzResolveLic(__syzArgv, process.env);
  if (__syzLic.present && __syzLic.certificate) {
    const __syzV = __syzVerifyLic(__syzLic.certificate, { crlObj: __syzLic.crl, env: process.env });
    const __syzBadge = __syzFmtBadge(__syzV);
    if (__syzBadge && !__syzJson && !__syzQuiet) process.stderr.write(`${__syzBadge}\n`);
  }
  process.on('exit', (code) => {
    try {
      __syzEmitCta({ pkgSlug: 'cra-pqc-action', starterSkuId: 'syz-pqc-radar-mtc-starter-mo', cliffSlug: 'cnsa2-cra-nis2-jan1', quiet: __syzQuiet, jsonMode: __syzJson, exitCode: typeof code === 'number' ? code : 0 });
    } catch {}
  });
} catch {}
/* END_SYZYGY_W87_LICENSE_PLG_HOOK */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/cra-pqc-action v1.1.0 CLI Entrypoint
 *
 * Commands:
 *   cra-pqc-scan selftest
 *   cra-pqc-scan scan <dir> [--fail-on-quantum-vuln=true|false] [--cra-mode=full|annex-i|art-14|ce-2027]
 *                           [--emit-cbom=true|false] [--cbom-out=<path>] [--sarif=<path>]
 *                           [--signing-key=<64hex|b64url>] [--signing-key-env=<ENV>]
 *                           [--json] [--quiet] [--github-output] [--step-summary]
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  PACKAGE_NAME,
  PACKAGE_VERSION,
  SYZYGY_SCANNER_URL,
  generateSigningKeypair,
  parseSigningKeySeed,
  scanDirectory,
  verifyComplianceVerdict,
} from '../src/index.mjs';

const BOOLEAN_FLAGS = new Set(['json', 'quiet', 'github-output', 'step-summary', 'help', 'version']);

function parseBool(val, fallback) {
  if (val === undefined || val === null || val === '') return fallback;
  const s = String(val).trim().toLowerCase();
  if (s === 'true' || s === '1' || s === 'yes') return true;
  if (s === 'false' || s === '0' || s === 'no') return false;
  return fallback;
}

function parseFlags(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token.startsWith('--')) {
      const eq = token.indexOf('=');
      if (eq >= 0) {
        flags[token.slice(2, eq)] = token.slice(eq + 1);
      } else {
        const key = token.slice(2);
        const next = argv[i + 1];
        if (!BOOLEAN_FLAGS.has(key) && next && !next.startsWith('--')) {
          flags[key] = next;
          i += 1;
        } else {
          flags[key] = 'true';
        }
      }
    } else {
      positional.push(token);
    }
  }
  return { positional, flags };
}

function appendGithubOutput(outputs) {
  const outputPath = process.env.GITHUB_OUTPUT;
  if (!outputPath) return;
  const chunks = [];
  for (const [k, v] of Object.entries(outputs)) {
    const strVal = String(v ?? '');
    if (strVal.includes('\n')) {
      const delim = `SYZ_EOF_${Date.now()}_${Math.random().toString(16).slice(2, 8)}`;
      chunks.push(`${k}<<${delim}\n${strVal}\n${delim}\n`);
    } else {
      chunks.push(`${k}=${strVal}\n`);
    }
  }
  fs.appendFileSync(outputPath, chunks.join(''), 'utf8');
}

function appendGithubStepSummary(markdown) {
  const summaryPath = process.env.GITHUB_STEP_SUMMARY;
  if (!summaryPath) return;
  fs.appendFileSync(summaryPath, `\n${markdown}\n`, 'utf8');
}

function runSelftest() {
  console.log(`=== ${PACKAGE_NAME} v${PACKAGE_VERSION} Self-Test ===`);
  const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'syzygy-cra-pqc-selftest-'));
  let failures = 0;

  const assertStep = (label, condition, detail = '') => {
    if (condition) {
      console.log(`  [PASS] ${label}${detail ? ` (${detail})` : ''}`);
    } else {
      failures += 1;
      console.error(`  [FAIL] ${label}${detail ? ` (${detail})` : ''}`);
    }
  };

  try {
    const vulnDir = path.join(tmpBase, 'legacy-vuln-repo');
    fs.mkdirSync(vulnDir, { recursive: true });
    fs.writeFileSync(
      path.join(vulnDir, 'package.json'),
      JSON.stringify({ name: 'fixture-legacy-banking-api', version: '1.2.0', dependencies: { 'node-rsa': '^1.1.1', md5: '^2.3.0' } }, null, 2),
      'utf8',
    );
    fs.writeFileSync(
      path.join(vulnDir, 'legacy_crypto.mjs'),
      [
        "import crypto from 'node:crypto';",
        "export const key = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });",
        "export const pad = crypto.constants.RSA_PKCS1_PADDING;",
        "export const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });",
        "export const ed = crypto.generateKeyPairSync('ed25519');",
        "export const curve = 'secp256k1';",
        "export const dh = crypto.createDiffieHellman(2048);",
        "export const ecdh = crypto.createECDH('secp384r1'); // TODO: MLKEM1024",
        "export const h1 = crypto.createHash('sha1').update('legacy').digest('hex');",
        "export const h2 = crypto.createHash('md5').update('legacy').digest('hex');",
        "export const cipherAlg = 'des-ede3-cbc';",
      ].join('\n'),
      'utf8',
    );

    const vulnReport = scanDirectory(vulnDir, { failOnQuantumVuln: true, craMode: 'full' });
    const detectedSet = new Set(vulnReport.summary.vulnerablePrimitivesDetected);
    const expectedAll10 = ['RSA', 'PKCS1', 'ECDSA', 'Ed25519', 'secp256k1', 'DH', 'ECDH', 'SHA-1', 'MD5', '3DES'];
    assertStep('Detects all 10 quantum-vulnerable primitive families (incl. ECDH w/ trailing comment)', expectedAll10.every((p) => detectedSet.has(p)));
    assertStep('Triggers CI exit-code gate (recommendedExitCode === 1)', vulnReport.verdict === 'FAIL' && vulnReport.recommendedExitCode === 1);
    assertStep('CycloneDX 1.6 SBOM+CBOM & OASIS SARIF 2.1.0 emitted cleanly', vulnReport.cbom.specVersion === '1.6' && vulnReport.sarif.version === '2.1.0' && vulnReport.sarif.runs[0].invocations[0].executionSuccessful === true);
    assertStep('FIPS 204 ML-DSA-87 (4,627 B) badge signature verifies cleanly', vulnReport.attestation.signatureBytes === 4627 && vulnReport.verification.valid === true);

    const tamperedPayload = { ...vulnReport.verdictPayload, verdict: 'PASS', craScore: 100 };
    assertStep('ML-DSA-87 verifier rejects tampered score', verifyComplianceVerdict(tamperedPayload, vulnReport.attestation).valid === false);

    const safeDir = path.join(tmpBase, 'pqc-hardened-repo');
    fs.mkdirSync(safeDir, { recursive: true });
    fs.writeFileSync(path.join(safeDir, 'package.json'), JSON.stringify({ name: 'fixture-syzygy-pqc-service', version: '2.0.0', dependencies: { '@noble/post-quantum': '^0.8.0' } }, null, 2), 'utf8');
    fs.writeFileSync(path.join(safeDir, 'SECURITY.md'), '# Security Policy\nEU CRA Art. 14 24h ENISA reporting active.\n', 'utf8');
    fs.writeFileSync(path.join(safeDir, 'safe_comment.py'), '# Migrated off RSA and MD5 to ML-DSA-87\nvalue = 1\n', 'utf8');
    fs.writeFileSync(
      path.join(safeDir, 'pqc_hardened.mjs'),
      [
        "import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';",
        "import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';",
        "import { slh_dsa_shake_256s } from '@noble/post-quantum/slh-dsa.js';",
        "export const suite = 'ML-KEM-1024 + HQC-256 + ML-DSA-87 + SLH-DSA-SHAKE-256s + aes-256-gcm + sha512 + sha3-512';",
      ].join('\n'),
      'utf8',
    );
    const safeReport = scanDirectory(safeDir, { failOnQuantumVuln: true, craMode: 'full' });
    assertStep('PQC-hardened fixture (incl. Python # comments) passes cleanly', safeReport.verdict === 'PASS' && safeReport.recommendedExitCode === 0 && safeReport.craReadiness.score >= 95);
    assertStep('Markdown PR badge links to syzygy-pqc.eu/?scan=domain', safeReport.prBadgeMarkdown.includes(SYZYGY_SCANNER_URL));
  } finally {
    fs.rmSync(tmpBase, { recursive: true, force: true });
  }

  if (failures === 0) {
    console.log(`\n[PASS] ${PACKAGE_NAME} v${PACKAGE_VERSION} selftest PASSED (7/7 checks)!`);
    process.exit(0);
  }
  console.error(`\n[FAIL] ${PACKAGE_NAME} selftest failed with ${failures} error(s).`);
  process.exit(1);
}

function runScan(positional, flags) {
  const targetDir = positional[0] || '.';
  const failOnQuantumVuln = parseBool(flags['fail-on-quantum-vuln'], true);
  const craMode = String(flags['cra-mode'] || 'full');
  const emitCbom = parseBool(flags['emit-cbom'], true);
  const cbomOut = String(flags['cbom-out'] || 'syzygy-cbom-cyclonedx-1.6.json');
  const sarifOutRaw = flags.sarif || flags['sarif-out'] || '';
  const sarifOut = typeof sarifOutRaw === 'string' && sarifOutRaw !== 'true' ? sarifOutRaw : sarifOutRaw === 'true' ? 'syzygy-cra-pqc.sarif' : '';
  const jsonOutput = parseBool(flags.json, false);
  const quiet = parseBool(flags.quiet, false);
  const writeGithubOutput = parseBool(flags['github-output'], false);
  const writeStepSummary = parseBool(flags['step-summary'], false);

  const signingEnvName = typeof flags['signing-key-env'] === 'string' ? flags['signing-key-env'] : 'SYZYGY_SIGNING_KEY_SEED';
  const rawSeed = (typeof flags['signing-key'] === 'string' && flags['signing-key'] !== 'true' ? flags['signing-key'] : '') || process.env[signingEnvName] || '';
  let signingKeypair;
  if (rawSeed) {
    signingKeypair = generateSigningKeypair(parseSigningKeySeed(rawSeed), 'PERSISTENT_ORG_KEY');
  }

  const report = scanDirectory(targetDir, { failOnQuantumVuln, craMode, signingKeypair });
  let emittedCbomPath = '';
  let emittedSarifPath = '';

  if (emitCbom) {
    const resolvedOut = path.resolve(cbomOut);
    fs.mkdirSync(path.dirname(resolvedOut), { recursive: true });
    fs.writeFileSync(resolvedOut, `${JSON.stringify(report.cbom, null, 2)}\n`, 'utf8');
    emittedCbomPath = resolvedOut;
  }

  if (sarifOut) {
    const resolvedSarif = path.resolve(sarifOut);
    fs.mkdirSync(path.dirname(resolvedSarif), { recursive: true });
    fs.writeFileSync(resolvedSarif, `${JSON.stringify(report.sarif, null, 2)}\n`, 'utf8');
    emittedSarifPath = resolvedSarif;
  }

  if (writeGithubOutput) {
    appendGithubOutput({
      verdict: report.verdict,
      'cra-score': report.craReadiness.score,
      'cra-grade': report.craReadiness.grade,
      'findings-count': report.summary.findingsCount,
      'critical-high-count': report.summary.criticalHighCount,
      'cbom-path': emittedCbomPath,
      'sarif-path': emittedSarifPath,
      'key-mode': report.attestation.keyMode,
      'signature-kid': report.attestation.kid,
      'signature-b64url': report.attestation.signatureB64Url,
      'badge-markdown': report.prBadgeMarkdown,
    });
  }

  if (writeStepSummary) {
    appendGithubStepSummary(report.prBadgeMarkdown);
  }

  if (jsonOutput) {
    console.log(JSON.stringify({ ...report, cbomPath: emittedCbomPath, sarifPath: emittedSarifPath }, null, 2));
  } else if (!quiet) {
    console.log(report.prBadgeMarkdown);
    if (emittedCbomPath) console.log(`\nCycloneDX 1.6 SBOM+CBOM written to: ${emittedCbomPath}`);
    if (emittedSarifPath) console.log(`OASIS SARIF 2.1.0 written to: ${emittedSarifPath}`);
    console.log(
      `Verdict: ${report.verdict} | EU CRA (${report.craReadiness.craMode}) Score: ${report.craReadiness.score}/100 (${report.craReadiness.grade}) | ML-DSA-87 (${report.attestation.keyMode}): ${report.verification.valid} | Gate Exit Code: ${report.recommendedExitCode}`,
    );
  }

  process.exit(report.recommendedExitCode);
}

const args = process.argv.slice(2);
const cmd = args[0] || '--help';

if (cmd === '-v' || cmd === '--version') {
  console.log(PACKAGE_VERSION);
  process.exit(0);
}

if (cmd === 'selftest') {
  runSelftest();
} else if (cmd === 'scan') {
  const { positional, flags } = parseFlags(args.slice(1));
  runScan(positional, flags);
} else {
  console.log(`${PACKAGE_NAME} v${PACKAGE_VERSION} (Apache-2.0 EU CRA & Post-Quantum CBOM Scanner)
Usage:
  cra-pqc-scan selftest
  cra-pqc-scan scan <dir> [--fail-on-quantum-vuln=true|false] [--cra-mode=full|annex-i|art-14|ce-2027] [--emit-cbom=true|false] [--cbom-out=<path>] [--sarif=<path>] [--signing-key=<seed>] [--json] [--quiet]
`);
}
