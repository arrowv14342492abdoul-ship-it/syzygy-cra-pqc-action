/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pre-bundled Node 24 GitHub Action Entrypoint (`using: 'node24'`, `main: 'dist/action.mjs'`).
 * Runs 100% offline with `@noble/post-quantum` inlined — ZERO runtime `npm install`!
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  generateSigningKeypair,
  parseSigningKeySeed,
  scanDirectory,
} from './index.mjs';

function parseBool(val, fallback) {
  if (val === undefined || val === null || val === '') return fallback;
  const s = String(val).trim().toLowerCase();
  if (s === 'true' || s === '1' || s === 'yes') return true;
  if (s === 'false' || s === '0' || s === 'no') return false;
  return fallback;
}

function getInput(name, fallback = '') {
  const envKey = `INPUT_${name.replace(/ /g, '_').toUpperCase()}`;
  const val = process.env[envKey];
  return val !== undefined && val !== '' ? val.trim() : fallback;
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

function main() {
  const targetPath = getInput('target-path', '.');
  const failOnQuantumVuln = parseBool(getInput('fail-on-quantum-vuln', 'true'), true);
  const craMode = getInput('cra-mode', 'full');
  const emitCbom = parseBool(getInput('emit-cbom', 'true'), true);
  const cbomOut = getInput('cbom-output-path', 'syzygy-cbom-cyclonedx-1.6.json');
  const sarifOut = getInput('sarif-output-path', '');
  const rawSeed = getInput('signing-key-seed', '') || process.env.SYZYGY_SIGNING_KEY_SEED || '';

  let signingKeypair;
  if (rawSeed) {
    signingKeypair = generateSigningKeypair(parseSigningKeySeed(rawSeed), 'PERSISTENT_ORG_KEY');
  }

  const report = scanDirectory(targetPath, {
    failOnQuantumVuln,
    craMode,
    signingKeypair,
  });

  let emittedCbomPath = '';
  if (emitCbom) {
    const resolvedCbom = path.resolve(cbomOut);
    fs.mkdirSync(path.dirname(resolvedCbom), { recursive: true });
    fs.writeFileSync(resolvedCbom, `${JSON.stringify(report.cbom, null, 2)}\n`, 'utf8');
    emittedCbomPath = resolvedCbom;
  }

  let emittedSarifPath = '';
  if (sarifOut) {
    const resolvedSarif = path.resolve(sarifOut);
    fs.mkdirSync(path.dirname(resolvedSarif), { recursive: true });
    fs.writeFileSync(resolvedSarif, `${JSON.stringify(report.sarif, null, 2)}\n`, 'utf8');
    emittedSarifPath = resolvedSarif;
  }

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

  // Single unified Step Summary (fixes Wave 87 duplicate summary bug!)
  appendGithubStepSummary(report.prBadgeMarkdown);

  console.log(report.prBadgeMarkdown);
  if (emittedCbomPath) console.log(`CycloneDX 1.6 SBOM+CBOM written to: ${emittedCbomPath}`);
  if (emittedSarifPath) console.log(`OASIS SARIF 2.1.0 written to: ${emittedSarifPath}`);
  console.log(
    `Verdict: ${report.verdict} | EU CRA (${report.craReadiness.craMode}) Score: ${report.craReadiness.score}/100 (${report.craReadiness.grade}) | ML-DSA-87 (${report.attestation.keyMode}): ${report.verification.valid}`,
  );

  process.exit(report.recommendedExitCode);
}

main();
