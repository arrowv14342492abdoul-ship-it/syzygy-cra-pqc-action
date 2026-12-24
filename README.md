# `@syzygy-pqc/cra-pqc-action`

**Apache-2.0 Open-Core GitHub Action & CLI for EU Cyber Resilience Act (`Regulation (EU) 2024/2847`), NIST IR 8547 (Oct 27, 2026) & NSA CNSA 2.0 Post-Quantum Readiness.**

Built by **Syzygy Holdings B.V.** (Standalone EU Entity · Netherlands) & **Syzygy Defense, Inc.** (Standalone US Entity).

Live TLS 1.3 Post-Quantum Domain & Origin Scanner: **[https://syzygy-pqc.eu/?scan=domain](https://syzygy-pqc.eu/?scan=domain)**

---

## Capabilities

1. **Static Source-Code & Dependency Quantum Scanner** — Detects 10 classical / broken cryptographic families (`RSA`, `PKCS1`, `ECDSA`, `Ed25519`, `secp256k1`, `DH`, `ECDH`, `SHA-1`, `MD5`, `3DES`) with exact `file:line` coordinates, CWE tags, **NIST IR 8547 (Oct 27, 2026)** deprecation timelines, and **CNSA 2.0** remediation mappings (`ML-KEM-1024`, `ML-DSA-87`, `SLH-DSA-256s`, `AES-256-GCM`, `SHA-512 || SHA3-512`).
2. **CycloneDX 1.6 SBOM + CBOM Generator** — Reads `package.json` dependencies + detected cryptographic primitives and emits a spec-compliant CycloneDX 1.6 JSON document (`type: "cryptographic-asset"` with `cryptoProperties`, NIST quantum security levels, and `evidence.occurrences`).
3. **EU CRA (`Regulation (EU) 2024/2847`) Readiness Scorer** — Scores 3 statutory pillars:
   - **Annex I** — Essential Security-by-Design & State-of-the-Art Cryptography
   - **Article 14** — ENISA 24h Early Warning & 72h CSIRT Vulnerability Reporting Readiness (**live since Sept 11, 2026**)
   - **CE-Mark Conformity** — Full EU CRA Market Access & Cryptographic Agility Posture (**mandatory Dec 11, 2027**)
4. **FIPS 204 `ML-DSA-87` Signed PR Compliance Badges** — Signs every compliance verdict locally with real `@noble/post-quantum` FIPS 204 `ML-DSA-87` (4,627-byte signature over `SHA-512 || SHA3-512` transcript) and renders a clean Markdown PR badge linking to `https://syzygy-pqc.eu/?scan=domain`.
5. **Minimal Supply-Chain Footprint** — Depends **exclusively** on `@noble/post-quantum` and Node.js 22 built-ins (`node:crypto`, `node:fs`, `node:path`). 100% offline; zero source code ever leaves your CI runner.

---

## GitHub Action Usage

```yaml
name: EU CRA & Post-Quantum Gate
on: [pull_request, push]

jobs:
  cra-pqc-gate:
    runs-on: ubuntu-latest
    env:
      FORCE_JAVASCRIPT_ACTIONS_TO_NODE24: true
    steps:
      - uses: actions/checkout@v4
      - name: SYZYGY EU CRA & Post-Quantum CBOM Scan
        id: pqc
        uses: arrowv14342492abdoul-ship-it/syzygy-cra-pqc-action@v1
        with:
          target-path: '.'
          fail-on-quantum-vuln: 'true'
          cra-mode: 'full'
          emit-cbom: 'true'
          cbom-output-path: 'syzygy-cbom-cyclonedx-1.6.json'
```

---

## CLI Usage

```bash
# Run built-in selftest (vulnerable & PQC-hardened fixtures + CycloneDX 1.6 CBOM + ML-DSA-87 verify + exit-code gate)
node bin/cra-pqc-scan.mjs selftest

# Scan any directory locally and emit CycloneDX 1.6 SBOM+CBOM
node bin/cra-pqc-scan.mjs scan ./src --emit-cbom=true --cra-mode=full --fail-on-quantum-vuln=true
```

---

## Programmatic ESM Usage

```js
import {
  scanCodeSnippet,
  scanDirectory,
  verifyComplianceVerdict,
} from '@syzygy-pqc/cra-pqc-action';

const report = scanCodeSnippet(sourceCode, { filename: 'tls-config.ts', craMode: 'full' });
const verified = verifyComplianceVerdict(report.verdictPayload, report.attestation);
console.log(report.craReadiness.score, verified.valid, report.prBadgeMarkdown);
```

---

## License

Apache License 2.0
