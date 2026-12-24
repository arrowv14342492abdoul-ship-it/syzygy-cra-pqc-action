# Security Policy

## Supported Versions

`@syzygy-pqc/cra-pqc-action` is maintained under the Apache-2.0 open-source license by **Syzygy Holdings B.V. (Standalone EU Entity)** and **Syzygy Defense, Inc. (Standalone US Entity)**.

| Version | Supported | Notes |
| :--- | :--- | :--- |
| `1.0.x` | Yes | Current production release (10 quantum-vulnerable primitive detectors, CycloneDX 1.6 SBOM+CBOM, EU CRA 2024/2847 scorer, FIPS 204 ML-DSA-87 PR badge attestation) |
| `< 1.0` | No | Upgrade to `1.0.0` or later |

## Supply-Chain & Zero-Exfiltration Guarantees

1. **Single Audited Cryptographic Dependency**: Depends **only** on `@noble/post-quantum` (`^0.8.0`) and Node.js 22 standard library built-ins (`node:crypto`, `node:fs`, `node:path`). Zero network clients, zero telemetry SDKs, zero postinstall scripts.
2. **100% Offline Static Analysis**: All source-code scanning, `package.json` dependency inspection, CycloneDX 1.6 CBOM generation, EU CRA scoring, and FIPS 204 `ML-DSA-87` signing run strictly locally inside your workstation or CI runner. Zero source files or secrets are transmitted externally.
3. **Shell-Injection Hardened GitHub Action**: `action.yml` passes all untrusted workflow inputs (`target-path`, `cra-mode`, `cbom-output-path`) strictly via environment variables rather than inline shell interpolation.
4. **Timing-Safe Verification**: Dual-family (`SHA-512 || SHA3-512`) verdict transcript digest checks use `crypto.timingSafeEqual` alongside FIPS 204 `ML-DSA-87` signature verification.

## Reporting a Vulnerability

If you discover a security vulnerability, false negative in cryptographic primitive detection, CycloneDX 1.6 serialization flaw, or GitHub Action input-handling issue:

1. **Do NOT open a public GitHub issue** for unpatched security vulnerabilities.
2. Submit a private report via **GitHub Security Advisories** at:
   `https://github.com/arrowv14342492abdoul-ship-it/syzygy-cra-pqc-action/security/advisories/new`
3. Include:
   - Affected `@syzygy-pqc/cra-pqc-action` version and Node.js version
   - Minimal sanitized code snippet or `action.yml` reproduction case
4. In alignment with **EU CRA Article 14**, we acknowledge critical vulnerability reports within **24 hours** and target a regression-tested patch release within **72 hours**.
