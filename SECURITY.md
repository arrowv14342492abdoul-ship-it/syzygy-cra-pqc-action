# Security Policy (`@syzygy-pqc/cra-pqc-action`)

## Supported Versions

`@syzygy-pqc/cra-pqc-action` is maintained under the Apache-2.0 open-source license by **Syzygy Holdings B.V. (Standalone EU Entity)** and **Syzygy Defense, Inc. (Standalone US Entity)**.

| Version | Supported | Notes |
| :--- | :---: | :--- |
| `1.1.x` | Yes | Offline Node 24 pre-bundled Action (`dist/action.mjs`), strict CycloneDX 1.6 SBOM+CBOM, OASIS SARIF 2.1.0, comment-aware scanner, persistent `ML-DSA-87` org signing keys |
| `1.0.x` | Upgrade to `1.1.0` | Legacy composite Action |

## Supply-Chain & Zero-Exfiltration Guarantees

1. **Single Audited Cryptographic Dependency (`deps = 1`):** Depends **exclusively** on `@noble/post-quantum` (`^0.8.0`) and Node.js 22+/24 built-ins (`node:crypto`, `node:fs`, `node:path`).
2. **100% Offline Pre-Bundled Node 24 Action:** `action.yml` executes `dist/action.mjs` directly under `using: 'node24'` with `@noble/post-quantum` inlined — zero runtime `npm install` and zero outbound network traffic.
3. **Timing-Safe Verification:** Dual-family (`SHA-512 || SHA3-512`) verdict digest verification uses `crypto.timingSafeEqual` alongside FIPS 204 `ML-DSA-87` verification (`4,627 B`).

## Reporting a Vulnerability

Please report vulnerabilities privately to **`security@syzygy-pqc.eu`** or via GitHub Security Advisories at:
`https://github.com/arrowv14342492abdoul-ship-it/syzygy-cra-pqc-action/security/advisories/new`.
In alignment with **EU CRA Article 14**, critical reports are acknowledged within **24 hours**.
