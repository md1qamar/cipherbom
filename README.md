<p align="center">
  <img src="./docs/images/hero-banner.png" alt="cipherbom — Zero-LLM CycloneDX 1.6 CBOM Generator, ASN.1 Key Inspector, and Quantum/Lattice Agility Gate" width="100%" />
</p>

<p align="center">
  <strong>Zero-LLM Cryptographic Bill of Materials (CycloneDX 1.6 CBOM), quantum &amp; lattice exposure analyzer, ASN.1 PEM/JWK/SSH inspector, and deterministic crypto-agility gate.</strong>
</p>

<p align="center">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-2563eb?style=flat-square" alt="License: MIT" /></a>
  <a href="https://nodejs.org/"><img src="https://img.shields.io/badge/node-%3E%3D20-16a34a?style=flat-square" alt="Node.js >= 20" /></a>
  <a href="#cyclonedx-16-cbom-output"><img src="https://img.shields.io/badge/CycloneDX-1.6_CBOM-4f46e5?style=flat-square" alt="CycloneDX 1.6 CBOM" /></a>
  <a href="#ci--github-code-scanning"><img src="https://img.shields.io/badge/SARIF-2.1.0-0284c7?style=flat-square" alt="SARIF 2.1.0" /></a>
  <a href="./SKILL.md"><img src="https://img.shields.io/badge/Agent_Skills-SKILL.md-111827?style=flat-square" alt="Agent Skills Standard" /></a>
  <a href="#architecture"><img src="https://img.shields.io/badge/paid_APIs-0-059669?style=flat-square" alt="Zero Paid APIs" /></a>
</p>

<p align="center">
  <a href="#quick-start">Quick Start</a> ·
  <a href="#live-walkthrough">Live Demo</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#risk--exposure-taxonomy">Risk Taxonomy</a> ·
  <a href="#pr-diff--ci-gate">PR Diff &amp; CI</a> ·
  <a href="#cli-reference">CLI Reference</a> ·
  <a href="#programmatic-api">API</a>
</p>

---

## Why `cipherbom`?

Cryptographic debt enters modern repositories faster than manual security reviews can catch it — both from legacy modules and from AI coding agents generating auth, token, and TLS boilerplate. Meanwhile, advances in quantum and lattice cryptanalysis make **cryptographic visibility and agility** non-negotiable.

`cipherbom` closes four critical gaps with **zero LLM calls, zero network requests, and zero paid credentials**:

1. **Immediate Classical Breaks** — Catches `MD5`, `SHA-1`, `AES-ECB`, `DES`/`3DES`, `RC4`, `RSA < 2048`, `crypto.createCipher()`, static IVs/salts, JWT `alg: "none"`, raw `SHA-256` password hashes, and `Math.random()` inside security-sensitive scopes (`token`, `otp`, `nonce`, `session`, `csrf`, `apiKey`).
2. **Harvest-Now-Decrypt-Later (HNDL) Exposure** — Identifies classical `ECDH`, `X25519`, `DH`, and `RSA-OAEP` key exchanges plus TLS 1.2-only or non-hybrid Nginx/Envoy configurations whose captured traffic can be decrypted later.
3. **Standalone Lattice & Agility Risk** — Flags standalone lattice schemes (`ML-KEM`, `ML-DSA`, `Falcon`, `NTRU`) lacking classical+PQ hybrid pairing (`X25519MLKEM768`), as well as scattered hardcoded cipher literals that prevent rapid algorithm rotation.
4. **Key Material & PR Regression Blindness** — Decodes raw ASN.1 DER OIDs and bit lengths inside `.pem`, `.crt`, `.jwk`, and OpenSSH `.pub` files, flags accidentally committed private keys, and blocks PRs that introduce cryptographic regressions via `cipherbom diff`.

---

## Live Walkthrough

<p align="center">
  <img src="./docs/images/cli-demo.gif" alt="cipherbom CLI Walkthrough — Audit, PR Regression Diff, CycloneDX 1.6 CBOM Export, and Self-Scan Gate" width="100%" />
</p>

---

## Architecture

<p align="center">
  <img src="./docs/images/architecture-pipeline.svg" alt="cipherbom Deterministic Zero-LLM Analysis Pipeline" width="100%" />
</p>

Every run executes a deterministic three-stage pipeline across source code, key artifacts, infrastructure configs, and dependency manifests:

| Module | Responsibility |
| --- | --- |
| [`src/astScanner.ts`](./src/astScanner.ts) | Uses the TypeScript Compiler API (`typescript`) to resolve local `const` bindings and object literals across `node:crypto`, WebCrypto (`crypto.subtle`), `jsonwebtoken`/`jose`, password hashing chains, static IV/salt literals, and security-scoped `Math.random()` calls. |
| [`src/asn1.ts`](./src/asn1.ts) | Pure TypeScript ASN.1 BER/DER TLV parser and OID decoder inspecting X.509 certificates, SPKI/PKCS#8 keys (`RSA`, `EC`, `Ed25519`, `ML-KEM`, `ML-DSA`, `SLH-DSA`), private key leaks, JWK/JWKS, and OpenSSH wire-format RSA modulus bit lengths. |
| [`src/configScanner.ts`](./src/configScanner.ts) | Comment-aware scanners for Python (`hashlib`, `PyCryptodome`, `cryptography`, `random`), Go (`crypto/*`, `tls.Config`, `InsecureSkipVerify`, `math/rand`), Nginx/Apache/Envoy TLS configs (`ssl_protocols`, `ssl_ciphers`, `ssl_ecdh_curve`), and dependency manifests. |
| [`src/catalog.ts`](./src/catalog.ts) | Canonical algorithm normalizer, OID dictionary, dependency catalog, and camelCase/snake_case security identifier tokenizer (`hasSecurityContextToken`). |
| [`src/scanner.ts`](./src/scanner.ts) | `.gitignore`-aware workspace walker, `.cipherbom.json` loader, `0–100` Crypto-Agility scoring engine (`Grade A–F`), and policy gate evaluator (`PASS` / `WARN` / `FAIL`). |
| [`src/cbom.ts`](./src/cbom.ts) | Deterministic **CycloneDX 1.6 CBOM** builder (`buildCycloneDxCbom`) and multiset CBOM regression differ (`diffCboms`). |
| [`src/formatters.ts`](./src/formatters.ts) | Terminal (`pretty`), structured `json`, CycloneDX `cbom`, GitHub Code Scanning `sarif` (2.1.0), and `markdown` PR summary formatters. |
| [`src/cli.ts`](./src/cli.ts) | Zero-dependency CLI entry point exposing `scan`, `gate`, `inspect`, `diff`, and `init`. |

---

## Risk & Exposure Taxonomy

<p align="center">
  <img src="./docs/images/exposure-matrix.svg" alt="Cryptographic Risk and Quantum-Agility Spectrum" width="100%" />
</p>

`cipherbom` calculates a deterministic **0–100 Crypto-Agility Score** (`Grade A` >= 90, `B` >= 75, `C` >= 60, `D` >= 40, `F` < 40) from categorized penalty buckets:

| Exposure Class | Representative Findings | Risk Tier | Score Penalty (Capped) |
| --- | --- | --- | --- |
| `BROKEN_CLASSICAL` (Keys) | Committed private PEM (`PRIVATE KEY`, `RSA PRIVATE KEY`) or private JWK | `CRITICAL` | `-25` / finding (max `50`) |
| `BROKEN_CLASSICAL` (Primitives) | `MD5`, `SHA-1`, `AES-ECB`, `DES`/`3DES`, `RC4`, `RSA < 2048`, JWT `alg: "none"`, `createCipher`, static IV/salt, weak PRNG, `TLS < 1.2`, `InsecureSkipVerify` | `CRITICAL` / `HIGH` | `-15` / finding (max `45`) |
| `SHOR_VULNERABLE_KEX` | `ECDH`, `X25519`, `DH`, `RSA-OAEP`, TLS 1.2-only or classical-only `ssl_ecdh_curve` | `HIGH` | `-8` / finding (max `24`) |
| `SHOR_VULNERABLE_SIG` | `RSA >= 2048`, `ECDSA` (`P-256`/`P-384`), `Ed25519`, JWT `RS256`/`ES256`/`EdDSA` | `MEDIUM` / `HIGH` | `-4` / finding (max `16`) |
| `LATTICE_EXPOSED` | Standalone `ML-KEM`, `ML-DSA`, `Falcon`, `NTRU` without classical+PQ hybrid | `MEDIUM` | `-4` / finding (max `12`) |
| `NON_AGILE` | Multiple hardcoded crypto calls without centralized policy/suite abstraction | `MEDIUM` | `-3` / agility issue (max `15`) |
| `HYBRID_AGILE` / `QUANTUM_SAFE` | `X25519MLKEM768`, `SLH-DSA`, `AES-256-GCM`, `ChaCha20-Poly1305`, `SHA-256`/`SHA-3`, `Argon2id` | `SAFE` | `0` |

---

## PR Diff & CI Gate

<p align="center">
  <img src="./docs/images/pr-diff-workflow.svg" alt="Pull Request CBOM Diff Regression Gate Workflow" width="100%" />
</p>

### CI & GitHub Code Scanning

Drop `.github/workflows/cipherbom.yml` into any repository to publish SARIF alerts to GitHub Security and block PR regressions:

```yaml
name: Crypto Agility Gate

on: [pull_request]

jobs:
  cipherbom:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - run: npm ci && npm run build
      - run: npx cipherbom gate . --ignore-tests --fail-on critical --format sarif --out cipherbom.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: cipherbom.sarif
```

### Policy Configuration (`.cipherbom.json`)

Generate a starter configuration with `cipherbom init`:

```json
{
  "failOn": "critical",
  "minScore": 0,
  "requireHybrid": false,
  "ignoreTests": true,
  "ignorePaths": [],
  "ignoreRules": []
}
```

---

## Quick Start

```bash
git clone https://github.com/md1qamar/cipherbom.git
cd cipherbom
npm install
npm run build
```

### 1. Run the policy gate on this repository

```bash
node dist/cli.js gate . --ignore-tests --no-color
```

<details>
<summary>Verified CLI output: Self-scan gate passes (100/100, Grade A)</summary>

```text
cipherbom v0.1.0 :: PASS (Crypto-Agility Score 100/100, Grade A)
Scanned 12 file(s) in cipherbom
Posture: broken=0, shor-kex=0, shor-sig=0, lattice-only=0, non-agile=0, hybrid-agile=0, quantum-safe=1
Risk counts: CRITICAL=0, HIGH=0, MEDIUM=0, LOW=0, SAFE=1

Findings (1):
  [SAFE] CB-HASH-MODERN :: SHA-2/SHA-3 (QUANTUM_SAFE, HNDL=NONE)
    at src/cbom.ts:13:15 [ast-ts]
    evidence: crypto.createHash("sha256") detected via TS AST.
    fix: Modern cryptographic hash/MAC; ensure KDF (Argon2id/scrypt) is used instead of raw hashing for passwords.
```

</details>

### 2. Audit a mixed codebase (`--format markdown`)

<details>
<summary>Verified Markdown report on a sample app with ECB, static IV, ECDH P-256, and hybrid Nginx TLS</summary>

> ## cipherbom Verification Report — **FAIL** (53/100, Grade D)
>
> Scanned **2** file(s). Unique algorithms: `AES-128-ECB`, `ECDH-P256`, `HARDCODED-CRYPTO-POLICY`, `STATIC-IV`, `X25519MLKEM768`.
>
> | Quantum / Cryptanalytic Exposure | Count |
> | --- | ---: |
> | Broken Classical (MD5/SHA-1/ECB/DES/RC4/Weak PRNG/Leaked Key) | 2 |
> | Shor-Vulnerable Key Exchange (HNDL Risk) | 1 |
> | Shor-Vulnerable Signatures (RSA/ECDSA/Ed25519) | 0 |
> | Standalone Lattice PQC (Needs Hybrid/Agility) | 0 |
> | Non-Agile Hardcoded Policy | 1 |
> | Hybrid Agile (e.g., X25519MLKEM768) | 1 |
> | Quantum-Safe Symmetric / Hash / SLH-DSA | 0 |
>
> ### Gate Policy Failures
>
> - 2 CRITICAL finding(s) violate failOn=critical
>
> | Risk | Rule | Algorithm | Exposure | Location | Remediation |
> | --- | --- | --- | --- | --- | --- |
> | **CRITICAL** | `CB-CIPHER-ECB` | AES-128-ECB | BROKEN_CLASSICAL | `src/auth.ts:4` | ECB mode leaks plaintext block patterns deterministically. Replace with AES-256-GCM or ChaCha20-Poly1305. |
> | **CRITICAL** | `CB-STATIC-IV` | STATIC-IV | BROKEN_CLASSICAL | `src/auth.ts:4` | Generate a fresh cryptographic random IV/nonce per encryption operation using crypto.randomBytes(12) (GCM) or 16 (CBC). |
> | **HIGH** | `CB-SHOR-KEX` | ECDH-P256 | SHOR_VULNERABLE_KEX | `src/auth.ts:7` | Adopt hybrid X25519MLKEM768 key exchange behind an agile key-agreement interface. |
> | **MEDIUM** | `CB-AGILITY-MISSING-PROVIDER` | HARDCODED-CRYPTO-POLICY | NON_AGILE | `src/auth.ts:1` | Extract algorithm selection into a centralized cryptoPolicy / cipherSuite provider so RSA, ECC, or Lattice schemes can rotate cleanly via configuration. |
> | **SAFE** | `CB-HYBRID-KEM` | X25519MLKEM768 | HYBRID_AGILE | `infra/nginx.conf:3` | Keep hybrid group order ahead of classical X25519/P-256 fallback. |

</details>

### 3. CycloneDX 1.6 CBOM Output

```bash
node dist/cli.js scan . --ignore-tests --format cbom --out .cipherbom/baseline.cbom.json
```

<details>
<summary>Verified CycloneDX 1.6 CBOM JSON snippet</summary>

```json
{
  "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:d0563c40-b839-4290-876d-f35435dd06c4",
  "version": 1,
  "metadata": {
    "tools": {
      "components": [{ "type": "application", "name": "cipherbom", "version": "0.1.0" }]
    },
    "component": { "type": "application", "name": "cipherbom", "bom-ref": "app:cipherbom" },
    "properties": [
      { "name": "cipherbom:score", "value": "100" },
      { "name": "cipherbom:grade", "value": "A" },
      { "name": "cipherbom:verdict", "value": "PASS" }
    ]
  },
  "components": [
    {
      "type": "cryptographic-asset",
      "bom-ref": "crypto:CB-HASH-MODERN:src/cbom.ts:13:SHA-2/SHA-3",
      "name": "SHA-2/SHA-3",
      "cryptoProperties": {
        "assetType": "algorithm",
        "algorithmProperties": { "primitive": "hash" }
      },
      "evidence": {
        "occurrences": [
          {
            "location": "src/cbom.ts",
            "line": 13,
            "additionalContext": "crypto.createHash(\"sha256\") detected via TS AST."
          }
        ]
      }
    }
  ]
}
```

</details>

---

## CLI Reference

| Command | Description |
| --- | --- |
| `cipherbom scan [dir]` | Scan codebase, PEM/JWK/SSH keys, TLS configs, and dependency manifests. |
| `cipherbom gate [dir]` | Evaluate policy thresholds (`--fail-on`, `--min-score`, `--require-hybrid`) and exit `1` on failure. |
| `cipherbom inspect <file>` | Deep-inspect a single certificate, key file (PEM/JWK/OpenSSH), TLS config, or source file. |
| `cipherbom diff <base.cbom.json> [target]` | Compare a baseline CBOM against a workspace or target CBOM (`--fail-on-regression`). |
| `cipherbom init [dir]` | Create a starter `.cipherbom.json` policy file. |

**Flags**: `--format <pretty|json|cbom|sarif|markdown>`, `--out <file>`, `--fail-on <critical|high|medium|broken|shor-kex|lattice|none>`, `--min-score <0-100>`, `--require-hybrid`, `--ignore-tests`, `--fail-on-regression`, `--no-color`, `-h`/`--help`, `-v`/`--version`.

---

## Detection Coverage Matrix

| Surface | Inspected Targets & Rules |
| --- | --- |
| **TypeScript / JavaScript AST** | `node:crypto` (`createHash`, `createHmac`, `createCipher`/`createCipheriv`, `generateKeyPair*`, `createECDH`, `pbkdf2*`, `scrypt*`), `crypto.subtle.*`, `jsonwebtoken`/`jose` (`alg: "none"`, weak secrets), local `const` binding resolution, static IV/salt literals, raw password hashing, `Math.random()` in security contexts, `@noble/post-quantum` / `mlkem` |
| **ASN.1 / PEM / JWK / SSH** | Pure DER TLV & OID decoder for X.509 certificates, SPKI/PKCS#8 (`RSA` bit lengths, `P-256`/`P-384`/`secp256k1`, `Ed25519`, `X25519`, `ML-KEM-512/768/1024`, `ML-DSA-44/65/87`, `SLH-DSA`), exposed private PEMs, JWK/JWKS private fields & RSA `n` bit sizes, OpenSSH `ssh-rsa` wire modulus extraction |
| **Python & Go** | Python `hashlib`, `Crypto.Cipher`/`Cryptodome` (`MODE_ECB`, `DES`, `DES3`, `ARC4`), `rsa.generate_private_key(key_size=...)`, `random.*` in auth functions, `oqs`/`pqcrypto`; Go `crypto/*` imports, `rsa.GenerateKey`, `tls.VersionTLS10`/`11`, `InsecureSkipVerify: true`, `math/rand` |
| **TLS / Nginx / Envoy Configs** | `ssl_protocols` / `SSLProtocol` (`SSLv3`, `TLSv1`, `TLSv1.1`, missing `TLSv1.3`), `ssl_ciphers` (`RC4`, `3DES`, `DES`, `MD5`, `NULL`, `EXPORT`), `ssl_ecdh_curve` (`X25519MLKEM768` hybrid readiness) |
| **Dependency Manifests** | `package.json`, `requirements.txt`, `pyproject.toml`, `go.mod`, `Cargo.toml` (`node-rsa`, `crypto-js`, `elliptic`, `jsonwebtoken`, `jose`, `@noble/curves`, `@noble/post-quantum`, `mlkem`, `pycryptodome`, `cryptography`, `pqcrypto`, `circl`, `pqcrypto-sphincsplus`) |

---

## Programmatic API

```ts
import {
  buildCycloneDxCbom,
  diffCboms,
  formatReport,
  scanWorkspace,
} from 'cipherbom';

const report = scanWorkspace('.', { ignoreTests: true, failOn: 'critical' });
const cbom = buildCycloneDxCbom(report);
const sarif = formatReport(report, 'sarif', false);
```

---

## Agent Skill Integration (`SKILL.md`)

`cipherbom` includes an open-standard [`SKILL.md`](./SKILL.md) compatible with **Antigravity**, **Claude Code**, **Cursor**, and **Codex** so coding agents audit cryptographic primitives, key files, and TLS policies before completing tasks.

---

## License

[MIT License](./LICENSE) — Copyright (c) 2026 md1qamar
