# cipherbom

**Zero-LLM Cryptographic Bill of Materials (CycloneDX 1.6 CBOM), quantum & lattice exposure analyzer, ASN.1 PEM/JWK/SSH inspector, and crypto-agility gate.**

100% local execution. Zero paid APIs, zero network calls, zero telemetry. Powered by the TypeScript Compiler AST, a pure TypeScript ASN.1 BER/DER OID decoder, multi-language source scanners (TypeScript/JavaScript, Python, Go), TLS/Nginx configuration auditing, and dependency manifest analysis.

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)
[![Node.js >= 20](https://img.shields.io/badge/node-%3E%3D20-339933.svg)](https://nodejs.org/)
[![CycloneDX 1.6 CBOM](https://img.shields.io/badge/CycloneDX-1.6_CBOM-6366f1.svg)](#cyclonedx-16-cbom-example)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-38bdf8.svg)](#ci-integration)
[![Agent Skills Standard](https://img.shields.io/badge/Agent_Skills-SKILL.md-black.svg)](./SKILL.md)

---

## Why cipherbom?

When cryptanalytic advances land on classical or post-quantum lattice assumptions, or when AI coding agents scaffold authentication and encryption code, teams face four immediate blind spots:

1. **Hidden classical breaks** — AI agents and legacy modules still emit `MD5`, `SHA-1`, `AES-ECB`, `DES`/`3DES`, `RC4`, `RSA < 2048`, `crypto.createCipher()`, static IVs/salts, JWT `alg: "none"`, raw `SHA-256` password hashes, or `Math.random()` inside token/OTP generators.
2. **Harvest-Now-Decrypt-Later (HNDL) exposure** — Classical `RSA`, `ECDH`, and `X25519` key-exchange paths and TLS 1.2-only Nginx configs allow recorded traffic to be decrypted later unless paired with hybrid PQ (`X25519MLKEM768`).
3. **Standalone lattice & crypto-agility risk** — Hardcoding standalone `ML-KEM`/`ML-DSA` or classical algorithms directly in business logic without a centralized policy abstraction makes emergency algorithm rotation painful when assumptions shift.
4. **No PR-level cryptographic regression gate** — Standard linters do not inventory certificates/keys (PEM/DER/JWK/SSH) or block PRs that silently reintroduce broken primitives.

`cipherbom` builds a deterministic **CycloneDX 1.6 CBOM**, scores crypto-agility (`0–100`), and enforces policy gates across code, keys, TLS configs, and dependencies in seconds.

---

## Quick Start

```bash
git clone https://github.com/md1qamar/cipherbom.git
cd cipherbom
npm install
npm run build
```

### Run on this repository (Self-Check)

```bash
node dist/cli.js gate . --ignore-tests --no-color
```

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

### Markdown Report Example (`--format markdown`)

Scanning a sample project with `aes-128-ecb` + static IV (`src/auth.ts`), classical `ECDH` (`prime256v1`), and hybrid `X25519MLKEM768` (`infra/nginx.conf`):

```bash
node dist/cli.js scan . --format markdown
```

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

---

## CLI Usage

```text
Usage:
  cipherbom scan [dir] [options]        Scan codebase, PEM/JWK/SSH keys, TLS configs & deps
  cipherbom gate [dir] [options]        Enforce crypto-agility & quantum policy gate
  cipherbom inspect <file> [options]    Deep-inspect a PEM cert/key, JWK, SSH key, or source file
  cipherbom diff <base.cbom.json> [target]  Compare CBOMs to block cryptographic regressions
  cipherbom init [dir]                  Create starter .cipherbom.json policy file

Options:
  --format <pretty|json|cbom|sarif|markdown>  Output format (default: pretty)
  --out <file>                                Write output to file instead of stdout
  --fail-on <critical|high|medium|broken|shor-kex|lattice|none>
  --min-score <0-100>                         Minimum crypto-agility score required
  --require-hybrid                            Fail if classical KEX/lattice lacks hybrid PQ
  --ignore-tests                              Skip test/spec directories and test files
  --fail-on-regression                        Exit non-zero on CBOM diff regressions
  --no-color                                  Disable ANSI color output
  -h, --help                                  Show help
  -v, --version                               Show version
```

### CycloneDX 1.6 CBOM Example

```bash
node dist/cli.js scan . --ignore-tests --format cbom --out .cipherbom/baseline.cbom.json
```

```json
{
  "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:d0563c40-b839-4290-876d-f35435dd06c4",
  "version": 1,
  "metadata": {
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
      }
    }
  ]
}
```

### Diff Gate for Pull Requests

```bash
# Save baseline on main, then fail PRs that add broken, Shor-KEX, or lattice-only regressions:
node dist/cli.js diff .cipherbom/baseline.cbom.json . --ignore-tests --fail-on-regression
```

---

## Quantum & Cryptanalytic Classification Matrix

| Exposure Class | Examples | Default Risk | Guidance |
| --- | --- | --- | --- |
| `BROKEN_CLASSICAL` | `MD5`, `SHA-1`, `AES-ECB`, `DES`/`3DES`, `RC4`, `RSA < 2048`, JWT `alg: "none"`, static IV/salt, `Math.random()` in auth scopes, leaked PEM/JWK private keys | `CRITICAL` | Block immediately; migrate to AEAD / `SHA-256` / `Argon2id` / `crypto.randomBytes`. |
| `SHOR_VULNERABLE_KEX` | `ECDH`, `X25519`, `DH`, `RSA-OAEP`, TLS configs missing `TLSv1.3` or hybrid groups | `HIGH` | Immediate HNDL migration target; pair with `X25519MLKEM768` hybrid KEM. |
| `SHOR_VULNERABLE_SIG` | `RSA >= 2048`, `ECDSA` (`P-256`/`P-384`), `Ed25519` | `MEDIUM` / `HIGH` | Abstract behind agile signer interfaces; plan `SLH-DSA` or hybrid signature transition. |
| `LATTICE_EXPOSED` | Standalone `ML-KEM`, `ML-DSA`, `Falcon`, `NTRU` without classical hybrid | `MEDIUM` | Pair in classical+PQ hybrid (`X25519MLKEM768`) and keep cipher suites configurable. |
| `NON_AGILE` | Multiple hardcoded crypto primitives without centralized policy abstraction | `MEDIUM` | Centralize algorithm selection in a configurable policy provider. |
| `HYBRID_AGILE` | `X25519MLKEM768`, `SecP256r1MLKEM768` | `SAFE` | Maintain hybrid negotiation ahead of classical fallback. |
| `QUANTUM_SAFE` | `AES-256-GCM`, `ChaCha20-Poly1305`, `SHA-256`/`SHA-3`, `Argon2id`, `SLH-DSA` | `SAFE` | Resilient symmetric, hash, KDF, and stateless hash-based signatures. |

---

## CI Integration

```yaml
name: Crypto Agility Gate

on: [pull_request]

jobs:
  cipherbom:
    runs-on: ubuntu-latest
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

---

## Architecture

| Module | Responsibility |
| --- | --- |
| [`src/types.ts`](./src/types.ts) | Domain types for findings, quantum exposure, CycloneDX 1.6 CBOM, diff results, and policy config. |
| [`src/catalog.ts`](./src/catalog.ts) | Canonical algorithm classifier, OID registry (`RSA`, `EC`, `Ed25519`, `ML-KEM`, `ML-DSA`, `SLH-DSA`, `X25519MLKEM768`), dependency map, and camelCase/snake_case security context tokenizer. |
| [`src/asn1.ts`](./src/asn1.ts) | Pure TypeScript ASN.1 BER/DER TLV decoder, OID decoder, X.509/SPKI/PKCS#8 PEM parser, JWK/JWKS parser, and OpenSSH wire-format modulus extractor. |
| [`src/astScanner.ts`](./src/astScanner.ts) | TypeScript Compiler AST scanner resolving local `const` bindings across `node:crypto`, WebCrypto, JWT (`jsonwebtoken`/`jose`), `Math.random()` scopes, static IVs/salts, and PQC imports. |
| [`src/configScanner.ts`](./src/configScanner.ts) | Comment-aware scanners for Python, Go, Nginx/Apache/Envoy TLS configs, and `package.json`/`requirements.txt`/`pyproject.toml`/`go.mod`/`Cargo.toml`. |
| [`src/scanner.ts`](./src/scanner.ts) | `.gitignore`-aware file collector, `.cipherbom.json` loader, scoring engine (`0–100`), and policy gate evaluator. |
| [`src/cbom.ts`](./src/cbom.ts) | Deterministic CycloneDX 1.6 CBOM exporter and multiset CBOM regression differ. |
| [`src/formatters.ts`](./src/formatters.ts) | Terminal, JSON, CycloneDX CBOM, SARIF 2.1.0, and Markdown PR report formatters. |
| [`src/cli.ts`](./src/cli.ts) | CLI entry point exposing `scan`, `gate`, `inspect`, `diff`, and `init`. |

---

## Agent Skill Integration (`SKILL.md`)

`cipherbom` ships with an open-standard [`SKILL.md`](./SKILL.md) compatible with **Antigravity**, **Claude Code**, **Cursor**, and **Codex** so coding agents audit cryptographic code, keys, and TLS policies before declaring tasks complete.

---

## License

[MIT License](./LICENSE) — Copyright (c) 2026 md1qamar
