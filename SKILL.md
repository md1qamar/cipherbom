---
name: cipherbom
description: Generate a zero-LLM CycloneDX 1.6 Cryptographic Bill of Materials (CBOM), audit quantum/Shor and lattice exposure, inspect PEM/JWK/SSH keys, and enforce crypto-agility gates before shipping auth, TLS, or encryption code.
---

# cipherbom — Cryptographic Bill of Materials & Agility Gate

Use `cipherbom` whenever you write, modify, or review authentication, session tokens, password hashing, encryption, TLS/Nginx configs, certificates, JWK/PEM keys, or cryptographic dependencies.

## Mandatory Agent Workflow

1. **Scan the repository and generate a CycloneDX 1.6 CBOM**:
   ```bash
   npx cipherbom scan . --ignore-tests --format pretty
   npx cipherbom scan . --ignore-tests --format cbom --out .cipherbom/baseline.cbom.json
   ```

2. **Run the deterministic policy gate before declaring completion**:
   ```bash
   npx cipherbom gate . --ignore-tests --fail-on critical --min-score 75
   ```
   For confidentiality-critical services or TLS gateways requiring Harvest-Now-Decrypt-Later (HNDL) protection:
   ```bash
   npx cipherbom gate . --ignore-tests --fail-on shor-kex --require-hybrid
   ```

3. **Prevent cryptographic regressions in pull requests**:
   ```bash
   npx cipherbom diff .cipherbom/baseline.cbom.json . --ignore-tests --fail-on-regression
   ```

4. **Inspect individual keys, certificates, or JWK files**:
   ```bash
   npx cipherbom inspect path/to/cert-or-key.pem --format json
   ```

## Hard Rules for Coding Agents

- Never use `MD5`, `SHA-1`, `DES`/`3DES`, `RC4`, `AES-ECB`, `RSA < 2048`, JWT `alg: "none"`, `crypto.createCipher()`, or static IVs/salts.
- Never use `Math.random()` (JS/TS), `random.*` (Python), or `math/rand` (Go) for tokens, OTPs, nonces, salts, or session IDs.
- Never hash passwords with raw `SHA-256`; always use `Argon2id` or `scrypt` with unique random salts.
- Never commit private keys (`PRIVATE KEY`, `RSA PRIVATE KEY`, private JWKs).
- Prefer hybrid classical + post-quantum key exchange (`X25519MLKEM768`) behind a centralized crypto-agility policy rather than hardcoding standalone RSA/ECDH or un-paired lattice algorithms.
