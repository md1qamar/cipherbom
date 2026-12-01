import path from 'node:path';
import { classifyAlgorithm, DEPENDENCY_CRYPTO_CATALOG, hasSecurityContextToken } from './catalog.js';
import type { CryptoFinding } from './types.js';

function lineNumberAt(text: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

function stripLineComments(line: string, marker: '#' | '//'): string {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === "'" && !inDouble && line[i - 1] !== '\\') inSingle = !inSingle;
    else if (ch === '"' && !inSingle && line[i - 1] !== '\\') inDouble = !inDouble;
    else if (!inSingle && !inDouble) {
      if (marker === '#' && ch === '#') return line.slice(0, i);
      if (marker === '//' && ch === '/' && line[i + 1] === '/') return line.slice(0, i);
    }
  }
  return line;
}

/**
 * Scans Python source files for cryptographic primitives, weak PRNG in auth scopes, and PQC libraries.
 */
export function scanPythonSource(relPath: string, content: string): CryptoFinding[] {
  const findings: CryptoFinding[] = [];
  const seen = new Set<string>();
  const lines = content.split(/\r?\n/);

  const push = (f: Omit<CryptoFinding, 'id'>) => {
    const key = `${f.ruleId}:${f.file}:${f.line}:${f.algorithm}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push({ id: key, ...f });
  };

  let currentFunc = '';
  for (let i = 0; i < lines.length; i++) {
    const code = stripLineComments(lines[i], '#').trim();
    if (!code) continue;

    const defMatch = code.match(/^(?:async\s+)?def\s+([A-Za-z0-9_]+)/);
    if (defMatch) currentFunc = defMatch[1];

    // hashlib.md5 / sha1 / sha256 / sha3_256
    const hashlibMatch = code.match(/\bhashlib\.(md5|sha1|sha224|sha256|sha384|sha512|sha3_256|sha3_512)\s*\(/);
    if (hashlibMatch) {
      const cls = classifyAlgorithm(hashlibMatch[1], { context: 'hash' });
      push({
        ruleId: cls.ruleId,
        algorithm: cls.algorithm,
        primitive: cls.primitive,
        category: cls.category,
        risk: cls.risk,
        quantumExposure: cls.quantumExposure,
        hndlUrgency: cls.hndlUrgency,
        agilityIssue: cls.risk !== 'SAFE',
        file: relPath,
        line: i + 1,
        snippet: code.slice(0, 140),
        evidence: `Python hashlib.${hashlibMatch[1]}() detected.`,
        remediation: cls.remediation,
        sourceKind: 'python',
        assetType: 'algorithm',
      });
    }

    // PyCryptodome / cryptography ECB, DES, ARC4
    const pyCipherMatch = code.match(/\b(?:MODE_ECB|DES|DES3|ARC4|TripleDES)\b/);
    if (pyCipherMatch) {
      const token = pyCipherMatch[0] === 'MODE_ECB' ? 'aes-128-ecb' : pyCipherMatch[0];
      const cls = classifyAlgorithm(token, { context: 'cipher' });
      push({
        ruleId: cls.ruleId,
        algorithm: cls.algorithm,
        primitive: cls.primitive,
        category: 'cipher',
        risk: cls.risk,
        quantumExposure: cls.quantumExposure,
        hndlUrgency: cls.hndlUrgency,
        agilityIssue: true,
        file: relPath,
        line: i + 1,
        snippet: code.slice(0, 140),
        evidence: `Python weak cipher primitive ${pyCipherMatch[0]} detected.`,
        remediation: cls.remediation,
        sourceKind: 'python',
        assetType: 'algorithm',
      });
    }

    // RSA key generation in Python cryptography / Crypto.PublicKey.RSA
    const rsaNamed = code.match(/\b(?:key_size|bits)\s*=\s*(\d+)/);
    const rsaPos = code.match(/generate(?:_private_key)?\s*\(\s*(\d{3,5})\b/);
    const rsaBitsRaw = rsaNamed?.[1] || rsaPos?.[1];
    if (rsaBitsRaw && /\brsa\b/i.test(code)) {
      const bits = Number(rsaBitsRaw);
      const cls = classifyAlgorithm('rsa', { keySizeBits: bits, context: 'sig' });
      push({
        ruleId: cls.ruleId,
        algorithm: cls.algorithm,
        primitive: cls.primitive,
        oid: cls.oid,
        keySizeBits: bits,
        category: cls.category,
        risk: cls.risk,
        quantumExposure: cls.quantumExposure,
        hndlUrgency: cls.hndlUrgency,
        agilityIssue: true,
        file: relPath,
        line: i + 1,
        snippet: code.slice(0, 140),
        evidence: `Python RSA key generation (${bits}-bit) detected.`,
        remediation: cls.remediation,
        sourceKind: 'python',
        assetType: 'algorithm',
      });
    }

    // Python random.* in security-named functions or assignments
    if (/\brandom\.(?:randint|choice|choices|randrange|random|getrandbits)\s*\(/.test(code)) {
      const scope = `${currentFunc} ${code}`;
      if (hasSecurityContextToken(scope)) {
        push({
          ruleId: 'CB-PRNG-WEAK-SECURITY',
          algorithm: 'python random.*',
          primitive: 'prng',
          category: 'prng',
          risk: 'CRITICAL',
          quantumExposure: 'BROKEN_CLASSICAL',
          hndlUrgency: 'IMMEDIATE',
          agilityIssue: false,
          file: relPath,
          line: i + 1,
          snippet: code.slice(0, 140),
          evidence: `Mersenne Twister random.* used in security context (${currentFunc || 'module'}).`,
          remediation: 'Replace Python random.* with secrets.token_bytes() / secrets.token_urlsafe().',
          sourceKind: 'python',
          assetType: 'algorithm',
        });
      }
    }

    // PQC Python libraries (oqs / pqcrypto)
    const pqcPy = code.match(/\b(ML-KEM-\d+|Kyber\d+|ML-DSA-\d+|Dilithium\d+|SPHINCS\+|SLH-DSA[^"']*)\b/i);
    if (pqcPy) {
      const cls = classifyAlgorithm(pqcPy[1]);
      push({
        ruleId: cls.ruleId,
        algorithm: cls.algorithm,
        primitive: cls.primitive,
        oid: cls.oid,
        keySizeBits: cls.keySizeBits,
        category: cls.category,
        risk: cls.risk,
        quantumExposure: cls.quantumExposure,
        hndlUrgency: cls.hndlUrgency,
        agilityIssue: false,
        file: relPath,
        line: i + 1,
        snippet: code.slice(0, 140),
        evidence: `Python PQC primitive "${pqcPy[1]}" referenced.`,
        remediation: cls.remediation,
        sourceKind: 'python',
        assetType: 'algorithm',
      });
    }
  }

  return findings;
}

/**
 * Scans Go source files for weak crypto imports, TLS configs, and RSA/ECC/PQC calls.
 */
export function scanGoSource(relPath: string, content: string): CryptoFinding[] {
  const findings: CryptoFinding[] = [];
  const seen = new Set<string>();
  const lines = content.split(/\r?\n/);

  const push = (f: Omit<CryptoFinding, 'id'>) => {
    const key = `${f.ruleId}:${f.file}:${f.line}:${f.algorithm}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push({ id: key, ...f });
  };

  let currentFunc = '';
  for (let i = 0; i < lines.length; i++) {
    const code = stripLineComments(lines[i], '//').trim();
    if (!code) continue;

    const funcMatch = code.match(/^func\s+(?:\([^)]+\)\s*)?([A-Za-z0-9_]+)/);
    if (funcMatch) currentFunc = funcMatch[1];

    const importMatch = code.match(/"(crypto\/(?:md5|sha1|des|rc4|rsa|ecdsa|ed25519|elliptic|sha256|sha512|mlkem)|crypto\/tls)"/);
    if (importMatch && importMatch[1] !== 'crypto/tls') {
      const pkgAlgo = importMatch[1].replace('crypto/', '');
      const cls = classifyAlgorithm(pkgAlgo);
      push({
        ruleId: cls.ruleId,
        algorithm: cls.algorithm,
        primitive: cls.primitive,
        oid: cls.oid,
        category: cls.category,
        risk: cls.risk,
        quantumExposure: cls.quantumExposure,
        hndlUrgency: cls.hndlUrgency,
        agilityIssue: cls.risk !== 'SAFE',
        file: relPath,
        line: i + 1,
        snippet: code.slice(0, 140),
        evidence: `Go package import "${importMatch[1]}" detected.`,
        remediation: cls.remediation,
        sourceKind: 'go',
        assetType: 'algorithm',
      });
    }

    const rsaGen = code.match(/rsa\.GenerateKey\s*\([^,]+,\s*(\d+)\s*\)/);
    if (rsaGen) {
      const bits = Number(rsaGen[1]);
      const cls = classifyAlgorithm('rsa', { keySizeBits: bits, context: 'sig' });
      push({
        ruleId: cls.ruleId,
        algorithm: cls.algorithm,
        primitive: cls.primitive,
        oid: cls.oid,
        keySizeBits: bits,
        category: cls.category,
        risk: cls.risk,
        quantumExposure: cls.quantumExposure,
        hndlUrgency: cls.hndlUrgency,
        agilityIssue: true,
        file: relPath,
        line: i + 1,
        snippet: code.slice(0, 140),
        evidence: `Go rsa.GenerateKey(..., ${bits}) detected.`,
        remediation: cls.remediation,
        sourceKind: 'go',
        assetType: 'algorithm',
      });
    }

    if (/tls\.VersionTLS1[01]\b|tls\.VersionSSL30\b/.test(code)) {
      push({
        ruleId: 'CB-TLS-WEAK-PROTOCOL',
        algorithm: 'TLS < 1.2',
        primitive: 'tls',
        category: 'tls-config',
        risk: 'CRITICAL',
        quantumExposure: 'BROKEN_CLASSICAL',
        hndlUrgency: 'IMMEDIATE',
        agilityIssue: false,
        file: relPath,
        line: i + 1,
        snippet: code.slice(0, 140),
        evidence: `Deprecated TLS version constant (${code}) configured in Go tls.Config.`,
        remediation: 'Set MinVersion: tls.VersionTLS13 (or at minimum tls.VersionTLS12) and enable X25519MLKEM768.',
        sourceKind: 'go',
        assetType: 'protocol',
      });
    }

    if (/InsecureSkipVerify\s*:\s*true/.test(code)) {
      push({
        ruleId: 'CB-TLS-SKIP-VERIFY',
        algorithm: 'TLS-NO-CERT-VERIFY',
        primitive: 'tls',
        category: 'tls-config',
        risk: 'CRITICAL',
        quantumExposure: 'BROKEN_CLASSICAL',
        hndlUrgency: 'IMMEDIATE',
        agilityIssue: false,
        file: relPath,
        line: i + 1,
        snippet: code.slice(0, 140),
        evidence: 'InsecureSkipVerify: true disables X.509 certificate verification, enabling trivial MITM attacks.',
        remediation: 'Remove InsecureSkipVerify: true and verify server certificates against a trusted CA pool.',
        sourceKind: 'go',
        assetType: 'protocol',
      });
    }

    if (/\brand\.(?:Intn|Int|Read)\s*\(/.test(code) && hasSecurityContextToken(`${currentFunc} ${code}`)) {
      push({
        ruleId: 'CB-PRNG-WEAK-SECURITY',
        algorithm: 'Go math/rand',
        primitive: 'prng',
        category: 'prng',
        risk: 'CRITICAL',
        quantumExposure: 'BROKEN_CLASSICAL',
        hndlUrgency: 'IMMEDIATE',
        agilityIssue: false,
        file: relPath,
        line: i + 1,
        snippet: code.slice(0, 140),
        evidence: `Non-cryptographic math/rand used in security context (${currentFunc || 'block'}).`,
        remediation: 'Use crypto/rand.Read() for cryptographic randomness.',
        sourceKind: 'go',
        assetType: 'algorithm',
      });
    }
  }

  return findings;
}

/**
 * Scans Nginx, Apache, Envoy, and TLS configuration files for protocol, cipher, and PQ hybrid posture.
 */
export function scanTlsConfig(relPath: string, content: string): CryptoFinding[] {
  const findings: CryptoFinding[] = [];
  const seen = new Set<string>();
  const lines = content.split(/\r?\n/);

  const push = (f: Omit<CryptoFinding, 'id'>) => {
    const key = `${f.ruleId}:${f.file}:${f.line}:${f.algorithm}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push({ id: key, ...f });
  };

  for (let i = 0; i < lines.length; i++) {
    const line = stripLineComments(lines[i], '#').trim();
    if (!line) continue;

    // ssl_protocols / SSLProtocol
    const protoMatch = line.match(/^(?:ssl_protocols|SSLProtocol)\s+([^;]+)/i);
    if (protoMatch) {
      const protos = protoMatch[1].trim();
      if (/(?<![.\w-])(?:SSLv2|SSLv3|TLSv1(?:\.0)?|TLSv1\.1)(?![.\d\w])/i.test(protos)) {
        push({
          ruleId: 'CB-TLS-WEAK-PROTOCOL',
          algorithm: 'TLS < 1.2',
          primitive: 'tls',
          category: 'tls-config',
          risk: 'CRITICAL',
          quantumExposure: 'BROKEN_CLASSICAL',
          hndlUrgency: 'IMMEDIATE',
          agilityIssue: false,
          file: relPath,
          line: i + 1,
          snippet: line.slice(0, 140),
          evidence: `Legacy/broken TLS protocol enabled: "${protos}".`,
          remediation: 'Restrict ssl_protocols to "TLSv1.3" (or "TLSv1.2 TLSv1.3") and disable SSLv3/TLSv1/TLSv1.1.',
          sourceKind: 'tls-config',
          assetType: 'protocol',
        });
      } else if (!/TLSv1\.3/i.test(protos)) {
        push({
          ruleId: 'CB-TLS-NO-TLS13',
          algorithm: 'TLS-1.2-ONLY',
          primitive: 'tls',
          category: 'tls-config',
          risk: 'HIGH',
          quantumExposure: 'SHOR_VULNERABLE_KEX',
          hndlUrgency: 'HIGH',
          agilityIssue: false,
          file: relPath,
          line: i + 1,
          snippet: line.slice(0, 140),
          evidence: `TLS configuration ("${protos}") omits TLSv1.3, preventing hybrid PQ key exchange.`,
          remediation: 'Enable TLSv1.3 and configure hybrid key exchange groups such as X25519MLKEM768.',
          sourceKind: 'tls-config',
          assetType: 'protocol',
        });
      }
    }

    // ssl_ciphers / SSLCipherSuite / cipher_suites
    const cipherMatch = line.match(/^(?:ssl_ciphers|SSLCipherSuite|cipher_suites)\s+['"]?([^;'"]+)/i);
    if (cipherMatch) {
      const suite = cipherMatch[1].trim();
      const weakToken = suite.match(/(?<![!-])\b(RC4|3DES|DES|MD5|NULL|aNULL|eNULL|EXPORT)\b/i);
      if (weakToken) {
        push({
          ruleId: 'CB-TLS-WEAK-CIPHER',
          algorithm: weakToken[1].toUpperCase(),
          primitive: 'tls',
          category: 'tls-config',
          risk: 'CRITICAL',
          quantumExposure: 'BROKEN_CLASSICAL',
          hndlUrgency: 'IMMEDIATE',
          agilityIssue: false,
          file: relPath,
          line: i + 1,
          snippet: line.slice(0, 140),
          evidence: `Weak/broken TLS cipher "${weakToken[1]}" permitted in "${suite}".`,
          remediation: 'Use modern AEAD cipher suites (TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256, ECDHE-ECDSA-AES256-GCM-SHA384).',
          sourceKind: 'tls-config',
          assetType: 'protocol',
        });
      }
    }

    // ssl_ecdh_curve / ecdh_curves / ssl_conf_command Groups
    const groupMatch = line.match(/(?:ssl_ecdh_curve|ecdh_curves|Groups)\s+([^;]+)/i);
    if (groupMatch) {
      const groups = groupMatch[1].trim();
      if (/X25519MLKEM768|SecP256r1MLKEM768|X25519Kyber768/i.test(groups)) {
        push({
          ruleId: 'CB-HYBRID-KEM',
          algorithm: 'X25519MLKEM768',
          primitive: 'kem',
          category: 'tls-config',
          risk: 'SAFE',
          quantumExposure: 'HYBRID_AGILE',
          hndlUrgency: 'NONE',
          agilityIssue: false,
          file: relPath,
          line: i + 1,
          snippet: line.slice(0, 140),
          evidence: `Hybrid post-quantum TLS key-exchange group configured ("${groups}").`,
          remediation: 'Keep hybrid group order ahead of classical X25519/P-256 fallback.',
          sourceKind: 'tls-config',
          assetType: 'protocol',
        });
      } else {
        push({
          ruleId: 'CB-TLS-NO-HYBRID-PQ',
          algorithm: groups,
          primitive: 'key-exchange',
          category: 'tls-config',
          risk: 'HIGH',
          quantumExposure: 'SHOR_VULNERABLE_KEX',
          hndlUrgency: 'HIGH',
          agilityIssue: false,
          file: relPath,
          line: i + 1,
          snippet: line.slice(0, 140),
          evidence: `TLS ECDH groups ("${groups}") lack a hybrid PQ KEM, leaving recorded traffic vulnerable to HNDL.`,
          remediation: 'Add X25519MLKEM768 (e.g. "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;") for OpenSSL 3.5+ / BoringSSL.',
          sourceKind: 'tls-config',
          assetType: 'protocol',
        });
      }
    }
  }

  return findings;
}

/**
 * Scans dependency manifests (package.json, requirements.txt, go.mod, Cargo.toml) for cryptographic packages.
 */
export function scanDependencyManifest(relPath: string, content: string): CryptoFinding[] {
  const base = path.basename(relPath).toLowerCase();
  const findings: CryptoFinding[] = [];
  const seen = new Set<string>();

  const addSpec = (spec: (typeof DEPENDENCY_CRYPTO_CATALOG)[number], line: number) => {
    for (const algo of spec.algorithms) {
      const cls = classifyAlgorithm(algo);
      const key = `DEP:${spec.packageName}:${cls.algorithm}:${relPath}`;
      if (seen.has(key)) continue;
      seen.add(key);
      findings.push({
        id: key,
        ruleId: cls.ruleId === 'CB-CRYPTO-INVENTORY' ? 'CB-DEP-CRYPTO' : cls.ruleId,
        algorithm: cls.algorithm,
        primitive: cls.primitive,
        oid: cls.oid,
        keySizeBits: cls.keySizeBits,
        category: 'dependency',
        risk: cls.risk,
        quantumExposure: cls.quantumExposure,
        hndlUrgency: cls.hndlUrgency,
        agilityIssue: false,
        file: relPath,
        line,
        evidence: `Dependency "${spec.packageName}" (${spec.ecosystem}) exposes ${cls.algorithm}. ${spec.note}`,
        remediation: cls.remediation,
        sourceKind: 'dependency',
        assetType: 'algorithm',
      });
    }
  };

  if (base === 'package.json') {
    try {
      const pkg = JSON.parse(content) as Record<string, unknown>;
      const allDeps = {
        ...((pkg.dependencies as Record<string, string>) || {}),
        ...((pkg.devDependencies as Record<string, string>) || {}),
      };
      for (const depName of Object.keys(allDeps)) {
        const spec = DEPENDENCY_CRYPTO_CATALOG.find(
          (d) => d.ecosystem === 'npm' && d.packageName === depName
        );
        if (!spec) continue;
        const idx = content.indexOf(`"${depName}"`);
        addSpec(spec, idx >= 0 ? lineNumberAt(content, idx) : 1);
      }
    } catch {
      // Ignore malformed package.json
    }
    return findings;
  }

  const lines = content.split(/\r?\n/);
  const targetEcosystem =
    base === 'requirements.txt' || base === 'pyproject.toml'
      ? 'pypi'
      : base === 'go.mod'
        ? 'go'
        : base === 'cargo.toml'
          ? 'cargo'
          : null;
  if (!targetEcosystem) return findings;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line || line.startsWith('#') || line.startsWith('//')) continue;
    for (const spec of DEPENDENCY_CRYPTO_CATALOG) {
      if (spec.ecosystem !== targetEcosystem) continue;
      const escaped = spec.packageName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      if (new RegExp(`(?:^|["'\\s])${escaped}(?:["'\\s=<>~!@]|$)`, 'i').test(line)) {
        addSpec(spec, i + 1);
      }
    }
  }

  return findings;
}
