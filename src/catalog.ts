import type { CryptoCategory, HndlUrgency, QuantumExposure, RiskTier } from './types.js';

export interface AlgorithmClassification {
  algorithm: string;
  primitive: string;
  category: CryptoCategory;
  risk: RiskTier;
  quantumExposure: QuantumExposure;
  hndlUrgency: HndlUrgency;
  ruleId: string;
  oid?: string;
  keySizeBits?: number;
  mode?: string;
  classicalSecurityLevel?: number;
  nistQuantumSecurityLevel?: number;
  remediation: string;
}

interface CatalogRule {
  aliases: string[];
  spec: Omit<AlgorithmClassification, 'keySizeBits' | 'mode'> & {
    defaultBits?: number;
    defaultMode?: string;
  };
}

export const OID_TO_ALGORITHM: Record<string, { name: string; curveBits?: number }> = {
  '1.2.840.113549.1.1.1': { name: 'RSA' },
  '1.2.840.113549.1.1.4': { name: 'MD5-with-RSA' },
  '1.2.840.113549.1.1.5': { name: 'SHA1-with-RSA' },
  '1.2.840.113549.1.1.10': { name: 'RSA-PSS' },
  '1.2.840.113549.1.1.11': { name: 'SHA256-with-RSA' },
  '1.2.840.113549.1.1.12': { name: 'SHA384-with-RSA' },
  '1.2.840.113549.1.1.13': { name: 'SHA512-with-RSA' },
  '1.2.840.10045.2.1': { name: 'EC' },
  '1.2.840.10045.3.1.7': { name: 'P-256', curveBits: 256 },
  '1.3.132.0.10': { name: 'secp256k1', curveBits: 256 },
  '1.3.132.0.34': { name: 'P-384', curveBits: 384 },
  '1.3.132.0.35': { name: 'P-521', curveBits: 521 },
  '1.2.840.10045.4.1': { name: 'ECDSA-with-SHA1' },
  '1.2.840.10045.4.3.2': { name: 'ECDSA-with-SHA256' },
  '1.2.840.10045.4.3.3': { name: 'ECDSA-with-SHA384' },
  '1.2.840.10045.4.3.4': { name: 'ECDSA-with-SHA512' },
  '1.2.840.10040.4.1': { name: 'DSA' },
  '1.2.840.113549.1.3.1': { name: 'DH' },
  '1.3.101.110': { name: 'X25519', curveBits: 255 },
  '1.3.101.111': { name: 'X448', curveBits: 448 },
  '1.3.101.112': { name: 'Ed25519', curveBits: 255 },
  '1.3.101.113': { name: 'Ed448', curveBits: 448 },
  '2.16.840.1.101.3.4.4.1': { name: 'ML-KEM-512', curveBits: 512 },
  '2.16.840.1.101.3.4.4.2': { name: 'ML-KEM-768', curveBits: 768 },
  '2.16.840.1.101.3.4.4.3': { name: 'ML-KEM-1024', curveBits: 1024 },
  '2.16.840.1.101.3.4.3.17': { name: 'ML-DSA-44' },
  '2.16.840.1.101.3.4.3.18': { name: 'ML-DSA-65' },
  '2.16.840.1.101.3.4.3.19': { name: 'ML-DSA-87' },
  '2.16.840.1.101.3.4.3.20': { name: 'SLH-DSA-SHA2-128s' },
  '2.16.840.1.101.3.4.3.21': { name: 'SLH-DSA-SHA2-128f' },
  '2.16.840.1.101.3.4.3.26': { name: 'SLH-DSA-SHAKE-128s' },
  '2.16.840.1.101.3.4.3.27': { name: 'SLH-DSA-SHAKE-128f' },
  '1.3.6.1.4.1.22554.5.6.1': { name: 'X25519MLKEM768' },
};

const CATALOG_RULES: CatalogRule[] = [
  {
    aliases: ['md5', 'md4', 'md5-with-rsa', 'hmac-md5', 'rsa-md5'],
    spec: {
      algorithm: 'MD5',
      primitive: 'hash',
      category: 'hash',
      risk: 'CRITICAL',
      quantumExposure: 'BROKEN_CLASSICAL',
      hndlUrgency: 'IMMEDIATE',
      ruleId: 'CB-HASH-MD5',
      classicalSecurityLevel: 0,
      remediation: 'Replace MD5 with SHA-256, SHA-3-256, or BLAKE3 (or Argon2id for passwords).',
    },
  },
  {
    aliases: ['sha1', 'sha-1', 'sha1-with-rsa', 'ecdsa-with-sha1', 'hmac-sha1'],
    spec: {
      algorithm: 'SHA-1',
      primitive: 'hash',
      category: 'hash',
      risk: 'CRITICAL',
      quantumExposure: 'BROKEN_CLASSICAL',
      hndlUrgency: 'IMMEDIATE',
      ruleId: 'CB-HASH-SHA1',
      classicalSecurityLevel: 63,
      remediation: 'Migrate from SHA-1 (chosen-prefix collision broken) to SHA-256 or SHA-3-256.',
    },
  },
  {
    aliases: ['des', 'des-ede', 'des-ede3', '3des', 'tripledes', 'des3', 'des-cbc', 'des-ecb'],
    spec: {
      algorithm: 'DES/3DES',
      primitive: 'block-cipher',
      category: 'cipher',
      risk: 'CRITICAL',
      quantumExposure: 'BROKEN_CLASSICAL',
      hndlUrgency: 'IMMEDIATE',
      ruleId: 'CB-CIPHER-DES',
      classicalSecurityLevel: 56,
      remediation: 'Replace legacy DES/3DES (Sweet32 64-bit block attack) with AES-256-GCM or ChaCha20-Poly1305.',
    },
  },
  {
    aliases: ['rc4', 'arc4', 'arcfour', 'rc2'],
    spec: {
      algorithm: 'RC4',
      primitive: 'stream-cipher',
      category: 'cipher',
      risk: 'CRITICAL',
      quantumExposure: 'BROKEN_CLASSICAL',
      hndlUrgency: 'IMMEDIATE',
      ruleId: 'CB-CIPHER-RC4',
      classicalSecurityLevel: 0,
      remediation: 'Remove RC4 stream cipher immediately; migrate to AES-256-GCM or ChaCha20-Poly1305.',
    },
  },
  {
    aliases: ['none', 'jwt-none'],
    spec: {
      algorithm: 'JWT-NONE',
      primitive: 'signature',
      category: 'jwt',
      risk: 'CRITICAL',
      quantumExposure: 'BROKEN_CLASSICAL',
      hndlUrgency: 'IMMEDIATE',
      ruleId: 'CB-JWT-ALG-NONE',
      classicalSecurityLevel: 0,
      remediation: 'Never allow JWT alg="none". Enforce an explicit signature algorithm allowlist (e.g., ES256/EdDSA/ML-DSA hybrid).',
    },
  },
  {
    aliases: ['x25519mlkem768', 'secp256r1mlkem768', 'x25519kyber768', 'ml-kem-hybrid', 'hybrid-kem'],
    spec: {
      algorithm: 'X25519MLKEM768',
      primitive: 'kem',
      category: 'key-exchange',
      risk: 'SAFE',
      quantumExposure: 'HYBRID_AGILE',
      hndlUrgency: 'NONE',
      ruleId: 'CB-HYBRID-KEM',
      oid: '1.3.6.1.4.1.22554.5.6.1',
      classicalSecurityLevel: 128,
      nistQuantumSecurityLevel: 3,
      remediation: 'Hybrid classical + PQ KEM active; keep cipher-suite negotiation configurable for rapid algorithm swap.',
    },
  },
  {
    aliases: ['ml-kem-512', 'mlkem512', 'kyber512', 'kyber-512'],
    spec: {
      algorithm: 'ML-KEM-512',
      primitive: 'kem',
      category: 'key-exchange',
      risk: 'MEDIUM',
      quantumExposure: 'LATTICE_EXPOSED',
      hndlUrgency: 'MODERATE',
      ruleId: 'CB-PQC-LATTICE-STANDALONE',
      oid: '2.16.840.1.101.3.4.4.1',
      defaultBits: 512,
      classicalSecurityLevel: 128,
      nistQuantumSecurityLevel: 1,
      remediation: 'Wrap standalone lattice ML-KEM-512 in a classical+PQ hybrid (e.g., X25519MLKEM768) and raise parameter set to >=768 behind crypto-agility config.',
    },
  },
  {
    aliases: ['ml-kem-768', 'mlkem768', 'ml-kem', 'mlkem', 'kyber768', 'kyber-768', 'kyber', 'ml-kem-1024', 'mlkem1024', 'kyber1024'],
    spec: {
      algorithm: 'ML-KEM',
      primitive: 'kem',
      category: 'key-exchange',
      risk: 'MEDIUM',
      quantumExposure: 'LATTICE_EXPOSED',
      hndlUrgency: 'MODERATE',
      ruleId: 'CB-PQC-LATTICE-STANDALONE',
      oid: '2.16.840.1.101.3.4.4.2',
      defaultBits: 768,
      classicalSecurityLevel: 192,
      nistQuantumSecurityLevel: 3,
      remediation: 'Use defense-in-depth hybrid key exchange (X25519MLKEM768) behind an agile policy layer rather than standalone lattice-only KEM.',
    },
  },
  {
    aliases: ['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87', 'ml-dsa', 'mldsa', 'dilithium', 'dilithium2', 'dilithium3', 'dilithium5', 'falcon', 'fn-dsa', 'ntru'],
    spec: {
      algorithm: 'ML-DSA',
      primitive: 'signature',
      category: 'signature',
      risk: 'MEDIUM',
      quantumExposure: 'LATTICE_EXPOSED',
      hndlUrgency: 'LOW',
      ruleId: 'CB-PQC-LATTICE-STANDALONE',
      oid: '2.16.840.1.101.3.4.3.18',
      classicalSecurityLevel: 192,
      nistQuantumSecurityLevel: 3,
      remediation: 'Pair lattice signatures with dual/hybrid signing or SLH-DSA (hash-based) fallback via a crypto-agile verifier.',
    },
  },
  {
    aliases: ['slh-dsa', 'slh-dsa-sha2-128s', 'slh-dsa-sha2-128f', 'slh-dsa-shake-128s', 'slh-dsa-shake-128f', 'sphincs+', 'sphincs', 'lms', 'xmss'],
    spec: {
      algorithm: 'SLH-DSA',
      primitive: 'signature',
      category: 'signature',
      risk: 'SAFE',
      quantumExposure: 'QUANTUM_SAFE',
      hndlUrgency: 'NONE',
      ruleId: 'CB-PQC-HASH-SIG',
      oid: '2.16.840.1.101.3.4.3.21',
      classicalSecurityLevel: 128,
      nistQuantumSecurityLevel: 1,
      remediation: 'Stateless hash-based signature (non-lattice) verified; maintain algorithm negotiation agility.',
    },
  },
  {
    aliases: ['x25519', 'x448', 'ecdh', 'dh', 'diffie-hellman', 'diffiehellman', 'rsa-oaep', 'rsa-kem'],
    spec: {
      algorithm: 'ECDH/DH-KEX',
      primitive: 'key-exchange',
      category: 'key-exchange',
      risk: 'HIGH',
      quantumExposure: 'SHOR_VULNERABLE_KEX',
      hndlUrgency: 'HIGH',
      ruleId: 'CB-SHOR-KEX',
      classicalSecurityLevel: 128,
      nistQuantumSecurityLevel: 0,
      remediation: 'Shor-vulnerable key exchange is exposed to Harvest-Now-Decrypt-Later (HNDL). Adopt hybrid X25519MLKEM768 with agile fallback.',
    },
  },
  {
    aliases: ['rsa', 'rsa-pss', 'sha256-with-rsa', 'sha384-with-rsa', 'sha512-with-rsa', 'rs256', 'rs384', 'rs512', 'ps256', 'ps384', 'ps512'],
    spec: {
      algorithm: 'RSA',
      primitive: 'asymmetric',
      category: 'asymmetric',
      risk: 'HIGH',
      quantumExposure: 'SHOR_VULNERABLE_SIG',
      hndlUrgency: 'MODERATE',
      ruleId: 'CB-SHOR-RSA',
      oid: '1.2.840.113549.1.1.1',
      classicalSecurityLevel: 112,
      nistQuantumSecurityLevel: 0,
      remediation: 'Plan PQC migration from RSA (Shor-vulnerable); ensure >= 2048-bit interim keys and abstract behind a crypto-agile signer/KEM.',
    },
  },
  {
    aliases: ['ec', 'ecdsa', 'ecdsa-with-sha256', 'ecdsa-with-sha384', 'ecdsa-with-sha512', 'p-256', 'p-384', 'p-521', 'prime256v1', 'secp256r1', 'secp384r1', 'secp521r1', 'secp256k1', 'es256', 'es384', 'es512', 'ed25519', 'ed448', 'eddsa', 'dsa'],
    spec: {
      algorithm: 'ECC/EdDSA',
      primitive: 'signature',
      category: 'signature',
      risk: 'MEDIUM',
      quantumExposure: 'SHOR_VULNERABLE_SIG',
      hndlUrgency: 'LOW',
      ruleId: 'CB-SHOR-ECC',
      classicalSecurityLevel: 128,
      nistQuantumSecurityLevel: 0,
      remediation: 'Classical elliptic-curve signatures are vulnerable to Shor quantum attacks; prepare agile migration to SLH-DSA or hybrid ML-DSA.',
    },
  },
  {
    aliases: ['aes-256-gcm', 'aes-192-gcm', 'aes-128-gcm', 'chacha20-poly1305', 'xchacha20-poly1305', 'aes-gcm'],
    spec: {
      algorithm: 'AES-GCM / ChaCha20-Poly1305',
      primitive: 'ae',
      category: 'cipher',
      risk: 'SAFE',
      quantumExposure: 'QUANTUM_SAFE',
      hndlUrgency: 'NONE',
      ruleId: 'CB-SYM-AEAD',
      classicalSecurityLevel: 256,
      nistQuantumSecurityLevel: 1,
      remediation: 'Authenticated symmetric AEAD cipher is Grover-resilient (prefer 256-bit keys and unique nonces).',
    },
  },
  {
    aliases: ['sha256', 'sha-256', 'sha384', 'sha-384', 'sha512', 'sha-512', 'sha3-256', 'sha3-512', 'blake2b', 'blake2s', 'blake3', 'hs256', 'hs384', 'hs512'],
    spec: {
      algorithm: 'SHA-2/SHA-3',
      primitive: 'hash',
      category: 'hash',
      risk: 'SAFE',
      quantumExposure: 'QUANTUM_SAFE',
      hndlUrgency: 'NONE',
      ruleId: 'CB-HASH-MODERN',
      classicalSecurityLevel: 256,
      nistQuantumSecurityLevel: 1,
      remediation: 'Modern cryptographic hash/MAC; ensure KDF (Argon2id/scrypt) is used instead of raw hashing for passwords.',
    },
  },
  {
    aliases: ['argon2', 'argon2id', 'argon2i', 'scrypt', 'bcrypt', 'pbkdf2'],
    spec: {
      algorithm: 'KDF',
      primitive: 'kdf',
      category: 'kdf',
      risk: 'SAFE',
      quantumExposure: 'QUANTUM_SAFE',
      hndlUrgency: 'NONE',
      ruleId: 'CB-KDF-MODERN',
      classicalSecurityLevel: 128,
      nistQuantumSecurityLevel: 1,
      remediation: 'Keep per-user random salts and modern work factors (prefer Argon2id or scrypt).',
    },
  },
];

export interface DependencyCryptoSpec {
  packageName: string;
  ecosystem: 'npm' | 'pypi' | 'go' | 'cargo';
  algorithms: string[];
  note: string;
}

export const DEPENDENCY_CRYPTO_CATALOG: DependencyCryptoSpec[] = [
  { packageName: 'node-rsa', ecosystem: 'npm', algorithms: ['RSA'], note: 'Unmaintained RSA library; vulnerable to Bleichenbacher timing/padding attacks and Shor quantum break.' },
  { packageName: 'crypto-js', ecosystem: 'npm', algorithms: ['MD5', 'SHA-1', 'AES-CBC'], note: 'Legacy JS crypto library; defaults often rely on weak EVP_BytesToKey MD5 key derivation and unauthenticated CBC.' },
  { packageName: 'md5', ecosystem: 'npm', algorithms: ['MD5'], note: 'Dedicated MD5 package (collision-broken classical hash).' },
  { packageName: 'sha1', ecosystem: 'npm', algorithms: ['SHA-1'], note: 'Dedicated SHA-1 package (collision-broken classical hash).' },
  { packageName: 'elliptic', ecosystem: 'npm', algorithms: ['ECDSA'], note: 'Classical JS elliptic curve library; Shor-vulnerable signatures and historical side-channel advisories.' },
  { packageName: 'jsonwebtoken', ecosystem: 'npm', algorithms: ['RS256', 'HS256'], note: 'JWT library; verify explicit algorithm allowlists and plan Shor-resilient migration.' },
  { packageName: 'jose', ecosystem: 'npm', algorithms: ['ES256', 'EdDSA'], note: 'Modern JOSE/JWT library; audit asymmetric token algorithms for long-lived HNDL/quantum exposure.' },
  { packageName: '@noble/curves', ecosystem: 'npm', algorithms: ['Ed25519', 'X25519'], note: 'Audited classical ECC library; pair X25519 with PQ KEM for HNDL confidentiality.' },
  { packageName: '@noble/post-quantum', ecosystem: 'npm', algorithms: ['ML-KEM-768', 'ML-DSA-65', 'SLH-DSA'], note: 'Post-quantum cryptography library (supports hybrid KEM + non-lattice SLH-DSA).' },
  { packageName: 'mlkem', ecosystem: 'npm', algorithms: ['ML-KEM-768'], note: 'Standalone ML-KEM lattice KEM package; wrap in classical+PQ hybrid.' },
  { packageName: 'argon2', ecosystem: 'npm', algorithms: ['Argon2id'], note: 'Memory-hard password KDF.' },
  { packageName: 'pycryptodome', ecosystem: 'pypi', algorithms: ['AES-256-GCM'], note: 'Python cryptographic library; scan call sites for ECB/DES/MD5 misuse.' },
  { packageName: 'cryptography', ecosystem: 'pypi', algorithms: ['ECDSA', 'X25519'], note: 'Python cryptographic library; inspect key-exchange and certificate policies.' },
  { packageName: 'pqcrypto', ecosystem: 'pypi', algorithms: ['ML-KEM-768', 'ML-DSA-65'], note: 'Python post-quantum primitives; ensure hybrid classical pairing for lattice schemes.' },
  { packageName: 'liboqs-python', ecosystem: 'pypi', algorithms: ['ML-KEM-768', 'ML-DSA-65'], note: 'Open Quantum Safe bindings; configure hybrid/agile policy.' },
  { packageName: 'github.com/cloudflare/circl', ecosystem: 'go', algorithms: ['X25519MLKEM768', 'ML-KEM-768'], note: 'Cloudflare CIRCL supporting hybrid X25519+ML-KEM.' },
  { packageName: 'pqcrypto-kyber', ecosystem: 'cargo', algorithms: ['ML-KEM-768'], note: 'Rust lattice KEM crate; combine with classical X25519 hybrid.' },
  { packageName: 'pqcrypto-sphincsplus', ecosystem: 'cargo', algorithms: ['SLH-DSA'], note: 'Rust hash-based stateless PQC signatures (non-lattice).' },
];

export function normalizeAlgorithmToken(raw: string): string {
  return raw.trim().toLowerCase().replace(/[_\s/]+/g, '-');
}

const SECURITY_WORDS = new Set([
  'token',
  'secret',
  'nonce',
  'otp',
  'pin',
  'salt',
  'iv',
  'session',
  'csrf',
  'apikey',
  'auth',
  'reset',
  'password',
  'passwd',
  'passphrase',
  'privatekey',
  'key',
  'signature',
  'bearer',
  'hmac',
  'credential',
  'verifycode',
  'verification',
]);

/**
 * Splits camelCase, PascalCase, and snake_case identifiers and returns true if any token is security-sensitive.
 */
export function hasSecurityContextToken(text: string): boolean {
  const words = text
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/);
  return words.some((w) => SECURITY_WORDS.has(w));
}

/**
 * Classifies a cryptographic algorithm string or OID into risk, quantum exposure, and remediation.
 */
export function classifyAlgorithm(
  rawAlgo: string,
  options: { keySizeBits?: number; context?: 'kex' | 'sig' | 'cipher' | 'hash' | 'jwt'; oid?: string } = {}
): AlgorithmClassification {
  const normalized = normalizeAlgorithmToken(rawAlgo);

  // Detect ECB mode explicitly in cipher names like aes-128-ecb or AES/ECB/PKCS5Padding
  if (/(?:^|-)ecb(?:$|-)/.test(normalized)) {
    return {
      algorithm: rawAlgo.toUpperCase(),
      primitive: 'block-cipher',
      category: 'cipher',
      risk: 'CRITICAL',
      quantumExposure: 'BROKEN_CLASSICAL',
      hndlUrgency: 'IMMEDIATE',
      ruleId: 'CB-CIPHER-ECB',
      mode: 'ecb',
      classicalSecurityLevel: 0,
      remediation: 'ECB mode leaks plaintext block patterns deterministically. Replace with AES-256-GCM or ChaCha20-Poly1305.',
    };
  }

  // Detect weak unauthenticated CBC cipher variants without AEAD context
  if (/aes-(128|192|256)-cbc/.test(normalized)) {
    const bits = Number(normalized.match(/aes-(\d+)-cbc/)?.[1] || 128);
    return {
      algorithm: `AES-${bits}-CBC`,
      primitive: 'block-cipher',
      category: 'cipher',
      risk: bits < 256 ? 'MEDIUM' : 'LOW',
      quantumExposure: bits >= 256 ? 'QUANTUM_SAFE' : 'SHOR_VULNERABLE_KEX',
      hndlUrgency: 'NONE',
      ruleId: 'CB-CIPHER-CBC',
      keySizeBits: bits,
      mode: 'cbc',
      classicalSecurityLevel: bits,
      nistQuantumSecurityLevel: bits >= 256 ? 1 : 0,
      remediation: 'Prefer authenticated AEAD ciphers (AES-256-GCM or ChaCha20-Poly1305) over unauthenticated CBC mode.',
    };
  }

  // Hybrid explicit strings like x25519+mlkem768 or x25519_kyber768
  if (/ml[-_]?kem|kyber/.test(normalized) && /x25519|p256|secp256r1|ecdh/.test(normalized)) {
    return {
      algorithm: rawAlgo.trim(),
      primitive: 'kem',
      category: 'key-exchange',
      risk: 'SAFE',
      quantumExposure: 'HYBRID_AGILE',
      hndlUrgency: 'NONE',
      ruleId: 'CB-HYBRID-KEM',
      oid: options.oid,
      classicalSecurityLevel: 128,
      nistQuantumSecurityLevel: 3,
      remediation: 'Hybrid classical + post-quantum KEM detected; keep cipher-suite negotiation configurable.',
    };
  }

  // Check explicit bit-sized AES-GCM
  const aesGcmMatch = normalized.match(/^aes-(\d+)-gcm$/);
  if (aesGcmMatch) {
    const bits = Number(aesGcmMatch[1]);
    return {
      algorithm: `AES-${bits}-GCM`,
      primitive: 'ae',
      category: 'cipher',
      risk: bits < 256 ? 'LOW' : 'SAFE',
      quantumExposure: 'QUANTUM_SAFE',
      hndlUrgency: 'NONE',
      ruleId: 'CB-SYM-AEAD',
      keySizeBits: bits,
      mode: 'gcm',
      classicalSecurityLevel: bits,
      nistQuantumSecurityLevel: bits >= 256 ? 1 : 0,
      remediation:
        bits < 256
          ? 'AES-128-GCM offers 64-bit Grover security margin; upgrade to AES-256-GCM for post-quantum symmetric margin.'
          : 'AES-256-GCM provides strong AEAD confidentiality and 128-bit post-quantum Grover security.',
    };
  }

  for (const entry of CATALOG_RULES) {
    if (entry.aliases.includes(normalized)) {
      const base = entry.spec;
      const keySizeBits = options.keySizeBits ?? base.defaultBits;

      // Weak RSA (< 2048 bits) is immediately classically factorable/broken
      if (base.algorithm === 'RSA' && keySizeBits !== undefined && keySizeBits < 2048) {
        return {
          algorithm: `RSA-${keySizeBits}`,
          primitive: 'asymmetric',
          category: options.context === 'kex' ? 'key-exchange' : 'asymmetric',
          risk: 'CRITICAL',
          quantumExposure: 'BROKEN_CLASSICAL',
          hndlUrgency: 'IMMEDIATE',
          ruleId: 'CB-RSA-WEAK-BITS',
          oid: options.oid || base.oid,
          keySizeBits,
          classicalSecurityLevel: 80,
          nistQuantumSecurityLevel: 0,
          remediation: `RSA-${keySizeBits} is classically weak (< 2048 bits). Upgrade immediately to >= 2048-bit RSA interim or hybrid PQ.`,
        };
      }

      if (base.algorithm === 'RSA' && options.context === 'kex') {
        return {
          algorithm: keySizeBits ? `RSA-${keySizeBits}` : 'RSA',
          primitive: 'key-exchange',
          category: 'key-exchange',
          risk: 'HIGH',
          quantumExposure: 'SHOR_VULNERABLE_KEX',
          hndlUrgency: 'HIGH',
          ruleId: 'CB-SHOR-KEX',
          oid: options.oid || base.oid,
          keySizeBits,
          classicalSecurityLevel: keySizeBits && keySizeBits >= 3072 ? 128 : 112,
          nistQuantumSecurityLevel: 0,
          remediation: 'RSA key transport/encryption is exposed to Harvest-Now-Decrypt-Later. Migrate to hybrid X25519MLKEM768.',
        };
      }

      const displayAlgo =
        base.algorithm === 'RSA' && keySizeBits
          ? `RSA-${keySizeBits}`
          : base.algorithm === 'ECC/EdDSA'
            ? rawAlgo.toUpperCase().includes('ED25519')
              ? 'Ed25519'
              : rawAlgo.toUpperCase().includes('P-256') || normalized === 'prime256v1' || normalized === 'secp256r1'
                ? options.context === 'kex'
                  ? 'ECDH-P256'
                  : 'ECDSA-P256'
                : rawAlgo.toUpperCase().includes('P-384') || normalized === 'secp384r1'
                  ? options.context === 'kex'
                    ? 'ECDH-P384'
                    : 'ECDSA-P384'
                  : rawAlgo.trim()
            : base.algorithm === 'ML-KEM' || base.algorithm === 'ML-DSA' || base.algorithm === 'SLH-DSA'
              ? rawAlgo
                  .trim()
                  .replace(/_/g, '-')
                  .replace(/^(ml-kem|ml-dsa|slh-dsa)(.*)$/i, (_, prefix: string, rest: string) =>
                    prefix.toUpperCase() + rest.replace(/sha(2|3|ke)/gi, (m) => m.toUpperCase())
                  )
              : base.algorithm;

      if (base.algorithm === 'ECC/EdDSA' && options.context === 'kex') {
        return {
          algorithm: displayAlgo,
          primitive: 'key-exchange',
          category: 'key-exchange',
          risk: 'HIGH',
          quantumExposure: 'SHOR_VULNERABLE_KEX',
          hndlUrgency: 'HIGH',
          ruleId: 'CB-SHOR-KEX',
          oid: options.oid || base.oid,
          keySizeBits,
          classicalSecurityLevel: base.classicalSecurityLevel,
          nistQuantumSecurityLevel: 0,
          remediation: 'Classical ECDH key exchange is exposed to Harvest-Now-Decrypt-Later. Migrate to hybrid X25519MLKEM768.',
        };
      }

      return {
        algorithm: displayAlgo,
        primitive: base.primitive,
        category: options.context === 'jwt' ? 'jwt' : base.category,
        risk: base.risk,
        quantumExposure: base.quantumExposure,
        hndlUrgency: base.hndlUrgency,
        ruleId: base.ruleId,
        oid: options.oid || base.oid,
        keySizeBits,
        mode: base.defaultMode,
        classicalSecurityLevel: base.classicalSecurityLevel,
        nistQuantumSecurityLevel: base.nistQuantumSecurityLevel,
        remediation: base.remediation,
      };
    }
  }

  // Fallback substring heuristics for composite strings (e.g. "RSA-2048", "ECDSA_SHA256")
  if (normalized.includes('md5')) return classifyAlgorithm('md5', options);
  if (normalized.includes('sha1') || normalized.includes('sha-1')) return classifyAlgorithm('sha1', options);
  if (normalized.includes('3des') || normalized.includes('des3') || normalized === 'des') return classifyAlgorithm('3des', options);
  if (normalized.includes('rc4') || normalized.includes('arc4')) return classifyAlgorithm('rc4', options);
  if (normalized.includes('ml-kem') || normalized.includes('mlkem') || normalized.includes('kyber')) return classifyAlgorithm('ml-kem-768', options);
  if (normalized.includes('ml-dsa') || normalized.includes('mldsa') || normalized.includes('dilithium') || normalized.includes('falcon')) return classifyAlgorithm('ml-dsa', options);
  if (normalized.includes('slh-dsa') || normalized.includes('sphincs')) return classifyAlgorithm('slh-dsa', options);
  if (normalized.includes('x25519') || normalized.includes('ecdh')) return classifyAlgorithm('x25519', options);
  if (normalized.includes('ed25519') || normalized.includes('ecdsa') || normalized.includes('secp')) return classifyAlgorithm('ecdsa', options);
  if (normalized.includes('rsa')) return classifyAlgorithm('rsa', options);
  if (normalized.includes('chacha20')) return classifyAlgorithm('chacha20-poly1305', options);
  if (normalized.includes('sha256') || normalized.includes('sha-256') || normalized.includes('sha512') || normalized.includes('sha3')) {
    return classifyAlgorithm('sha256', options);
  }

  return {
    algorithm: rawAlgo.trim(),
    primitive: 'unknown',
    category: options.context === 'jwt' ? 'jwt' : 'asymmetric',
    risk: 'LOW',
    quantumExposure: 'QUANTUM_SAFE',
    hndlUrgency: 'NONE',
    ruleId: 'CB-CRYPTO-INVENTORY',
    oid: options.oid,
    keySizeBits: options.keySizeBits,
    remediation: 'Verify algorithm compliance and document it in centralized crypto policy configuration.',
  };
}
