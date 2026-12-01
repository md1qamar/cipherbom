import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  scanDependencyManifest,
  scanGoSource,
  scanPythonSource,
  scanTlsConfig,
} from '../src/configScanner.js';

describe('Python, Go, TLS/Nginx, and Dependency Manifest Scanners', () => {
  it('detects Python hashlib MD5, ECB mode, weak RSA bits, and random in auth scope', () => {
    const py = `
import hashlib
import random
from Crypto.Cipher import AES

# hashlib.sha1() inside comment should be ignored
def generate_otp_code():
    return str(random.randint(100000, 999999))

def legacy_crypto(key):
    h = hashlib.md5(b"abc").hexdigest()
    c = AES.new(key, AES.MODE_ECB)
    k = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    return h, c, k
`;
    const findings = scanPythonSource('backend/crypto_utils.py', py);
    const rules = new Set(findings.map((f) => f.ruleId));
    assert.ok(rules.has('CB-PRNG-WEAK-SECURITY'));
    assert.ok(rules.has('CB-HASH-MD5'));
    assert.ok(rules.has('CB-CIPHER-ECB'));
    assert.ok(rules.has('CB-RSA-WEAK-BITS'));
    assert.ok(!rules.has('CB-HASH-SHA1'));
  });

  it('detects Go weak TLS min version, InsecureSkipVerify, math/rand, and SHA-1', () => {
    const go = `
package auth
import (
  "crypto/sha1"
  "crypto/tls"
  "math/rand"
)
func NewSessionToken() int {
  return rand.Intn(999999)
}
func BadClient() *tls.Config {
  return &tls.Config{
    MinVersion: tls.VersionTLS10,
    InsecureSkipVerify: true,
  }
}
`;
    const findings = scanGoSource('pkg/auth/client.go', go);
    const rules = new Set(findings.map((f) => f.ruleId));
    assert.ok(rules.has('CB-HASH-SHA1'));
    assert.ok(rules.has('CB-PRNG-WEAK-SECURITY'));
    assert.ok(rules.has('CB-TLS-WEAK-PROTOCOL'));
    assert.ok(rules.has('CB-TLS-SKIP-VERIFY'));
  });

  it('audits Nginx TLS protocols, weak ciphers, and hybrid X25519MLKEM768 readiness', () => {
    const badNginx = `
server {
  ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
  ssl_ciphers HIGH:RC4:!aNULL;
  ssl_ecdh_curve X25519:prime256v1;
}
`;
    const badFindings = scanTlsConfig('infra/nginx.conf', badNginx);
    const badRules = new Set(badFindings.map((f) => f.ruleId));
    assert.ok(badRules.has('CB-TLS-WEAK-PROTOCOL'));
    assert.ok(badRules.has('CB-TLS-WEAK-CIPHER'));
    assert.ok(badRules.has('CB-TLS-NO-HYBRID-PQ'));

    const goodNginx = `
server {
  ssl_protocols TLSv1.3;
  ssl_ciphers TLS_AES_256_GCM_SHA384;
  ssl_ecdh_curve X25519MLKEM768:X25519;
}
`;
    const goodFindings = scanTlsConfig('infra/nginx-pq.conf', goodNginx);
    assert.equal(goodFindings.length, 1);
    assert.equal(goodFindings[0].quantumExposure, 'HYBRID_AGILE');
    assert.equal(goodFindings[0].risk, 'SAFE');
  });

  it('extracts crypto dependencies from package.json, requirements.txt, and Cargo.toml', () => {
    const npmFindings = scanDependencyManifest(
      'package.json',
      JSON.stringify({ dependencies: { 'node-rsa': '^1.1.1', '@noble/post-quantum': '^0.2.0' } })
    );
    assert.ok(npmFindings.some((f) => f.algorithm === 'RSA'));
    assert.ok(npmFindings.some((f) => f.algorithm === 'SLH-DSA'));

    const cargoFindings = scanDependencyManifest('Cargo.toml', '[dependencies]\npqcrypto-sphincsplus = "0.7"\n');
    assert.equal(cargoFindings.length, 1);
    assert.equal(cargoFindings[0].quantumExposure, 'QUANTUM_SAFE');
  });
});
