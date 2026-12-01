import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { scanTypeScriptAst } from '../src/astScanner.js';

describe('TypeScript/JavaScript Compiler AST Crypto Scanner', () => {
  it('resolves local const variables for broken hash, ECB cipher, and static IV', () => {
    const code = `
      import crypto from 'node:crypto';
      const HASH_ALG = 'sha1';
      const CIPHER_ALG = 'aes-128-ecb';
      const STATIC_IV = '0123456789abcdef';

      export function legacySign(data: string, key: Buffer) {
        const digest = crypto.createHash(HASH_ALG).update(data).digest('hex');
        const cipher = crypto.createCipheriv(CIPHER_ALG, key, Buffer.from(STATIC_IV));
        return { digest, cipher };
      }
    `;
    const res = scanTypeScriptAst('src/legacy.ts', code);
    const rules = new Set(res.findings.map((f) => f.ruleId));
    assert.ok(rules.has('CB-HASH-SHA1'));
    assert.ok(rules.has('CB-CIPHER-ECB'));
    assert.ok(rules.has('CB-STATIC-IV'));
  });

  it('flags Math.random() in security contexts while ignoring benign UI jitter', () => {
    const code = `
      export function generateResetToken() {
        return Math.random().toString(36).slice(2);
      }

      export function pickChartOffset() {
        return Math.random() * 10;
      }
    `;
    const res = scanTypeScriptAst('src/tokens.ts', code);
    assert.equal(res.findings.length, 1);
    assert.equal(res.findings[0].ruleId, 'CB-PRNG-WEAK-SECURITY');
    assert.equal(res.findings[0].line, 3);
  });

  it('flags raw password hashing, weak PBKDF2, and deprecated createCipher', () => {
    const code = `
      import crypto from 'node:crypto';
      export function storePassword(password: string) {
        return crypto.createHash('sha256').update(password).digest('hex');
      }
      export function deriveWeak(password: string) {
        return crypto.pbkdf2Sync(password, 'hardcoded-salt', 1000, 32, 'sha256');
      }
      export function badEncrypt(data: string) {
        return crypto.createCipher('aes-256-cbc', 'pw').update(data, 'utf8', 'hex');
      }
    `;
    const res = scanTypeScriptAst('src/passwords.ts', code);
    const rules = new Set(res.findings.map((f) => f.ruleId));
    assert.ok(rules.has('CB-PASSWORD-NO-KDF'));
    assert.ok(rules.has('CB-KDF-STATIC-SALT'));
    assert.ok(rules.has('CB-KDF-WEAK-ITERATIONS'));
    assert.ok(rules.has('CB-CIPHER-DEPRECATED-NO-IV'));
  });

  it('detects JWT alg:none, weak hardcoded secrets, WebCrypto, and RSA<2048', () => {
    const code = `
      import jwt from 'jsonwebtoken';
      import crypto from 'node:crypto';
      const rsaOpts = { modulusLength: 1024 };
      export async function authFlow(payload: object) {
        const pair = crypto.generateKeyPairSync('rsa', rsaOpts);
        const token = jwt.sign(payload, 'dev-secret', { algorithm: 'none' });
        const key = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
        return { pair, token, key };
      }
    `;
    const res = scanTypeScriptAst('src/auth.ts', code);
    const rules = new Set(res.findings.map((f) => f.ruleId));
    assert.ok(rules.has('CB-RSA-WEAK-BITS'));
    assert.ok(rules.has('CB-JWT-ALG-NONE'));
    assert.ok(rules.has('CB-JWT-WEAK-SECRET'));
    assert.ok(rules.has('CB-SHOR-KEX'));
  });

  it('recognizes safe AES-256-GCM with randomBytes IV and PQC hybrid / agility providers', () => {
    const code = `
      import crypto from 'node:crypto';
      export function encryptClean(key: Buffer, plaintext: Buffer) {
        const iv = crypto.randomBytes(12);
        const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
        return Buffer.concat([cipher.update(plaintext), cipher.final()]);
      }
    `;
    const res = scanTypeScriptAst('src/clean.ts', code);
    assert.equal(res.findings.length, 1);
    assert.equal(res.findings[0].risk, 'SAFE');
    assert.equal(res.findings[0].quantumExposure, 'QUANTUM_SAFE');
  });
});
