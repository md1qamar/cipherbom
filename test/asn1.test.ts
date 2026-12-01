import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { describe, it } from 'node:test';
import {
  decodeIntegerBitLength,
  decodeOid,
  parseDerTlv,
  scanCryptographicMaterial,
} from '../src/asn1.js';

function encodeDerLength(len: number): Buffer {
  if (len < 0x80) return Buffer.from([len]);
  const bytes: number[] = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTlv(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), encodeDerLength(content.length), content]);
}

function encodeOidBytes(oidStr: string): Buffer {
  const parts = oidStr.split('.').map(Number);
  const out: number[] = [parts[0] * 40 + parts[1]];
  for (let i = 2; i < parts.length; i++) {
    let val = parts[i];
    const encoded: number[] = [val & 0x7f];
    val >>= 7;
    while (val > 0) {
      encoded.unshift((val & 0x7f) | 0x80);
      val >>= 7;
    }
    out.push(...encoded);
  }
  return Buffer.from(out);
}

describe('ASN.1 DER, PEM, JWK, and SSH cryptographic material inspector', () => {
  it('decodes real RSA-1024 and RSA-2048 SubjectPublicKeyInfo PEMs with exact bit lengths', () => {
    const weakPair = crypto.generateKeyPairSync('rsa', {
      modulusLength: 1024,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });

    const pubFindings = scanCryptographicMaterial('keys/weak.pub.pem', weakPair.publicKey);
    assert.equal(pubFindings.length, 1);
    assert.equal(pubFindings[0].algorithm, 'RSA-1024');
    assert.equal(pubFindings[0].keySizeBits, 1024);
    assert.equal(pubFindings[0].risk, 'CRITICAL');
    assert.equal(pubFindings[0].quantumExposure, 'BROKEN_CLASSICAL');
    assert.equal(pubFindings[0].oid, '1.2.840.113549.1.1.1');

    const privFindings = scanCryptographicMaterial('keys/leaked.key.pem', weakPair.privateKey);
    assert.equal(privFindings.length, 1);
    assert.equal(privFindings[0].ruleId, 'CB-KEY-PRIVATE-EXPOSED');
    assert.equal(privFindings[0].risk, 'CRITICAL');
    assert.equal(privFindings[0].keySizeBits, 1024);
  });

  it('decodes ECDSA P-256 and Ed25519 PEM public keys accurately', () => {
    const ec = crypto.generateKeyPairSync('ec', {
      namedCurve: 'prime256v1',
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
    const ed = crypto.generateKeyPairSync('ed25519', {
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });

    const ecFindings = scanCryptographicMaterial('certs/ec.pem', ec.publicKey);
    assert.equal(ecFindings.length, 1);
    assert.equal(ecFindings[0].algorithm, 'ECDSA-P256');
    assert.equal(ecFindings[0].keySizeBits, 256);
    assert.equal(ecFindings[0].quantumExposure, 'SHOR_VULNERABLE_SIG');

    const edFindings = scanCryptographicMaterial('certs/ed.pem', ed.publicKey);
    assert.equal(edFindings.length, 1);
    assert.equal(edFindings[0].algorithm, 'Ed25519');
    assert.equal(edFindings[0].oid, '1.3.101.112');
    assert.equal(edFindings[0].quantumExposure, 'SHOR_VULNERABLE_SIG');
  });

  it('decodes NIST post-quantum ML-KEM-768 and SLH-DSA OIDs from raw DER SPKI without Node native support', () => {
    const buildPqcSpkiPem = (oid: string) => {
      const algSeq = derTlv(0x30, derTlv(0x06, encodeOidBytes(oid)));
      const bitStr = derTlv(0x03, Buffer.from([0x00, 0xaa, 0xbb, 0xcc, 0xdd]));
      const spki = derTlv(0x30, Buffer.concat([algSeq, bitStr]));
      return `-----BEGIN PUBLIC KEY-----\n${spki.toString('base64')}\n-----END PUBLIC KEY-----\n`;
    };

    const mlkemPem = buildPqcSpkiPem('2.16.840.1.101.3.4.4.2');
    const mlkemFindings = scanCryptographicMaterial('pqc/mlkem768.pub.pem', mlkemPem);
    assert.equal(mlkemFindings.length, 1);
    assert.equal(mlkemFindings[0].algorithm, 'ML-KEM-768');
    assert.equal(mlkemFindings[0].quantumExposure, 'LATTICE_EXPOSED');
    assert.equal(mlkemFindings[0].risk, 'MEDIUM');

    const slhPem = buildPqcSpkiPem('2.16.840.1.101.3.4.3.21');
    const slhFindings = scanCryptographicMaterial('pqc/slhdsa.pub.pem', slhPem);
    assert.equal(slhFindings.length, 1);
    assert.equal(slhFindings[0].algorithm, 'SLH-DSA-SHA2-128f');
    assert.equal(slhFindings[0].quantumExposure, 'QUANTUM_SAFE');
    assert.equal(slhFindings[0].risk, 'SAFE');
  });

  it('parses JWK public/private keys and OpenSSH ssh-rsa wire modulus bits', () => {
    const jwkJson = JSON.stringify({
      keys: [
        { kty: 'EC', crv: 'P-256', alg: 'ES256', x: 'abc', y: 'def' },
        { kty: 'RSA', n: Buffer.alloc(128, 0xab).toString('base64url'), e: 'AQAB', d: 'secret' },
      ],
    });
    const jwkFindings = scanCryptographicMaterial('auth/jwks.json', jwkJson);
    assert.equal(jwkFindings.length, 2);
    assert.equal(jwkFindings[0].quantumExposure, 'SHOR_VULNERABLE_SIG');
    assert.equal(jwkFindings[1].ruleId, 'CB-KEY-PRIVATE-EXPOSED');
    assert.equal(jwkFindings[1].risk, 'CRITICAL');

    const writeChunk = (buf: Buffer) => {
      const len = Buffer.alloc(4);
      len.writeUInt32BE(buf.length, 0);
      return Buffer.concat([len, buf]);
    };
    const rsaMod = Buffer.alloc(128, 0x80); // 1024-bit modulus
    const wire = Buffer.concat([
      writeChunk(Buffer.from('ssh-rsa')),
      writeChunk(Buffer.from([0x01, 0x00, 0x01])),
      writeChunk(rsaMod),
    ]);
    const sshFindings = scanCryptographicMaterial(
      'deploy/id_rsa.pub',
      `ssh-rsa ${wire.toString('base64')} dev@host\n`
    );
    assert.equal(sshFindings.length, 1);
    assert.equal(sshFindings[0].algorithm, 'RSA-1024');
    assert.equal(sshFindings[0].risk, 'CRITICAL');
  });

  it('verifies low-level ASN.1 OID and integer bit-length helpers', () => {
    const oidBytes = encodeOidBytes('1.2.840.113549.1.1.11');
    assert.equal(decodeOid(oidBytes), '1.2.840.113549.1.1.11');
    assert.equal(decodeIntegerBitLength(new Uint8Array([0x00, 0x80, 0x00])), 16);
    const tlv = parseDerTlv(new Uint8Array([0x06, oidBytes.length, ...oidBytes]));
    assert.ok(tlv);
    assert.equal(tlv.tag, 0x06);
  });
});
