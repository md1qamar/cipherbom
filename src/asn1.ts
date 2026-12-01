import { X509Certificate, createPublicKey } from 'node:crypto';
import { classifyAlgorithm, OID_TO_ALGORITHM } from './catalog.js';
import type { CryptoFinding } from './types.js';

export interface DerNode {
  tag: number;
  tagClass: number;
  constructed: boolean;
  tagNumber: number;
  headerLength: number;
  valueStart: number;
  valueLength: number;
  bytes: Uint8Array;
  children: DerNode[];
}

const UNIVERSAL_SEQUENCE = 0x30;
const UNIVERSAL_SET = 0x31;
const UNIVERSAL_INTEGER = 0x02;
const UNIVERSAL_BIT_STRING = 0x03;
const UNIVERSAL_OCTET_STRING = 0x04;
const UNIVERSAL_OID = 0x06;
const UNIVERSAL_UTF8_STRING = 0x0c;
const UNIVERSAL_PRINTABLE_STRING = 0x13;
const UNIVERSAL_IA5_STRING = 0x16;

const PEM_BLOCK_REGEX = /-----BEGIN ([A-Z0-9 _-]+)-----([\s\S]*?)-----END \1-----/g;

const PRIVATE_KEY_LABELS = new Set([
  'RSA PRIVATE KEY',
  'EC PRIVATE KEY',
  'DSA PRIVATE KEY',
  'PRIVATE KEY',
  'ENCRYPTED PRIVATE KEY',
  'OPENSSH PRIVATE KEY',
  'PGP PRIVATE KEY BLOCK',
]);

/**
 * Parses a DER-encoded ASN.1 TLV node recursively.
 */
export function parseDerTlv(buf: Uint8Array, offset = 0, limit = buf.length): DerNode | null {
  if (offset >= limit || offset + 2 > buf.length) return null;

  const tag = buf[offset];
  const tagClass = (tag >> 6) & 0x03;
  const constructed = (tag & 0x20) !== 0;
  const tagNumber = tag & 0x1f;

  let cursor = offset + 1;
  if (cursor >= limit) return null;

  const lenByte = buf[cursor++];
  let valueLength = 0;

  if ((lenByte & 0x80) === 0) {
    valueLength = lenByte;
  } else {
    const numOctets = lenByte & 0x7f;
    if (numOctets === 0 || numOctets > 4 || cursor + numOctets > limit) {
      return null;
    }
    for (let i = 0; i < numOctets; i++) {
      valueLength = (valueLength << 8) | buf[cursor++];
    }
  }

  const headerLength = cursor - offset;
  if (cursor + valueLength > limit || valueLength < 0) return null;

  const valueBytes = buf.subarray(cursor, cursor + valueLength);
  const children: DerNode[] = [];

  if (constructed || tag === UNIVERSAL_SEQUENCE || tag === UNIVERSAL_SET) {
    let childPos = cursor;
    const endPos = cursor + valueLength;
    while (childPos < endPos) {
      const child = parseDerTlv(buf, childPos, endPos);
      if (!child) break;
      children.push(child);
      childPos += child.headerLength + child.valueLength;
    }
  }

  return {
    tag,
    tagClass,
    constructed,
    tagNumber,
    headerLength,
    valueStart: cursor,
    valueLength,
    bytes: valueBytes,
    children,
  };
}

/**
 * Decodes an ASN.1 DER OBJECT IDENTIFIER payload into dotted string notation.
 */
export function decodeOid(bytes: Uint8Array): string {
  if (bytes.length === 0) return '';
  const first = bytes[0];
  const arcs: number[] = [Math.floor(first / 40), first % 40];

  let value = 0;
  for (let i = 1; i < bytes.length; i++) {
    const b = bytes[i];
    value = (value << 7) | (b & 0x7f);
    if ((b & 0x80) === 0) {
      arcs.push(value);
      value = 0;
    }
  }
  return arcs.join('.');
}

/**
 * Computes significant unsigned bit length of a DER INTEGER payload.
 */
export function decodeIntegerBitLength(bytes: Uint8Array): number {
  let i = 0;
  while (i < bytes.length && bytes[i] === 0x00) i++;
  if (i >= bytes.length) return 0;
  const firstByte = bytes[i];
  const leadingBits = 32 - Math.clz32(firstByte);
  return (bytes.length - i - 1) * 8 + leadingBits;
}

function collectOids(node: DerNode, out: string[] = []): string[] {
  if (node.tag === UNIVERSAL_OID) {
    const oid = decodeOid(node.bytes);
    if (oid) out.push(oid);
  }
  for (const child of node.children) {
    collectOids(child, out);
  }
  return out;
}

function extractReadableStrings(node: DerNode, out: string[] = []): string[] {
  if (
    node.tag === UNIVERSAL_UTF8_STRING ||
    node.tag === UNIVERSAL_PRINTABLE_STRING ||
    node.tag === UNIVERSAL_IA5_STRING
  ) {
    const text = Buffer.from(node.bytes).toString('utf8').trim();
    if (text) out.push(text);
  }
  for (const child of node.children) {
    extractReadableStrings(child, out);
  }
  return out;
}

function extractRsaModulusBitsFromBitString(bitStringNode: DerNode): number | undefined {
  if (bitStringNode.tag !== UNIVERSAL_BIT_STRING || bitStringNode.bytes.length < 4) return undefined;
  // First byte of DER BIT STRING is unused-bits count (must be 0 for ASN.1 structures).
  const inner = bitStringNode.bytes.subarray(1);
  const rsaSeq = parseDerTlv(inner, 0, inner.length);
  if (!rsaSeq || rsaSeq.tag !== UNIVERSAL_SEQUENCE || rsaSeq.children.length < 2) return undefined;
  const modulusNode = rsaSeq.children[0];
  if (modulusNode.tag !== UNIVERSAL_INTEGER) return undefined;
  return decodeIntegerBitLength(modulusNode.bytes);
}

function inspectSpkiDer(der: Uint8Array): {
  algorithm: string;
  oid?: string;
  keySizeBits?: number;
} | null {
  const root = parseDerTlv(der);
  if (!root || root.tag !== UNIVERSAL_SEQUENCE || root.children.length < 2) return null;

  const algId = root.children[0];
  const pubBitString = root.children[1];
  const oids = collectOids(algId);
  const primaryOid = oids[0];
  const curveOid = oids[1];

  const primaryInfo = primaryOid ? OID_TO_ALGORITHM[primaryOid] : undefined;
  const curveInfo = curveOid ? OID_TO_ALGORITHM[curveOid] : undefined;

  if (primaryInfo?.name === 'RSA' || primaryInfo?.name === 'RSA-PSS') {
    const bits = extractRsaModulusBitsFromBitString(pubBitString);
    return { algorithm: 'RSA', oid: primaryOid, keySizeBits: bits };
  }

  if (primaryInfo?.name === 'EC' && curveInfo) {
    return {
      algorithm: curveInfo.name,
      oid: curveOid,
      keySizeBits: curveInfo.curveBits,
    };
  }

  if (primaryInfo) {
    return {
      algorithm: primaryInfo.name,
      oid: primaryOid,
      keySizeBits: primaryInfo.curveBits,
    };
  }

  return primaryOid ? { algorithm: `OID:${primaryOid}`, oid: primaryOid } : null;
}

function inspectPkcs8PrivateDer(der: Uint8Array): {
  algorithm: string;
  oid?: string;
  keySizeBits?: number;
} | null {
  const root = parseDerTlv(der);
  if (!root || root.tag !== UNIVERSAL_SEQUENCE || root.children.length < 3) return null;

  const algId = root.children[1];
  const oids = collectOids(algId);
  const primaryOid = oids[0];
  const curveOid = oids[1];
  const primaryInfo = primaryOid ? OID_TO_ALGORITHM[primaryOid] : undefined;
  const curveInfo = curveOid ? OID_TO_ALGORITHM[curveOid] : undefined;

  if (primaryInfo?.name === 'RSA' && root.children[2].tag === UNIVERSAL_OCTET_STRING) {
    const inner = parseDerTlv(root.children[2].bytes);
    if (inner && inner.tag === UNIVERSAL_SEQUENCE && inner.children.length >= 2) {
      const bits = decodeIntegerBitLength(inner.children[1].bytes);
      return { algorithm: 'RSA', oid: primaryOid, keySizeBits: bits };
    }
  }

  if (primaryInfo?.name === 'EC' && curveInfo) {
    return { algorithm: curveInfo.name, oid: curveOid, keySizeBits: curveInfo.curveBits };
  }

  if (primaryInfo) {
    return { algorithm: primaryInfo.name, oid: primaryOid, keySizeBits: primaryInfo.curveBits };
  }

  return primaryOid ? { algorithm: `OID:${primaryOid}`, oid: primaryOid } : null;
}

function inspectX509Der(der: Uint8Array, rawPem: string): {
  sigAlgorithm: string;
  sigOid?: string;
  pubAlgorithm: string;
  pubOid?: string;
  keySizeBits?: number;
  subjectHint?: string;
} | null {
  const root = parseDerTlv(der);
  if (!root || root.tag !== UNIVERSAL_SEQUENCE || root.children.length < 3) return null;

  const tbs = root.children[0];
  const sigAlgSeq = root.children[1];
  const sigOid = collectOids(sigAlgSeq)[0];
  const sigAlg = (sigOid && OID_TO_ALGORITHM[sigOid]?.name) || sigOid || 'Unknown';

  let pubAlgorithm = 'Unknown';
  let pubOid: string | undefined;
  let keySizeBits: number | undefined;

  // Locate SubjectPublicKeyInfo inside TBSCertificate
  for (const child of tbs.children) {
    if (child.tag === UNIVERSAL_SEQUENCE && child.children.length === 2) {
      const candidate = inspectSpkiDer(
        Buffer.concat([
          // Re-parse directly from raw slice for accuracy
          der.subarray(
            child.valueStart - child.headerLength,
            child.valueStart + child.valueLength
          ),
        ])
      );
      if (candidate && candidate.oid) {
        pubAlgorithm = candidate.algorithm;
        pubOid = candidate.oid;
        keySizeBits = candidate.keySizeBits;
        break;
      }
    }
  }

  let subjectHint: string | undefined;
  try {
    const x509 = new X509Certificate(rawPem);
    subjectHint = x509.subject.replace(/\r?\n/g, ', ');
    if (x509.publicKey) {
      const details = x509.publicKey.asymmetricKeyDetails;
      if (details?.modulusLength) keySizeBits = details.modulusLength;
    }
  } catch {
    // Pure DER parser remains authoritative for non-Node PQC OIDs or partial certs
    const strings = extractReadableStrings(tbs);
    if (strings.length > 0) subjectHint = strings[strings.length - 1];
  }

  return { sigAlgorithm: sigAlg, sigOid, pubAlgorithm, pubOid, keySizeBits, subjectHint };
}

function lineNumberAt(text: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

/**
 * Scans PEM certificates, public/private keys, JWK files, and OpenSSH public keys.
 */
export function scanCryptographicMaterial(relPath: string, content: string): CryptoFinding[] {
  const findings: CryptoFinding[] = [];
  const seenKeys = new Set<string>();

  const pushFinding = (f: Omit<CryptoFinding, 'id'>) => {
    const key = `${f.ruleId}:${f.file}:${f.line}:${f.algorithm}`;
    if (seenKeys.has(key)) return;
    seenKeys.add(key);
    findings.push({ id: key, ...f });
  };

  // 1. Scan PEM blocks
  PEM_BLOCK_REGEX.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = PEM_BLOCK_REGEX.exec(content)) !== null) {
    const label = match[1].trim();
    const base64Body = match[2].replace(/\s+/g, '');
    const line = lineNumberAt(content, match.index);
    const der = new Uint8Array(Buffer.from(base64Body, 'base64'));

    if (PRIVATE_KEY_LABELS.has(label)) {
      let algo = label.startsWith('RSA') ? 'RSA' : label.startsWith('EC') ? 'EC' : 'PrivateKey';
      let bits: number | undefined;
      let oid: string | undefined;

      if (label === 'RSA PRIVATE KEY') {
        const seq = parseDerTlv(der);
        if (seq && seq.children.length >= 2) bits = decodeIntegerBitLength(seq.children[1].bytes);
      } else if (label === 'PRIVATE KEY') {
        const pkcs8 = inspectPkcs8PrivateDer(der);
        if (pkcs8) {
          algo = pkcs8.algorithm;
          bits = pkcs8.keySizeBits;
          oid = pkcs8.oid;
        }
      }

      const cls = classifyAlgorithm(algo, { keySizeBits: bits, oid });
      pushFinding({
        ruleId: 'CB-KEY-PRIVATE-EXPOSED',
        algorithm: bits && algo === 'RSA' ? `RSA-${bits}` : algo,
        primitive: 'private-key',
        oid,
        keySizeBits: bits,
        category: 'private-key',
        risk: 'CRITICAL',
        quantumExposure: cls.quantumExposure === 'BROKEN_CLASSICAL' ? 'BROKEN_CLASSICAL' : cls.quantumExposure,
        hndlUrgency: 'IMMEDIATE',
        agilityIssue: false,
        file: relPath,
        line,
        evidence: `Committed PEM private key block (${label}${bits ? `, ${bits}-bit` : ''}) detected in repository.`,
        remediation: 'Revoke and rotate this private key immediately, purge it from git history, and load keys from a secrets manager or HSM.',
        sourceKind: 'asn1-pem',
        assetType: 'related-crypto-material',
      });
      continue;
    }

    if (label === 'PUBLIC KEY') {
      let spki = inspectSpkiDer(der);
      if (!spki) {
        try {
          const keyObj = createPublicKey(match[0]);
          const details = keyObj.asymmetricKeyDetails;
          spki = {
            algorithm: (keyObj.asymmetricKeyType || 'unknown').toUpperCase(),
            keySizeBits: details?.modulusLength,
          };
        } catch {
          spki = null;
        }
      }

      if (spki) {
        const cls = classifyAlgorithm(spki.algorithm, { keySizeBits: spki.keySizeBits, oid: spki.oid });
        pushFinding({
          ruleId: cls.ruleId,
          algorithm: cls.algorithm,
          primitive: cls.primitive,
          oid: spki.oid || cls.oid,
          keySizeBits: spki.keySizeBits ?? cls.keySizeBits,
          category: cls.category,
          risk: cls.risk,
          quantumExposure: cls.quantumExposure,
          hndlUrgency: cls.hndlUrgency,
          agilityIssue: false,
          file: relPath,
          line,
          evidence: `ASN.1 SubjectPublicKeyInfo decoded as ${cls.algorithm}${spki.keySizeBits ? ` (${spki.keySizeBits}-bit)` : ''}${spki.oid ? ` [OID ${spki.oid}]` : ''}.`,
          remediation: cls.remediation,
          sourceKind: 'asn1-pem',
          assetType: 'related-crypto-material',
        });
      }
      continue;
    }

    if (label === 'RSA PUBLIC KEY') {
      const seq = parseDerTlv(der);
      const bits = seq && seq.children.length >= 1 ? decodeIntegerBitLength(seq.children[0].bytes) : undefined;
      const cls = classifyAlgorithm('RSA', { keySizeBits: bits, oid: '1.2.840.113549.1.1.1' });
      pushFinding({
        ruleId: cls.ruleId,
        algorithm: cls.algorithm,
        primitive: 'asymmetric',
        oid: '1.2.840.113549.1.1.1',
        keySizeBits: bits,
        category: 'asymmetric',
        risk: cls.risk,
        quantumExposure: cls.quantumExposure,
        hndlUrgency: cls.hndlUrgency,
        agilityIssue: false,
        file: relPath,
        line,
        evidence: `PKCS#1 RSA Public Key (${bits ?? 'unknown'}-bit) decoded from PEM.`,
        remediation: cls.remediation,
        sourceKind: 'asn1-pem',
        assetType: 'related-crypto-material',
      });
      continue;
    }

    if (label === 'CERTIFICATE') {
      const certInfo = inspectX509Der(der, match[0]);
      if (certInfo) {
        const sigCls = classifyAlgorithm(certInfo.sigAlgorithm, { oid: certInfo.sigOid, context: 'sig' });
        const pubCls = classifyAlgorithm(certInfo.pubAlgorithm, {
          keySizeBits: certInfo.keySizeBits,
          oid: certInfo.pubOid,
          context: 'sig',
        });
        const worstRisk =
          rankRisk(sigCls.risk) >= rankRisk(pubCls.risk) ? sigCls.risk : pubCls.risk;
        const worstExposure =
          sigCls.quantumExposure === 'BROKEN_CLASSICAL' || pubCls.quantumExposure === 'BROKEN_CLASSICAL'
            ? 'BROKEN_CLASSICAL'
            : pubCls.quantumExposure;

        pushFinding({
          ruleId: sigCls.quantumExposure === 'BROKEN_CLASSICAL' ? sigCls.ruleId : pubCls.ruleId,
          algorithm: `${pubCls.algorithm} / ${sigCls.algorithm}`,
          primitive: 'certificate',
          oid: certInfo.pubOid || certInfo.sigOid,
          keySizeBits: certInfo.keySizeBits,
          category: 'certificate',
          risk: worstRisk,
          quantumExposure: worstExposure,
          hndlUrgency: pubCls.hndlUrgency,
          agilityIssue: false,
          file: relPath,
          line,
          evidence: `X.509 certificate publicKey=${pubCls.algorithm}${certInfo.keySizeBits ? ` (${certInfo.keySizeBits}-bit)` : ''}, signature=${certInfo.sigAlgorithm}${certInfo.subjectHint ? `, subject="${certInfo.subjectHint}"` : ''}.`,
          remediation: worstExposure === 'BROKEN_CLASSICAL' ? sigCls.remediation : pubCls.remediation,
          sourceKind: 'asn1-pem',
          assetType: 'certificate',
        });
      }
    }
  }

  // 2. Scan JWK / JWKS JSON files or embedded JWK objects
  if (relPath.toLowerCase().endsWith('.json') || relPath.toLowerCase().endsWith('.jwk')) {
    try {
      const parsed = JSON.parse(content) as Record<string, unknown>;
      const jwks: Array<Record<string, unknown>> = Array.isArray(parsed?.keys)
        ? (parsed.keys as Array<Record<string, unknown>>)
        : parsed && typeof parsed.kty === 'string'
          ? [parsed]
          : [];

      for (const jwk of jwks) {
        if (typeof jwk.kty !== 'string') continue;
        const hasPrivateParts = Boolean(jwk.d || jwk.p || jwk.q || jwk.k);
        let algo = jwk.alg ? String(jwk.alg) : jwk.crv ? String(jwk.crv) : jwk.kty;
        let bits: number | undefined;
        if (jwk.kty === 'RSA' && typeof jwk.n === 'string') {
          const modBytes = Buffer.from(jwk.n, 'base64url');
          bits = decodeIntegerBitLength(new Uint8Array(modBytes));
          algo = 'RSA';
        }
        const cls = classifyAlgorithm(algo, { keySizeBits: bits, context: 'jwt' });
        pushFinding({
          ruleId: hasPrivateParts ? 'CB-KEY-PRIVATE-EXPOSED' : cls.ruleId,
          algorithm: cls.algorithm,
          primitive: hasPrivateParts ? 'private-key' : cls.primitive,
          keySizeBits: bits ?? cls.keySizeBits,
          category: hasPrivateParts ? 'private-key' : 'jwt',
          risk: hasPrivateParts ? 'CRITICAL' : cls.risk,
          quantumExposure: cls.quantumExposure,
          hndlUrgency: hasPrivateParts ? 'IMMEDIATE' : cls.hndlUrgency,
          agilityIssue: false,
          file: relPath,
          line: 1,
          evidence: `JWK key material (kty=${jwk.kty}${jwk.crv ? `, crv=${jwk.crv}` : ''}${bits ? `, ${bits}-bit` : ''}${hasPrivateParts ? ', CONTAINS PRIVATE KEY MATERIAL' : ''}).`,
          remediation: hasPrivateParts
            ? 'Remove private JWK material from repository and rotate keys immediately.'
            : cls.remediation,
          sourceKind: 'jwk',
          assetType: 'related-crypto-material',
        });
      }
    } catch {
      // Non-JWK or invalid JSON ignored cleanly
    }
  }

  // 3. Scan OpenSSH public keys (ssh-rsa, ssh-ed25519, ecdsa-sha2-*)
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const lineStr = lines[i].trim();
    const sshMatch = lineStr.match(/^(ssh-rsa|ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com)\s+([A-Za-z0-9+/=]+)/);
    if (!sshMatch) continue;

    const keyType = sshMatch[1];
    let bits: number | undefined;
    let algo = keyType;
    if (keyType === 'ssh-rsa') {
      algo = 'RSA';
      bits = parseSshRsaBits(sshMatch[2]);
    } else if (keyType.includes('ed25519')) {
      algo = 'Ed25519';
      bits = 255;
    } else if (keyType.includes('nistp256')) {
      algo = 'P-256';
      bits = 256;
    } else if (keyType.includes('nistp384')) {
      algo = 'P-384';
      bits = 384;
    } else if (keyType.includes('nistp521')) {
      algo = 'P-521';
      bits = 521;
    }

    const cls = classifyAlgorithm(algo, { keySizeBits: bits, context: 'sig' });
    pushFinding({
      ruleId: cls.ruleId,
      algorithm: cls.algorithm,
      primitive: cls.primitive,
      keySizeBits: bits,
      category: 'asymmetric',
      risk: cls.risk,
      quantumExposure: cls.quantumExposure,
      hndlUrgency: cls.hndlUrgency,
      agilityIssue: false,
      file: relPath,
      line: i + 1,
      evidence: `OpenSSH public key (${keyType}${bits ? `, ${bits}-bit` : ''}).`,
      remediation: cls.remediation,
      sourceKind: 'ssh',
      assetType: 'related-crypto-material',
    });
  }

  return findings;
}

function parseSshRsaBits(b64: string): number | undefined {
  try {
    const buf = Buffer.from(b64, 'base64');
    let offset = 0;
    const readChunk = (): Uint8Array | null => {
      if (offset + 4 > buf.length) return null;
      const len = buf.readUInt32BE(offset);
      offset += 4;
      if (offset + len > buf.length) return null;
      const slice = new Uint8Array(buf.subarray(offset, offset + len));
      offset += len;
      return slice;
    };
    const header = readChunk();
    const exp = readChunk();
    const mod = readChunk();
    if (!header || !exp || !mod) return undefined;
    return decodeIntegerBitLength(mod);
  } catch {
    return undefined;
  }
}

export function rankRisk(risk: string): number {
  switch (risk) {
    case 'CRITICAL':
      return 4;
    case 'HIGH':
      return 3;
    case 'MEDIUM':
      return 2;
    case 'LOW':
      return 1;
    default:
      return 0;
  }
}
