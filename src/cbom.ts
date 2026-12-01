import crypto from 'node:crypto';
import path from 'node:path';
import type {
  CbomComponent,
  CbomDiffEntry,
  CbomDiffResult,
  CipherbomReport,
  CryptoFinding,
  CycloneDxCbom,
} from './types.js';

function deterministicUuid(seed: string): string {
  const hex = crypto.createHash('sha256').update(seed).digest('hex');
  return [
    hex.slice(0, 8),
    hex.slice(8, 12),
    `4${hex.slice(13, 16)}`,
    `8${hex.slice(17, 20)}`,
    hex.slice(20, 32),
  ].join('-');
}

function buildComponentFromFinding(finding: CryptoFinding): CbomComponent {
  const bomRef = `crypto:${finding.id}`;
  const properties: Array<{ name: string; value: string }> = [
    { name: 'cipherbom:ruleId', value: finding.ruleId },
    { name: 'cipherbom:risk', value: finding.risk },
    { name: 'cipherbom:quantumExposure', value: finding.quantumExposure },
    { name: 'cipherbom:hndlUrgency', value: finding.hndlUrgency },
    { name: 'cipherbom:agilityIssue', value: String(finding.agilityIssue) },
    { name: 'cipherbom:sourceKind', value: finding.sourceKind },
  ];

  const cryptoProperties: CbomComponent['cryptoProperties'] = {
    assetType: finding.assetType,
    oid: finding.oid,
  };

  if (finding.assetType === 'related-crypto-material') {
    cryptoProperties.relatedCryptoMaterialProperties = {
      type:
        finding.category === 'private-key'
          ? 'private-key'
          : finding.sourceKind === 'jwk' || finding.sourceKind === 'ssh' || finding.sourceKind === 'asn1-pem'
            ? 'public-key'
            : 'key',
      size: finding.keySizeBits,
      format: finding.sourceKind.toUpperCase(),
    };
  } else if (finding.assetType === 'certificate') {
    cryptoProperties.certificateProperties = {
      subjectName: finding.evidence,
    };
  } else if (finding.assetType === 'protocol') {
    cryptoProperties.protocolProperties = {
      type: 'tls',
      cipherSuites: [{ name: finding.algorithm }],
    };
  } else {
    cryptoProperties.algorithmProperties = {
      primitive: finding.primitive,
      parameterSetIdentifier: finding.keySizeBits ? String(finding.keySizeBits) : undefined,
      mode: finding.mode,
      padding: finding.padding,
    };
  }

  return {
    type: 'cryptographic-asset',
    'bom-ref': bomRef,
    name: finding.algorithm,
    cryptoProperties,
    evidence: {
      occurrences: [
        {
          location: finding.file,
          line: finding.line,
          additionalContext: finding.evidence,
        },
      ],
    },
    properties,
  };
}

/**
 * Generates a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) document.
 */
export function buildCycloneDxCbom(report: CipherbomReport): CycloneDxCbom {
  const projectName = path.basename(report.rootDir) || 'workspace';
  const serialSeed = `${projectName}:${report.findings.map((f) => f.id).join('|')}`;

  return {
    $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${deterministicUuid(serialSeed)}`,
    version: 1,
    metadata: {
      timestamp: report.scannedAt,
      tools: {
        components: [
          {
            type: 'application',
            name: 'cipherbom',
            version: report.version,
          },
        ],
      },
      component: {
        type: 'application',
        name: projectName,
        'bom-ref': `app:${projectName}`,
      },
      properties: [
        { name: 'cipherbom:score', value: String(report.summary.score) },
        { name: 'cipherbom:grade', value: report.summary.grade },
        { name: 'cipherbom:verdict', value: report.verdict },
      ],
    },
    components: report.findings.map(buildComponentFromFinding),
  };
}

function extractEntries(cbom: CycloneDxCbom): CbomDiffEntry[] {
  const out: CbomDiffEntry[] = [];
  for (const comp of cbom.components || []) {
    const propMap = new Map((comp.properties || []).map((p) => [p.name, p.value]));
    const occ = comp.evidence?.occurrences?.[0];
    const location = occ?.location || 'unknown';
    const line = occ?.line || 0;
    const risk = propMap.get('cipherbom:risk') || 'LOW';
    const quantumExposure = propMap.get('cipherbom:quantumExposure') || 'QUANTUM_SAFE';
    const ruleId = propMap.get('cipherbom:ruleId') || comp.name;
    const key = `${ruleId}|${comp.name}|${location}`;
    out.push({
      key,
      algorithm: comp.name,
      risk,
      quantumExposure,
      location,
      line,
    });
  }
  return out;
}

function getCbomScore(cbom: CycloneDxCbom): number | null {
  const prop = cbom.metadata?.properties?.find((p) => p.name === 'cipherbom:score');
  if (!prop) return null;
  const n = Number(prop.value);
  return Number.isFinite(n) ? n : null;
}

/**
 * Diffs a baseline CycloneDX CBOM against a target CycloneDX CBOM to detect cryptographic regressions.
 */
export function diffCboms(baseline: CycloneDxCbom, target: CycloneDxCbom): CbomDiffResult {
  const baseEntries = extractEntries(baseline);
  const targetEntries = extractEntries(target);

  const baseCounts = new Map<string, number>();
  for (const e of baseEntries) {
    baseCounts.set(e.key, (baseCounts.get(e.key) || 0) + 1);
  }

  const targetCounts = new Map<string, number>();
  for (const e of targetEntries) {
    targetCounts.set(e.key, (targetCounts.get(e.key) || 0) + 1);
  }

  const added: CbomDiffEntry[] = [];
  const removed: CbomDiffEntry[] = [];
  let unchangedCount = 0;

  // Match multiset counts deterministically
  const baseRemaining = new Map(baseCounts);
  for (const entry of targetEntries) {
    const rem = baseRemaining.get(entry.key) || 0;
    if (rem > 0) {
      baseRemaining.set(entry.key, rem - 1);
      unchangedCount++;
    } else {
      added.push(entry);
    }
  }

  const targetRemaining = new Map(targetCounts);
  for (const entry of baseEntries) {
    const rem = targetRemaining.get(entry.key) || 0;
    if (rem > 0) {
      targetRemaining.set(entry.key, rem - 1);
    } else {
      removed.push(entry);
    }
  }

  const regressions = added.filter(
    (e) =>
      e.risk === 'CRITICAL' ||
      e.risk === 'HIGH' ||
      e.quantumExposure === 'BROKEN_CLASSICAL' ||
      e.quantumExposure === 'SHOR_VULNERABLE_KEX' ||
      e.quantumExposure === 'LATTICE_EXPOSED'
  );

  const baseScore = getCbomScore(baseline);
  const targetScore = getCbomScore(target);
  const scoreDelta = baseScore !== null && targetScore !== null ? targetScore - baseScore : null;

  const reasons: string[] = [];
  if (regressions.length > 0) {
    reasons.push(
      `${regressions.length} cryptographic regression(s) introduced: ${regressions
        .map((r) => `${r.algorithm} (${r.risk}) at ${r.location}:${r.line}`)
        .join('; ')}`
    );
  }
  if (scoreDelta !== null && scoreDelta < 0) {
    reasons.push(`Crypto-agility score decreased by ${Math.abs(scoreDelta)} point(s)`);
  }

  return {
    baselineCount: baseEntries.length,
    targetCount: targetEntries.length,
    added,
    removed,
    unchangedCount,
    regressions,
    scoreDelta,
    verdict: regressions.length > 0 ? 'FAIL' : 'PASS',
    reasons,
  };
}
