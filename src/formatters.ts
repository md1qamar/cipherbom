import { buildCycloneDxCbom } from './cbom.js';
import type { CbomDiffResult, CipherbomReport, OutputFormat, RiskTier } from './types.js';

interface Colors {
  reset: string;
  bold: string;
  dim: string;
  red: string;
  yellow: string;
  cyan: string;
  green: string;
  magenta: string;
}

function getColors(enabled: boolean): Colors {
  if (!enabled) {
    return {
      reset: '',
      bold: '',
      dim: '',
      red: '',
      yellow: '',
      cyan: '',
      green: '',
      magenta: '',
    };
  }
  return {
    reset: '\x1b[0m',
    bold: '\x1b[1m',
    dim: '\x1b[2m',
    red: '\x1b[31m',
    yellow: '\x1b[33m',
    cyan: '\x1b[36m',
    green: '\x1b[32m',
    magenta: '\x1b[35m',
  };
}

function colorForRisk(risk: RiskTier, c: Colors): string {
  switch (risk) {
    case 'CRITICAL':
      return c.red;
    case 'HIGH':
      return c.yellow;
    case 'MEDIUM':
      return c.magenta;
    case 'LOW':
      return c.cyan;
    default:
      return c.green;
  }
}

export function formatPrettyReport(report: CipherbomReport, useColor = true): string {
  const c = getColors(useColor);
  const verdictColor =
    report.verdict === 'PASS' ? c.green : report.verdict === 'WARN' ? c.yellow : c.red;
  const s = report.summary;

  const lines: string[] = [
    `${c.bold}cipherbom v${report.version}${c.reset} :: ${verdictColor}${c.bold}${report.verdict}${c.reset} (Crypto-Agility Score ${s.score}/100, Grade ${s.grade})`,
    `${c.dim}Scanned ${report.filesScanned} file(s) in ${report.rootDir}${c.reset}`,
    `Posture: broken=${s.countsByExposure.BROKEN_CLASSICAL}, shor-kex=${s.countsByExposure.SHOR_VULNERABLE_KEX}, shor-sig=${s.countsByExposure.SHOR_VULNERABLE_SIG}, lattice-only=${s.countsByExposure.LATTICE_EXPOSED}, non-agile=${s.countsByExposure.NON_AGILE}, hybrid-agile=${s.countsByExposure.HYBRID_AGILE}, quantum-safe=${s.countsByExposure.QUANTUM_SAFE}`,
    `Risk counts: CRITICAL=${s.countsByRisk.CRITICAL}, HIGH=${s.countsByRisk.HIGH}, MEDIUM=${s.countsByRisk.MEDIUM}, LOW=${s.countsByRisk.LOW}, SAFE=${s.countsByRisk.SAFE}`,
  ];

  if (report.gateReasons.length > 0) {
    lines.push(`${c.red}Gate failures:${c.reset}`);
    for (const r of report.gateReasons) {
      lines.push(`  - ${r}`);
    }
  }

  if (report.findings.length === 0) {
    lines.push(`${c.green}No cryptographic vulnerabilities or exposures detected.${c.reset}`);
    return lines.join('\n');
  }

  lines.push('');
  lines.push(`${c.bold}Findings (${report.findings.length}):${c.reset}`);
  for (const f of report.findings) {
    const rc = colorForRisk(f.risk, c);
    lines.push(
      `  ${rc}[${f.risk}]${c.reset} ${c.bold}${f.ruleId}${c.reset} :: ${f.algorithm} (${f.quantumExposure}, HNDL=${f.hndlUrgency})`
    );
    lines.push(`    at ${f.file}:${f.line}${f.column ? `:${f.column}` : ''} [${f.sourceKind}]`);
    lines.push(`    evidence: ${f.evidence}`);
    lines.push(`    fix: ${f.remediation}`);
  }

  return lines.join('\n');
}

export function formatMarkdownReport(report: CipherbomReport): string {
  const s = report.summary;
  const lines: string[] = [
    `## cipherbom Verification Report — **${report.verdict}** (${s.score}/100, Grade ${s.grade})`,
    '',
    `Scanned **${report.filesScanned}** file(s). Unique algorithms: ${s.uniqueAlgorithms.length > 0 ? s.uniqueAlgorithms.map((a) => `\`${a}\``).join(', ') : '_none_'}.`,
    '',
    '| Quantum / Cryptanalytic Exposure | Count |',
    '| --- | ---: |',
    `| Broken Classical (MD5/SHA-1/ECB/DES/RC4/Weak PRNG/Leaked Key) | ${s.countsByExposure.BROKEN_CLASSICAL} |`,
    `| Shor-Vulnerable Key Exchange (HNDL Risk) | ${s.countsByExposure.SHOR_VULNERABLE_KEX} |`,
    `| Shor-Vulnerable Signatures (RSA/ECDSA/Ed25519) | ${s.countsByExposure.SHOR_VULNERABLE_SIG} |`,
    `| Standalone Lattice PQC (Needs Hybrid/Agility) | ${s.countsByExposure.LATTICE_EXPOSED} |`,
    `| Non-Agile Hardcoded Policy | ${s.countsByExposure.NON_AGILE} |`,
    `| Hybrid Agile (e.g., X25519MLKEM768) | ${s.countsByExposure.HYBRID_AGILE} |`,
    `| Quantum-Safe Symmetric / Hash / SLH-DSA | ${s.countsByExposure.QUANTUM_SAFE} |`,
    '',
  ];

  if (report.gateReasons.length > 0) {
    lines.push('### Gate Policy Failures', '');
    for (const r of report.gateReasons) {
      lines.push(`- ${r}`);
    }
    lines.push('');
  }

  if (report.findings.length > 0) {
    lines.push(
      '| Risk | Rule | Algorithm | Exposure | Location | Remediation |',
      '| --- | --- | --- | --- | --- | --- |'
    );
    for (const f of report.findings) {
      lines.push(
        `| **${f.risk}** | \`${f.ruleId}\` | ${f.algorithm} | ${f.quantumExposure} | \`${f.file}:${f.line}\` | ${f.remediation} |`
      );
    }
  }

  return lines.join('\n');
}

export function formatSarifReport(report: CipherbomReport): string {
  const ruleMap = new Map<string, { id: string; shortDescription: string; help: string; level: string }>();
  for (const f of report.findings) {
    if (!ruleMap.has(f.ruleId)) {
      ruleMap.set(f.ruleId, {
        id: f.ruleId,
        shortDescription: `${f.algorithm} (${f.quantumExposure})`,
        help: f.remediation,
        level:
          f.risk === 'CRITICAL' || f.risk === 'HIGH'
            ? 'error'
            : f.risk === 'MEDIUM'
              ? 'warning'
              : 'note',
      });
    }
  }

  const sarif = {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'cipherbom',
            version: report.version,
            informationUri: 'https://github.com/md1qamar/cipherbom',
            rules: [...ruleMap.values()].map((r) => ({
              id: r.id,
              shortDescription: { text: r.shortDescription },
              help: { text: r.help },
              defaultConfiguration: { level: r.level },
            })),
          },
        },
        results: report.findings.map((f) => ({
          ruleId: f.ruleId,
          level:
            f.risk === 'CRITICAL' || f.risk === 'HIGH'
              ? 'error'
              : f.risk === 'MEDIUM'
                ? 'warning'
                : 'note',
          message: { text: `${f.evidence} Fix: ${f.remediation}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: {
                  startLine: Math.max(1, f.line),
                  ...(f.column ? { startColumn: f.column } : {}),
                },
              },
            },
          ],
          properties: {
            algorithm: f.algorithm,
            quantumExposure: f.quantumExposure,
            hndlUrgency: f.hndlUrgency,
            risk: f.risk,
          },
        })),
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}

export function formatReport(report: CipherbomReport, format: OutputFormat, useColor = true): string {
  switch (format) {
    case 'json':
      return JSON.stringify(report, null, 2);
    case 'cbom':
      return JSON.stringify(buildCycloneDxCbom(report), null, 2);
    case 'sarif':
      return formatSarifReport(report);
    case 'markdown':
      return formatMarkdownReport(report);
    case 'pretty':
    default:
      return formatPrettyReport(report, useColor);
  }
}

export function formatDiffPretty(diff: CbomDiffResult, useColor = true): string {
  const c = getColors(useColor);
  const verdictColor = diff.verdict === 'PASS' ? c.green : c.red;
  const lines: string[] = [
    `${c.bold}cipherbom diff${c.reset} :: ${verdictColor}${c.bold}${diff.verdict}${c.reset}`,
    `Baseline assets: ${diff.baselineCount}, Target assets: ${diff.targetCount}, Unchanged: ${diff.unchangedCount}, Added: ${diff.added.length}, Removed: ${diff.removed.length}`,
  ];
  if (diff.scoreDelta !== null) {
    const sign = diff.scoreDelta >= 0 ? '+' : '';
    lines.push(`Crypto-Agility Score delta: ${sign}${diff.scoreDelta}`);
  }
  if (diff.regressions.length > 0) {
    lines.push(`${c.red}Regressions (${diff.regressions.length}):${c.reset}`);
    for (const r of diff.regressions) {
      lines.push(`  - [${r.risk}] ${r.algorithm} (${r.quantumExposure}) at ${r.location}:${r.line}`);
    }
  }
  if (diff.removed.length > 0) {
    lines.push(`${c.green}Remediated / Removed (${diff.removed.length}):${c.reset}`);
    for (const r of diff.removed) {
      lines.push(`  - [${r.risk}] ${r.algorithm} from ${r.location}:${r.line}`);
    }
  }
  return lines.join('\n');
}

export function formatDiffMarkdown(diff: CbomDiffResult): string {
  const lines: string[] = [
    `## cipherbom CBOM Diff — **${diff.verdict}**`,
    '',
    `Baseline: **${diff.baselineCount}** | Target: **${diff.targetCount}** | Unchanged: **${diff.unchangedCount}** | Added: **${diff.added.length}** | Removed: **${diff.removed.length}**`,
    '',
  ];
  if (diff.scoreDelta !== null) {
    const sign = diff.scoreDelta >= 0 ? '+' : '';
    lines.push(`Score delta: **${sign}${diff.scoreDelta}**`, '');
  }
  if (diff.regressions.length > 0) {
    lines.push(
      '### Regressions',
      '',
      '| Risk | Algorithm | Exposure | Location |',
      '| --- | --- | --- | --- |'
    );
    for (const r of diff.regressions) {
      lines.push(`| **${r.risk}** | ${r.algorithm} | ${r.quantumExposure} | \`${r.location}:${r.line}\` |`);
    }
  }
  return lines.join('\n');
}
