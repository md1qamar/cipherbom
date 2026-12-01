import fs from 'node:fs';
import path from 'node:path';
import { rankRisk, scanCryptographicMaterial } from './asn1.js';
import { scanTypeScriptAst } from './astScanner.js';
import { scanDependencyManifest, scanGoSource, scanPythonSource, scanTlsConfig } from './configScanner.js';
import type {
  AgilityBreakdown,
  CipherbomConfig,
  CipherbomReport,
  CryptoFinding,
  QuantumExposure,
  RiskTier,
  ScanSummary,
} from './types.js';

export const TOOL_VERSION = '0.1.0';

export const DEFAULT_CONFIG: CipherbomConfig = {
  failOn: 'critical',
  minScore: 0,
  requireHybrid: false,
  ignoreTests: false,
  ignorePaths: [],
  ignoreRules: [],
};

const SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  'dist-test',
  'build',
  'coverage',
  '.next',
  '.venv',
  'venv',
  '__pycache__',
  '.cipherbom',
  'target',
  'vendor',
]);

const CODE_TS_EXTS = new Set(['.ts', '.tsx', '.js', '.mjs', '.cjs', '.jsx']);
const PEM_EXTS = new Set(['.pem', '.crt', '.cer', '.pub', '.key', '.jwk']);
const CONFIG_EXTS = new Set(['.conf', '.cfg', '.yaml', '.yml']);
const MANIFEST_NAMES = new Set([
  'package.json',
  'requirements.txt',
  'pyproject.toml',
  'go.mod',
  'cargo.toml',
]);

export function loadConfig(rootDir: string, overrides: Partial<CipherbomConfig> = {}): CipherbomConfig {
  const cfgPath = path.join(rootDir, '.cipherbom.json');
  let fileCfg: Partial<CipherbomConfig> = {};
  if (fs.existsSync(cfgPath)) {
    try {
      fileCfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8')) as Partial<CipherbomConfig>;
    } catch {
      fileCfg = {};
    }
  }
  return {
    failOn: overrides.failOn ?? fileCfg.failOn ?? DEFAULT_CONFIG.failOn,
    minScore: overrides.minScore ?? fileCfg.minScore ?? DEFAULT_CONFIG.minScore,
    requireHybrid: overrides.requireHybrid ?? fileCfg.requireHybrid ?? DEFAULT_CONFIG.requireHybrid,
    ignoreTests: overrides.ignoreTests ?? fileCfg.ignoreTests ?? DEFAULT_CONFIG.ignoreTests,
    ignorePaths: [...(fileCfg.ignorePaths || []), ...(overrides.ignorePaths || [])],
    ignoreRules: [...(fileCfg.ignoreRules || []), ...(overrides.ignoreRules || [])],
  };
}

function loadGitignoreMatchers(rootDir: string): string[] {
  const giPath = path.join(rootDir, '.gitignore');
  if (!fs.existsSync(giPath)) return [];
  return fs
    .readFileSync(giPath, 'utf8')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#') && !l.startsWith('!'))
    .map((l) => l.replace(/\/+$/, '').replace(/^\//, ''));
}

function isTestPath(relPosix: string): boolean {
  return (
    /(?:^|\/)(?:test|tests|__tests__|fixtures)(?:\/|$)/i.test(relPosix) ||
    /\.(?:test|spec)\.[cm]?[jt]sx?$/i.test(relPosix) ||
    /(?:^|\/)(?:test_.*\.py|.*_test\.py|.*_test\.go)$/i.test(relPosix)
  );
}

function isIgnored(relPosix: string, extraPatterns: string[]): boolean {
  for (const pat of extraPatterns) {
    const clean = pat.replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/+$/, '');
    if (!clean) continue;
    if (clean.startsWith('*.')) {
      if (relPosix.endsWith(clean.slice(1))) return true;
    } else if (
      relPosix === clean ||
      relPosix.startsWith(`${clean}/`) ||
      relPosix.includes(`/${clean}/`)
    ) {
      return true;
    }
  }
  return false;
}

function isRelevantFile(relPosix: string): boolean {
  const base = path.posix.basename(relPosix).toLowerCase();
  const ext = path.posix.extname(base);
  if (CODE_TS_EXTS.has(ext) || ext === '.py' || ext === '.go') return true;
  if (PEM_EXTS.has(ext)) return true;
  if (MANIFEST_NAMES.has(base)) return true;
  if (base.endsWith('.cbom.json') || base === '.cipherbom.json') return false;
  if (ext === '.json' && (base.includes('jwk') || base.includes('key') || base.includes('cert'))) return true;
  if (
    CONFIG_EXTS.has(ext) ||
    base === 'caddyfile' ||
    base.includes('nginx') ||
    base.includes('tls') ||
    base.includes('ssl') ||
    base === 'id_rsa' ||
    base === 'id_ed25519' ||
    base === 'id_ecdsa'
  ) {
    return true;
  }
  return false;
}

export function collectWorkspaceFiles(rootDir: string, config: CipherbomConfig): string[] {
  const giPatterns = loadGitignoreMatchers(rootDir);
  const allIgnore = [...giPatterns, ...config.ignorePaths];
  const collected: string[] = [];

  const walk = (dir: string) => {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (SKIP_DIRS.has(entry.name)) continue;
      const fullPath = path.join(dir, entry.name);
      const relPosix = path.relative(rootDir, fullPath).replace(/\\/g, '/');

      if (isIgnored(relPosix, allIgnore)) continue;
      if (config.ignoreTests && isTestPath(relPosix)) continue;

      if (entry.isDirectory()) {
        walk(fullPath);
      } else if (entry.isFile() && isRelevantFile(relPosix)) {
        collected.push(fullPath);
      }
    }
  };

  walk(rootDir);
  return collected;
}

/**
 * Scans a single file (certificate, key, source, or config) and returns findings.
 */
export function scanSingleFile(rootDir: string, fullPath: string): {
  findings: CryptoFinding[];
  agilityProvidersDetected: number;
  hardcodedCallsDetected: number;
} {
  const relPosix = path.relative(rootDir, fullPath).replace(/\\/g, '/') || path.basename(fullPath);
  const stat = fs.statSync(fullPath);
  if (stat.size > 1024 * 1024) {
    return { findings: [], agilityProvidersDetected: 0, hardcodedCallsDetected: 0 };
  }

  const content = fs.readFileSync(fullPath, 'utf8');
  const base = path.posix.basename(relPosix).toLowerCase();
  const ext = path.posix.extname(base);

  const findings: CryptoFinding[] = [];
  let agilityProvidersDetected = 0;
  let hardcodedCallsDetected = 0;

  if (CODE_TS_EXTS.has(ext)) {
    const astRes = scanTypeScriptAst(relPosix, content);
    findings.push(...astRes.findings);
    agilityProvidersDetected += astRes.agilityProvidersDetected;
    hardcodedCallsDetected += astRes.hardcodedCallsDetected;
  } else if (ext === '.py') {
    findings.push(...scanPythonSource(relPosix, content));
  } else if (ext === '.go') {
    findings.push(...scanGoSource(relPosix, content));
  } else if (MANIFEST_NAMES.has(base)) {
    findings.push(...scanDependencyManifest(relPosix, content));
  } else if (
    CONFIG_EXTS.has(ext) ||
    base === 'caddyfile' ||
    base.includes('nginx') ||
    base.includes('tls') ||
    base.includes('ssl')
  ) {
    findings.push(...scanTlsConfig(relPosix, content));
  }

  // Always check for embedded PEM/JWK/SSH material across eligible text/key files
  if (
    PEM_EXTS.has(ext) ||
    ext === '.json' ||
    base.startsWith('id_') ||
    content.includes('-----BEGIN ') ||
    content.includes('ssh-rsa ') ||
    content.includes('ssh-ed25519 ')
  ) {
    findings.push(...scanCryptographicMaterial(relPosix, content));
  }

  return { findings, agilityProvidersDetected, hardcodedCallsDetected };
}

export function computeSummary(
  findings: CryptoFinding[],
  agilityProvidersDetected: number,
  hardcodedCallsDetected: number
): ScanSummary {
  const countsByRisk: Record<RiskTier, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    SAFE: 0,
  };
  const countsByExposure: Record<QuantumExposure, number> = {
    BROKEN_CLASSICAL: 0,
    SHOR_VULNERABLE_KEX: 0,
    SHOR_VULNERABLE_SIG: 0,
    LATTICE_EXPOSED: 0,
    NON_AGILE: 0,
    HYBRID_AGILE: 0,
    QUANTUM_SAFE: 0,
  };

  const uniqueAlgos = new Set<string>();
  let secretKeys = 0;
  let brokenCount = 0;
  let shorKexCount = 0;
  let shorSigCount = 0;
  let latticeCount = 0;
  let agilityIssues = 0;

  for (const f of findings) {
    countsByRisk[f.risk]++;
    countsByExposure[f.quantumExposure]++;
    uniqueAlgos.add(f.algorithm);

    if (f.ruleId === 'CB-KEY-PRIVATE-EXPOSED') secretKeys++;
    else if (f.quantumExposure === 'BROKEN_CLASSICAL') brokenCount++;
    else if (f.quantumExposure === 'SHOR_VULNERABLE_KEX') shorKexCount++;
    else if (f.quantumExposure === 'SHOR_VULNERABLE_SIG') shorSigCount++;
    else if (f.quantumExposure === 'LATTICE_EXPOSED') latticeCount++;

    if (f.agilityIssue) agilityIssues++;
  }

  const breakdown: AgilityBreakdown = {
    base: 100,
    secretKeyPenalty: Math.min(50, secretKeys * 25),
    brokenPenalty: Math.min(45, brokenCount * 15),
    shorKexPenalty: Math.min(24, shorKexCount * 8),
    shorSigPenalty: Math.min(16, shorSigCount * 4),
    latticePenalty: Math.min(12, latticeCount * 4),
    agilityPenalty: Math.min(15, agilityIssues * 3),
  };

  const totalPenalty =
    breakdown.secretKeyPenalty +
    breakdown.brokenPenalty +
    breakdown.shorKexPenalty +
    breakdown.shorSigPenalty +
    breakdown.latticePenalty +
    breakdown.agilityPenalty;

  const rawScore = Math.max(0, Math.min(100, 100 - totalPenalty));
  const grade: ScanSummary['grade'] =
    rawScore >= 90
      ? 'A'
      : rawScore >= 75
        ? 'B'
        : rawScore >= 60
          ? 'C'
          : rawScore >= 40
            ? 'D'
            : 'F';

  return {
    score: rawScore,
    grade,
    breakdown,
    totalFindings: findings.length,
    countsByRisk,
    countsByExposure,
    uniqueAlgorithms: [...uniqueAlgos].sort(),
    agilityProvidersDetected,
    hardcodedCallsDetected,
  };
}

export function evaluateGate(
  findings: CryptoFinding[],
  summary: ScanSummary,
  config: CipherbomConfig
): { verdict: 'PASS' | 'WARN' | 'FAIL'; gateReasons: string[] } {
  const reasons: string[] = [];

  if (config.failOn === 'broken') {
    const broken = findings.filter(
      (f) => f.quantumExposure === 'BROKEN_CLASSICAL' || f.ruleId === 'CB-KEY-PRIVATE-EXPOSED'
    );
    if (broken.length > 0) {
      reasons.push(`${broken.length} classically broken or leaked-key finding(s) violate failOn=broken`);
    }
  } else if (config.failOn === 'critical') {
    if (summary.countsByRisk.CRITICAL > 0) {
      reasons.push(`${summary.countsByRisk.CRITICAL} CRITICAL finding(s) violate failOn=critical`);
    }
  } else if (config.failOn === 'high') {
    const count = summary.countsByRisk.CRITICAL + summary.countsByRisk.HIGH;
    if (count > 0) {
      reasons.push(`${count} CRITICAL/HIGH finding(s) violate failOn=high`);
    }
  } else if (config.failOn === 'medium') {
    const count =
      summary.countsByRisk.CRITICAL + summary.countsByRisk.HIGH + summary.countsByRisk.MEDIUM;
    if (count > 0) {
      reasons.push(`${count} CRITICAL/HIGH/MEDIUM finding(s) violate failOn=medium`);
    }
  } else if (config.failOn === 'shor-kex') {
    const count =
      summary.countsByExposure.BROKEN_CLASSICAL + summary.countsByExposure.SHOR_VULNERABLE_KEX;
    if (count > 0) {
      reasons.push(`${count} broken or Shor-KEX (HNDL) finding(s) violate failOn=shor-kex`);
    }
  } else if (config.failOn === 'lattice') {
    const count =
      summary.countsByExposure.BROKEN_CLASSICAL + summary.countsByExposure.LATTICE_EXPOSED;
    if (count > 0) {
      reasons.push(`${count} broken or standalone lattice finding(s) violate failOn=lattice`);
    }
  }

  if (config.minScore > 0 && summary.score < config.minScore) {
    reasons.push(`Crypto-agility score ${summary.score}/100 is below minimum threshold ${config.minScore}/100`);
  }

  if (config.requireHybrid) {
    const needsHybrid =
      summary.countsByExposure.SHOR_VULNERABLE_KEX > 0 ||
      summary.countsByExposure.LATTICE_EXPOSED > 0;
    if (needsHybrid && summary.countsByExposure.HYBRID_AGILE === 0) {
      reasons.push('requireHybrid=true: classical KEX or standalone lattice crypto found without hybrid PQC (e.g., X25519MLKEM768)');
    }
  }

  if (reasons.length > 0) {
    return { verdict: 'FAIL', gateReasons: reasons };
  }
  if (summary.countsByRisk.HIGH > 0 || summary.countsByRisk.MEDIUM > 0) {
    return { verdict: 'WARN', gateReasons: [] };
  }
  return { verdict: 'PASS', gateReasons: [] };
}

/**
 * Scans a workspace directory or single file and produces a full CipherbomReport.
 */
export function scanWorkspace(
  targetPath: string,
  overrides: Partial<CipherbomConfig> = {}
): CipherbomReport {
  const resolved = path.resolve(targetPath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Target path does not exist: ${resolved}`);
  }

  const stat = fs.statSync(resolved);
  const rootDir = stat.isDirectory() ? resolved : path.dirname(resolved);
  const config = loadConfig(rootDir, overrides);
  const files = stat.isDirectory() ? collectWorkspaceFiles(rootDir, config) : [resolved];

  const allFindings: CryptoFinding[] = [];
  const dedup = new Set<string>();
  let agilityProvidersDetected = 0;
  let hardcodedCallsDetected = 0;

  for (const f of files) {
    const res = scanSingleFile(rootDir, f);
    agilityProvidersDetected += res.agilityProvidersDetected;
    hardcodedCallsDetected += res.hardcodedCallsDetected;
    for (const item of res.findings) {
      if (config.ignoreRules.includes(item.ruleId)) continue;
      if (dedup.has(item.id)) continue;
      dedup.add(item.id);
      allFindings.push(item);
    }
  }

  allFindings.sort((a, b) => {
    const rDiff = rankRisk(b.risk) - rankRisk(a.risk);
    if (rDiff !== 0) return rDiff;
    const fDiff = a.file.localeCompare(b.file);
    if (fDiff !== 0) return fDiff;
    if (a.line !== b.line) return a.line - b.line;
    return a.ruleId.localeCompare(b.ruleId);
  });

  const summary = computeSummary(allFindings, agilityProvidersDetected, hardcodedCallsDetected);
  const { verdict, gateReasons } = evaluateGate(allFindings, summary, config);

  return {
    tool: 'cipherbom',
    version: TOOL_VERSION,
    scannedAt: new Date().toISOString(),
    rootDir,
    filesScanned: files.length,
    findings: allFindings,
    summary,
    verdict,
    gateReasons,
  };
}
