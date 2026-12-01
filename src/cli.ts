#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildCycloneDxCbom, diffCboms } from './cbom.js';
import { formatDiffMarkdown, formatDiffPretty, formatReport } from './formatters.js';
import { DEFAULT_CONFIG, scanWorkspace, TOOL_VERSION } from './scanner.js';
import type { CipherbomConfig, CycloneDxCbom, FailOnPolicy, OutputFormat } from './types.js';

function printHelp(): string {
  return `cipherbom v${TOOL_VERSION} — Zero-LLM CBOM, Quantum/Lattice Exposure & Crypto-Agility Gate

Usage:
  cipherbom scan [dir] [options]        Scan codebase, PEM/JWK/SSH keys, TLS configs & deps
  cipherbom gate [dir] [options]        Enforce crypto-agility & quantum policy gate
  cipherbom inspect <file> [options]    Deep-inspect a PEM cert/key, JWK, SSH key, or source file
  cipherbom diff <base.cbom.json> [target]  Compare CBOMs to block cryptographic regressions
  cipherbom init [dir]                  Create starter .cipherbom.json policy file

Options:
  --format <pretty|json|cbom|sarif|markdown>  Output format (default: pretty)
  --out <file>                                Write output to file instead of stdout
  --fail-on <critical|high|medium|broken|shor-kex|lattice|none>
  --min-score <0-100>                         Minimum crypto-agility score required
  --require-hybrid                            Fail if classical KEX/lattice lacks hybrid PQ
  --ignore-tests                              Skip test/spec directories and test files
  --fail-on-regression                        Exit non-zero on CBOM diff regressions
  --no-color                                  Disable ANSI color output
  -h, --help                                  Show help
  -v, --version                               Show version`;
}

function parseArgs(argv: string[]) {
  const positional: string[] = [];
  let format: OutputFormat = 'pretty';
  let outFile = '';
  let failOn: FailOnPolicy | undefined;
  let minScore: number | undefined;
  let requireHybrid = false;
  let ignoreTests = false;
  let failOnRegression = false;
  let noColor = false;
  let help = false;
  let version = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') help = true;
    else if (arg === '-v' || arg === '--version') version = true;
    else if (arg === '--no-color') noColor = true;
    else if (arg === '--require-hybrid') requireHybrid = true;
    else if (arg === '--ignore-tests') ignoreTests = true;
    else if (arg === '--fail-on-regression') failOnRegression = true;
    else if (arg === '--format') format = (argv[++i] || 'pretty') as OutputFormat;
    else if (arg === '--out') outFile = argv[++i] || '';
    else if (arg === '--fail-on') failOn = argv[++i] as FailOnPolicy;
    else if (arg === '--min-score') minScore = Number(argv[++i]);
    else positional.push(arg);
  }

  return {
    positional,
    format,
    outFile,
    failOn,
    minScore,
    requireHybrid,
    ignoreTests,
    failOnRegression,
    noColor,
    help,
    version,
  };
}

function writeOutput(text: string, outFile: string) {
  if (outFile) {
    fs.mkdirSync(path.dirname(path.resolve(outFile)), { recursive: true });
    fs.writeFileSync(path.resolve(outFile), text + '\n', 'utf8');
  } else {
    console.log(text);
  }
}

export function runCli(argv: string[]): number {
  const opts = parseArgs(argv);
  if (opts.version) {
    console.log(TOOL_VERSION);
    return 0;
  }
  if (opts.help || opts.positional.length === 0) {
    console.log(printHelp());
    return opts.help ? 0 : 2;
  }

  const command = opts.positional[0];
  const useColor = !opts.noColor && Boolean(process.stdout.isTTY);

  const overrides: Partial<CipherbomConfig> = {};
  if (opts.failOn) overrides.failOn = opts.failOn;
  if (opts.minScore !== undefined && Number.isFinite(opts.minScore)) overrides.minScore = opts.minScore;
  if (opts.requireHybrid) overrides.requireHybrid = true;
  if (opts.ignoreTests) overrides.ignoreTests = true;

  if (command === 'init') {
    const dir = path.resolve(opts.positional[1] || '.');
    const cfgPath = path.join(dir, '.cipherbom.json');
    const starter: CipherbomConfig = {
      ...DEFAULT_CONFIG,
      ignoreTests: true,
    };
    fs.writeFileSync(cfgPath, JSON.stringify(starter, null, 2) + '\n', 'utf8');
    console.log(`Initialized ${cfgPath}`);
    return 0;
  }

  if (command === 'scan' || command === 'gate' || command === 'inspect') {
    const target = opts.positional[1] || '.';
    const report = scanWorkspace(target, overrides);
    const rendered = formatReport(report, opts.format, useColor);
    writeOutput(rendered, opts.outFile);

    if (command === 'gate' && report.verdict === 'FAIL') {
      return 1;
    }
    if (command === 'scan' && opts.failOn && report.verdict === 'FAIL') {
      return 1;
    }
    return 0;
  }

  if (command === 'diff') {
    const basePath = opts.positional[1];
    const targetArg = opts.positional[2] || '.';
    if (!basePath) {
      console.error('Usage: cipherbom diff <baseline.cbom.json> [target-dir-or-cbom]');
      return 2;
    }
    const baseline = JSON.parse(fs.readFileSync(path.resolve(basePath), 'utf8')) as CycloneDxCbom;
    const resolvedTarget = path.resolve(targetArg);
    let targetCbom: CycloneDxCbom;
    if (fs.existsSync(resolvedTarget) && fs.statSync(resolvedTarget).isFile() && resolvedTarget.endsWith('.json')) {
      targetCbom = JSON.parse(fs.readFileSync(resolvedTarget, 'utf8')) as CycloneDxCbom;
    } else {
      const report = scanWorkspace(resolvedTarget, overrides);
      targetCbom = buildCycloneDxCbom(report);
    }

    const diff = diffCboms(baseline, targetCbom);
    const output =
      opts.format === 'json'
        ? JSON.stringify(diff, null, 2)
        : opts.format === 'markdown'
          ? formatDiffMarkdown(diff)
          : formatDiffPretty(diff, useColor);
    writeOutput(output, opts.outFile);

    if ((opts.failOnRegression || diff.verdict === 'FAIL') && diff.regressions.length > 0) {
      return 1;
    }
    return 0;
  }

  console.error(`Unknown command: ${command}\n`);
  console.error(printHelp());
  return 2;
}

const isDirectCli = (() => {
  if (!process.argv[1]) return false;
  try {
    return fs.realpathSync(path.resolve(process.argv[1])) === fileURLToPath(import.meta.url);
  } catch {
    return false;
  }
})();

if (isDirectCli) {
  try {
    const code = runCli(process.argv.slice(2));
    process.exit(code);
  } catch (err) {
    console.error(`cipherbom error: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(2);
  }
}
