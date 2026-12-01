import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { buildCycloneDxCbom, diffCboms } from '../src/cbom.js';
import { runCli } from '../src/cli.js';
import { formatReport } from '../src/formatters.js';
import { scanWorkspace } from '../src/scanner.js';

function makeTempWorkspace(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cipherbom-test-'));
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content, 'utf8');
  }
  return dir;
}

describe('cipherbom Workspace Scan, CycloneDX 1.6 CBOM, SARIF, Diff, and CLI Gate', () => {
  it('generates valid CycloneDX 1.6 CBOM and SARIF 2.1.0 outputs', () => {
    const dir = makeTempWorkspace({
      'src/app.ts': `
        import crypto from 'node:crypto';
        export const h = (x: string) => crypto.createHash('md5').update(x).digest('hex');
      `,
      'infra/nginx.conf': `
        ssl_protocols TLSv1.3;
        ssl_ecdh_curve X25519MLKEM768;
      `,
    });

    try {
      const report = scanWorkspace(dir);
      assert.equal(report.verdict, 'FAIL');
      assert.ok(report.summary.countsByExposure.BROKEN_CLASSICAL >= 1);
      assert.ok(report.summary.countsByExposure.HYBRID_AGILE >= 1);

      const cbom = buildCycloneDxCbom(report);
      assert.equal(cbom.bomFormat, 'CycloneDX');
      assert.equal(cbom.specVersion, '1.6');
      assert.ok(cbom.serialNumber.startsWith('urn:uuid:'));
      assert.equal(cbom.components.length, report.findings.length);

      const sarif = JSON.parse(formatReport(report, 'sarif', false));
      assert.equal(sarif.version, '2.1.0');
      assert.equal(sarif.runs[0].results.length, report.findings.length);

      const md = formatReport(report, 'markdown', false);
      assert.ok(md.includes('cipherbom Verification Report'));
      assert.ok(md.includes('MD5'));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('detects cryptographic regressions in CBOM diff and clears them when remediated', () => {
    const dir = makeTempWorkspace({
      'src/crypto.ts': `
        import crypto from 'node:crypto';
        export function encrypt(key: Buffer, msg: Buffer) {
          const iv = crypto.randomBytes(12);
          return crypto.createCipheriv('aes-256-gcm', key, iv).update(msg);
        }
      `,
    });

    try {
      const baseReport = scanWorkspace(dir);
      const baseCbom = buildCycloneDxCbom(baseReport);

      // Agent introduces MD5 regression in a new file
      fs.writeFileSync(
        path.join(dir, 'src/legacy.ts'),
        `import crypto from 'node:crypto'; export const legacy = (s: string) => crypto.createHash('md5').update(s).digest('hex');\n`,
        'utf8'
      );

      const prReport = scanWorkspace(dir);
      const prCbom = buildCycloneDxCbom(prReport);
      const diffFail = diffCboms(baseCbom, prCbom);
      assert.equal(diffFail.verdict, 'FAIL');
      assert.equal(diffFail.regressions.length, 1);
      assert.equal(diffFail.regressions[0].algorithm, 'MD5');
      assert.ok((diffFail.scoreDelta ?? 0) < 0);

      // Remediate back to SHA-256
      fs.writeFileSync(
        path.join(dir, 'src/legacy.ts'),
        `import crypto from 'node:crypto'; export const legacy = (s: string) => crypto.createHash('sha256').update(s).digest('hex');\n`,
        'utf8'
      );
      const fixedCbom = buildCycloneDxCbom(scanWorkspace(dir));
      const diffPass = diffCboms(baseCbom, fixedCbom);
      assert.equal(diffPass.verdict, 'PASS');
      assert.equal(diffPass.regressions.length, 0);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('enforces CLI gate exit codes for --fail-on, --require-hybrid, init, and self-scan', () => {
    const dir = makeTempWorkspace({
      'src/kex.ts': `
        import crypto from 'node:crypto';
        export const ecdh = () => crypto.createECDH('prime256v1');
      `,
    });

    try {
      assert.equal(runCli(['init', dir]), 0);
      assert.ok(fs.existsSync(path.join(dir, '.cipherbom.json')));

      // --fail-on shor-kex should fail on ECDH
      assert.equal(runCli(['gate', dir, '--fail-on', 'shor-kex', '--no-color']), 1);
      // --require-hybrid should fail when ECDH exists without hybrid PQC
      assert.equal(runCli(['gate', dir, '--fail-on', 'none', '--require-hybrid', '--no-color']), 1);
      // --fail-on broken should pass when only Shor-KEX exists
      assert.equal(runCli(['gate', dir, '--fail-on', 'broken', '--no-color']), 0);

      // Dogfood scan of cipherbom itself (ignoring test fixtures)
      const selfReport = scanWorkspace(path.resolve('.'), { ignoreTests: true });
      assert.equal(selfReport.verdict, 'PASS');
      assert.equal(selfReport.summary.score, 100);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
