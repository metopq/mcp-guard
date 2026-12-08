import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  scanDirectory,
  formatSarif,
  formatMarkdown,
  formatText,
  exceedsThreshold,
} from '../src/index.mjs';

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')), '..');
const CLEAN_DIR = path.join(ROOT, 'test', 'fixtures', 'clean');
const VULN_DIR = path.join(ROOT, 'test', 'fixtures', 'vulnerable');
const CLI_BIN = path.join(ROOT, 'bin', 'mcp-guard.mjs');

test('clean MCP fixture produces zero findings', () => {
  const res = scanDirectory(CLEAN_DIR);
  assert.equal(res.summary.total, 0, `Expected 0 findings, got: ${JSON.stringify(res.findings, null, 2)}`);
  assert.equal(res.toolsDiscovered, 2);
  assert.equal(exceedsThreshold(res.findings, 'low'), false);
});

test('vulnerable MCP fixture detects critical/high/medium security & schema issues', () => {
  const res = scanDirectory(VULN_DIR);
  const ruleIds = new Set(res.findings.map((f) => f.ruleId));

  for (const expected of ['MCP001', 'MCP002', 'MCP003', 'MCP004', 'MCP006', 'MCP008', 'MCP009', 'MCP010', 'MCP011']) {
    assert.ok(ruleIds.has(expected), `Expected rule ${expected} in findings; got ${[...ruleIds].join(', ')}`);
  }

  assert.ok(res.summary.critical >= 2);
  assert.ok(res.summary.high >= 3);
  assert.equal(exceedsThreshold(res.findings, 'critical'), true);
});

test('formatSarif generates valid SARIF v2.1.0 output with rules and locations', () => {
  const res = scanDirectory(VULN_DIR);
  const sarif = JSON.parse(formatSarif(res));
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].tool.driver.name, 'mcp-guard');
  assert.ok(sarif.runs[0].tool.driver.rules.length >= 6);
  assert.ok(sarif.runs[0].results.length === res.findings.length);
  assert.ok(sarif.runs[0].results[0].locations[0].physicalLocation.region.startLine >= 1);
});

test('formatMarkdown & formatText render readable CI outputs', () => {
  const res = scanDirectory(VULN_DIR);
  const md = formatMarkdown(res);
  const txt = formatText(res);
  assert.ok(md.includes('<!-- mcp-guard-report -->'));
  assert.ok(md.includes('| **CRITICAL** |'));
  assert.ok(txt.includes('[CRITICAL]'));
});

test('ignoreRules suppresses specified findings cleanly', () => {
  const res = scanDirectory(VULN_DIR, { ignoreRules: ['MCP001', 'MCP004', 'MCP009'] });
  const ruleIds = new Set(res.findings.map((f) => f.ruleId));
  assert.equal(ruleIds.has('MCP001'), false);
  assert.equal(ruleIds.has('MCP004'), false);
  assert.equal(ruleIds.has('MCP009'), false);
});

test('CLI exits 0 on clean dir and 1 on vulnerable dir with --fail-on high', () => {
  const cleanOut = execFileSync(process.execPath, [CLI_BIN, 'scan', CLEAN_DIR, '--fail-on', 'high'], {
    encoding: 'utf8',
  });
  assert.ok(cleanOut.includes('PASS:'));

  let exitCode = 0;
  try {
    execFileSync(process.execPath, [CLI_BIN, 'scan', VULN_DIR, '--fail-on', 'high'], {
      encoding: 'utf8',
      stdio: 'pipe',
    });
  } catch (err) {
    exitCode = err.status;
  }
  assert.equal(exitCode, 1);
});
