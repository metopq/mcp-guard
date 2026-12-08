#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { RULES } from '../src/rules.mjs';
import { scanDirectory } from '../src/scanner.mjs';
import {
  exceedsThreshold,
  formatJson,
  formatMarkdown,
  formatSarif,
  formatText,
} from '../src/formatters.mjs';

const VERSION = '1.0.0';

const WORKFLOW_TEMPLATE = `name: MCP Guard Security Audit

on:
  pull_request:
  push:
    branches: [main, master]

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  mcp-guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run mcp-guard
        id: mcp_guard
        uses: metopq/mcp-guard@v1
        with:
          path: .
          fail-on: high
          sarif-file: mcp-guard.sarif
          comment-on-pr: "true"
          github-token: \${{ secrets.GITHUB_TOKEN }}
      - name: Upload SARIF to GitHub Security
        if: always() && steps.mcp_guard.outputs.sarif-file != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: \${{ steps.mcp_guard.outputs.sarif-file }}
`;

function printHelp() {
  console.log(`mcp-guard v${VERSION} — Security, prompt-injection & schema guardrail for MCP servers

Usage:
  mcp-guard scan [target] [options]
  mcp-guard init
  mcp-guard rules

Options:
  --format <fmt>          Output format: text | json | markdown | sarif (default: text)
  --fail-on <severity>    Exit 1 when severity >= threshold: critical | high | medium | low | none (default: high)
  --out <file>            Write formatted output to a file path
  --ignore-rules <ids>    Comma-separated rule IDs to suppress (e.g. MCP011,MCP012)
  --ignore-paths <globs>  Comma-separated relative paths to skip (e.g. test/fixtures,docs)
  --max-tools <num>       Max tools before MCP012 bloat warning (default: 25)
  -h, --help              Show this help text
  -v, --version           Print version
`);
}

function printRules() {
  console.log('mcp-guard Built-in Rules:\n');
  for (const r of Object.values(RULES)) {
    console.log(`${r.id} [${r.defaultSeverity.toUpperCase()}] ${r.name} (${r.cwe} | ${r.owasp})`);
    console.log(`  ${r.title}`);
  }
}

function parseArgs(argv) {
  const args = [...argv];
  const opts = {
    command: 'scan',
    target: '.',
    format: 'text',
    failOn: 'high',
    out: '',
    ignoreRules: [],
    ignorePaths: [],
    maxTools: undefined,
    help: false,
    version: false,
  };

  if (args.length > 0 && !args[0].startsWith('-')) {
    const first = args[0];
    if (['scan', 'init', 'rules', 'help'].includes(first)) {
      opts.command = first;
      args.shift();
      if (first === 'help') opts.help = true;
    }
  }

  while (args.length > 0) {
    const tok = args.shift();
    if (tok === '-h' || tok === '--help') opts.help = true;
    else if (tok === '-v' || tok === '--version') opts.version = true;
    else if (tok === '--format' && args[0]) opts.format = args.shift();
    else if (tok === '--fail-on' && args[0]) opts.failOn = args.shift();
    else if (tok === '--out' && args[0]) opts.out = args.shift();
    else if (tok === '--ignore-rules' && args[0]) {
      opts.ignoreRules.push(...args.shift().split(',').map((s) => s.trim()).filter(Boolean));
    } else if (tok === '--ignore-paths' && args[0]) {
      opts.ignorePaths.push(...args.shift().split(',').map((s) => s.trim()).filter(Boolean));
    } else if (tok === '--max-tools' && args[0]) {
      opts.maxTools = Number(args.shift());
    } else if (!tok.startsWith('-')) {
      opts.target = tok;
    } else {
      throw new Error(`Unknown flag: ${tok}`);
    }
  }

  return opts;
}

function runInit() {
  const wfDir = path.resolve('.github/workflows');
  const wfFile = path.join(wfDir, 'mcp-guard.yml');
  fs.mkdirSync(wfDir, { recursive: true });
  if (fs.existsSync(wfFile)) {
    console.log(`Workflow already exists at ${wfFile}`);
    return;
  }
  fs.writeFileSync(wfFile, WORKFLOW_TEMPLATE, 'utf8');
  console.log(`Created ${wfFile}`);
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.version) {
    console.log(VERSION);
    return;
  }
  if (opts.help) {
    printHelp();
    return;
  }
  if (opts.command === 'rules') {
    printRules();
    return;
  }
  if (opts.command === 'init') {
    runInit();
    return;
  }

  const result = scanDirectory(opts.target, {
    ignoreRules: opts.ignoreRules,
    ignorePaths: opts.ignorePaths,
    maxTools: opts.maxTools,
  });

  let rendered;
  if (opts.format === 'json') rendered = formatJson(result);
  else if (opts.format === 'markdown') rendered = formatMarkdown(result);
  else if (opts.format === 'sarif') rendered = formatSarif(result, VERSION);
  else if (opts.format === 'text') rendered = formatText(result);
  else throw new Error(`Unsupported format: ${opts.format}`);

  if (opts.out) {
    const outPath = path.resolve(opts.out);
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, rendered + '\n', 'utf8');
  }

  console.log(rendered);

  if (exceedsThreshold(result.findings, opts.failOn)) {
    process.exitCode = 1;
  }
}

try {
  main();
} catch (err) {
  console.error(`mcp-guard error: ${err.message}`);
  process.exitCode = 2;
}
