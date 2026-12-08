import fs from 'node:fs';
import path from 'node:path';
import { scanDirectory } from './scanner.mjs';
import { exceedsThreshold, formatMarkdown, formatSarif, formatText } from './formatters.mjs';

function getInput(name, fallback = '') {
  const key = `INPUT_${name.replace(/ /g, '_').toUpperCase()}`;
  return (process.env[key] ?? fallback).trim();
}

function setOutput(name, value) {
  const outFile = process.env.GITHUB_OUTPUT;
  if (!outFile) return;
  fs.appendFileSync(outFile, `${name}=${value}\n`, 'utf8');
}

function writeSummary(markdown) {
  const summaryFile = process.env.GITHUB_STEP_SUMMARY;
  if (!summaryFile) return;
  fs.appendFileSync(summaryFile, `${markdown}\n`, 'utf8');
}

async function upsertPrComment({ token, body }) {
  const repo = process.env.GITHUB_REPOSITORY;
  const eventPath = process.env.GITHUB_EVENT_PATH;
  if (!token || !repo || !eventPath || !fs.existsSync(eventPath)) return;

  let prNumber = null;
  try {
    const event = JSON.parse(fs.readFileSync(eventPath, 'utf8'));
    prNumber = event.pull_request?.number || event.issue?.number || null;
  } catch {
    return;
  }
  if (!prNumber) return;

  const base = `https://api.github.com/repos/${repo}/issues/${prNumber}/comments`;
  const headers = {
    Authorization: `Bearer ${token}`,
    Accept: 'application/vnd.github+json',
    'User-Agent': 'mcp-guard-action',
    'Content-Type': 'application/json',
  };

  try {
    const listRes = await fetch(`${base}?per_page=50`, { headers });
    if (!listRes.ok) return;
    const comments = await listRes.json();
    const existing = Array.isArray(comments)
      ? comments.find((c) => typeof c.body === 'string' && c.body.includes('<!-- mcp-guard-report -->'))
      : null;

    if (existing) {
      await fetch(`https://api.github.com/repos/${repo}/issues/comments/${existing.id}`, {
        method: 'PATCH',
        headers,
        body: JSON.stringify({ body }),
      });
    } else {
      await fetch(base, {
        method: 'POST',
        headers,
        body: JSON.stringify({ body }),
      });
    }
  } catch {
    // Non-fatal if PR commenting fails (e.g., fork PR read-only token)
  }
}

async function run() {
  const scanPath = getInput('path', '.');
  const failOn = getInput('fail-on', 'high');
  const sarifFile = getInput('sarif-file', '');
  const ignoreRulesRaw = getInput('ignore-rules', '');
  const ignorePathsRaw = getInput('ignore-paths', '');
  const commentOnPr = getInput('comment-on-pr', 'false').toLowerCase() === 'true';
  const token = getInput('github-token', process.env.GITHUB_TOKEN || '');

  const ignoreRules = ignoreRulesRaw
    ? ignoreRulesRaw.split(',').map((s) => s.trim()).filter(Boolean)
    : [];
  const ignorePaths = ignorePathsRaw
    ? ignorePathsRaw.split(',').map((s) => s.trim()).filter(Boolean)
    : [];

  const result = scanDirectory(scanPath, { ignoreRules, ignorePaths });
  console.log(formatText(result));

  const markdown = formatMarkdown(result);
  writeSummary(markdown);

  if (sarifFile) {
    const absSarif = path.resolve(sarifFile);
    fs.mkdirSync(path.dirname(absSarif), { recursive: true });
    fs.writeFileSync(absSarif, formatSarif(result) + '\n', 'utf8');
    setOutput('sarif-file', sarifFile);
  } else {
    setOutput('sarif-file', '');
  }

  setOutput('total-findings', String(result.summary.total));
  setOutput('critical-count', String(result.summary.critical));
  setOutput('high-count', String(result.summary.high));

  if (commentOnPr && token) {
    await upsertPrComment({ token, body: markdown });
  }

  if (exceedsThreshold(result.findings, failOn)) {
    process.exitCode = 1;
  }
}

run().catch((err) => {
  console.error(`mcp-guard action failed: ${err.message}`);
  process.exitCode = 2;
});
