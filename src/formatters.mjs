import { RULES, SEVERITY_RANK } from './rules.mjs';

const SEVERITY_BADGE = {
  critical: '[CRITICAL]',
  high: '[HIGH]    ',
  medium: '[MEDIUM]  ',
  low: '[LOW]     ',
};

const MD_BADGE = {
  critical: 'CRITICAL',
  high: 'HIGH',
  medium: 'MEDIUM',
  low: 'LOW',
};

function sarifLevel(severity) {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

export function summarizeFindings(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, total: findings.length };
  for (const f of findings) {
    if (counts[f.severity] !== undefined) counts[f.severity] += 1;
  }
  return counts;
}

export function exceedsThreshold(findings, failOn) {
  const threshold = SEVERITY_RANK[failOn] ?? SEVERITY_RANK.high;
  if (threshold === 0) return false;
  return findings.some((f) => (SEVERITY_RANK[f.severity] ?? 0) >= threshold);
}

export function formatText(result) {
  const { target, scannedFiles, toolsDiscovered, findings, summary } = result;
  const lines = [];
  lines.push(`mcp-guard scan report — ${target}`);
  lines.push(
    `Scanned ${scannedFiles} file(s), discovered ${toolsDiscovered} MCP tool(s) | Findings: ${summary.total} (critical: ${summary.critical}, high: ${summary.high}, medium: ${summary.medium}, low: ${summary.low})`
  );
  lines.push('');

  if (findings.length === 0) {
    lines.push('PASS: No MCP security, prompt-injection, or schema issues detected.');
    return lines.join('\n');
  }

  for (const f of findings) {
    const loc = f.line ? `${f.file}:${f.line}` : f.file;
    lines.push(`${SEVERITY_BADGE[f.severity] || `[${f.severity}]`} ${f.ruleId}  ${loc}`);
    lines.push(`  ${f.message}`);
    if (f.remediation) {
      lines.push(`  Fix: ${f.remediation}`);
    }
  }
  return lines.join('\n');
}

export function formatJson(result) {
  return JSON.stringify(result, null, 2);
}

export function formatMarkdown(result) {
  const { scannedFiles, toolsDiscovered, findings, summary } = result;
  const statusEmoji = summary.critical > 0 || summary.high > 0 ? 'FAIL' : summary.total > 0 ? 'WARN' : 'PASS';
  const lines = [
    '<!-- mcp-guard-report -->',
    `## mcp-guard Audit (${statusEmoji})`,
    '',
    `- **Files scanned:** \`${scannedFiles}\``,
    `- **MCP tools detected:** \`${toolsDiscovered}\``,
    `- **Findings:** \`${summary.total}\` (Critical: \`${summary.critical}\`, High: \`${summary.high}\`, Medium: \`${summary.medium}\`, Low: \`${summary.low}\`)`,
    '',
  ];

  if (findings.length === 0) {
    lines.push('No security, prompt-injection, or schema issues detected.');
    return lines.join('\n');
  }

  lines.push('| Severity | Rule | Location | Issue |');
  lines.push('| :--- | :--- | :--- | :--- |');
  for (const f of findings) {
    const loc = f.line ? `\`${f.file}:${f.line}\`` : `\`${f.file}\``;
    const msg = f.message.replace(/\|/g, '\\|').replace(/\n/g, ' ');
    lines.push(`| **${MD_BADGE[f.severity] || f.severity}** | \`${f.ruleId}\` | ${loc} | ${msg} |`);
  }
  lines.push('');
  lines.push('<details><summary>Remediation Guidance</summary>');
  lines.push('');
  const seen = new Set();
  for (const f of findings) {
    if (seen.has(f.ruleId) || !f.remediation) continue;
    seen.add(f.ruleId);
    lines.push(`- **${f.ruleId} (${f.title}):** ${f.remediation}`);
  }
  lines.push('');
  lines.push('</details>');
  return lines.join('\n');
}

export function formatSarif(result, version = '1.0.0') {
  const usedRuleIds = [...new Set(result.findings.map((f) => f.ruleId))];
  const rules = usedRuleIds.map((id) => {
    const r = RULES[id];
    return {
      id,
      name: r?.name || id,
      shortDescription: { text: r?.title || id },
      fullDescription: { text: r?.description || id },
      helpUri: 'https://github.com/metopq/mcp-guard#rules',
      help: {
        text: r?.remediation || '',
        markdown: r ? `**${r.title}** (${r.cwe}, ${r.owasp})\n\n${r.remediation}` : '',
      },
      properties: {
        tags: ['security', 'mcp', 'ai-agents', r?.cwe, r?.owasp].filter(Boolean),
        'security-severity':
          r?.defaultSeverity === 'critical'
            ? '9.5'
            : r?.defaultSeverity === 'high'
              ? '7.5'
              : r?.defaultSeverity === 'medium'
                ? '5.0'
                : '2.5',
      },
    };
  });

  const sarifResults = result.findings.map((f) => ({
    ruleId: f.ruleId,
    level: sarifLevel(f.severity),
    message: { text: `${f.message}${f.remediation ? ` Fix: ${f.remediation}` : ''}` },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: f.file.replace(/\\/g, '/'),
            uriBaseId: '%SRCROOT%',
          },
          region: {
            startLine: Math.max(1, Number(f.line) || 1),
          },
        },
      },
    ],
  }));

  return JSON.stringify(
    {
      $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'mcp-guard',
              version,
              informationUri: 'https://github.com/metopq/mcp-guard',
              rules,
            },
          },
          results: sarifResults,
        },
      ],
    },
    null,
    2
  );
}
