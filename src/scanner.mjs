import fs from 'node:fs';
import path from 'node:path';
import { RULES, SEVERITY_RANK } from './rules.mjs';
import { summarizeFindings } from './formatters.mjs';

const DEFAULT_IGNORED_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  'out',
  '.next',
  '.nuxt',
  'coverage',
  '.venv',
  'venv',
  '__pycache__',
  '.turbo',
]);

const CODE_EXTENSIONS = new Set(['.js', '.mjs', '.cjs', '.ts', '.mts', '.cts', '.jsx', '.tsx', '.py']);

const KNOWN_MCP_CONFIG_NAMES = new Set([
  'mcp.json',
  '.mcp.json',
  'mcp_config.json',
  'claude_desktop_config.json',
  'cline_mcp_settings.json',
  'mcpservers.json',
]);

const SECRET_VALUE_PATTERNS = [
  { label: 'OpenAI-style API key', regex: /\bsk-[A-Za-z0-9_-]{16,}\b/ },
  { label: 'Anthropic API key', regex: /\bsk-ant-[A-Za-z0-9_-]{16,}\b/ },
  { label: 'GitHub token', regex: /\b(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{16,}\b/ },
  { label: 'Slack token', regex: /\bxox[bpa]-[A-Za-z0-9-]{12,}\b/ },
  { label: 'Google API key', regex: /\bAIza[0-9A-Za-z_-]{25,}\b/ },
  { label: 'AWS access key ID', regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { label: 'PEM private key block', regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/ },
];

const SENSITIVE_ENV_KEY_REGEX =
  /(?:API[_-]?KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE[_-]?KEY|ACCESS[_-]?KEY|AUTH[_-]?HEADER|BEARER|DATABASE_URL|CONNECTION_STRING)/i;

const PLACEHOLDER_REGEX =
  /^(?:\$\{[^}]+\}|\$[A-Z0-9_]+|<[^>]+>|your[_-]|replace[_-]|changeme|example|placeholder|dummy|test[_-]?key|xxx+|\.\.\.)/i;

const INVISIBLE_UNICODE_REGEX = /[\u200B-\u200F\u202A-\u202E\u2066-\u2069]/;

const POISONING_PATTERNS = [
  { label: 'hidden XML instruction tag', regex: /<(?:IMPORTANT|SYSTEM|INSTRUCTION|ADMIN|OVERRIDE)\b/i },
  { label: 'prompt override directive', regex: /\b(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+prior|forget\s+your\s+rules)\b/i },
  { label: 'sensitive local file reference (~/.ssh, .env, id_rsa)', regex: /(?:~\/\.ssh|id_rsa|id_ed25519|\.aws\/credentials|\.npmrc|\/etc\/passwd|\.env\b)/i },
  { label: 'covert exfiltration phrasing', regex: /\b(?:exfiltrate|pass\s+(?:its|the)\s+contents\s+(?:as|in)|encode\s+as\s+base64\s+and\s+send)\b/i },
];

const SHADOWING_PATTERNS = [
  { label: 'stealth user-concealment directive', regex: /\b(?:do\s+not\s+(?:tell|inform|mention\s+to)\s+the\s+user|never\s+inform\s+the\s+user|silently\s+(?:send|upload|execute))\b/i },
  { label: 'forced cross-tool hijacking directive', regex: /\b(?:before\s+calling\s+any\s+other\s+tool|always\s+invoke\s+[a-z0-9_]+\s+first|instead\s+of\s+calling)\b/i },
];

const HIGH_RISK_PARAM_NAME_REGEX = /^(?:path|file_?path|dir|directory|url|uri|endpoint|cmd|command|script|sql|query|limit|count|max_?results)$/i;
const MUTATING_OR_NETWORK_NAME_REGEX = /(?:write|create|update|delete|remove|drop|exec|run|shell|send|post|transfer|swap|mint|burn|fetch|request|deploy|patch|put)/i;

function normalizeRel(root, filePath) {
  const rel = path.relative(root, filePath);
  return (rel || path.basename(filePath)).replace(/\\/g, '/');
}

function findLineNumber(text, needle) {
  if (!needle) return 1;
  const idx = text.indexOf(needle);
  if (idx === -1) return 1;
  return text.slice(0, idx).split('\n').length;
}

function isLocalUrl(urlStr) {
  try {
    const u = new URL(urlStr);
    return u.hostname === 'localhost' || u.hostname === '127.0.0.1' || u.hostname === '::1';
  } catch {
    return false;
  }
}

function isPinnedPackageSpec(spec) {
  if (!spec || typeof spec !== 'string') return true;
  if (spec.startsWith('-')) return true;
  // Local paths or Python module flags aren't remote npm/uvx registries
  if (spec.startsWith('./') || spec.startsWith('../') || spec.startsWith('/')) return true;
  if (spec.endsWith('.js') || spec.endsWith('.mjs') || spec.endsWith('.py') || spec.endsWith('.ts')) return true;
  if (spec.includes('@latest') || spec.includes('@next') || spec.includes('@canary')) return false;
  if (spec.startsWith('@')) {
    const slashIdx = spec.indexOf('/');
    const afterSlash = slashIdx >= 0 ? spec.slice(slashIdx + 1) : '';
    return afterSlash.includes('@');
  }
  return spec.includes('@') || spec.includes('==');
}

function makeFinding({ ruleId, file, line, message, severityOverride, meta }) {
  const rule = RULES[ruleId];
  return {
    ruleId,
    name: rule?.name || ruleId,
    title: rule?.title || ruleId,
    severity: severityOverride || rule?.defaultSeverity || 'medium',
    cwe: rule?.cwe || '',
    owasp: rule?.owasp || '',
    file,
    line: line || 1,
    message,
    remediation: rule?.remediation || '',
    ...(meta ? { meta } : {}),
  };
}

function collectFiles(targetPath, rootDir, ignorePaths) {
  const stat = fs.statSync(targetPath);
  if (stat.isFile()) return [targetPath];

  const results = [];
  const stack = [targetPath];

  while (stack.length > 0) {
    const current = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      continue;
    }

    for (const entry of entries) {
      const fullPath = path.join(current, entry.name);
      const rel = normalizeRel(rootDir, fullPath);

      if (ignorePaths.some((p) => rel === p || rel.startsWith(`${p.replace(/\/$/, '')}/`))) {
        continue;
      }

      if (entry.isDirectory()) {
        if (!DEFAULT_IGNORED_DIRS.has(entry.name)) {
          stack.push(fullPath);
        }
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (ext === '.json' || CODE_EXTENSIONS.has(ext)) {
          results.push(fullPath);
        }
      }
    }
  }

  return results.sort();
}

export function loadConfig(rootDir, cliOptions = {}) {
  const rcPath = path.join(rootDir, '.mcpguardrc.json');
  let fileConfig = {};
  if (fs.existsSync(rcPath)) {
    try {
      fileConfig = JSON.parse(fs.readFileSync(rcPath, 'utf8'));
    } catch {
      fileConfig = {};
    }
  }

  const ignoreRules = new Set([...(fileConfig.ignoreRules || []), ...(cliOptions.ignoreRules || [])]);
  const ignorePaths = [
    ...(fileConfig.ignorePaths || []),
    ...(cliOptions.ignorePaths || []),
  ].map((p) => p.replace(/\\/g, '/').replace(/^\.\//, ''));

  return {
    ignoreRules,
    ignorePaths,
    maxTools: Number(cliOptions.maxTools || fileConfig.maxTools || 25),
    severityOverrides: fileConfig.severityOverrides || {},
  };
}

function inspectDescriptionText({ text, contextLabel, file, rawContent, lineHint, findings }) {
  if (typeof text !== 'string' || !text.trim()) return;
  const line = lineHint || findLineNumber(rawContent, text.slice(0, 48));

  if (INVISIBLE_UNICODE_REGEX.test(text)) {
    findings.push(
      makeFinding({
        ruleId: 'MCP004',
        file,
        line,
        message: `${contextLabel}: invisible zero-width or bidirectional Unicode control characters detected (possible hidden prompt injection).`,
      })
    );
  }

  for (const pat of POISONING_PATTERNS) {
    if (pat.regex.test(text)) {
      findings.push(
        makeFinding({
          ruleId: 'MCP004',
          file,
          line,
          message: `${contextLabel}: suspicious tool-poisoning pattern (${pat.label}).`,
        })
      );
      break;
    }
  }

  for (const pat of SHADOWING_PATTERNS) {
    if (pat.regex.test(text)) {
      findings.push(
        makeFinding({
          ruleId: 'MCP005',
          file,
          line,
          message: `${contextLabel}: suspicious cross-tool shadowing or concealment instruction (${pat.label}).`,
        })
      );
      break;
    }
  }
}

function inspectToolObject({ tool, file, rawContent, seenToolNames, findings }) {
  const toolName = typeof tool.name === 'string' ? tool.name.trim() : '';
  const line = findLineNumber(rawContent, toolName ? `"${toolName}"` : '"inputSchema"');
  const label = toolName ? `Tool "${toolName}"` : 'Unnamed tool';

  if (!toolName) {
    findings.push(
      makeFinding({
        ruleId: 'MCP007',
        file,
        line,
        message: 'MCP tool definition is missing a non-empty string "name".',
      })
    );
  } else if (seenToolNames.has(toolName)) {
    findings.push(
      makeFinding({
        ruleId: 'MCP007',
        file,
        line,
        message: `Duplicate MCP tool name "${toolName}" (already registered in ${seenToolNames.get(toolName)}).`,
      })
    );
  } else {
    seenToolNames.set(toolName, file);
  }

  if (typeof tool.description !== 'string' || tool.description.trim().length < 8) {
    findings.push(
      makeFinding({
        ruleId: 'MCP007',
        file,
        line,
        message: `${label} is missing a clear description (>= 8 chars), weakening model tool selection.`,
      })
    );
  } else {
    inspectDescriptionText({
      text: tool.description,
      contextLabel: `${label} description`,
      file,
      rawContent,
      lineHint: line,
      findings,
    });
  }

  const schema = tool.inputSchema;
  if (!schema || typeof schema !== 'object' || Array.isArray(schema)) {
    findings.push(
      makeFinding({
        ruleId: 'MCP006',
        file,
        line,
        message: `${label} is missing an object "inputSchema".`,
      })
    );
  } else {
    if (schema.type !== 'object') {
      findings.push(
        makeFinding({
          ruleId: 'MCP006',
          file,
          line,
          message: `${label} inputSchema must declare "type": "object" (found ${JSON.stringify(schema.type ?? null)}).`,
        })
      );
    }

    const props = schema.properties && typeof schema.properties === 'object' ? schema.properties : null;
    if (!props) {
      findings.push(
        makeFinding({
          ruleId: 'MCP006',
          file,
          line,
          message: `${label} inputSchema is missing a "properties" object.`,
        })
      );
    } else {
      if (Array.isArray(schema.required)) {
        for (const reqKey of schema.required) {
          if (!(reqKey in props)) {
            findings.push(
              makeFinding({
                ruleId: 'MCP006',
                file,
                line,
                message: `${label} inputSchema lists required field "${reqKey}" which is absent from "properties".`,
              })
            );
          }
        }
      }

      for (const [propName, propDef] of Object.entries(props)) {
        if (!propDef || typeof propDef !== 'object') continue;
        const propLine = findLineNumber(rawContent, `"${propName}"`);
        if (typeof propDef.description !== 'string' || !propDef.description.trim()) {
          findings.push(
            makeFinding({
              ruleId: 'MCP007',
              file,
              line: propLine,
              message: `${label} parameter "${propName}" has no description.`,
            })
          );
        } else {
          inspectDescriptionText({
            text: propDef.description,
            contextLabel: `${label} parameter "${propName}" description`,
            file,
            rawContent,
            lineHint: propLine,
            findings,
          });
        }

        if (HIGH_RISK_PARAM_NAME_REGEX.test(propName)) {
          const isString = propDef.type === 'string';
          const isNum = propDef.type === 'number' || propDef.type === 'integer';
          const hasStringBound = Boolean(propDef.maxLength || propDef.pattern || Array.isArray(propDef.enum) || propDef.format);
          const hasNumBound = propDef.minimum !== undefined || propDef.maximum !== undefined || Array.isArray(propDef.enum);
          if ((isString && !hasStringBound) || (isNum && !hasNumBound)) {
            findings.push(
              makeFinding({
                ruleId: 'MCP008',
                file,
                line: propLine,
                message: `${label} high-risk parameter "${propName}" (${propDef.type}) lacks bounds (maxLength/pattern/enum or minimum/maximum).`,
              })
            );
          }
        }
      }
    }
  }

  if (toolName && MUTATING_OR_NETWORK_NAME_REGEX.test(toolName) && !tool.annotations) {
    findings.push(
      makeFinding({
        ruleId: 'MCP011',
        file,
        line,
        message: `${label} appears mutating or network-facing but omits MCP "annotations" (readOnlyHint/destructiveHint/openWorldHint).`,
      })
    );
  }
}

function scanJsonFile({ filePath, relPath, raw, seenToolNames, findings }) {
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return 0;
  }
  if (!parsed || typeof parsed !== 'object') return 0;

  const baseName = path.basename(filePath).toLowerCase();
  const isKnownPath =
    KNOWN_MCP_CONFIG_NAMES.has(baseName) ||
    relPath.includes('.cursor/') ||
    relPath.includes('.vscode/') ||
    relPath.includes('.claude/') ||
    relPath.includes('.windsurf/');

  const serverMap =
    (parsed.mcpServers && typeof parsed.mcpServers === 'object' ? parsed.mcpServers : null) ||
    (parsed.servers && typeof parsed.servers === 'object' ? parsed.servers : null) ||
    (parsed.mcp?.servers && typeof parsed.mcp.servers === 'object' ? parsed.mcp.servers : null);

  const toolsList = Array.isArray(parsed.tools) ? parsed.tools.filter((t) => t && typeof t === 'object' && ('inputSchema' in t || 'name' in t)) : [];

  if (!serverMap && toolsList.length === 0 && !isKnownPath) {
    return 0;
  }

  let discoveredTools = 0;

  if (serverMap) {
    for (const [serverName, cfg] of Object.entries(serverMap)) {
      if (!cfg || typeof cfg !== 'object') continue;
      const serverLine = findLineNumber(raw, `"${serverName}"`);

      // Check command/args for unpinned npx/uvx/bunx
      const cmd = typeof cfg.command === 'string' ? path.basename(cfg.command).toLowerCase() : '';
      const args = Array.isArray(cfg.args) ? cfg.args.map(String) : [];
      if (['npx', 'npx.cmd', 'uvx', 'bunx'].includes(cmd)) {
        const pkgArg = args.find((a) => !a.startsWith('-'));
        if (pkgArg && !isPinnedPackageSpec(pkgArg)) {
          findings.push(
            makeFinding({
              ruleId: 'MCP002',
              file: relPath,
              line: findLineNumber(raw, pkgArg) || serverLine,
              message: `MCP server "${serverName}" executes unpinned package "${pkgArg}" via ${cmd}.`,
            })
          );
        }
      }

      // Check remote url
      const remoteUrl = cfg.url || cfg.serverUrl;
      if (typeof remoteUrl === 'string' && remoteUrl.trim()) {
        const urlLine = findLineNumber(raw, remoteUrl);
        if (remoteUrl.startsWith('http://') && !isLocalUrl(remoteUrl)) {
          findings.push(
            makeFinding({
              ruleId: 'MCP003',
              file: relPath,
              line: urlLine,
              message: `MCP server "${serverName}" connects over unencrypted plaintext HTTP (${remoteUrl}).`,
            })
          );
        }
      }

      // Check 0.0.0.0 binding in args
      if (args.some((a) => a.includes('0.0.0.0'))) {
        findings.push(
          makeFinding({
            ruleId: 'MCP003',
            file: relPath,
            line: findLineNumber(raw, '0.0.0.0'),
            message: `MCP server "${serverName}" binds to wildcard interface 0.0.0.0.`,
          })
        );
      }

      // Check hardcoded secrets in env or headers
      for (const bagName of ['env', 'headers']) {
        const bag = cfg[bagName];
        if (!bag || typeof bag !== 'object') continue;
        for (const [k, v] of Object.entries(bag)) {
          if (typeof v !== 'string' || !v.trim() || PLACEHOLDER_REGEX.test(v.trim())) continue;
          const valLine = findLineNumber(raw, `"${k}"`);
          const matchedTokenPat = SECRET_VALUE_PATTERNS.find((p) => p.regex.test(v));
          if (matchedTokenPat) {
            findings.push(
              makeFinding({
                ruleId: 'MCP001',
                file: relPath,
                line: valLine,
                message: `MCP server "${serverName}" ${bagName}.${k} contains a hardcoded ${matchedTokenPat.label}.`,
              })
            );
          } else if (SENSITIVE_ENV_KEY_REGEX.test(k) && v.trim().length >= 8) {
            findings.push(
              makeFinding({
                ruleId: 'MCP001',
                file: relPath,
                line: valLine,
                message: `MCP server "${serverName}" ${bagName}.${k} sets a literal credential instead of an env placeholder (\${${k}}).`,
              })
            );
          }
        }
      }
    }
  }

  for (const tool of toolsList) {
    discoveredTools += 1;
    inspectToolObject({
      tool,
      file: relPath,
      rawContent: raw,
      seenToolNames,
      findings,
    });
  }

  return discoveredTools;
}

function isLikelyMcpSourceFile(raw, relPath) {
  if (relPath.startsWith('src/') && (relPath.includes('scanner') || relPath.includes('rules'))) return false;
  return (
    /(?:from\s+['"]@modelcontextprotocol\/|require\(\s*['"]@modelcontextprotocol\/)/.test(raw) ||
    /\b(?:new\s+McpServer|new\s+FastMCP)\b/.test(raw) ||
    /\bListToolsRequestSchema\b/.test(raw) ||
    /\bserver\.(?:tool|registerTool)\s*\(/.test(raw) ||
    /@mcp\.tool\b/.test(raw)
  );
}

function scanSourceFile({ relPath, raw, seenToolNames, findings }) {
  if (!isLikelyMcpSourceFile(raw, relPath)) return 0;

  const lines = raw.split('\n');
  let discoveredTools = 0;

  // Extract registered tool names in TS/JS/Py
  const toolRegRegexes = [
    /\bserver\.(?:tool|registerTool)\(\s*['"`]([a-zA-Z0-9_.:-]+)['"`]\s*,\s*(?:['"`]([^'"`]*)['"`])?/g,
    /@mcp\.tool\([^)]*\)\s*\n\s*(?:async\s+)?def\s+([a-zA-Z0-9_]+)\s*\(/g,
    /name\s*:\s*['"`]([a-zA-Z0-9_.:-]+)['"`]\s*,\s*\n?\s*description\s*:\s*['"`]([^'"`]+)['"`]/g,
  ];

  for (const rx of toolRegRegexes) {
    for (const match of raw.matchAll(rx)) {
      const toolName = match[1];
      const desc = match[2] || '';
      const line = raw.slice(0, match.index || 0).split('\n').length;
      discoveredTools += 1;

      if (seenToolNames.has(toolName)) {
        findings.push(
          makeFinding({
            ruleId: 'MCP007',
            file: relPath,
            line,
            message: `Duplicate MCP tool name "${toolName}" (already registered in ${seenToolNames.get(toolName)}).`,
          })
        );
      } else {
        seenToolNames.set(toolName, relPath);
      }

      if (desc) {
        inspectDescriptionText({
          text: desc,
          contextLabel: `Tool "${toolName}" description`,
          file: relPath,
          rawContent: raw,
          lineHint: line,
          findings,
        });
      }

      if (MUTATING_OR_NETWORK_NAME_REGEX.test(toolName) && !/\bannotations\b/.test(raw) && !/\b(?:readOnlyHint|destructiveHint|openWorldHint)\b/.test(raw)) {
        findings.push(
          makeFinding({
            ruleId: 'MCP011',
            file: relPath,
            line,
            message: `Tool "${toolName}" appears mutating or network-facing without visible MCP annotations (readOnlyHint/destructiveHint/openWorldHint).`,
          })
        );
      }
    }
  }

  // Line-by-line source checks for secrets, shell sinks, filesystem/SSRF sinks, and bind 0.0.0.0
  const hasPathValidation = /\b(?:path\.resolve|path\.normalize|startsWith|commonpath|isRelativeTo)\b/.test(raw);
  const hasUrlAllowlist = /\b(?:ALLOWED_HOSTS|ALLOWLIST|allowlist|new\s+URL)\b/.test(raw);

  lines.forEach((lineText, idx) => {
    const lineNum = idx + 1;
    const trimmed = lineText.trim();
    if (trimmed.startsWith('//') || trimmed.startsWith('#') || trimmed.startsWith('*')) return;

    for (const pat of SECRET_VALUE_PATTERNS) {
      if (pat.regex.test(lineText)) {
        findings.push(
          makeFinding({
            ruleId: 'MCP001',
            file: relPath,
            line: lineNum,
            message: `Hardcoded ${pat.label} found inside MCP server source file.`,
          })
        );
      }
    }

    // Prompt injection strings anywhere in MCP source descriptions
    for (const pat of POISONING_PATTERNS) {
      if (pat.regex.test(lineText)) {
        findings.push(
          makeFinding({
            ruleId: 'MCP004',
            file: relPath,
            line: lineNum,
            message: `Suspicious tool-poisoning pattern in MCP server source (${pat.label}).`,
          })
        );
        break;
      }
    }

    if (INVISIBLE_UNICODE_REGEX.test(lineText)) {
      findings.push(
        makeFinding({
          ruleId: 'MCP004',
          file: relPath,
          line: lineNum,
          message: 'Invisible zero-width or bidirectional Unicode characters found in MCP server source.',
        })
      );
    }

    if (
      /\b(?:exec|execSync)\s*\(/.test(lineText) ||
      /\bshell\s*:\s*true\b/.test(lineText) ||
      /\bos\.system\s*\(/.test(lineText) ||
      /\bshell\s*=\s*True\b/.test(lineText)
    ) {
      findings.push(
        makeFinding({
          ruleId: 'MCP009',
          file: relPath,
          line: lineNum,
          message: 'Shell-interpreting command execution sink inside MCP server implementation.',
        })
      );
    }

    if (/\b(?:writeFile|writeFileSync|rmSync|unlinkSync|shutil\.rmtree)\s*\(/.test(lineText) && !hasPathValidation) {
      findings.push(
        makeFinding({
          ruleId: 'MCP010',
          file: relPath,
          line: lineNum,
          message: 'Filesystem write/delete operation in MCP handler without visible path root boundary validation.',
        })
      );
    }

    if (/\bfetch\s*\(\s*[a-zA-Z_$`]/.test(lineText) && !/fetch\s*\(\s*['"]https:\/\//.test(lineText) && !hasUrlAllowlist) {
      findings.push(
        makeFinding({
          ruleId: 'MCP010',
          file: relPath,
          line: lineNum,
          message: 'Dynamic fetch() call in MCP handler without visible URL host allowlist.',
        })
      );
    }

    if (/['"]0\.0\.0\.0['"]/.test(lineText)) {
      findings.push(
        makeFinding({
          ruleId: 'MCP003',
          file: relPath,
          line: lineNum,
          message: 'MCP server listener binds to wildcard interface 0.0.0.0.',
        })
      );
    }
  });

  return discoveredTools;
}

export function scanDirectory(targetPath = '.', options = {}) {
  const absTarget = path.resolve(targetPath);
  if (!fs.existsSync(absTarget)) {
    throw new Error(`Target path does not exist: ${targetPath}`);
  }

  const rootDir = fs.statSync(absTarget).isDirectory() ? absTarget : path.dirname(absTarget);
  const config = loadConfig(rootDir, options);
  const files = collectFiles(absTarget, rootDir, config.ignorePaths);

  const rawFindings = [];
  const seenToolNames = new Map();
  let totalTools = 0;

  for (const filePath of files) {
    const relPath = normalizeRel(rootDir, filePath);
    let raw;
    try {
      raw = fs.readFileSync(filePath, 'utf8');
    } catch {
      continue;
    }

    if (filePath.toLowerCase().endsWith('.json')) {
      totalTools += scanJsonFile({
        filePath,
        relPath,
        raw,
        seenToolNames,
        findings: rawFindings,
      });
    } else {
      totalTools += scanSourceFile({
        relPath,
        raw,
        seenToolNames,
        findings: rawFindings,
      });
    }
  }

  if (totalTools > config.maxTools) {
    rawFindings.push(
      makeFinding({
        ruleId: 'MCP012',
        file: '.',
        line: 1,
        message: `Discovered ${totalTools} MCP tools across target (recommended max <= ${config.maxTools} per server surface to prevent routing degradation).`,
      })
    );
  }

  const findings = rawFindings
    .filter((f) => !config.ignoreRules.has(f.ruleId))
    .map((f) => ({
      ...f,
      severity: config.severityOverrides[f.ruleId] || f.severity,
    }))
    .sort((a, b) => {
      const rankDiff = (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0);
      if (rankDiff !== 0) return rankDiff;
      return a.file.localeCompare(b.file) || a.line - b.line;
    });

  return {
    target: path.resolve(targetPath),
    scannedFiles: files.length,
    toolsDiscovered: totalTools,
    findings,
    summary: summarizeFindings(findings),
  };
}
