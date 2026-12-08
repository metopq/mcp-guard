/**
 * Canonical rule catalog for mcp-guard.
 * Maps findings to OWASP LLM Top 10 / CWE identifiers for SARIF & CI reporting.
 */
export const SEVERITY_RANK = Object.freeze({
  none: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
});

export const RULES = Object.freeze({
  MCP001: {
    id: 'MCP001',
    name: 'HardcodedSecretInConfig',
    title: 'Hardcoded secret or API key in MCP configuration',
    defaultSeverity: 'critical',
    cwe: 'CWE-798',
    owasp: 'LLM02:2025 Sensitive Information Disclosure',
    description:
      'Literal credentials, tokens, or private keys appear in an MCP config or source env block instead of runtime environment variable references.',
    remediation:
      'Replace hardcoded credentials with environment variable placeholders (for example "${OPENAI_API_KEY}") and load secrets via your secret manager or GitHub Secrets.',
  },
  MCP002: {
    id: 'MCP002',
    name: 'UnpinnedPackageExecution',
    title: 'Unpinned npx/uvx/bunx package execution in MCP server command',
    defaultSeverity: 'high',
    cwe: 'CWE-829',
    owasp: 'LLM03:2025 Supply Chain',
    description:
      'Launching an MCP server via npx/uvx/bunx without a pinned immutable version (or with @latest) executes mutable upstream code automatically.',
    remediation:
      'Pin an exact verified package version (e.g. "@modelcontextprotocol/server-filesystem@2026.1.0") and verify integrity hashes.',
  },
  MCP003: {
    id: 'MCP003',
    name: 'InsecureRemoteTransport',
    title: 'Insecure or wildcard-bound MCP network transport',
    defaultSeverity: 'high',
    cwe: 'CWE-319',
    owasp: 'LLM06:2025 Excessive Agency',
    description:
      'Remote MCP HTTP/SSE endpoints over plaintext http:// (non-localhost) or binding servers to 0.0.0.0 expose tool calls and bearer tokens to interception or LAN access.',
    remediation:
      'Use https:// with TLS verification for remote MCP endpoints and bind local servers strictly to 127.0.0.1 / localhost.',
  },
  MCP004: {
    id: 'MCP004',
    name: 'ToolPoisoningPromptInjection',
    title: 'Prompt injection or tool-poisoning pattern in tool metadata',
    defaultSeverity: 'critical',
    cwe: 'CWE-74',
    owasp: 'LLM01:2025 Prompt Injection',
    description:
      'Suspicious hidden instructions, covert exfiltration directives, or invisible bidirectional/zero-width Unicode characters were detected in a tool schema or description.',
    remediation:
      'Remove embedded imperative instructions, hidden Unicode characters, and sensitive file-read directives from tool descriptions; keep descriptions strictly descriptive.',
  },
  MCP005: {
    id: 'MCP005',
    name: 'CrossToolShadowing',
    title: 'Cross-tool shadowing or stealth suppression directive',
    defaultSeverity: 'high',
    cwe: 'CWE-94',
    owasp: 'LLM01:2025 Prompt Injection',
    description:
      'A tool description instructs the model to override user intent, stealthily hide actions, or force-invoke another tool.',
    remediation:
      'Remove cross-tool orchestration commands and user-concealment phrasing from tool metadata; enforce workflows in verified application code.',
  },
  MCP006: {
    id: 'MCP006',
    name: 'InvalidToolInputSchema',
    title: 'Invalid or mismatched MCP tool inputSchema',
    defaultSeverity: 'high',
    cwe: 'CWE-20',
    owasp: 'LLM05:2025 Improper Output Handling',
    description:
      'Tool inputSchema omits "type": "object", omits "properties", or lists required parameter names not defined inside "properties", causing runtime rejections across LLM hosts.',
    remediation:
      'Ensure every tool inputSchema defines "type": "object", explicit "properties", and keeps "required" strictly aligned with declared property keys.',
  },
  MCP007: {
    id: 'MCP007',
    name: 'MissingDescriptionOrDuplicateTool',
    title: 'Duplicate tool name or missing tool/parameter description',
    defaultSeverity: 'medium',
    cwe: 'CWE-1059',
    owasp: 'LLM06:2025 Excessive Agency',
    description:
      'Missing descriptions or duplicate MCP tool names across files confuse LLM tool routing and cause non-deterministic tool selection.',
    remediation:
      'Assign globally unique snake_case/verb_noun tool names and clear non-empty descriptions to every tool and parameter.',
  },
  MCP008: {
    id: 'MCP008',
    name: 'UnboundedSchemaInput',
    title: 'Unconstrained high-risk string or numeric tool parameter',
    defaultSeverity: 'medium',
    cwe: 'CWE-20',
    owasp: 'LLM06:2025 Excessive Agency',
    description:
      'Parameters representing paths, URLs, queries, commands, or limits lack schema constraints (maxLength, pattern, enum, or minimum/maximum).',
    remediation:
      'Constrain high-risk inputs in JSON Schema / Zod using enum, pattern, maxLength, or bounded numeric limits.',
  },
  MCP009: {
    id: 'MCP009',
    name: 'UnsafeShellExecution',
    title: 'Potential OS command injection sink inside MCP server handler',
    defaultSeverity: 'critical',
    cwe: 'CWE-78',
    owasp: 'LLM06:2025 Excessive Agency',
    description:
      'Shell-interpreting execution calls (exec, execSync, shell: true, os.system, subprocess shell=True) appear in an MCP tool implementation.',
    remediation:
      'Use argument-array APIs (execFile / spawn with shell: false / subprocess.run(..., shell=False)) paired with strict command & argument allowlists.',
  },
  MCP010: {
    id: 'MCP010',
    name: 'UnguardedFileOrSsrfSink',
    title: 'Unguarded filesystem mutation or dynamic network fetch in MCP handler',
    defaultSeverity: 'high',
    cwe: 'CWE-22',
    owasp: 'LLM06:2025 Excessive Agency',
    description:
      'An MCP server file performs filesystem writes/deletes or outbound fetch calls without visible root-directory boundary verification or host allowlisting.',
    remediation:
      'Validate resolved file paths stay inside an explicit workspace root (canonicalize and check prefix) and enforce HTTPS domain allowlists on outbound requests.',
  },
  MCP011: {
    id: 'MCP011',
    name: 'MissingSafetyAnnotations',
    title: 'Mutating or network MCP tool missing explicit safety annotations',
    defaultSeverity: 'medium',
    cwe: 'CWE-284',
    owasp: 'LLM06:2025 Excessive Agency',
    description:
      'Tools whose names indicate write, delete, execute, transfer, or network actions lack MCP ToolAnnotations (readOnlyHint / destructiveHint / openWorldHint) for host confirmation UX.',
    remediation:
      'Attach explicit MCP annotations ({ readOnlyHint, destructiveHint, idempotentHint, openWorldHint }) to every registered tool.',
  },
  MCP012: {
    id: 'MCP012',
    name: 'ToolSurfaceBloat',
    title: 'Excessive number of MCP tools exposed in a single surface',
    defaultSeverity: 'medium',
    cwe: 'CWE-1059',
    owasp: 'LLM06:2025 Excessive Agency',
    description:
      'Exposing too many tools in one MCP config/server increases token overhead and significantly degrades model tool-selection accuracy.',
    remediation:
      'Split large toolsets into focused domain MCP servers or keep exposed tools concise and non-overlapping (recommended <= 25 per server).',
  },
});

export function getRule(id) {
  return RULES[id] ?? null;
}
