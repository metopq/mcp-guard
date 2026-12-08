# mcp-guard

**Zero-dependency security, prompt-injection, and schema guardrail CLI & GitHub Action for Model Context Protocol (MCP) servers and AI agent tools.**

[![CI](https://github.com/metopq/mcp-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/metopq/mcp-guard/actions/workflows/ci.yml)
![Zero Runtime Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-informational)

`mcp-guard` catches leaked API keys, unpinned `npx`/`uvx` supply-chain commands, tool-poisoning prompt injections, broken JSON schemas, shell execution sinks, and unguarded filesystem/SSRF handlers on every pull request — before bad MCP servers or agent tools reach production.

---

## Why Teams Use mcp-guard

- **Zero third-party runtime dependencies (`dependencies: {}`)**: Fast CI execution and zero transitive supply-chain risk.
- **Native GitHub Action + SARIF v2.1.0**: Drop into `.github/workflows/mcp-guard.yml` to annotate vulnerable files directly in the GitHub **Security -> Code scanning** tab and post clean PR audit summaries.
- **OWASP LLM Top 10 & CWE mapped**: Maps every rule (`MCP001`–`MCP012`) to CWE and OWASP LLM Top 10 categories for enterprise AppSec teams.
- **Dual CLI + Programmatic API**: Run `npx mcp-guard scan .` locally or embed `scanDirectory()` in custom developer platforms.

---

## Quick Start (GitHub Action)

Create `.github/workflows/mcp-guard.yml` (or run `npx mcp-guard init`):

```yaml
name: MCP Guard Security Audit

on:
  pull_request:
  push:
    branches: [main]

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
        uses: metopq/mcp-guard@v1.0.1
        with:
          path: .
          fail-on: high
          sarif-file: mcp-guard.sarif
          comment-on-pr: "true"
          github-token: ${{ secrets.GITHUB_TOKEN }}
      - name: Upload SARIF to GitHub Security
        if: always() && steps.mcp_guard.outputs.sarif-file != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ${{ steps.mcp_guard.outputs.sarif-file }}
```

---

## CLI Usage

```bash
# Scan current repository
npx @metopq/mcp-guard scan .

# Generate GitHub workflow in .github/workflows/mcp-guard.yml
npx @metopq/mcp-guard init

# Output SARIF 2.1.0 for GitHub Code Scanning
npx @metopq/mcp-guard scan . --format sarif --out mcp-guard.sarif

# Output clean PR markdown summary
npx @metopq/mcp-guard scan . --format markdown --fail-on critical

# List all built-in rules
npx @metopq/mcp-guard rules
```

### Configuration (`.mcpguardrc.json`)

```json
{
  "ignoreRules": ["MCP011"],
  "ignorePaths": ["test/fixtures", "examples"],
  "maxTools": 25,
  "severityOverrides": {
    "MCP008": "high"
  }
}
```

---

## Built-in Rules (`MCP001`–`MCP012`)

| Rule | Severity | Category / Standard | What It Catches |
| :--- | :--- | :--- | :--- |
| `MCP001` | **Critical** | `CWE-798` / OWASP LLM02 | Hardcoded API keys, bearer tokens, or private keys inside MCP `env`, headers, or handlers |
| `MCP002` | **High** | `CWE-829` / OWASP LLM03 | Unpinned `npx` / `uvx` / `bunx` package execution (`@latest` or missing semver pin) |
| `MCP003` | **High** | `CWE-319` / OWASP LLM06 | Plaintext `http://` remote MCP endpoints (non-localhost) or `0.0.0.0` wildcard bindings |
| `MCP004` | **Critical** | `CWE-74` / OWASP LLM01 | Tool poisoning (`<IMPORTANT>`, `ignore previous instructions`, `~/.ssh`/`.env` exfiltration, invisible Unicode) |
| `MCP005` | **High** | `CWE-94` / OWASP LLM01 | Cross-tool shadowing or hidden user-concealment phrasing in descriptions |
| `MCP006` | **High** | `CWE-20` / OWASP LLM05 | Broken `inputSchema` (missing `type: "object"`, missing `properties`, or undeclared `required` keys) |
| `MCP007` | **Medium** | `CWE-1059` / OWASP LLM06 | Duplicate tool names across servers or missing tool/parameter descriptions |
| `MCP008` | **Medium** | `CWE-20` / OWASP LLM06 | Unbounded high-risk schema fields (`path`, `url`, `cmd`, `sql`, `limit`) |
| `MCP009` | **Critical** | `CWE-78` / OWASP LLM06 | Shell-interpreting execution sinks (`exec`, `execSync`, `shell: true`, `os.system`) inside MCP handlers |
| `MCP010` | **High** | `CWE-22` / OWASP LLM06 | Filesystem write/delete or dynamic `fetch()` without path boundary / host allowlist checks |
| `MCP011` | **Medium** | `CWE-284` / OWASP LLM06 | Mutating or network-facing tools omitting MCP `annotations` (`readOnlyHint` / `destructiveHint`) |
| `MCP012` | **Medium** | `CWE-1059` / OWASP LLM06 | Tool surface bloat (`> 25` tools exposed on a single surface) |

---

## Commercial & Enterprise Inquiries

`mcp-guard` core is open source under the [MIT License](./LICENSE).
For **custom organizational rule packs, private self-hosted CI integrations, or commercial support**, reach out to `rrashidamazon@gmail.com`.

---

## Support & Donations

If `mcp-guard` helps keep your MCP servers and AI agents safe in CI, you can support ongoing development directly via crypto:

| Network / Asset | Address |
| :--- | :--- |
| **USDT (TRC-20)** | `THop3BM8Zz9tJFdLm6wrq3PSVQbcF3Zkyf` |
| **Solana (SOL)** | `4wRauQXshS9m4Q1hnWRp57HP6A3di12vGLZ3hfwsrH8Q` |
| **Bitcoin (BTC)** | `1EL2AEqxj5YUsRkDSZfdwHayQ3uKpnBCnJ` |
| **Ethereum (ETH)** | `0xe22f846b0a26cdaf66d08e99e5fb9a05ebf7684e` |

See [SECURITY.md](./SECURITY.md) for responsible disclosure guidelines.
