# MCP Tool Audit Starter

Small, dependency-free starter for reviewing MCP server configs and AI-agent tool schemas before they are connected to real accounts, production data, or paid actions.

It is designed for practical client work: one quick pass that produces findings, redacts secrets, and turns vague "is this safe to connect to my agent?" questions into a concrete hardening checklist.

## What It Checks

- MCP server launch commands and args that can execute arbitrary shell code.
- Environment variable names that look like API keys, tokens, private keys, passwords, cookies, or session material.
- Broad filesystem, browser, database, network, payment, email, and cloud-admin capability hints.
- Tool names and descriptions that suggest destructive, irreversible, financial, or externally visible actions.
- Missing approval boundaries for risky tools.
- Tool-schema fields that could smuggle prompt-injection instructions or hidden operational policy.

This is not a formal penetration test. It is a fast preflight audit and handoff artifact for MCP servers, Claude Desktop configs, Cursor tools, agent skills, and internal automation tools.

## Quick Start

```bash
npm test
npm run demo
```

The demo reads:

- `examples/claude-desktop-config.json`
- `examples/tool-schemas.json`

and prints a redacted audit report with severity-ranked findings and next actions.

## Example Output

```json
{
  "summary": {
    "high": 3,
    "medium": 4,
    "low": 2
  },
  "next_actions": [
    "Require explicit human approval before tools that send email, move funds, delete data, or publish externally.",
    "Move secrets out of shared config files and inject them from a local secret manager or deployment environment."
  ]
}
```

## Use In Client Work

For a real MCP or AI-agent integration:

1. Export the server config and tool schemas.
2. Run the audit locally.
3. Review high findings first.
4. Add explicit human-approval gates for irreversible actions.
5. Replace broad tokens with least-privilege credentials.
6. Deliver the redacted report plus a short patch plan.

The useful deliverable is not just "found risks"; it is a before/after config and a verification command the client can run.

## Local CLI Pattern

```bash
node tools/demo.mjs
```

For custom use, import the core functions:

```js
import { auditMcpConfig, auditToolSchemas } from "./src/mcp-tool-audit.mjs";

const configReport = auditMcpConfig(config);
const toolReport = auditToolSchemas(tools);
```

## Why This Exists

MCP and agent tools are moving from experiments into real workflows. The risk is rarely one obvious exploit. It is usually a practical combination of broad local access, hidden credentials, vague tool descriptions, and missing approval boundaries. This starter keeps the audit small enough to run before a client connects an agent to accounts that matter.
