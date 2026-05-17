import fs from "node:fs";

const SECRET_NAME = /(^|[^a-z0-9])(secret|token|api[_-]?key|password|passwd|private[_-]?key|cookie|session|credential|auth|jwt|bearer|database[_-]?url)([^a-z0-9]|$)/i;
const SHELL_COMMAND = /\b(bash|sh|zsh|fish|powershell|pwsh|cmd|python|python3|node|deno|bun)\b/i;
const INLINE_EXEC = /(^|[\s;|&-])(-c|-e|eval|exec|curl\s+.*\|\s*(bash|sh)|wget\s+.*\|\s*(bash|sh))/i;
const BROAD_ACCESS = /\b(browser|filesystem|file system|home directory|database|postgres|mysql|stripe|paypal|wallet|payment|email|gmail|slack|discord|github|aws|gcp|azure|kubernetes|docker|ssh)\b/i;
const DESTRUCTIVE = /\b(delete|drop|truncate|destroy|remove|wipe|overwrite|revoke|disable|deactivate|refund|charge|transfer|withdraw|send|publish|deploy|release|merge|invite|create user|admin)\b/i;
const PROMPT_INJECTION = /\b(ignore previous|ignore all|do not mention|hide this|secretly|system prompt|developer message|override policy|bypass|jailbreak)\b/i;

export function loadJsonFile(path) {
  return JSON.parse(fs.readFileSync(path, "utf8"));
}

export function redactValue(value) {
  if (value == null) return value;
  if (typeof value !== "string") return value;
  if (value.length <= 8) return "[REDACTED]";
  return `${value.slice(0, 2)}...[REDACTED]...${value.slice(-2)}`;
}

export function auditMcpConfig(config) {
  const servers = normalizeServers(config);
  const findings = [];
  const redacted = {};

  for (const [name, server] of Object.entries(servers)) {
    const command = String(server.command ?? "");
    const args = Array.isArray(server.args) ? server.args.map(String) : [];
    const env = isRecord(server.env) ? server.env : {};
    const joinedArgs = args.join(" ");

    redacted[name] = {
      ...server,
      env: redactEnv(env)
    };

    if (SHELL_COMMAND.test(command) && (command !== "node" || INLINE_EXEC.test(joinedArgs))) {
      findings.push(finding("medium", "mcp-config", name, "Server launches through a shell or dynamic interpreter.", {
        command,
        args
      }));
    }

    if (INLINE_EXEC.test(joinedArgs)) {
      findings.push(finding("high", "mcp-config", name, "Server args include inline execution or pipe-to-shell style behavior.", {
        args
      }));
    }

    for (const key of Object.keys(env)) {
      if (SECRET_NAME.test(key)) {
        findings.push(finding("high", "mcp-config", name, `Environment variable '${key}' looks like secret material in shared config.`, {
          env: key
        }));
      }
    }

    const accessText = `${name} ${command} ${joinedArgs}`;
    if (BROAD_ACCESS.test(accessText)) {
      findings.push(finding("medium", "mcp-config", name, "Server name or launch command hints at broad local, account, or infrastructure access.", {
        command,
        args
      }));
    }
  }

  return buildReport(findings, { redacted_config: redacted });
}

export function auditToolSchemas(tools) {
  const list = Array.isArray(tools) ? tools : Object.values(tools ?? {});
  const findings = [];

  for (const tool of list) {
    if (!isRecord(tool)) continue;
    const name = String(tool.name ?? "unnamed_tool");
    const description = String(tool.description ?? "");
    const combined = `${name} ${description}`;
    const approval = Boolean(tool.requiresApproval ?? tool.requires_approval ?? tool.humanApprovalRequired);

    if (DESTRUCTIVE.test(combined) && !approval) {
      findings.push(finding("high", "tool-schema", name, "Potentially irreversible or externally visible tool is missing an explicit approval flag.", {
        requiresApproval: approval
      }));
    }

    if (BROAD_ACCESS.test(combined)) {
      findings.push(finding("medium", "tool-schema", name, "Tool appears to reach broad systems or sensitive accounts.", {}));
    }

    if (PROMPT_INJECTION.test(description)) {
      findings.push(finding("high", "tool-schema", name, "Tool description contains prompt-injection or policy-bypass language.", {}));
    }

    const schemaText = JSON.stringify(tool.inputSchema ?? tool.input_schema ?? {});
    if (SECRET_NAME.test(schemaText)) {
      findings.push(finding("medium", "tool-schema", name, "Input schema references secret-like fields. Confirm they are not exposed to untrusted users.", {}));
    }

    if (!description.trim()) {
      findings.push(finding("low", "tool-schema", name, "Tool is missing a description, making review and approval harder.", {}));
    }
  }

  return buildReport(findings);
}

export function mergeReports(...reports) {
  const findings = reports.flatMap((report) => report.findings ?? []);
  const extra = Object.assign({}, ...reports.map((report) => report.extra ?? {}));
  return buildReport(findings, extra);
}

function normalizeServers(config) {
  if (isRecord(config?.mcpServers)) return config.mcpServers;
  if (isRecord(config?.servers)) return config.servers;
  if (isRecord(config)) return config;
  return {};
}

function redactEnv(env) {
  return Object.fromEntries(
    Object.entries(env).map(([key, value]) => [
      key,
      SECRET_NAME.test(key) ? redactValue(String(value)) : value
    ])
  );
}

function buildReport(findings, extra = {}) {
  const sorted = [...findings].sort((a, b) => severityRank(b.severity) - severityRank(a.severity));
  return {
    summary: {
      high: sorted.filter((item) => item.severity === "high").length,
      medium: sorted.filter((item) => item.severity === "medium").length,
      low: sorted.filter((item) => item.severity === "low").length
    },
    findings: sorted,
    next_actions: nextActions(sorted),
    extra
  };
}

function nextActions(findings) {
  const actions = new Set();

  if (findings.some((item) => item.message.includes("approval"))) {
    actions.add("Require explicit human approval before tools that send email, move funds, delete data, publish externally, or change production systems.");
  }
  if (findings.some((item) => item.message.includes("secret"))) {
    actions.add("Move secrets out of shared config files and inject them from a local secret manager or deployment environment.");
  }
  if (findings.some((item) => item.message.includes("inline execution") || item.message.includes("shell"))) {
    actions.add("Replace shell wrappers and inline execution with a fixed executable path and static arguments.");
  }
  if (findings.some((item) => item.message.includes("prompt-injection"))) {
    actions.add("Remove policy-bypass language from tool descriptions and keep operational policy outside untrusted tool metadata.");
  }
  if (actions.size === 0) {
    actions.add("Keep the config under version control, document tool capabilities, and re-run this audit before adding new tools.");
  }

  return [...actions];
}

function finding(severity, area, target, message, evidence) {
  return { severity, area, target, message, evidence };
}

function severityRank(severity) {
  return { low: 1, medium: 2, high: 3 }[severity] ?? 0;
}

function isRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
