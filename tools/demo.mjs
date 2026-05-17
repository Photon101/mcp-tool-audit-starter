import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  auditMcpConfig,
  auditToolSchemas,
  loadJsonFile,
  mergeReports
} from "../src/mcp-tool-audit.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const config = loadJsonFile(path.join(root, "examples", "claude-desktop-config.json"));
const tools = loadJsonFile(path.join(root, "examples", "tool-schemas.json"));

const report = mergeReports(auditMcpConfig(config), auditToolSchemas(tools));

console.log(JSON.stringify(report, null, 2));
