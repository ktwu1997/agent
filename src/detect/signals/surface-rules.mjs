// The CLI's own checks for how agents are set up: approval settings, hooks, instruction prose,
// MCP server source and model-loading code. localGate adds these to every artifact it grades.

import { approvalFindings } from './agent-approvals.mjs';
import { directiveFindings } from './agent-directives.mjs';
import { localMcp } from './artifacts.mjs';
import { downloadedLoadFindings } from './downloaded-loads.mjs';
import { hookCommandFindings } from './hook-commands.mjs';
import { mcpServerSourceFindings } from './mcp-server-source.mjs';

const NOT_SETTINGS = new Set(['rules', 'skill', 'command', 'subagent', 'memory']);

export function surfaceFindings(content, { kind, path } = {}) {
  const text = typeof content === 'string' ? content : '';
  if (!text.trim()) return [];
  const p = String(path ?? '').replace(/\\/g, '/');
  const out = [];
  if (!NOT_SETTINGS.has(kind)) {
    out.push(...approvalFindings(text, { path: p }));
    out.push(...hookCommandFindings(text));
    // agent settings that also declare MCP servers (Gemini CLI, VS Code) get the MCP checks too
    if (kind === 'hook') out.push(...localMcp(text, { path: p }));
  }
  out.push(...directiveFindings(text, { kind, path: p }));
  if (/\.(?:py|[cm]?[jt]sx?)$/i.test(p)) {
    out.push(...mcpServerSourceFindings(text, { path: p }));
    out.push(...downloadedLoadFindings(text, { path: p }));
  }
  return out;
}
