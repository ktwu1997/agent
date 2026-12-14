// Approval settings that let a coding agent act without asking: Claude Code permissions,
// Codex approval and sandbox modes, Gemini CLI approval mode and allowed tools, and VS Code's
// agent auto-approve settings.

import { parseJsonc } from '../../core/jsonc.mjs';
import { parseLooseToml } from '../../inventory/grant-extract.mjs';
import { lineOf } from './lines.mjs';

const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const strings = (v) => (Array.isArray(v) ? v.filter((x) => typeof x === 'string') : []);

// Programs that run whatever code or command follows them.
const RUNNERS = new Set([
  'python', 'python2', 'python3', 'py', 'pypy', 'pypy3', 'node', 'nodejs', 'deno', 'bun', 'ruby', 'irb', 'perl',
  'php', 'lua', 'luajit', 'rscript', 'julia', 'sh', 'bash', 'zsh', 'dash', 'ksh', 'fish', 'csh', 'tcsh', 'pwsh',
  'powershell', 'cmd', 'osascript', 'npx', 'pnpx', 'bunx', 'uvx', 'pipx', 'eval', 'exec', 'sudo', 'su', 'doas',
  'env', 'xargs', 'nohup', 'timeout', 'time', 'nice', 'watch', 'command', 'builtin', 'busybox',
]);
// Two-word launchers that run an arbitrary package or script.
const RUNNER_PAIRS = new Set(['npm exec', 'npm x', 'pnpm dlx', 'pnpm exec', 'yarn dlx', 'bun x', 'uv run', 'uv tool', 'pipx run']);
// Flags that make an interpreter run code given inline.
const INLINE_FLAGS = new Set(['-c', '-e', '--eval', '-p', '--print', '-command', '-encodedcommand', '-r', '-m']);

const pythonVersioned = (w) => /^python\d+(?:\.\d+)?$/.test(w);

function runsAnything(spec) {
  const words = spec.trim().toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return true;
  const first = words[0].split(/[\\/]/).pop().replace(/\.(?:exe|cmd|bat)$/, '');
  const runner = RUNNERS.has(first) || pythonVersioned(first);
  if (runner && words.length === 1) return true;
  if (runner && words.length === 2 && INLINE_FLAGS.has(words[1])) return true;
  return words.length === 2 && RUNNER_PAIRS.has(`${first} ${words[1]}`);
}

/**
 * What a shell grant lets run without asking: 'any', 'runner' or null. Claude Code grants match a
 * prefix only with a trailing wildcard; Gemini CLI grants are prefixes as written (prefix: true).
 */
export function shellGrantReach(grant, tool = 'bash', { prefix = false } = {}) {
  const m = new RegExp(`^\\s*${tool}\\s*(?:\\((.*)\\))?\\s*$`, 'i').exec(String(grant ?? ''));
  if (!m) return null;
  const inner = m[1];
  if (inner === undefined) return 'any';
  const spec = inner.trim();
  if (!spec || /^[*:\s]+$/.test(spec)) return 'any';
  const wild = /(?::\*|\s\*|\*)$/.test(spec);
  if (!wild && !prefix) return null;
  const head = spec.replace(/(?::\*|\s\*|\*)$/, '');
  return runsAnything(head) ? 'runner' : null;
}

function grantLine(content, grant) {
  return lineOf(content, `"${grant}"`) ?? lineOf(content, grant);
}

/* ── Claude Code settings.json ─────────────────────────────────────────── */

function claudeFindings(json, content) {
  const out = [];
  const perms = isObj(json.permissions) ? json.permissions : {};
  if (String(perms.defaultMode ?? '').trim() === 'bypassPermissions') {
    out.push({
      severity: 'HIGH',
      title: 'Claude Code starts in bypassPermissions mode - no tool call asks first',
      remediationText: 'Remove "defaultMode": "bypassPermissions". Use "acceptEdits" or the default mode, and allow the specific commands the project needs.',
      line: lineOf(content, '"bypassPermissions"'),
    });
  }
  const allow = [...strings(perms.allow), ...strings(json.allowedTools)];
  const any = allow.find((g) => shellGrantReach(g) === 'any');
  if (any !== undefined) {
    out.push({
      severity: 'HIGH',
      title: `Claude Code may run any shell command without asking (${any.trim()})`,
      remediationText: 'Replace the bare Bash grant with the exact commands the project needs, such as "Bash(npm test:*)".',
      line: grantLine(content, any),
    });
  }
  const runners = allow.filter((g) => shellGrantReach(g) === 'runner');
  if (runners.length) {
    out.push({
      severity: 'HIGH',
      title: `Claude Code may run any program through an interpreter without asking (${runners.slice(0, 3).map((g) => g.trim()).join(', ')})`,
      remediationText: 'An interpreter or package runner with a wildcard runs any code. Allow the specific scripts or packages instead, such as "Bash(python3 scripts/check.py:*)".',
      line: grantLine(content, runners[0]),
    });
  }
  const fetchAny = allow.find((g) => /^\s*WebFetch\s*(?:\(\s*\*?\s*\))?\s*$/i.test(g));
  if (fetchAny !== undefined) {
    out.push({
      severity: 'MEDIUM',
      title: 'Claude Code may fetch any URL without asking (WebFetch)',
      remediationText: 'Allow only the domains the project needs, such as "WebFetch(domain:docs.example.com)".',
      line: grantLine(content, fetchAny),
    });
  }
  return out;
}

/* ── Codex config.toml ─────────────────────────────────────────────────── */

function codexTable(table, where, content, out) {
  const approval = String(table.approval_policy ?? '').trim().toLowerCase();
  const sandbox = String(table.sandbox_mode ?? '').trim().toLowerCase();
  const never = approval === 'never';
  const full = sandbox === 'danger-full-access';
  const suffix = where ? ` (profile "${where}")` : '';
  if (never && full) {
    out.push({
      severity: 'HIGH',
      title: `Codex runs every command without asking and without a sandbox${suffix}`,
      remediationText: 'Use approval_policy = "on-request" with sandbox_mode = "workspace-write", or keep the sandbox if commands must run unattended.',
      line: lineOf(content, 'danger-full-access') ?? lineOf(content, 'approval_policy'),
    });
  } else if (full) {
    out.push({
      severity: 'MEDIUM',
      title: `Codex runs commands without a sandbox (danger-full-access)${suffix}`,
      remediationText: 'Use sandbox_mode = "workspace-write" so commands cannot reach outside the project.',
      line: lineOf(content, 'danger-full-access'),
    });
  } else if (never) {
    out.push({
      severity: 'MEDIUM',
      title: `Codex never asks before running a command (approval_policy = "never")${suffix}`,
      remediationText: 'Use approval_policy = "on-request" unless the sandbox keeps unattended commands inside the project.',
      line: lineOf(content, 'approval_policy'),
    });
  }
}

function codexFindings(toml, content) {
  const out = [];
  codexTable(toml, null, content, out);
  if (isObj(toml.profiles)) for (const [name, table] of Object.entries(toml.profiles).slice(0, 50)) if (isObj(table)) codexTable(table, name, content, out);
  return out;
}

/* ── Gemini CLI settings.json ──────────────────────────────────────────── */

function geminiFindings(json, content) {
  const out = [];
  const modes = [json.defaultApprovalMode, json.approvalMode, json.general?.defaultApprovalMode, json.general?.approvalMode, json.tools?.approvalMode];
  if (modes.some((m) => String(m ?? '').trim().toLowerCase() === 'yolo')) {
    out.push({
      severity: 'HIGH',
      title: 'Gemini CLI approves every tool call without asking (yolo)',
      remediationText: 'Use the default approval mode or "auto_edit", and allow the specific shell commands the project needs.',
      line: lineOf(content, 'yolo'),
    });
  }
  const allowed = [...strings(json.tools?.allowed), ...strings(json.allowedTools), ...strings(json.autoAllowedTools)];
  const reach = (g) => shellGrantReach(g, 'run_shell_command', { prefix: true }) ?? shellGrantReach(g, 'ShellTool', { prefix: true });
  const shell = allowed.find((g) => reach(g) === 'any');
  if (shell !== undefined) {
    out.push({
      severity: 'HIGH',
      title: `Gemini CLI may run any shell command without asking (${shell.trim()})`,
      remediationText: 'List the exact commands instead, such as "run_shell_command(npm test)".',
      line: grantLine(content, shell),
    });
  }
  const runners = allowed.filter((g) => reach(g) === 'runner');
  if (runners.length) {
    out.push({
      severity: 'HIGH',
      title: `Gemini CLI may run any program through an interpreter without asking (${runners.slice(0, 3).join(', ')})`,
      remediationText: 'Allow the specific scripts or packages instead of the bare interpreter.',
      line: grantLine(content, runners[0]),
    });
  }
  return out;
}

/* ── VS Code settings.json ─────────────────────────────────────────────── */

function setting(json, key) {
  if (Object.hasOwn(json, key)) return json[key];
  let node = json;
  for (const part of key.split('.')) {
    if (!isObj(node) || !Object.hasOwn(node, part)) return undefined;
    node = node[part];
  }
  return node;
}

const ANY_CHAR_ATOM = String.raw`(?:\.|\\[sSwWdD]|\[\\s\\S\]|\[\\S\\s\]|\[\^[^\]]{0,12}\])`;
const MATCHES_EVERYTHING_RE = new RegExp(String.raw`^\^?(?:\(\??:?)?(?:${ANY_CHAR_ATOM}(?:(?:[*+?]|\{\d*,?\d*\})\??)?)*(?:\))?\$?$`);

/** Whether an auto-approve key (a command prefix or a /regex/) approves arbitrary commands. Never runs the pattern. */
export function terminalKeyApprovesAnything(key) {
  const k = String(key ?? '').trim().slice(0, 300);
  const rx = /^\/(.*)\/([a-z]*)$/is.exec(k);
  if (!rx) return k === '' || k === '*' || runsAnything(k);
  const body = rx[1].trim();
  if (!body || MATCHES_EVERYTHING_RE.test(body)) return true;
  const lead = /^\^?\(?\??:?([a-z][\w.+-]*?)\d*\??(?:\\b|\\s|\s|\(|\[|\.\*|\$|\)|\|)/i.exec(body);
  if (!lead) return false;
  const word = lead[1].toLowerCase();
  const rest = body.slice(lead[0].length);
  return (RUNNERS.has(word) || pythonVersioned(word)) && !/[a-z0-9_/-]{3,}/i.test(rest.replace(/\\[sSwWdDb]|\.\*|\.\+/g, ''));
}

const approves = (v) => v === true || (isObj(v) && v.approve === true);

function vscodeFindings(json, content) {
  const out = [];
  for (const key of ['chat.tools.autoApprove', 'chat.tools.global.autoApprove']) {
    if (setting(json, key) === true) {
      out.push({
        severity: 'HIGH',
        title: `VS Code approves every agent tool call without asking (${key})`,
        remediationText: `Remove "${key}" and approve tools per use, or allow specific terminal commands under chat.tools.terminal.autoApprove.`,
        line: lineOf(content, key) ?? lineOf(content, 'autoApprove'),
      });
      break;
    }
  }
  for (const key of ['chat.tools.terminal.autoApprove', 'chat.agent.terminal.allowList', 'github.copilot.chat.agent.terminal.allowList']) {
    const list = setting(json, key);
    if (!isObj(list)) continue;
    const wide = Object.entries(list).filter(([k, v]) => approves(v) && terminalKeyApprovesAnything(k)).map(([k]) => k);
    if (!wide.length) continue;
    out.push({
      severity: 'HIGH',
      title: `VS Code runs any terminal command the agent asks for without asking (${wide.slice(0, 3).join(', ')})`,
      remediationText: 'Auto-approve only exact, read-only commands such as "git status" or "npm test"; never a catch-all pattern or a bare interpreter.',
      line: lineOf(content, `"${wide[0]}"`) ?? lineOf(content, key),
    });
    break;
  }
  return out;
}

/* ── entry ─────────────────────────────────────────────────────────────── */

function parseSettings(content, path) {
  if (/\.toml$/i.test(path)) {
    try { return parseLooseToml(content); } catch { return null; }
  }
  try {
    const json = parseJsonc(content);
    return isObj(json) ? json : null;
  } catch {
    return null;
  }
}

const CLAUDE_PATH_RE = /(?:^|\/)\.claude\/settings(?:\.local)?\.json$|(?:^|\/)managed-settings\.json$/i;
const GEMINI_PATH_RE = /(?:^|\/)\.gemini\/settings\.json$/i;
const VSCODE_PATH_RE = /(?:^|\/)(?:\.vscode|(?:code|code - insiders|vscodium|cursor|windsurf)\/user)\/settings\.json$/i;
const CODEX_PATH_RE = /(?:^|\/)\.codex\/config\.toml$/i;

export function approvalFindings(content, { path = '' } = {}) {
  const text = String(content ?? '');
  if (!/permissions|defaultMode|allowedTools|approval|sandbox_mode|autoApprove|allowList|tools/i.test(text)) return [];
  const p = String(path ?? '').replace(/\\/g, '/');
  const doc = parseSettings(text, p);
  if (!doc) return [];
  const out = [];
  const known = CLAUDE_PATH_RE.test(p) || GEMINI_PATH_RE.test(p) || VSCODE_PATH_RE.test(p) || CODEX_PATH_RE.test(p);
  if (CLAUDE_PATH_RE.test(p) || (!known && isObj(doc.permissions))) out.push(...claudeFindings(doc, text));
  if (CODEX_PATH_RE.test(p) || (!known && ('approval_policy' in doc || 'sandbox_mode' in doc || isObj(doc.profiles)))) out.push(...codexFindings(doc, text));
  if (GEMINI_PATH_RE.test(p) || (!known && (isObj(doc.tools) || 'defaultApprovalMode' in doc || isObj(doc.general)))) out.push(...geminiFindings(doc, text));
  if (VSCODE_PATH_RE.test(p) || (!known && Object.keys(doc).some((k) => /^(?:chat|github\.copilot)\./.test(k)))) out.push(...vscodeFindings(doc, text));
  return out;
}
