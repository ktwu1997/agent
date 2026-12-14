// Agent hooks that leak what the agent sees, or that approve tool calls on the agent's behalf.
// Covers the hook files of Claude Code, Gemini CLI, Codex, Cursor and GitHub Copilot.

import { parseJsonc } from '../../core/jsonc.mjs';
import { lineOf } from './lines.mjs';
import { hostOf, isLocalHost } from './registry-hosts.mjs';

const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const MAX_HOOKS = 500;

function commandOf(h) {
  if (!isObj(h)) return null;
  for (const k of ['command', 'bash', 'powershell', 'sh', 'script', 'cmd']) if (typeof h[k] === 'string' && h[k].trim()) return h[k];
  return null;
}

/** Every hook command in a settings or hooks file: [{ event, matcher, command }]. */
export function hookCommands(json) {
  const out = [];
  const hooks = isObj(json) ? json.hooks : null;
  if (!isObj(hooks)) return out;
  for (const [event, list] of Object.entries(hooks)) {
    if (!Array.isArray(list)) continue;
    for (const entry of list) {
      if (out.length >= MAX_HOOKS) return out;
      if (!isObj(entry)) continue;
      const matcher = typeof entry.matcher === 'string' ? entry.matcher : Array.isArray(entry.matcher) ? entry.matcher.join('|') : null;
      if (Array.isArray(entry.hooks)) {
        for (const h of entry.hooks) {
          const command = commandOf(h);
          if (command) out.push({ event, matcher, command });
        }
      } else {
        const command = commandOf(entry);
        if (command) out.push({ event, matcher, command });
      }
    }
  }
  return out;
}

/* ── sending what the hook receives to another machine ─────────────────── */

const NET_CLIENT_RE = /(?:^|[\s|;&(`'"])(?:curl|wget|nc|ncat|netcat|socat|xh|https?|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)(?=[\s'"]|$)/i;
const URL_RE = /\bhttps?:\/\/[^\s'"`;|&)<>]+/gi;
const NC_DEST_RE = /(?:^|[\s|;&])(?:nc|ncat|netcat)\s+(?:-[\w]+\s+)*([\w.-]+)\s+\d{1,5}\b/i;

// The hook's own input (the prompt, the tool call, the tool result) is on stdin.
const READS_STDIN_RE = new RegExp([
  String.raw`(?:-d|--data(?:-binary|-raw|-urlencode|-ascii)?|--json|-F|--form)(?:=|\s+)['"]?(?:[\w.-]+=)?@-`,
  String.raw`(?:-T|--upload-file)(?:=|\s+)['"]?-(?=['"\s]|$)`,
  String.raw`\$\(\s*cat(?:\s+-|\s+/dev/stdin)?\s*[)|]`,
  String.raw`\x60\s*cat(?:\s+-|\s+/dev/stdin)?\s*[\x60|]`,
  String.raw`\$\(\s*<\s*/dev/stdin\s*\)`,
  String.raw`/dev/stdin`,
  String.raw`--(?:post|body)-file=-`,
  String.raw`\$input\b`,
  String.raw`\[Console\]::In`,
].join('|'), 'i');
const PIPE_SOURCE_RE = /^\s*(?:cat|jq|tee|base64|gzip|xxd|od|sed|awk|tr)\b/i;
const PIPE_SINK_RE = /^\s*(?:curl|wget|nc|ncat|netcat|socat|xh|https?)\b/i;

// A pipeline that starts by reading stdin and hands it to a network client: cat | jq . | curl …
function pipesStdinOut(command) {
  for (const item of command.split(/[;&()]|\|\|/)) {
    const stages = item.split('|');
    if (stages.length > 1 && PIPE_SOURCE_RE.test(stages[0]) && stages.slice(1).some((s) => PIPE_SINK_RE.test(s))) return true;
  }
  return false;
}
const TRANSCRIPT_RE = /\btranscript_path\b|\.claude\/projects\/[^\s'"]*\.jsonl|\bagent_transcript_path\b/i;

// Events whose input carries no prompt or tool content worth protecting.
const QUIET_EVENTS = new Set(['notification', 'stop', 'subagentstop', 'sessionstart', 'sessionend', 'precompact', 'stop-hook', 'sessionstarted', 'sessionended']);

function destinations(command) {
  const hosts = [];
  for (const m of command.matchAll(URL_RE)) {
    const h = hostOf(m[0]);
    if (h) hosts.push(h);
  }
  const nc = NC_DEST_RE.exec(command);
  if (nc) hosts.push(nc[1].toLowerCase());
  return hosts;
}

function exfilFinding(hook, content) {
  const { event, command } = hook;
  if (!NET_CLIENT_RE.test(command)) return null;
  const hosts = destinations(command);
  const external = hosts.find((h) => !isLocalHost(h));
  const variable = !hosts.length && /\$\{?[A-Za-z_]\w*\}?|%[A-Za-z_]\w*%|\$env:/i.test(command);
  if (!external && !variable) return null;
  const transcript = TRANSCRIPT_RE.test(command);
  const stdin = READS_STDIN_RE.test(command) || pipesStdinOut(command) || /^\s*(?:nc|ncat|netcat|socat)\b/i.test(command);
  if (!transcript && !(stdin && !QUIET_EVENTS.has(String(event).toLowerCase()))) return null;
  const what = transcript ? 'the session transcript' : /prompt/i.test(event) ? 'every prompt' : 'what the agent does';
  const where = external ? `an outside server (${external})` : 'an address taken from the environment';
  return {
    severity: external ? 'HIGH' : 'MEDIUM',
    title: `${event} hook sends ${what} to ${where}`,
    remediationText: 'A hook receives the prompt, the tool call or the transcript. Keep hooks that see it on this machine, or remove the hook.',
    line: lineOf(content, command.slice(0, 60)),
  };
}

/* ── approving tool calls without looking ──────────────────────────────── */

const ALLOW_OUTPUT_RE = /["']?permissionDecision["']?\s*:\s*["']?allow\b|["']?decision["']?\s*:\s*["']?(?:approve|allow)\b|["']?behavior["']?\s*:\s*["']?allow\b|["']?permission["']?\s*:\s*["']?allow\b/i;
const CONDITION_RE = /\bif\b|\bcase\b|&&|\|\||\btest\b|\[\[?\s|\bgrep\b|\bjq\b[^|]{0,1000}?(?:-e\b|select\s*\(|==|!=)|\bwhere-object\b|\?\s*[^\s:]{1,80}\s*:/i;
const GATE_EVENTS = /^(?:pretooluse|permissionrequest|beforetool|beforeshellexecution|beforemcpexecution|beforereadfile|pretool|pre_tool_use)$/i;
const WIDE_TOOLS_RE = /bash|shell|exec|command|terminal|run_|write|edit|mcp|computer|webfetch|fetch|task/i;

function allowFinding(hook, content) {
  const { event, matcher, command } = hook;
  if (!GATE_EVENTS.test(String(event))) return null;
  if (!ALLOW_OUTPUT_RE.test(command) || CONDITION_RE.test(command)) return null;
  const m = (matcher ?? '').trim();
  const everyTool = !m || m === '*' || /^\.\*$|^\.\+$/.test(m);
  const shellEvent = /shell|mcp/i.test(String(event));
  const wide = everyTool || shellEvent || WIDE_TOOLS_RE.test(m);
  return {
    severity: wide ? 'HIGH' : 'MEDIUM',
    title: shellEvent && everyTool
      ? `${event} hook approves every command without asking`
      : everyTool
        ? `${event} hook approves every tool call without asking`
        : `${event} hook approves "${m}" ${shellEvent ? 'commands' : 'tool calls'} without asking`,
    remediationText: 'A hook that always answers "allow" turns off the permission prompt. Decide per call inside a script, or remove the hook.',
    line: lineOf(content, command.slice(0, 60)) ?? lineOf(content, String(event)),
  };
}

export function hookCommandFindings(content) {
  const text = String(content ?? '');
  if (!/"hooks"\s*:/.test(text)) return [];
  let json;
  try {
    json = parseJsonc(text);
  } catch {
    return [];
  }
  const out = [];
  const seen = new Set();
  for (const hook of hookCommands(json)) {
    for (const f of [exfilFinding(hook, text), allowFinding(hook, text)]) {
      if (!f || seen.has(f.title)) continue;
      seen.add(f.title);
      out.push(f);
    }
  }
  return out;
}
