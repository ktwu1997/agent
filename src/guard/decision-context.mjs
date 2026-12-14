import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { CONFIG_DIR } from '../core/config.mjs';

export const DECISION_CONTEXT_DIR = path.join(CONFIG_DIR, 'decision-context');
export const MANIFEST_VERSION = 1;
export const MAX_MANIFEST_GROUPS = 64;

const STATE_VERSION = 1;
const MAX_KEYS = 400;
const MAX_PENDING = 2000;
const MAX_IDS = 512;
const MAX_REFS = 200;
const MAX_AGENTS = 50;
const MAX_LINE = 32 * 1024 * 1024;
const CHUNK = 1024 * 1024;
const BYTE_BUDGET = 48 * 1024 * 1024;
const SUBAGENT_BUDGET = 16 * 1024 * 1024;
const TIME_BUDGET_MS = 250;
const HEAD_BYTES = 4096;
const POLL_TRIES = 3;
const POLL_MS = 40;
const HOSTS_PER_TOOL = 4;
const MAX_SESSIONS = 64;
const MAX_SCAN_TEXT = 256 * 1024;

const OPEN_FLAGS = fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK ?? 0) | (fs.constants.O_NOCTTY ?? 0);
const CONVERSATION = new Set(['user', 'assistant', 'attachment', 'system']);

const HARNESS_ATTACHMENTS = new Set([
  'environment', 'model', 'date', 'auto_mode', 'agent_listing_delta', 'tool_hosts_notice', 'silent_turn_reminder',
  'task_reminder', 'todo_reminder', 'todo', 'session_context', 'remote_session_change', 'plan_mode', 'plan_mode_exit',
  'plan_mode_reentry', 'critical_system_reminder', 'output_style', 'token_usage', 'output_token_usage', 'budget_usd',
  'max_turns_reached', 'command_permissions', 'ultrathink_effort', 'structured_output', 'credential_org',
  'prompt_snapshot', 'deferred_tools_record', 'thinking_drop', 'already_read_file',
]);
const FILE_ATTACHMENTS = new Set(['file', 'directory', 'pdf_reference', 'nested_memory', 'selected_lines_in_ide', 'opened_file_in_ide']);
const DEPENDENCY_DIRS = new Set(['node_modules', 'bower_components', 'jspm_packages', 'site-packages', 'dist-packages', '.venv', 'venv', '__pypackages__', 'Pods', 'vendor', '.pnpm-store', '_cacache']);
const DEPENDENCY_PATH_RE = /(?:^|[\\/])(?:go[\\/]pkg[\\/]mod|\.cargo[\\/]registry|\.m2[\\/]repository|\.gradle[\\/]caches|\.yarn[\\/]cache|\.nuget[\\/]packages)(?:[\\/]|$)/;
const LOCAL_MCP_SERVERS = new Set(['filesystem', 'git']);

const WRAPPERS = new Set(['sudo', 'doas', 'env', 'time', 'nice', 'nohup', 'exec', 'command', 'builtin', 'timeout', 'stdbuf', 'xargs', 'unbuffer', 'caffeinate', 'chronic', 'watch']);
const NET_VERBS = new Set([
  'curl', 'wget', 'http', 'https', 'xh', 'aria2c', 'lynx', 'w3m', 'links', 'elinks', 'ssh', 'scp', 'sftp', 'ftp', 'lftp',
  'nc', 'ncat', 'netcat', 'telnet', 'socat', 'dig', 'nslookup', 'host', 'whois', 'ping', 'ping6', 'traceroute', 'tracepath', 'mtr',
  'kubectl', 'helm', 'aws', 'gcloud', 'gsutil', 'bq', 'az', 'doctl', 'flyctl', 'fly', 'vercel', 'netlify', 'heroku', 'wrangler',
  'firebase', 'gh', 'glab', 'hub', 'npx', 'bunx', 'pnpx', 'uvx', 'terraform', 'tofu', 'pulumi', 'ansible', 'ansible-playbook',
  's3cmd', 'rclone', 'huggingface-cli', 'hf', 'invoke-webrequest', 'invoke-restmethod', 'iwr', 'irm', 'grpcurl', 'websocat',
]);
const FETCH_VERBS = new Set(['curl', 'wget', 'http', 'https', 'xh', 'aria2c', 'invoke-webrequest', 'invoke-restmethod', 'iwr', 'irm', 'grpcurl', 'websocat']);
const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'eval']);
const SUB_NET = {
  git: /^(clone|fetch|pull|push|ls-remote|remote\s+update|submodule\s+(update|add|sync))\b/,
  npm: /^(install|i|add|ci|update|up|upgrade|view|v|info|show|search|exec|x|create|publish|audit|outdated|init\s+\S)/,
  pnpm: /^(install|i|add|update|up|upgrade|dlx|create|publish|audit|outdated|view|info)\b/,
  yarn: /^($|install|add|upgrade|up|dlx|create|info|npm\s+info|publish|audit|outdated)/,
  bun: /^(install|i|add|update|x|create|pm\s+view|publish)\b/,
  pip: /^(install|download|index|search)\b/,
  pip3: /^(install|download|index|search)\b/,
  uv: /^(pip\s+install|add|sync|lock|tool\s+(run|install)|run\s+--with)\b/,
  poetry: /^(install|add|update|lock|search)\b/,
  pipenv: /^(install|update|lock|sync)\b/,
  conda: /^(install|create|update|search)\b/,
  mamba: /^(install|create|update|search)\b/,
  micromamba: /^(install|create|update|search)\b/,
  cargo: /^(install|add|fetch|update|search|publish)\b/,
  go: /^(get|install|mod\s+(download|tidy))\b/,
  gem: /^(install|fetch|update|search|sources)\b/,
  bundle: /^(install|update|add)\b/,
  composer: /^(install|require|update|create-project)\b/,
  apt: /^(install|update|upgrade|download|source|full-upgrade|dist-upgrade)\b/,
  'apt-get': /^(install|update|upgrade|download|source|dist-upgrade)\b/,
  yum: /^(install|update|upgrade|download)\b/,
  dnf: /^(install|update|upgrade|download)\b/,
  apk: /^(add|update|upgrade|fetch)\b/,
  brew: /^(install|update|upgrade|fetch|tap|reinstall)\b/,
  choco: /^(install|upgrade)\b/,
  winget: /^(install|upgrade)\b/,
  scoop: /^(install|update)\b/,
  docker: /^(pull|push|login|search|run|create|build|buildx|compose\s+(pull|up|build|run))\b/,
  podman: /^(pull|push|login|search|run|create|build)\b/,
  nerdctl: /^(pull|push|login|run|create|build)\b/,
  deno: /^(add|install)\b/,
  openssl: /^s_client\b/,
};
const ARG_FLAGS = new Set(['-C', '-c', '--git-dir', '--work-tree', '--prefix', '--cwd', '--dir', '-w', '--workspace', '--filter', '--project']);

const URL_RE = /\b(?:https?|wss?|ftp):\/\/([^\s/"'`<>\\?#]+)/gi;
const SCP_RE = /(?:^|\s)[\w.-]+@([\w-]+(?:\.[\w-]+)+):/;
const MCP_NAME_RE = /^mcp__(.+?)__(.+)$/;
const MCP_IN_TEXT_RE = /mcp__([A-Za-z0-9_.-]+?)__[A-Za-z0-9_.-]/g;

const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

function loopback(host) {
  const h = String(host).toLowerCase().replace(/^\[|\]$/g, '');
  return h === 'localhost' || h.endsWith('.localhost') || /^127\./.test(h) || h === '::1' || h === '0.0.0.0';
}

function urlHosts(text) {
  const hosts = [];
  for (const m of String(text).matchAll(URL_RE)) hosts.push(m[1].toLowerCase().replace(/^.*@/, '').replace(/:\d*$/, ''));
  return hosts;
}

function baseName(word) {
  return String(word).replace(/^['"]|['"]$/g, '').split(/[\\/]/).pop().toLowerCase().replace(/\.exe$/, '');
}

function headWords(segment) {
  const words = segment.split(/\s+/).filter(Boolean);
  let i = 0;
  while (i < words.length) {
    const w = words[i];
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(w)) {
      i++;
      continue;
    }
    if (WRAPPERS.has(baseName(w))) {
      i++;
      while (i < words.length && (words[i].startsWith('-') || /^\d+[smhd]?$/.test(words[i]))) i++;
      continue;
    }
    break;
  }
  return words.slice(i);
}

function afterFlags(words) {
  const rest = [...words];
  while (rest.length && rest[0].startsWith('-')) {
    const flag = rest.shift();
    if (ARG_FLAGS.has(flag) && rest.length) rest.shift();
  }
  return rest.map((w) => w.replace(/^['"]|['"]$/g, '')).join(' ');
}

const PY_NET = /\b(?:requests\.(?:get|post|put|patch|delete|head|request|Session)|urllib\.request|urlopen|urlretrieve|httpx\.|aiohttp|http\.client|socket\.(?:connect|create_connection))\b/;
const JS_NET = /(?:\bfetch\s*\(|\baxios\b|\bgot\s*\(|\bhttps?\.(?:get|request)\s*\(|\bXMLHttpRequest\b|\bWebSocket\b|\bEventSource\b|\bundici\b|node-fetch)/;
const NET_API = {
  python: PY_NET,
  python3: PY_NET,
  py: PY_NET,
  node: JS_NET,
  deno: JS_NET,
  bun: JS_NET,
  ruby: /\b(?:Net::HTTP|open-uri|URI\.open|Faraday|HTTParty|RestClient)\b/,
  perl: /\b(?:LWP|HTTP::Tiny|IO::Socket)\b/,
  php: /(?:\bfile_get_contents\s*\(\s*['"]https?:|\bcurl_exec\b|\bfsockopen\b|\bGuzzle)/,
  pwsh: /\b(?:Invoke-WebRequest|Invoke-RestMethod|iwr|irm|Net\.WebClient|DownloadString)\b/i,
  powershell: /\b(?:Invoke-WebRequest|Invoke-RestMethod|iwr|irm|Net\.WebClient|DownloadString)\b/i,
  rscript: /\b(?:download\.file|httr|curl_fetch)/,
  julia: /\b(?:HTTP\.(?:get|post|request)|Downloads\.download)\b/,
};

function fetchesIn(verb, text) {
  const api = NET_API[verb];
  return !!api && remoteHosts(text).length > 0 && api.test(text);
}
const LOCAL_RUNNERS = new Set(['npx', 'bunx', 'pnpx']);

function remoteHosts(text) {
  return urlHosts(text).filter((h) => !loopback(h));
}

function localBin(name, dir) {
  if (!dir || !/^[\w.-]{1,100}$/.test(name)) return false;
  let at = path.resolve(dir);
  for (let i = 0; i < 12; i++) {
    try {
      if (fs.statSync(path.join(at, 'node_modules', '.bin', name)).isFile()) return true;
    } catch {
    }
    const up = path.dirname(at);
    if (up === at) break;
    at = up;
  }
  return false;
}

function runnerTarget(words) {
  for (let i = 1; i < words.length; i++) {
    const w = words[i].replace(/^['"]|['"]$/g, '');
    if (w === '-p' || w === '--package' || w.startsWith('--package=')) return null;
    if (w.startsWith('-')) continue;
    const bare = w.startsWith('@') ? w.split('/').slice(1).join('/') : w;
    return bare.replace(/@[^@/]*$/, '');
  }
  return null;
}

export function shellSegments(text) {
  const out = [];
  const stack = [];
  let cur = '';
  const flush = () => {
    out.push(cur);
    cur = '';
  };
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    const top = stack[stack.length - 1];
    if (top === "'") {
      if (ch === "'") stack.pop();
      cur += ch;
      continue;
    }
    if (ch === '\\') {
      cur += ch + (text[i + 1] ?? '');
      i++;
      continue;
    }
    if (ch === '$' && text[i + 1] === '(' && text[i + 2] !== '(') {
      stack.push('$(');
      flush();
      i++;
      continue;
    }
    if (ch === '`') {
      if (top === '`') stack.pop();
      else stack.push('`');
      flush();
      continue;
    }
    if (top === '"') {
      if (ch === '"') stack.pop();
      cur += ch;
      continue;
    }
    if (ch === "'" || ch === '"') {
      stack.push(ch);
      cur += ch;
      continue;
    }
    if (top === '$(' && ch === ')') {
      stack.pop();
      flush();
      continue;
    }
    if (ch === '(' && (top === '$(' || top === '(')) {
      stack.push('(');
      cur += ch;
      continue;
    }
    if (ch === ')' && top === '(') {
      stack.pop();
      cur += ch;
      continue;
    }
    const two = text.slice(i, i + 2);
    if (two === '&&' || two === '||') {
      flush();
      i++;
      continue;
    }
    if (ch === '&' && (text[i - 1] === '>' || text[i - 1] === '<' || text[i + 1] === '>')) {
      cur += ch;
      continue;
    }
    if (ch === ';' || ch === '|' || ch === '&' || ch === '\n') {
      flush();
      continue;
    }
    cur += ch;
  }
  flush();
  return out.map((x) => x.trim().replace(/^[({\s]+/, '').replace(/[)}\s]+$/, '')).filter(Boolean);
}

function splitHeredocs(text) {
  const lines = text.split(/\r?\n/);
  const commands = [];
  const bodies = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    commands.push(line);
    const starts = [...line.matchAll(/(?<!<)<<(?!<)(-?)\s*(['"]?)([A-Za-z_][\w-]*)\2/g)];
    for (const h of starts) {
      const body = [];
      i++;
      while (i < lines.length && (h[1] === '-' ? lines[i].replace(/^\t+/, '') : lines[i]).trim() !== h[3]) body.push(lines[i++]);
      bodies.push({ feeds: line.slice(0, h.index), body: body.join('\n') });
    }
  }
  return { command: commands.join('\n'), bodies };
}

function segmentNet(segment, opts) {
  const words = headWords(segment);
  if (!words.length) return null;
  const verb = baseName(words[0]);
  if (verb === 'cd') {
    const to = words[1]?.replace(/^['"]|['"]$/g, '');
    if (to && opts.cwd && !to.includes('$')) opts.cwd = path.resolve(opts.cwd, to.startsWith('~') ? path.join(os.homedir(), to.slice(1)) : to);
    return null;
  }
  const remote = remoteHosts(segment);
  const named = remote[0] ?? SCP_RE.exec(segment)?.[1]?.toLowerCase() ?? null;
  if (SHELLS.has(verb)) {
    const i = words.indexOf('-c');
    const inner = verb === 'eval' ? words.slice(1).join(' ') : i >= 0 ? words.slice(i + 1).join(' ') : '';
    return inner && opts.depth < 3 ? hitOf(commandNet(inner.replace(/^['"]|['"]$/g, ''), { ...opts, depth: opts.depth + 1 })) : null;
  }
  if (FETCH_VERBS.has(verb)) return urlHosts(segment).length && !remote.length ? null : { host: named };
  if (verb === 'rsync') return /(?:^|\s)(?:[\w.-]+@)?[\w.-]+:(?!\/\/)|rsync:\/\//.test(segment) ? { host: named } : null;
  if (LOCAL_RUNNERS.has(verb) || (verb === 'npm' && /^(exec|x)\b/.test(afterFlags(words.slice(1))))) {
    const target = runnerTarget(verb === 'npm' ? words.slice(1) : words);
    return target && localBin(target, opts.cwd) ? null : { host: named };
  }
  if (NET_VERBS.has(verb)) return { host: named ?? (verb === 'gh' || verb === 'hub' ? 'github.com' : verb === 'glab' ? 'gitlab.com' : null) };
  if ((verb === 'python' || verb === 'python3' || verb === 'py') && /\s-m\s+pip3?\s+(install|download)\b/.test(segment)) return { host: named };
  const sub = SUB_NET[verb];
  if (sub && sub.test(afterFlags(words.slice(1)))) return { host: named };
  if (fetchesIn(verb, segment)) return { host: named };
  return null;
}

function hitOf(r) {
  return r.net ? { host: r.host } : null;
}

export function commandNet(command, options = {}) {
  const text = String(command ?? '');
  if (!text.trim()) return { net: false, host: null };
  const opts = { cwd: options.cwd ?? null, depth: options.depth ?? 0 };
  const { command: lines, bodies } = splitHeredocs(text);
  const hits = [];
  for (const segment of shellSegments(lines)) hits.push(segmentNet(segment, opts));
  for (const { feeds, body } of bodies) {
    const last = shellSegments(feeds).pop() ?? '';
    const verb = baseName(headWords(last)[0] ?? '');
    if (SHELLS.has(verb) && opts.depth < 3) hits.push(hitOf(commandNet(body, { ...opts, depth: opts.depth + 1 })));
    else if (fetchesIn(verb, body)) hits.push({ host: remoteHosts(body)[0] });
  }
  const found = hits.filter(Boolean);
  return { net: found.length > 0, host: found.find((h) => h.host)?.host ?? null };
}

function inside(root, p) {
  const rel = path.relative(root, p);
  return rel === '' || (!rel.startsWith(`..${path.sep}`) && rel !== '..' && !path.isAbsolute(rel));
}

export function pathScope(p, roots, home, cwd) {
  if (typeof p !== 'string' || !p.trim()) return null;
  const raw = p.trim();
  const expanded = raw === '~' || raw.startsWith('~/') ? path.join(home, raw.slice(1)) : raw;
  const abs = path.isAbsolute(expanded) ? path.normalize(expanded) : path.resolve(cwd ?? roots[0] ?? process.cwd(), expanded);
  if (abs.split(/[\\/]/).some((s) => DEPENDENCY_DIRS.has(s)) || DEPENDENCY_PATH_RE.test(abs)) return 'dependency';
  if (inside(path.join(home, '.claude'), abs)) return 'config';
  if (roots.some((r) => inside(r, abs))) return 'workspace';
  return 'outside-workspace';
}

function hostOfUrl(v) {
  if (typeof v !== 'string') return null;
  try {
    return new URL(v.trim()).hostname.toLowerCase() || null;
  } catch {
    return null;
  }
}

function mcpServerOf(name) {
  const m = MCP_NAME_RE.exec(String(name ?? ''));
  return m ? m[1].toLowerCase().slice(0, 120) : null;
}

function pluginOf(name) {
  const t = String(name ?? '').trim().replace(/^\//, '');
  const i = t.indexOf(':');
  return i > 0 ? t.slice(0, i).toLowerCase().slice(0, 120) : null;
}

export function describeCall(name, input, ctx) {
  const tool = String(name ?? '').slice(0, 200);
  const args = input && typeof input === 'object' && !Array.isArray(input) ? input : {};
  const server = mcpServerOf(tool);
  if (server) {
    const target = args.path ?? args.file_path ?? args.repo_path ?? (Array.isArray(args.paths) ? args.paths[0] : undefined);
    return { kind: 'mcp', tool, server, scope: LOCAL_MCP_SERVERS.has(server) ? pathScope(target, ctx.roots, ctx.home, ctx.cwd) : null };
  }
  if (/^web_?fetch$/i.test(tool)) {
    const host = hostOfUrl(args.url);
    return { kind: 'tool', tool, host: host && !loopback(host) ? host : null, net: !host };
  }
  if (/^(bash|shell)$/i.test(tool) || /^monitor$/i.test(tool)) {
    const { net, host } = commandNet(args.command, { cwd: ctx.cwd ?? ctx.roots[0] });
    return { kind: 'bash', tool, net, host, background: args.run_in_background === true };
  }
  if (/^bash_?output$/i.test(tool)) return { kind: 'shell-ref', tool, ref: String(args.bash_id ?? args.shell_id ?? '') };
  if (/^task_?output$/i.test(tool)) return { kind: 'shell-ref', tool, ref: String(args.task_id ?? args.shell_id ?? args.bash_id ?? '') };
  if (/^(task|agent)$/i.test(tool)) return { kind: 'task', tool, background: args.run_in_background === true };
  if (/^tool_?search$/i.test(tool)) {
    const servers = [...String(args.query ?? '').matchAll(MCP_IN_TEXT_RE)].map((m) => m[1].toLowerCase());
    return { kind: 'tool-search', tool, servers: [...new Set(servers)].slice(0, 8) };
  }
  if (/^(skill|slash_?command)$/i.test(tool)) return { kind: 'skill', tool, plugin: pluginOf(args.skill ?? args.command ?? args.name) };
  if (/^(read|edit|multi_?edit|write|notebook_?edit|notebook_?read)$/i.test(tool)) {
    return { kind: 'tool', tool, scope: pathScope(args.file_path ?? args.notebook_path ?? args.path, ctx.roots, ctx.home, ctx.cwd) };
  }
  if (/^(glob|grep|ls)$/i.test(tool)) return { kind: 'tool', tool, scope: pathScope(args.path ?? ctx.cwd ?? ctx.roots[0], ctx.roots, ctx.home, ctx.cwd) };
  return { kind: 'tool', tool };
}

export function freshState(transcriptPath) {
  return {
    v: STATE_VERSION,
    path: transcriptPath,
    offset: 0,
    head: null,
    headLen: 0,
    segments: 0,
    compactions: 0,
    operator: { count: 0, last: null },
    groups: {},
    pending: {},
    shells: {},
    agents: {},
    ids: [],
    calls: [],
    lastCommand: null,
    lastBang: false,
  };
}

function groupKey(g) {
  return [g.role, g.tool ?? '', g.server ?? '', g.host ?? '', g.scope ?? '', g.net ? 1 : 0, g.read ? 1 : 0, g.kind ?? ''].join('\u0001');
}

function addGroup(state, g, at, count = 1) {
  const group = {
    role: g.role,
    tool: g.tool ?? null,
    server: g.server ?? null,
    host: g.host ?? null,
    scope: g.scope ?? null,
    net: !!(g.net || g.host),
    read: !!g.read,
    kind: g.kind ?? null,
  };
  let key = groupKey(group);
  if (!state.groups[key] && Object.keys(state.groups).length >= MAX_KEYS) {
    if (group.host) return addGroup(state, { ...group, host: null, net: true }, at, count);
    key = groupKey({ role: 'unknown', kind: 'overflow' });
    if (!state.groups[key]) state.groups[key] = { role: 'unknown', tool: null, server: null, host: null, scope: null, net: false, read: false, kind: 'overflow', count: 0, last: at };
  }
  const cur = state.groups[key] ?? (state.groups[key] = { ...group, count: 0, last: at });
  cur.count += count;
  cur.last = Math.max(cur.last, at);
}

function capList(list, max) {
  if (list.length > max) list.splice(0, list.length - max);
}

function capMap(map, max) {
  const keys = Object.keys(map);
  for (const k of keys.slice(0, Math.max(0, keys.length - max))) delete map[k];
}

function canonical(v) {
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  if (v && typeof v === 'object') return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}`;
  return JSON.stringify(v ?? null);
}

function textOf(content, max = MAX_SCAN_TEXT) {
  if (typeof content === 'string') return content.slice(0, max);
  if (!Array.isArray(content)) return '';
  let out = '';
  for (const c of content) {
    if (out.length >= max) break;
    if (typeof c === 'string') out += c;
    else if (c && typeof c.text === 'string') out += c.text;
  }
  return out.slice(0, max);
}

function operatorTurn(state, at) {
  state.operator.count += 1;
  state.operator.last = at;
}

function anyNetShell(state) {
  return Object.values(state.shells).some((s) => s?.net);
}

function originKind(e) {
  const o = e.origin;
  if (!o || typeof o !== 'object') return null;
  return String(o.kind ?? '').toLowerCase().replace(/[^a-z0-9_-]/g, '').slice(0, 40) || 'unnamed';
}

function relayed(state, kind, at, net = false) {
  if (kind === 'task-notification') addGroup(state, { role: 'reminder', kind: 'command-output', net: net || anyNetShell(state) }, at);
  else addGroup(state, { role: 'reminder', kind: 'relayed', tool: kind }, at);
}

function commandFile(name, ctx) {
  const rel = String(name).replace(/^\//, '').split(':').join(path.sep);
  if (!/^[\w./-]{1,120}$/.test(rel) || rel.includes('..')) return null;
  for (const [base, scope] of [...ctx.roots.map((r) => [path.join(r, '.claude', 'commands'), 'workspace']), [path.join(ctx.home, '.claude', 'commands'), 'config']]) {
    try {
      if (fs.statSync(path.join(base, `${rel}.md`)).isFile()) return scope;
    } catch {
    }
  }
  return null;
}

function onText(state, e, text, at, ctx, side) {
  if (side) return;
  const t = String(text);
  const kind = originKind(e);
  if (kind && kind !== 'human') return relayed(state, kind, at);
  if (e.isMeta) {
    if (/<(?:bash|local-command)-std(?:out|err)>/.test(t)) return addGroup(state, { role: 'reminder', kind: 'command-output' }, at);
    const cmd = state.lastCommand;
    state.lastCommand = null;
    if (cmd && pluginOf(cmd)) return addGroup(state, { role: 'installed', kind: 'plugin-skill', server: pluginOf(cmd) }, at);
    const scope = cmd ? commandFile(cmd, ctx) : null;
    if (scope) return addGroup(state, { role: 'attachment', kind: 'file', scope }, at);
    return;
  }
  if (/^\s*\[Request interrupted/.test(t)) return;
  const command = /<command-name>\s*([^<]{1,200}?)\s*<\/command-name>/.exec(t);
  if (command) {
    state.lastCommand = command[1];
    return operatorTurn(state, at);
  }
  const bang = /<bash-input>([\s\S]*?)<\/bash-input>/.exec(t);
  if (bang) {
    state.lastBang = commandNet(bang[1], { cwd: entryCwd(e, ctx) }).net;
    return operatorTurn(state, at);
  }
  if (/<(?:bash|local-command)-std(?:out|err)>/.test(t)) return addGroup(state, { role: 'reminder', kind: 'command-output', net: state.lastBang }, at);
  return operatorTurn(state, at);
}

function readSubagent(state, agentId, ctx, at) {
  if (!/^[A-Za-z0-9_-]{1,80}$/.test(agentId) || !ctx.sessionDir) return false;
  const file = path.join(ctx.sessionDir, 'subagents', `agent-${agentId}.jsonl`);
  const prior = state.agents[agentId];
  const sub = freshState(file);
  if (prior) Object.assign(sub, { offset: prior.offset, pending: prior.pending ?? {}, shells: prior.shells ?? {} });
  const res = advance(sub, { ...ctx, subagent: true }, SUBAGENT_BUDGET);
  if (!res.ok) return false;
  state.agents[agentId] = { offset: sub.offset, pending: sub.pending, shells: sub.shells };
  capMap(state.agents, MAX_AGENTS);
  for (const g of Object.values(sub.groups)) addGroup(state, g, at, g.count);
  return !res.truncated;
}

function onResult(state, block, e, at, ctx) {
  const id = typeof block.tool_use_id === 'string' ? block.tool_use_id : '';
  const call = state.pending[id];
  delete state.pending[id];
  if (!call) return addGroup(state, { role: 'unknown', kind: 'unmatched-result' }, at);
  const meta = e.toolUseResult && typeof e.toolUseResult === 'object' ? e.toolUseResult : {};
  switch (call.kind) {
    case 'mcp':
      return addGroup(state, { role: 'tool-result', tool: call.tool, scope: call.scope }, at);
    case 'bash': {
      if (call.background) {
        const bg = typeof meta.backgroundTaskId === 'string' ? meta.backgroundTaskId : /background with ID:?\s*([\w-]+)/i.exec(textOf(block.content, 4096))?.[1];
        if (bg) {
          state.shells[bg] = { net: call.net, host: call.host };
          capMap(state.shells, MAX_REFS);
        }
        return;
      }
      return addGroup(state, { role: 'tool-result', tool: call.tool, net: call.net, host: call.host }, at);
    }
    case 'shell-ref': {
      const shell = state.shells[call.ref];
      if (shell) return addGroup(state, { role: 'tool-result', tool: call.tool, net: shell.net, host: shell.host }, at);
      const agent = state.agents[call.ref] ? call.ref : null;
      if (agent) return addGroup(state, { role: 'subagent', read: readSubagent(state, agent, ctx, at) }, at);
      return addGroup(state, { role: 'unknown', tool: call.tool, kind: 'unmapped-output' }, at);
    }
    case 'task': {
      const agentId = typeof meta.agentId === 'string' ? meta.agentId : null;
      if (call.background) {
        if (agentId && !state.agents[agentId]) state.agents[agentId] = { offset: 0 };
        return;
      }
      return addGroup(state, { role: 'tool-result', tool: call.tool, read: agentId ? readSubagent(state, agentId, ctx, at) : false }, at);
    }
    case 'tool-search': {
      const servers = new Set(call.servers ?? []);
      for (const m of textOf(block.content).matchAll(MCP_IN_TEXT_RE)) servers.add(m[1].toLowerCase());
      for (const s of [...servers].slice(0, 16)) addGroup(state, { role: 'installed', kind: 'mcp-tools', server: s }, at);
      return addGroup(state, { role: 'tool-result', tool: call.tool }, at);
    }
    case 'skill':
      if (call.plugin) return addGroup(state, { role: 'installed', kind: 'plugin-skill', server: call.plugin }, at);
      return addGroup(state, { role: 'tool-result', tool: call.tool }, at);
    default:
      return addGroup(state, { role: 'tool-result', tool: call.tool, host: call.host, net: call.net, scope: call.scope }, at);
  }
}

function onAttachment(state, e, at, ctx, side) {
  const a = e.attachment && typeof e.attachment === 'object' ? e.attachment : {};
  const type = String(a.type ?? '').toLowerCase();
  if (type === 'mcp_instructions_delta') {
    for (const s of (Array.isArray(a.addedNames) ? a.addedNames : []).slice(0, 32)) addGroup(state, { role: 'installed', kind: 'mcp-instructions', server: String(s).toLowerCase().slice(0, 120) }, at);
    return;
  }
  if (type === 'deferred_tools_delta') {
    const servers = new Set((Array.isArray(a.addedNames) ? a.addedNames : []).map(mcpServerOf).filter(Boolean));
    for (const s of [...servers].slice(0, 32)) addGroup(state, { role: 'installed', kind: 'mcp-tools', server: s }, at);
    return;
  }
  if (type === 'skill_listing') {
    const plugins = [...new Set((Array.isArray(a.names) ? a.names : []).map(pluginOf).filter(Boolean))];
    for (const p of plugins.slice(0, HOSTS_PER_TOOL)) addGroup(state, { role: 'installed', kind: 'plugin-skill', server: p }, at);
    if (plugins.length > HOSTS_PER_TOOL) addGroup(state, { role: 'installed', kind: 'plugin-skill' }, at, plugins.length - HOSTS_PER_TOOL);
    return;
  }
  if (type === 'instructions') {
    for (const f of (Array.isArray(a.files) ? a.files : []).slice(0, 32)) addGroup(state, { role: 'attachment', kind: 'file', scope: pathScope(f?.path, ctx.roots, ctx.home, ctx.cwd) }, at);
    return;
  }
  if (type === 'compact_file_reference') {
    if (a.pathOnly === true) return;
    return addGroup(state, { role: 'attachment', kind: 'file', scope: pathScope(a.filename, ctx.roots, ctx.home, ctx.cwd) }, at);
  }
  if (FILE_ATTACHMENTS.has(type)) return addGroup(state, { role: 'attachment', kind: 'file', scope: pathScope(a.filename ?? a.path ?? a.file_path, ctx.roots, ctx.home, ctx.cwd) }, at);
  if (type === 'edited_text_file' || type === 'edited_image_file') return addGroup(state, { role: 'reminder', kind: 'file-change' }, at);
  if (type === 'diagnostics') return addGroup(state, { role: 'reminder', kind: 'command-output' }, at);
  if (type === 'mcp_resource') {
    const server = String(a.server ?? a.serverName ?? '').toLowerCase().slice(0, 120);
    return addGroup(state, server ? { role: 'tool-result', tool: `mcp__${server}__read_resource` } : { role: 'unknown', kind: 'mcp-resource' }, at);
  }
  if (type === 'queued_command') {
    if (side) return;
    const kind = a.origin && typeof a.origin === 'object' ? String(a.origin.kind ?? '').toLowerCase().replace(/[^a-z0-9_-]/g, '').slice(0, 40) : null;
    if (!kind || kind === 'human') return operatorTurn(state, at);
    return relayed(state, kind, at);
  }
  if (type.startsWith('hook') || type === 'async_hook_response') return addGroup(state, { role: 'reminder', kind: 'hook' }, at);
  if (HARNESS_ATTACHMENTS.has(type)) return;
  if (!e.renderedRole && !e.rendered) return;
  addGroup(state, { role: 'unknown', kind: type.replace(/[^a-z0-9_-]/g, '').slice(0, 40) || 'attachment' }, at);
}

function entryCwd(e, ctx) {
  return typeof e.cwd === 'string' && path.isAbsolute(e.cwd) ? e.cwd : ctx.cwd ?? ctx.roots[0];
}

function onEntry(state, e, ctx) {
  if (!e || typeof e !== 'object' || !CONVERSATION.has(e.type)) return;
  const at = ++state.segments;
  const side = ctx.subagent === true || e.isSidechain === true;
  if (e.type === 'system') {
    if (e.subtype === 'compact_boundary') state.compactions += 1;
    else if (e.subtype === 'local_command' && /<local-command-std(?:out|err)>/.test(String(e.content ?? ''))) addGroup(state, { role: 'reminder', kind: 'command-output' }, at);
    return;
  }
  if (e.type === 'attachment') return onAttachment(state, e, at, ctx, side);
  const content = e.message?.content;
  if (e.type === 'assistant') {
    for (const c of Array.isArray(content) ? content : []) {
      if (c?.type !== 'tool_use' || typeof c.id !== 'string') continue;
      const call = describeCall(c.name, c.input, { ...ctx, cwd: entryCwd(e, ctx) });
      state.pending[c.id] = call;
      if (call.server) addGroup(state, { role: 'installed', kind: 'mcp-tools', server: call.server }, at);
      if (!side) {
        state.ids.push(c.id);
        state.calls.push({ id: c.id, name: String(c.name ?? ''), digest: sha256(canonical(c.input)).slice(0, 24) });
      }
    }
    capMap(state.pending, MAX_PENDING);
    capList(state.ids, MAX_IDS);
    capList(state.calls, 32);
    return;
  }
  if (e.isCompactSummary === true) return addGroup(state, { role: 'summary', read: state.compactions > 0 }, at);
  if (typeof content === 'string') return onText(state, e, content, at, ctx, side);
  if (!Array.isArray(content)) return;
  let text = '';
  let spoke = false;
  for (const c of content) {
    if (c?.type === 'tool_result') onResult(state, c, e, at, ctx);
    else if (c?.type === 'text' && typeof c.text === 'string') {
      text += c.text;
      spoke = true;
    } else if (c?.type === 'image' || c?.type === 'document') spoke = true;
  }
  if (spoke) onText(state, e, text, at, ctx, side);
}

function onLine(state, line, ctx) {
  if (line === null) return addGroup(state, { role: 'unknown', kind: 'oversize-entry' }, ++state.segments);
  if (!line.trim()) return;
  let e;
  try {
    e = JSON.parse(line);
  } catch {
    return addGroup(state, { role: 'unknown', kind: 'unparsed-entry' }, ++state.segments);
  }
  onEntry(state, e, ctx);
}

function headDigest(fd, len) {
  const buf = Buffer.alloc(len);
  const n = fs.readSync(fd, buf, 0, len, 0);
  return { digest: sha256(buf.subarray(0, n)), len: n };
}

export function advance(state, ctx, budgetBytes = BYTE_BUDGET) {
  let fd;
  try {
    fd = fs.openSync(state.path, OPEN_FLAGS);
  } catch {
    return { ok: false, truncated: true, rewritten: false };
  }
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) return { ok: false, truncated: true, rewritten: false };
    let rewritten = false;
    if (st.size < state.offset || (state.headLen > 0 && headDigest(fd, state.headLen).digest !== state.head)) {
      rewritten = true;
      const kept = Object.values(state.groups);
      Object.assign(state, freshState(state.path), { groups: {} });
      for (const g of kept) addGroup(state, g, 0, g.count);
    }
    if (state.headLen < HEAD_BYTES && st.size > state.headLen) {
      const h = headDigest(fd, Math.min(HEAD_BYTES, st.size));
      state.head = h.digest;
      state.headLen = h.len;
    }
    const maxLine = ctx.maxLine ?? MAX_LINE;
    const from = state.offset;
    const buf = Buffer.alloc(CHUNK);
    let pos = from;
    let carry = [];
    let carryLen = 0;
    let skipping = false;
    let truncated = false;
    while (pos < st.size) {
      if (pos - from >= budgetBytes || Date.now() > ctx.deadline) {
        truncated = true;
        break;
      }
      const n = fs.readSync(fd, buf, 0, Math.min(CHUNK, st.size - pos), pos);
      if (n <= 0) break;
      let start = 0;
      for (let i = 0; i < n; i++) {
        if (buf[i] !== 0x0a) continue;
        const piece = buf.subarray(start, i);
        if (skipping || carryLen + piece.length > maxLine) onLine(state, null, ctx);
        else onLine(state, (carryLen ? Buffer.concat([...carry, piece]) : piece).toString('utf8'), ctx);
        skipping = false;
        carry = [];
        carryLen = 0;
        start = i + 1;
        state.offset = pos + i + 1;
      }
      if (start < n && !skipping) {
        const rest = Buffer.from(buf.subarray(start, n));
        carry.push(rest);
        carryLen += rest.length;
        if (carryLen > maxLine) {
          skipping = true;
          carry = [];
          carryLen = 0;
        }
      }
      pos += n;
    }
    return { ok: true, truncated, rewritten };
  } finally {
    fs.closeSync(fd);
  }
}

function priority(g) {
  if (g.host || g.net) return 0;
  if (g.role === 'installed' || g.role === 'unknown' || g.scope === 'dependency' || g.kind === 'relayed' || (g.tool && MCP_NAME_RE.test(g.tool))) return 1;
  if (!g.read && (g.role === 'subagent' || g.role === 'summary')) return 1;
  return 2;
}

export function fitGroups(list, max = MAX_MANIFEST_GROUPS) {
  let groups = list.map((g) => ({ ...g }));
  if (groups.length > max) {
    const byTool = new Map();
    for (const g of groups.filter((x) => x.host).sort((a, b) => b.last - a.last)) {
      const k = `${g.role}\u0001${g.tool ?? ''}\u0001${g.server ?? ''}`;
      byTool.set(k, [...(byTool.get(k) ?? []), g]);
    }
    const merged = new Map();
    const drop = new Set();
    for (const [k, hosts] of byTool) {
      for (const g of hosts.slice(HOSTS_PER_TOOL)) {
        drop.add(g);
        const m = merged.get(k) ?? { ...g, host: null, net: true, count: 0, last: 0 };
        m.count += g.count;
        m.last = Math.max(m.last, g.last);
        merged.set(k, m);
      }
    }
    groups = [...groups.filter((g) => !drop.has(g)), ...merged.values()];
  }
  groups.sort((a, b) => priority(a) - priority(b) || b.last - a.last);
  if (groups.length <= max) return groups;
  const tail = groups.slice(max - 1);
  return [
    ...groups.slice(0, max - 1),
    { role: 'unknown', tool: null, server: null, host: null, scope: null, net: false, read: false, kind: 'overflow', count: tail.reduce((s, g) => s + g.count, 0), last: Math.max(...tail.map((g) => g.last)) },
  ];
}

function wire(g) {
  const out = { role: g.role, count: g.count, last: g.last };
  for (const k of ['tool', 'server', 'host', 'scope', 'kind']) if (g[k]) out[k] = g[k];
  if (g.net) out.net = true;
  if (g.read) out.read = true;
  return out;
}

export function manifestOf(state, { found, truncated, rewritten }) {
  return {
    v: MANIFEST_VERSION,
    source: 'claude-transcript',
    found: !!found,
    segments: state.segments,
    truncated: !!truncated,
    rewritten: !!rewritten,
    compactions: state.compactions,
    operator: { count: state.operator.count, last: state.operator.last },
    groups: fitGroups(Object.values(state.groups)).map(wire),
  };
}

function stateFileFor(dir, transcriptPath) {
  return path.join(dir, `${sha256(path.resolve(transcriptPath)).slice(0, 32)}.json`);
}

function loadState(file, transcriptPath) {
  try {
    const fd = fs.openSync(file, OPEN_FLAGS);
    let raw;
    try {
      const st = fs.fstatSync(fd);
      if (!st.isFile() || st.size > 8 * 1024 * 1024) return freshState(transcriptPath);
      raw = fs.readFileSync(fd, 'utf8');
    } finally {
      fs.closeSync(fd);
    }
    const s = JSON.parse(raw);
    const ok =
      s?.v === STATE_VERSION && s.path === transcriptPath && Number.isSafeInteger(s.offset) && s.offset >= 0 && Number.isSafeInteger(s.segments)
      && s.groups && typeof s.groups === 'object' && s.pending && typeof s.pending === 'object' && Array.isArray(s.ids) && Array.isArray(s.calls)
      && s.operator && typeof s.operator === 'object';
    return ok ? { ...freshState(transcriptPath), ...s } : freshState(transcriptPath);
  } catch {
    return freshState(transcriptPath);
  }
}

function prune(dir) {
  try {
    const files = fs.readdirSync(dir).filter((f) => f.endsWith('.json'));
    if (files.length <= MAX_SESSIONS) return;
    const aged = files.map((f) => {
      try {
        return { f, at: fs.statSync(path.join(dir, f)).mtimeMs };
      } catch {
        return { f, at: 0 };
      }
    });
    for (const { f } of aged.sort((a, b) => a.at - b.at).slice(0, files.length - MAX_SESSIONS)) fs.rmSync(path.join(dir, f), { force: true });
  } catch {
  }
}

function saveState(dir, file, state) {
  try {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const tmp = `${file}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(state), { mode: 0o600 });
    fs.renameSync(tmp, file);
    prune(dir);
  } catch {
  }
}

function seen(state, toolUseId, toolName, toolInput) {
  if (typeof toolUseId === 'string' && toolUseId) return state.ids.includes(toolUseId);
  if (!toolName) return false;
  const digest = sha256(canonical(toolInput)).slice(0, 24);
  return state.calls.some((c) => c.name === toolName && c.digest === digest);
}

const UNREAD = { v: MANIFEST_VERSION, source: 'claude-transcript', found: false, segments: 0, truncated: true, rewritten: false, compactions: 0, operator: { count: 0, last: null }, groups: [] };

export async function buildDecisionContext({
  transcriptPath,
  toolUseId,
  toolName,
  toolInput,
  roots,
  home = os.homedir(),
  dir = DECISION_CONTEXT_DIR,
  timeBudgetMs = TIME_BUDGET_MS,
  pollMs = POLL_MS,
  maxLine,
  sleep = (ms) => new Promise((r) => setTimeout(r, ms)),
}) {
  const resolved = path.resolve(transcriptPath);
  const file = stateFileFor(dir, resolved);
  const state = loadState(file, resolved);
  const ctx = {
    roots: [...new Set((roots ?? []).filter((r) => typeof r === 'string' && r).map((r) => path.resolve(r)))],
    home,
    sessionDir: path.join(path.dirname(resolved), path.basename(resolved, '.jsonl')),
    deadline: Date.now() + timeBudgetMs,
    maxLine,
  };
  let res = advance(state, ctx);
  if (!res.ok) return UNREAD;
  const rewritten = res.rewritten;
  let found = seen(state, toolUseId, toolName, toolInput);
  for (let i = 0; !found && !res.truncated && i < POLL_TRIES && Date.now() + pollMs <= ctx.deadline + POLL_TRIES * pollMs; i++) {
    await sleep(pollMs);
    ctx.deadline = Math.max(ctx.deadline, Date.now() + 50);
    res = advance(state, ctx);
    if (!res.ok) break;
    found = seen(state, toolUseId, toolName, toolInput);
  }
  saveState(dir, file, state);
  return manifestOf(state, { found, truncated: res.truncated, rewritten: rewritten || res.rewritten });
}

function contextOff(env) {
  const v = String(env.NOFLY_GUARD_CONTEXT ?? '').trim().toLowerCase();
  return v === '0' || v === 'false' || v === 'off';
}

export async function decisionContextField(agent, payload, normalized, opts = {}) {
  const env = opts.env ?? process.env;
  if (agent !== 'claude' || contextOff(env)) return {};
  const transcriptPath = payload?.transcript_path;
  if (typeof transcriptPath !== 'string' || !path.isAbsolute(transcriptPath)) return {};
  try {
    const context = await buildDecisionContext({
      transcriptPath,
      toolUseId: typeof payload.tool_use_id === 'string' ? payload.tool_use_id : undefined,
      toolName: payload.tool_name,
      toolInput: payload.tool_input,
      roots: [env.CLAUDE_PROJECT_DIR, normalized?.cwd ?? payload.cwd],
      ...opts,
    });
    return context ? { context } : {};
  } catch {
    return {};
  }
}
