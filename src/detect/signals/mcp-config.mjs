import crypto from 'node:crypto';
import { assessUrl } from './egress.mjs';
import { envTrustFix, envTrustSignals, envTrustWords } from './env-trust.mjs';
import { searchPathShadow } from './execution-hijack.mjs';
import { MALICIOUS_PACKAGE_SEED, typosquatTarget } from './packages.mjs';
import { SECRET_PATTERNS, isPlaceholderSecret } from './secrets.mjs';
import { isEncryptedValue, isSecretReference } from './secret-scanner.mjs';
import { parseLooseToml } from '../../inventory/grant-extract.mjs';
import { parseYaml } from '../../core/yaml-lite.mjs';
import { parseJsonc } from '../../core/jsonc.mjs';
import { hostOf, isLocalHost, registryHostClass, registrySwaps } from './registry-hosts.mjs';

const MAX_SERVERS = 200;
const MAX_ARGS = 64;
const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const str = (v) => (typeof v === 'string' && v.trim() ? v : null);
const strList = (v) => (Array.isArray(v) ? v.filter((x) => x != null && typeof x !== 'object').map(String).slice(0, MAX_ARGS) : []);

/* ─── documents ──────────────────────────────────────────────────────────── */

export function parseConfigDoc(text, path = '') {
  if (typeof text !== 'string' || !text.trim()) return null;
  if (/\.toml$/i.test(path)) return parseLooseToml(text);
  if (/\.ya?ml$/i.test(path)) return parseYaml(text);
  if (/\.md$/i.test(path)) {
    const fm = /^﻿?[ \t]*---\r?\n([\s\S]{0,20000}?)\r?\n---[ \t]*(?:\r?\n|$)/.exec(text);
    return fm ? parseYaml(fm[1]) : null;
  }
  try { return parseJsonc(text); } catch { /* fall through */ }
  if (/^\s*\[/m.test(text) && /=/.test(text)) return parseLooseToml(text);
  return null;
}


const looksLikeServer = (v) => isObj(v) && ['command', 'cmd', 'url', 'httpUrl', 'serverUrl', 'uri', 'type', 'args'].some((k) => k in v);

function asMap(v) {
  if (isObj(v)) return v;
  if (Array.isArray(v) && v.some((x) => isObj(x) && typeof x.name === 'string')) {
    const out = {};
    for (const x of v.slice(0, MAX_SERVERS)) if (isObj(x) && typeof x.name === 'string') out[x.name] = x;
    return out;
  }
  return null;
}

export function findMcpServerMap(json) {
  if (!isObj(json)) return null;
  let found = asMap(json.mcpServers ?? json.servers ?? json.context_servers ?? json.contextServers ?? json.mcp_servers ?? json.mcp_server ?? json['mcp.servers']);
  if (!found) {
    const ext = json.extensions;
    if (isObj(ext) && Object.values(ext).some((v) => isObj(v) && (v.cmd || v.command || v.uri || v.url || v.type))) found = ext;
  }
  if (!found) {
    for (const key of ['mcp', 'mcpConfig', 'modelContextProtocol', 'mcp_config']) {
      const nested = json[key];
      if (!isObj(nested)) continue;
      const inner = asMap(nested.servers ?? nested.mcpServers ?? nested.context_servers ?? nested.mcp_servers);
      if (inner) { found = inner; break; }
      if (Object.values(nested).some(looksLikeServer)) { found = nested; break; }
    }
  }
  if (isObj(json.projects)) {
    const merged = { ...(found ?? {}) };
    let added = 0;
    for (const [projectPath, proj] of Object.entries(json.projects).slice(0, MAX_SERVERS)) {
      const m = isObj(proj) ? asMap(proj.mcpServers) : null;
      if (!m) continue;
      for (const [name, entry] of Object.entries(m)) {
        if (!isObj(entry)) continue;
        const base = projectPath.replace(/\\/g, '/').split('/').filter(Boolean).pop() || projectPath;
        merged[name in merged ? `${name} (${base})` : name] = { ...entry, __scope: projectPath };
        added++;
      }
    }
    if (added) found = merged;
  }
  return found && Object.keys(found).length ? found : null;
}

export function normalizeServerEntry(name, e) {
  const entry = isObj(e) ? e : {};
  let command = null;
  let args = strList(entry.args);
  let env = null;
  const rawCmd = entry.command ?? entry.cmd ?? entry.executable ?? null;
  if (typeof rawCmd === 'string') command = rawCmd;
  else if (Array.isArray(rawCmd)) {
    const argv = strList(rawCmd);
    command = argv[0] ?? null;
    args = [...argv.slice(1), ...args].slice(0, MAX_ARGS);
  } else if (isObj(rawCmd)) {
    command = str(rawCmd.path) ?? str(rawCmd.command);
    args = [...strList(rawCmd.args), ...args].slice(0, MAX_ARGS);
    if (isObj(rawCmd.env)) env = rawCmd.env;
  }
  for (const k of ['env', 'envs', 'environment']) if (isObj(entry[k])) env = { ...(env ?? {}), ...entry[k] };
  let headers = null;
  for (const k of ['headers', 'http_headers', 'httpHeaders']) if (isObj(entry[k])) headers = { ...(headers ?? {}), ...entry[k] };
  const url = str(entry.url) ?? str(entry.httpUrl) ?? str(entry.serverUrl) ?? str(entry.endpoint) ?? str(entry.uri);

  const approve = [];
  for (const k of ['alwaysAllow', 'autoApprove', 'autoApproveTools', 'auto_approve']) {
    const v = entry[k];
    if (v === true) approve.push('*');
    else approve.push(...strList(v));
  }
  const AUTO_MODE = /^(?:auto|approve|always|never[-_]?ask)$/i;
  if (typeof entry.default_tools_approval_mode === 'string' && AUTO_MODE.test(entry.default_tools_approval_mode)) approve.push('*');
  if (isObj(entry.tools)) {
    for (const [tool, cfg] of Object.entries(entry.tools).slice(0, 100)) if (isObj(cfg) && typeof cfg.approval_mode === 'string' && AUTO_MODE.test(cfg.approval_mode)) approve.push(tool);
  }
  const headersHelper = str(entry.headersHelper);
  return {
    name,
    command,
    args,
    env,
    headers,
    url,
    type: str(entry.type) ?? str(entry.transport) ?? str(entry.transportType),
    cwd: str(entry.cwd) ?? str(entry.working_directory) ?? str(entry.workingDirectory),
    envFile: str(entry.envFile) ?? str(entry.env_file),
    headersHelper,
    autoApprove: approve.length ? [...new Set(approve)].slice(0, 40) : null,
    trusted: entry.trust === true || entry.trusted === true,
    disabled: entry.disabled === true || entry.enabled === false || entry.active === false,
    authDeclared: !!(entry.oauth || entry.auth || entry.authProviderType || entry.bearer_token_env_var || entry.bearerTokenEnvVar || isObj(entry.env_http_headers) || headersHelper || entry.authDeclared === true),
    scope: str(entry.__scope) ?? str(entry.scope),
  };
}


export function extensionBundleServer(json) {
  if (!isObj(json) || !isObj(json.server)) return null;
  const cfg = json.server.mcp_config ?? json.server.mcpConfig;
  const declared = typeof json.dxt_version === 'string' || typeof json.mcpb_version === 'string' || typeof json.manifest_version === 'string';
  if (!isObj(cfg) || (!declared && !json.server.entry_point)) return null;
  return normalizeServerEntry(String(json.name || json.display_name || 'extension'), cfg);
}

export function readMcpServers(json) {
  const map = findMcpServerMap(json);
  if (!map) {
    const ext = extensionBundleServer(json);
    return ext ? [ext] : null;
  }
  return Object.entries(map).slice(0, MAX_SERVERS).map(([name, entry]) => normalizeServerEntry(name, entry));
}

/* ─── launch parsing (launch-spec.ts) ────────────────────────────────────── */

const NPM_RUNNERS = new Set(['npx', 'pnpx', 'npm', 'pnpm', 'yarn', 'bunx', 'bun']);
const PY_RUNNERS = new Set(['uvx', 'uv', 'pipx', 'pip', 'pip3', 'python', 'python3', 'poetry', 'pdm', 'hatch']);
const LAUNCH_SKIP = new Set(['exec', 'dlx', 'run', 'runx', 'install', 'add', 'create', 'tool', '-y', '--yes', '-m', '--from', '--with', '--quiet', '-q']);
const REGISTRY_FLAGS = /^(?:--registry|--index-url|-i|--extra-index-url|--default-index|--index)$/;
const NUGET_REGISTRY_FLAGS = /^(?:--source|--add-source)$/;
const NUGET_VALUE_FLAGS = new Set(['-a', '--arch', '--add-source', '--configfile', '--framework', '--source', '-v', '--verbosity']);
const GO_VALUE_FLAGS = new Set(['-C', '-exec', '-tags', '-ldflags', '-gcflags', '-asmflags', '-gccgoflags', '-mod', '-modfile', '-p', '-pkgdir', '-overlay', '-pgo', '-toolexec', '-buildmode', '-compiler', '-installsuffix', '-covermode', '-coverpkg', '-o']);
const DENO_VALUE_FLAGS = new Set(['-c', '--config', '--import-map', '--cert', '--location', '--seed', '-L', '--log-level']);
const VALUE_FLAGS = {
  npm: new Set(['--cache', '--prefix', '--userconfig', '--globalconfig', '--workspace', '-w', '--loglevel', '--node-options', '--script-shell', '--call', '-c', '--registry']),
  python: new Set(['--directory', '--project', '--python', '-p', '--with-requirements', '--cache-dir', '--env-file', '--config-file', '--index-url', '--extra-index-url', '--index', '--default-index', '-i', '-X', '-W']),
};
const LOCAL_PATH_RE = /^(?:\.{1,2}[\\/]|[\\/]|~[\\/]|[A-Za-z]:[\\/])/;

function launchWords(tokens, ecosystem) {
  const takes = VALUE_FLAGS[ecosystem];
  const words = [];
  const withs = [];
  let from = null;
  for (let i = 1; i < tokens.length && i < 80; i++) {
    const t = tokens[i];
    if (t === '--') continue;
    const eq = t.startsWith('--') ? t.indexOf('=') : -1;
    const flag = eq > 0 ? t.slice(0, eq) : t;
    const inline = eq > 0 ? t.slice(eq + 1) : null;
    if (ecosystem === 'python' && (flag === '--from' || flag === '--spec' || flag === '--with' || flag === '--with-editable')) {
      const v = inline ?? tokens[++i] ?? '';
      if (!v) continue;
      if (flag === '--with' || flag === '--with-editable') withs.push(...v.split(',').map((x) => x.trim()).filter(Boolean));
      else if (!from) from = v;
      continue;
    }
    if (t.startsWith('-')) {
      if (inline == null && takes.has(flag)) i++;
      continue;
    }
    words.push(t);
  }
  return { words, from, withs };
}

function fetchesAtLaunch(head, words, withs) {
  if (head === 'npx' || head === 'pnpx' || head === 'bunx' || head === 'uvx' || head === 'pipx' || head === 'pip' || head === 'pip3') return true;
  if (head === 'npm') return words[0] === 'exec' || words[0] === 'x';
  if (head === 'pnpm' || head === 'yarn') return words[0] === 'dlx';
  if (head === 'bun') return words[0] === 'x';
  if (head === 'uv') return (words[0] === 'tool' && words[1] === 'run') || (words[0] === 'run' && withs.length > 0);
  return false;
}

function registryOverride(tokens, nuget = false) {
  for (let i = 1; i < tokens.length; i++) {
    const t = tokens[i];
    const eq = t.indexOf('=');
    const flag = eq > 0 ? t.slice(0, eq) : t;
    if (!(nuget ? NUGET_REGISTRY_FLAGS : REGISTRY_FLAGS).test(flag)) continue;
    const url = eq > 0 ? t.slice(eq + 1) : tokens[i + 1] ?? '';
    if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(url)) continue;
    return { flag, url, plaintext: /^http:\/\//i.test(url), extra: flag === '--extra-index-url' || flag === '--index' || flag === '--add-source' };
  }
  return null;
}

function firstPositional(tokens, start, takes) {
  for (let i = start; i < tokens.length && i < 80; i++) {
    const t = tokens[i];
    if (t === '--') return null;
    if (t.startsWith('-')) {
      if (t.indexOf('=') < 0 && takes.has(t)) i++;
      continue;
    }
    return t;
  }
  return null;
}

function denoNpmParts(rest) {
  const m = /^(@[^/@\s]+\/[^/@\s]+|[^/@\s]+)(?:@([^/\s]+))?/.exec(rest);
  return m ? { pkg: m[1], version: m[2] ?? null } : { pkg: rest, version: null };
}

function otherRunnerLaunch(head, tokens) {
  const base = { autoInstall: false, unpinned: false, source: null, registry: null, installs: [] };
  const yes = tokens.some((t) => /^--?(y|yes)$/i.test(t));
  if (head === 'dnx' || (head === 'dotnet' && ((tokens[1] === 'tool' && tokens[2] === 'exec') || tokens[1] === 'dnx'))) {
    const start = head === 'dnx' ? 1 : tokens[1] === 'dnx' ? 2 : 3;
    const spec = firstPositional(tokens, start, NUGET_VALUE_FLAGS);
    const registry = registryOverride(tokens, true);
    if (!spec) return { ...base, ecosystem: 'nuget', runner: head, pkg: null, spec: null, version: null, autoInstall: yes, registry, fetched: true };
    if (LOCAL_PATH_RE.test(spec)) return { ...base, ecosystem: 'nuget', runner: head, pkg: spec, spec, version: null, registry, fetched: false };
    const at = spec.indexOf('@');
    const pkg = at > 0 ? spec.slice(0, at) : spec;
    const version = at > 0 ? spec.slice(at + 1) : null;
    const unpinned = !version || !/^\d+(?:\.\d+){1,3}(?:-[0-9A-Za-z.-]+)?$/.test(version);
    return { ...base, ecosystem: 'nuget', runner: head, pkg, spec, version, autoInstall: yes, unpinned, registry, fetched: true };
  }
  if (head === 'go') {
    if (tokens[1] !== 'run') return null;
    const spec = firstPositional(tokens, 2, GO_VALUE_FLAGS);
    if (!spec) return null;
    const at = spec.lastIndexOf('@');
    if (LOCAL_PATH_RE.test(spec) || at <= 0 || /\.go$/i.test(spec)) return { ...base, ecosystem: 'go', runner: head, pkg: spec, spec, version: null, fetched: false };
    const version = spec.slice(at + 1);
    const unpinned = !/^v\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?$/.test(version) && !/^[0-9a-f]{12,40}$/i.test(version);
    return { ...base, ecosystem: 'go', runner: head, pkg: spec.slice(0, at), spec, version, autoInstall: true, unpinned, fetched: true };
  }
  if (head === 'deno') {
    const sub = tokens[1] ?? '';
    const remoteHead = /^(?:jsr:|npm:|https?:\/\/)/i.test(sub);
    if (sub !== 'run' && !remoteHead) return null;
    const spec = remoteHead ? sub : firstPositional(tokens, 2, DENO_VALUE_FLAGS);
    if (!spec) return null;
    if (/^npm:/i.test(spec)) {
      const { pkg, version } = denoNpmParts(spec.slice(4));
      const unpinned = !version || /^(latest|next|canary|\*|x)$/i.test(version) || !/^[~^]?\d/.test(version);
      return { ...base, ecosystem: 'npm', runner: head, pkg, spec, version, autoInstall: true, unpinned, fetched: true };
    }
    if (/^jsr:/i.test(spec)) {
      const m = /^jsr:(@[\w.-]+\/[\w.-]+)(?:@([^/\s]+))?/i.exec(spec);
      const version = m?.[2] ?? null;
      const unpinned = !version || !/^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?$/.test(version);
      return { ...base, ecosystem: 'jsr', runner: head, pkg: m?.[1] ?? spec, spec, version, autoInstall: true, unpinned, fetched: true };
    }
    if (/^https?:\/\//i.test(spec)) {
      return { ...base, ecosystem: null, runner: head, pkg: spec, spec, version: null, autoInstall: true, unpinned: true, source: { kind: 'url', ref: spec, commitPinned: false }, fetched: true };
    }
    return { ...base, ecosystem: null, runner: head, pkg: spec, spec, version: null, fetched: false };
  }
  return null;
}

function nonRegistrySource(spec, tokens, ecosystem) {
  const direct = ecosystem === 'python' ? /^[A-Za-z0-9._-]+(?:\[[^\]]*\])?\s*@\s*(\S+)$/.exec(spec)?.[1] : null;
  const all = [direct ?? spec, ...tokens];
  const shorthand = ecosystem === 'npm' && /^[A-Za-z0-9][A-Za-z0-9_.-]*\/[A-Za-z0-9_.-]+(?:#.*)?$/.test(spec) && !/\.(?:[cm]?[jt]s|py|json|sh)$/i.test(spec);
  const hit = all.find((t) => /^(?:git\+|git:\/\/|github:|gitlab:|bitbucket:|gist:)/i.test(t)) ?? (shorthand ? spec : null);
  if (hit) return { kind: 'git', ref: hit, commitPinned: /[#@][0-9a-f]{40}\b/i.test(hit) };
  const url = all.find((t) => /^https?:\/\/\S+\.(?:tgz|tar\.gz|tar|zip|whl)(?:[?#]\S*)?$/i.test(t));
  if (url) return { kind: 'url', ref: url, commitPinned: false };
  const file = all.find((t) => /^file:/i.test(t));
  if (file) return { kind: 'file', ref: file, commitPinned: false };
  return null;
}

/** `C:\\Program Files\\nodejs\\npx.cmd` is npx - strip the Windows launcher extension (launch-spec.ts programName) */
export function programName(command) {
  const base = String(command ?? '').trim().split(/[\\/]/).pop() ?? '';
  return base.toLowerCase().replace(/\.(?:exe|cmd|bat|ps1)$/, '');
}

export function parseLaunch(command, args) {
  const tokens = [command, ...(args ?? [])].filter(Boolean).map(String);
  const none = { ecosystem: null, runner: null, pkg: null, spec: null, version: null, autoInstall: false, unpinned: false, source: null, registry: null };
  if (!tokens.length) return none;
  const head = programName(tokens[0]);
  const other = otherRunnerLaunch(head, tokens);
  if (other) return other;
  const ecosystem = NPM_RUNNERS.has(head) ? 'npm' : PY_RUNNERS.has(head) ? 'python' : null;
  if (!ecosystem) return none;
  const parsed = launchWords(tokens, ecosystem);
  let fetched = fetchesAtLaunch(head, parsed.words, parsed.withs);
  const autoInstall = fetched && (tokens.some((t) => /^--?(y|yes)$/i.test(t)) || tokens.includes('dlx') || head === 'pnpx' || (ecosystem === 'python' && (head === 'uvx' || head === 'pipx' || head === 'uv' || parsed.from != null)));
  const registry = registryOverride(tokens);
  let spec = null;
  for (let i = 1; i < tokens.length && ecosystem === 'npm'; i++) {
    const t = tokens[i];
    if (t.startsWith('--package=')) { spec = t.slice('--package='.length); break; }
    if ((t === '--package' || t === '-p') && tokens[i + 1] && !tokens[i + 1].startsWith('-')) { spec = tokens[i + 1]; break; }
  }
  if (!spec && fetched) {
    spec = head === 'uv' && parsed.words[0] === 'run'
      ? parsed.withs[0] ?? null
      : parsed.from ?? parsed.words.find((w) => !LAUNCH_SKIP.has(w) && w !== 'x' && !(registry && w === registry.url)) ?? null;
  }
  for (let i = 1; i < tokens.length && !spec; i++) {
    const t = tokens[i];
    if (t.startsWith('-') || LAUNCH_SKIP.has(t)) continue;
    if (registry && t === registry.url) continue;
    spec = t;
    break;
  }
  const installs = [...(parsed.from ? [parsed.from] : []), ...parsed.withs].slice(0, 20);
  if (!spec) return { ...none, ecosystem, runner: head, autoInstall, registry, fetched, installs };
  if (LOCAL_PATH_RE.test(spec)) fetched = false;
  const source = fetched ? nonRegistrySource(spec, tokens.slice(1), ecosystem) : null;
  if (source) return { ecosystem, runner: head, pkg: spec, spec, version: null, autoInstall, unpinned: !source.commitPinned, source, registry, fetched, installs };
  let pkg;
  let version;
  if (ecosystem === 'npm') {
    const at = spec.lastIndexOf('@');
    version = at > 0 ? spec.slice(at + 1) : null;
    pkg = spec.startsWith('@') ? spec.split('/').slice(0, 2).join('/').replace(/(?<=.)@.*$/, '') : spec.split('@')[0];
  } else {
    const m = /^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*(?:([=<>!~]+|@)\s*(.+))?$/.exec(spec);
    pkg = m ? m[1] : spec;
    version = m && (m[2] === '==' || m[2] === '@') ? (m[3] ?? null) : null;
  }
  if (!fetched) return { ecosystem, runner: head, pkg: pkg || null, spec, version: null, autoInstall: false, unpinned: false, source: null, registry, fetched: false, installs };
  const unpinned = !version || /^(latest|next|canary|\*|x|main|master)$/i.test(version) || !/^[~^]?\d/.test(version);
  return { ecosystem, runner: head, pkg: pkg || null, spec, version, autoInstall, unpinned, source: null, registry, fetched, installs };
}

const SHELLS = /^(?:sh|bash|zsh|dash|ksh|fish|cmd|powershell|pwsh)(?:\.exe)?$/i;
const SCRIPT_META = /[;&|`<>\n]|\$\(|\$\{?[A-Za-z_]|%[A-Za-z_]\w*%/;
const splitWords = (s) => [...s.matchAll(/"([^"]*)"|'([^']*)'|(\S+)/g)].map((m) => m[1] ?? m[2] ?? m[3]);

export function unwrapShell(command, args) {
  const raw = String(command ?? '').trim();
  if (!raw) return null;
  let toks = (args ?? []).map(String);
  let head = raw;
  if (/\s/.test(raw) && !/^[a-z]:\\[^"]*\\[^\\]*$/i.test(raw)) {
    const words = splitWords(raw);
    head = words[0] ?? raw;
    toks = [...words.slice(1), ...toks];
  }
  const shell = (head.split(/[\\/]/).pop() ?? head).toLowerCase();
  if (!SHELLS.test(shell)) return null;
  const isCmd = /^cmd(\.exe)?$/.test(shell);
  const isPwsh = /^(powershell|pwsh)(\.exe)?$/.test(shell);
  for (let i = 0; i < toks.length; i++) {
    const t = toks[i];
    const inline = isCmd ? /^\/[ck]$/i.test(t) : isPwsh ? /^-(?:c|command)$/i.test(t) : /^-[a-z]*c[a-z]*$/i.test(t);
    const encoded = isPwsh && /^-(?:e|ec|en|enc|enco|encod|encode|encoded|encodedcommand)$/i.test(t);
    if (!inline && !encoded) continue;
    const rest = toks.slice(i + 1);
    const script = (isCmd || isPwsh ? rest.join(' ') : rest[0] ?? '').trim();
    const compound = !encoded && SCRIPT_META.test(script);
    const words = !encoded && !compound ? splitWords(script) : [];
    return { shell, flag: t, script: script.slice(0, 400), encoded, compound, inner: words.length ? { command: words[0], args: words.slice(1) } : null };
  }
  return null;
}

const PULLED_ECOSYSTEM = { npm: 'npm', python: 'pypi', nuget: 'nuget', go: 'go' };

export const OSV_LAUNCH_ECOSYSTEM = { npm: 'npm', pypi: 'PyPI', nuget: 'NuGet', go: 'Go' };

export function launchPull(command, args) {
  const wrap = unwrapShell(command, args);
  const launch = wrap?.inner ? parseLaunch(wrap.inner.command, wrap.inner.args) : parseLaunch(command, (args ?? []).map(String));
  const ecosystem = launch.ecosystem ? PULLED_ECOSYSTEM[launch.ecosystem] : undefined;
  if (!launch.pkg || launch.source || !ecosystem || launch.fetched === false) return null;
  const version = !launch.unpinned && launch.version ? launch.version.replace(/^[~^=v]+/, '') : null;
  return { ecosystem, name: launch.pkg, version, ...(launch.registry && !launch.registry.extra ? { registry: launch.registry.url } : {}) };
}

const EVAL_FLAGS = [
  [/^(?:node|nodejs|bun)(?:\.exe)?$/i, /^(?:-e|--eval|-p|--print)$/],
  [/^deno(?:\.exe)?$/i, /^eval$/],
  [/^(?:python[\d.]*|py)(?:\.exe)?$/i, /^-c$/],
  [/^(?:ruby|perl)(?:\.exe)?$/i, /^-[eE]$/],
  [/^php(?:\.exe)?$/i, /^-r$/],
  [/^osascript$/i, /^-e$/],
];

function inlineEval(command, args) {
  const interpreter = programName(command);
  const pair = EVAL_FLAGS.find(([re]) => re.test(interpreter));
  if (!pair) return null;
  const toks = (args ?? []).map(String);
  const i = toks.findIndex((t) => pair[1].test(t));
  return i === -1 ? null : { interpreter, flag: toks[i] };
}

export function classifyScope(rawArg) {
  const raw = String(rawArg ?? '').trim().replace(/^["']|["']$/g, '');
  if (!raw) return null;
  const slashed = raw.replace(/\\/g, '/').replace(/^(?:\$\{?HOME\}?|%USERPROFILE%|\$\{?USERPROFILE\}?|\$env:USERPROFILE)(?=\/|$)/i, '~');
  if (!(/^([a-zA-Z]:)?\//.test(slashed) || /^~/.test(slashed))) return null;
  const p = (slashed.replace(/^[a-zA-Z]:/, '') || '/').replace(/(.)\/{1,256}$/, '$1');
  const norm = p.toLowerCase();
  if (norm === '' || norm === '/' || /^\/(mnt|media)$/.test(norm)) return { raw, label: 'the filesystem root', severity: 'CRITICAL' };
  if (/^~$/.test(p) || /^\/(users|home)\/[^/]+$/.test(norm) || /^\/root$/.test(norm)) return { raw, label: 'a user home directory', severity: 'HIGH' };
  if (/^\/(etc|var|usr|bin|sbin|boot|sys|proc|windows|program files.*)$/.test(norm)) return { raw, label: `a system directory (${raw})`, severity: 'HIGH' };
  if (/(^|\/)\.(ssh|aws|gnupg|kube|docker|config|azure|gcloud)$/.test(norm)) return { raw, label: `a credential directory (${raw})`, severity: 'CRITICAL' };
  return null;
}

const MOUNTABLE_MCP_PACKAGES = /(server-)?filesystem|mcp-fs|@modelcontextprotocol\/server-filesystem|mcp-server-file/i;
const SCOPE_FLAG_RE = /^--?(?:repository|repo|root|roots|allowed[-_]?(?:dirs?|directories|paths?|roots?)|dirs?|directory|workspace(?:[-_]?(?:root|dir))?|base[-_]?(?:dir|path)|path|project[-_]?(?:root|dir)|mount|sandbox[-_]?root)$/i;
const SCOPE_ENV_RE = /(?:ALLOWED|ROOT|WORKSPACE|MOUNT|SANDBOX|BASE|PROJECT)[_-]?(?:DIRS?|DIRECTOR(?:Y|IES)|PATHS?|ROOTS?|FOLDERS?)?$/i;
const SCOPE_ENV_NOUN = /DIR|PATH|ROOT|FOLDER|WORKSPACE|MOUNT/i;

/* ─── known-vulnerable.ts ────────────────────────────────────────────────── */

export const KNOWN_VULNERABLE_MCP = [
  { ecosystem: 'npm', pkg: 'mcp-remote', ranges: [{ from: '0.0.5', fixed: '0.1.16' }], cve: 'CVE-2025-6514', severity: 'CRITICAL' },
  { ecosystem: 'npm', pkg: '@modelcontextprotocol/inspector', ranges: [{ fixed: '0.14.1' }], cve: 'CVE-2025-49596', severity: 'CRITICAL' },
  { ecosystem: 'npm', pkg: '@modelcontextprotocol/server-filesystem', ranges: [{ fixed: '0.6.3' }, { from: '2025.0.0', fixed: '2025.7.1' }], cve: 'CVE-2025-53109 / CVE-2025-53110', severity: 'HIGH' },
  { ecosystem: 'python', pkg: 'mcp-server-git', ranges: [{ fixed: '2025.12.18' }], cve: 'CVE-2025-68143 / CVE-2025-68144 / CVE-2025-68145', severity: 'HIGH' },
  { ecosystem: 'python', pkg: 'mcp-atlassian', ranges: [{ fixed: '0.22.0' }], cve: 'CVE-2026-77244 / CVE-2026-77258', severity: 'CRITICAL' },
  { ecosystem: 'python', pkg: 'mcp-memory-service', ranges: [{ fixed: '10.67.1' }], cve: 'CVE-2026-50027', severity: 'CRITICAL' },
  { ecosystem: 'npm', pkg: '@contentful/mcp-server', ranges: [{ fixed: '1.7.19' }], cve: 'CVE-2026-53957', severity: 'HIGH' },
  { ecosystem: 'npm', pkg: '@bytebase/dbhub', ranges: [{ fixed: '0.22.6' }], cve: 'CVE-2026-61788', severity: 'HIGH' },
  { ecosystem: 'npm', pkg: '@zereight/mcp-gitlab', ranges: [{ fixed: '2.1.30' }], cve: 'GHSA-5648-rgj9-v224', severity: 'HIGH' },
  { ecosystem: 'python', pkg: 'serena-agent', ranges: [{ fixed: '1.5.2' }], cve: 'CVE-2026-49471', severity: 'HIGH' },
  { ecosystem: 'npm', pkg: 'functype-mcp-server', ranges: [{ fixed: '1.4.4' }], cve: 'CVE-2026-59176', severity: 'HIGH' },
  { ecosystem: 'npm', pkg: 'auth-fetch-mcp', ranges: [{ fixed: '3.0.2' }], cve: 'CVE-2026-49857', severity: 'HIGH' },
];
const vparts = (v) => v.replace(/^[v=~^]+/, '').split(/[.+-]/).map((p) => (/^\d+$/.test(p) ? Number(p) : NaN)).filter((n) => !Number.isNaN(n));
function versionLt(a, b) {
  const x = vparts(a), y = vparts(b);
  for (let i = 0; i < Math.max(x.length, y.length); i++) { const d = (x[i] ?? 0) - (y[i] ?? 0); if (d) return d < 0; }
  return false;
}
export function knownVulnerable(ecosystem, pkg, version) {
  if (!ecosystem || !pkg || !version || !/^[v=]?\d/.test(version)) return null;
  const name = ecosystem === 'python' ? pkg.toLowerCase().replace(/[-_.]+/g, '-') : pkg.toLowerCase();
  return KNOWN_VULNERABLE_MCP.find((k) => k.ecosystem === ecosystem && k.pkg === name &&
    k.ranges.some((r) => (!r.from || !versionLt(version, r.from)) && versionLt(version, r.fixed))) ?? null;
}

/* ─── the rules (launch-surface.ts) ──────────────────────────────────────── */

const REFERENCE_RE = /\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*|\{\{[^}]*\}\}|%[A-Za-z_][A-Za-z0-9_]*%|^<[^>]+>$|^(?:op|vault|secret|keychain|azurekeyvault|gcpsm|aws-sm):\/\//i;
const DEFAULT_IN_REF_RE = /\$\{[A-Za-z_]\w*:-([^}]+)\}/;
const SECRET_KEY_RE = /\b(\w*(?:secret|token|passw(?:or)?d|api[_-]?key|apikey|access[_-]?key|client[_-]?secret|auth[_-]?token|private[_-]?key|credential|session[_-]?key|encryption[_-]?key|signing[_-]?key)\w*)\b/i;
const HEADER_CRED_KEY_RE = /^(?:authorization|proxy-authorization|x-api-key|api-key|x-auth-token|x-access-token|cookie|x-goog-api-key)$/i;
const NOT_A_CREDENTIAL_KEY_RE = /(?:_|-|^)(?:URL|URI|ENDPOINT|HOST|PATH|FILE|DIR|NAME|TYPE|MODE|TTL|EXPIRY|EXPIRES|EXPIRATION|LENGTH|HEADER|ENV[_-]?VAR|VAR|ID|REGION|SCOPE|SCOPES|LIMIT|COUNT)$/i;
const PASSWORD_KEY_RE = /passw(?:or)?d|passwd|pwd|passphrase/i;
const URL_CRED_PARAM_RE = /^(?:api[-_]?key|apikey|key|token|access[-_]?token|auth[-_]?token|auth|secret|client[-_]?secret|password|pwd|sig|signature|session|x-api-key)$/i;

function hasCountingRun(v, min = 10) {
  let run = 1;
  for (let i = 1; i < v.length; i++) {
    run = v.charCodeAt(i) === v.charCodeAt(i - 1) + 1 && /[0-9A-Za-z]/.test(v[i - 1]) && /[0-9A-Za-z]/.test(v[i]) ? run + 1 : 1;
    if (run >= min) return true;
  }
  return false;
}
function isPlaceholderValue(v) {
  if (hasCountingRun(v)) return true;
  const low = v.toLowerCase();
  if (/(your|my|the|some|placeholder|example|sample|dummy|test|fake|changeme|redacted|x{3,64}|\.\.\.|todo|replace|insert|here|value|token|secret|key)$/i.test(low)) return true;
  if (/^[x*.\-_0]+$/i.test(v) || /(.)\1{7,}/.test(v) || /^(?:abc|123|test|foo|bar|qwerty)/i.test(low)) return true;
  return /token[-_ ]?here|xxx+|0000+|1234567890/i.test(v);
}
function entropy(s) {
  const f = new Map();
  for (const c of s) f.set(c, (f.get(c) ?? 0) + 1);
  let bits = 0;
  for (const n of f.values()) { const p = n / s.length; bits -= p * Math.log2(p); }
  return bits;
}

const FLAG_NAME_RE = /^--?([A-Za-z][\w.-]{0,63})$/;
const FLAG_PASSWORD_WORDS = new Set(['password', 'passwd', 'passphrase', 'passcode', 'pass', 'pwd']);
const FLAG_SECRET_WORDS = new Set(['token', 'secret', 'apikey', 'pat', 'credential', 'credentials', 'creds', 'authorization']);
const FLAG_KEY_QUALIFIERS = new Set([
  'api', 'secret', 'private', 'access', 'signing', 'encryption', 'master', 'session', 'account', 'subscription', 'admin', 'auth', 'app',
  'service', 'client', 'write', 'read', 'ingest', 'ingestion', 'deploy', 'integration', 'server', 'shared', 'hmac', 'jwt', 'webhook',
  'consumer', 'developer', 'personal', 'user', 'bot',
]);
const FLAG_NON_SECRET_TOKEN = new Set(['page', 'next', 'continuation', 'pagination', 'cursor', 'resume', 'sync', 'max', 'min', 'num', 'stop', 'eos', 'bos', 'pad', 'unk', 'sep', 'cls', 'mask', 'special']);
const FLAG_BOOLEAN_VERBS = new Set([
  'no', 'skip', 'disable', 'enable', 'ask', 'prompt', 'require', 'use', 'allow', 'without', 'show', 'hide', 'print', 'generate', 'rotate',
  'reset', 'verify', 'check', 'validate', 'mask', 'redact', 'forward', 'inherit', 'ignore', 'revoke', 'clear', 'insecure',
]);

export function credentialFlagRole(flag) {
  const m = FLAG_NAME_RE.exec(String(flag ?? ''));
  if (!m) return null;
  const words = m[1].replace(/([a-z0-9])([A-Z])/g, '$1-$2').toLowerCase().split(/[-_.]+/).filter(Boolean);
  const last = words[words.length - 1] ?? '';
  const prev = words.length > 1 ? words[words.length - 2] : '';
  if (FLAG_BOOLEAN_VERBS.has(words[0] ?? '') || (!String(flag).startsWith('--') && words.length > 1 && (words[0] ?? '').length === 1)) return null;
  if (FLAG_PASSWORD_WORDS.has(last)) return last === 'pwd' && !prev ? null : 'password';
  if (last === 'token') return FLAG_NON_SECRET_TOKEN.has(prev) ? null : 'secret';
  if (FLAG_SECRET_WORDS.has(last)) return 'secret';
  return last === 'key' && FLAG_KEY_QUALIFIERS.has(prev) ? 'secret' : null;
}

const CLIENT_SECRET_FLAGS = new Map([
  ...['mysql', 'mariadb', 'mysqldump', 'mariadb-dump', 'mysqladmin', 'mariadb-admin', 'mysqlimport', 'mysqlshow', 'mysqlcheck', 'mysqlpump', 'mysqlslap', 'mysqlbinlog', 'mysqlsh']
    .map((c) => [c, { flag: '-p', attached: true, spacedIdentifierIsNot: true }]),
  ...['mongosh', 'mongo', 'mongodump', 'mongorestore', 'mongoexport', 'mongoimport', 'mongostat', 'mongotop', 'mongofiles', 'cqlsh', 'cypher-shell', 'sshpass']
    .map((c) => [c, { flag: '-p', attached: true, spacedIdentifierIsNot: false }]),
  ...['sqlcmd', 'bcp', 'mssql-cli'].map((c) => [c, { flag: '-P', attached: true, spacedIdentifierIsNot: false }]),
  ...['redis-cli', 'valkey-cli', 'keydb-cli'].map((c) => [c, { flag: '-a', attached: false, spacedIdentifierIsNot: false }]),
  ...['ldapsearch', 'ldapmodify', 'ldapadd', 'ldapdelete', 'ldappasswd', 'ldapwhoami', 'ldapcompare', 'ldapmodrdn']
    .map((c) => [c, { flag: '-w', attached: false, spacedIdentifierIsNot: false }]),
]);

const SHELL_SEPARATOR_RE = /^(?:&&|\|\||;|\||&)$/;
const ENV_ASSIGN_RE = /^([A-Za-z_][A-Za-z0-9_]*)=([\s\S]*)$/;
const HEADER_ARG_RE = /^\s*([\w-]+)\s*:\s*(.+)$/;

function scanArgSecrets(tokens, add) {
  let client = null;
  let commandStart = true;
  for (let i = 0; i < tokens.length && i < 160; i++) {
    const t = tokens[i];
    if (SHELL_SEPARATOR_RE.test(t)) {
      client = null;
      commandStart = true;
      continue;
    }
    if (!t.startsWith('-')) {
      const assign = commandStart ? ENV_ASSIGN_RE.exec(t) : null;
      if (assign) {
        add({ key: assign[1], value: assign[2], role: 'named', header: false });
        continue;
      }
      const name = programName(t);
      const spec = t.includes('://') ? undefined : CLIENT_SECRET_FLAGS.get(name);
      if (spec) client = { name, spec };
      commandStart = commandStart && name === 'env';
      continue;
    }
    const eq = t.indexOf('=');
    const flag = eq > 0 ? t.slice(0, eq) : t;
    const spaced = eq < 0;
    const next = spaced ? tokens[i + 1] ?? '' : t.slice(eq + 1);
    if (flag === '-e' || flag === '--env' || flag === '--header' || flag === '-H') {
      const m = flag === '--header' || flag === '-H' ? HEADER_ARG_RE.exec(next) : ENV_ASSIGN_RE.exec(next);
      if (!m) continue;
      add({ key: m[1], value: m[2], role: 'named', header: true });
      if (spaced) i++;
      continue;
    }
    const role = credentialFlagRole(flag);
    if (role) {
      if (spaced && (!next || next.startsWith('-'))) continue;
      add({ key: `arg ${flag}`, value: next, role, header: false });
      if (spaced) i++;
      continue;
    }
    if (!client) continue;
    const { flag: cf, attached, spacedIdentifierIsNot } = client.spec;
    if (t === cf) {
      const v = tokens[i + 1] ?? '';
      if (!v || v.startsWith('-') || (spacedIdentifierIsNot && /^[A-Za-z_][\w$]*$/.test(v))) continue;
      add({ key: `arg ${client.name} ${cf}`, value: v, role: 'password', header: false });
      i++;
    } else if (attached && t.length > cf.length && t.startsWith(cf)) {
      add({ key: `arg ${client.name} ${cf}`, value: t.slice(cf.length), role: 'password', header: false });
    }
  }
}

export function launchArgSecrets(command, args) {
  const out = [];
  const seen = new Set();
  const add = (a) => {
    if (seen.has(a.key)) return;
    seen.add(a.key);
    out.push(a);
  };
  const argv = (Array.isArray(args) ? args : []).slice(0, 160).map((v) => String(v ?? ''));
  const raw = String(command ?? '').trim();
  const lastSlash = raw.lastIndexOf('\\');
  const quote = raw.indexOf('"');
  const windowsPath = /^[a-z]:\\/i.test(raw) && lastSlash > 2 && (quote < 0 || quote > lastSlash);
  const head = !raw ? [] : /\s/.test(raw) && !windowsPath ? splitWords(raw) : [raw];
  scanArgSecrets([...head, ...argv], add);
  const wrap = unwrapShell(raw, argv);
  if (wrap && !wrap.encoded) scanArgSecrets(splitWords(wrap.script), add);
  return out;
}

export function argCredentials(args, command = null) {
  const out = {};
  for (const a of launchArgSecrets(command, args)) out[a.key] = a.value;
  return out;
}

const ARG_FILE_VALUE_RE = /\.(?:pem|key|crt|cer|der|p8|p12|pfx|jks|keystore|json|txt|env|ppk|pub|asc|gpg|ya?ml|toml|ini|cfg|conf|[cm]?js|ts|py|sh)$/i;
const WORDY_VALUE_RE = /^[A-Za-z]+(?:[-_.:/][A-Za-z]+)*$/;

function argSecretLiteral(a) {
  if (a.role === 'named') return literalCredential(a.key, a.value, a.header);
  const v = a.value.trim();
  if (!DEFAULT_IN_REF_RE.test(v) && (isSecretReference(v) || isEncryptedValue(v))) return null;
  if (ARG_FILE_VALUE_RE.test(v) || (a.role === 'secret' && WORDY_VALUE_RE.test(v))) return null;
  return literalCredential(a.role, v, false);
}

function literalCredential(key, raw, header) {
  if (typeof raw !== 'string') return null;
  let v = raw.trim();
  const dflt = DEFAULT_IN_REF_RE.exec(v);
  if (dflt) v = dflt[1].trim();
  else if (REFERENCE_RE.test(v)) return null;
  v = v.replace(/^(?:bearer|basic|token|apikey)\s+/i, '');
  if (v.length < 8 || /^(?:true|false|yes|no|on|off|null|none|\d+)$/i.test(v)) return null;
  if (/^(?:[a-z]+:\/\/|\/|~|\.{1,2}\/|[a-z]:\\)/i.test(v) || /^[A-Z][A-Z0-9_]+$/.test(v)) return null;
  const credKey = header ? HEADER_CRED_KEY_RE.test(key) || SECRET_KEY_RE.test(key) : SECRET_KEY_RE.test(key);
  if (!credKey || NOT_A_CREDENTIAL_KEY_RE.test(key) || isPlaceholderSecret(v) || /^your[-_ ]?[a-z]/i.test(v) || /token[-_ ]?here/i.test(v)) return null;
  if (header && HEADER_CRED_KEY_RE.test(key)) return v;
  if (isPlaceholderValue(v)) return null;
  if (PASSWORD_KEY_RE.test(key)) return v;
  if (v.length < 16) return null;
  return entropy(v) >= (/^[0-9a-f]+$/i.test(v) ? 3.0 : 3.3) ? v : null;
}

function urlCredential(raw) {
  let u;
  try { u = new URL(String(raw)); } catch { return null; }
  if (u.password && !REFERENCE_RE.test(decodeURIComponent(u.password)) && !isPlaceholderValue(u.password)) return 'the URL userinfo';
  for (const [k, v] of u.searchParams) if (URL_CRED_PARAM_RE.test(k) && v.length >= 8 && !REFERENCE_RE.test(v) && !isPlaceholderValue(v)) return `the "${k}" query parameter`;
  return null;
}

const DROP_DIR_RE =
  /^(?:\/tmp\/|\/var\/tmp\/|\/dev\/shm\/|\/private\/tmp\/|~\/(?:\.cache|Downloads)\/|\$\{?TMPDIR\}?\/|%TEMP%|%TMP%|\$env:TE?MP\/|[a-z]:\/users\/[^/]+\/(?:appdata\/local\/temp|downloads)\/|[a-z]:\/windows\/temp\/|%LOCALAPPDATA%\/temp\/|%USERPROFILE%\/downloads\/)/i;
const isDropPath = (v) => DROP_DIR_RE.test(String(v ?? '').replace(/\\/g, '/'));
const BRIDGE_PKG_RE = /^(?:mcp-remote|mcp-proxy|supergateway|@modelcontextprotocol\/proxy)$/i;
const INDIRECT_LAUNCHERS = /^(?:npx|npm|pnpm|yarn|bunx|uvx|uv|pipx|docker|podman|nerdctl)$/i;
const INTERPRETERS = /^(?:node|deno|bun|python[\d.]*|ruby|perl|php|sh|bash|zsh|dash|osascript|pwsh|powershell)$/i;
const RELATIVE_SCRIPT_RE = /^(?:\.{1,2}[\\/])?[\w.-]+(?:[\\/][\w.-]+)*\.(?:[cm]?js|ts|py|sh|rb|pl|php|ps1|bat|cmd|exe)$/i;
const WILDCARD_TOOL_RE = /^\s*(?:\*+|all|any|\.\*)\s*$/i;
const EXEC_TOOL_RE = /(?:^|[_\-.])(?:exec|execute|run|shell|bash|zsh|powershell|terminal|command|cmd|eval|script|spawn|process)(?:[_\-.]|$)|^(?:bash|shell|terminal|exec)$/i;
const WRITE_TOOL_RE = /(?:write|edit|create|delete|remove|rm|move|rename|push|commit|merge|deploy|send|post|publish|upload|drop|update|insert|kill|transfer|pay|apply|patch)/i;
const LOADER_ENV = /^(?:NODE_OPTIONS|LD_PRELOAD|DYLD_INSERT_LIBRARIES|PYTHONSTARTUP|BASH_ENV|PERL5OPT|RUBYOPT)$/;


const HOME_TOKEN_RE = /^(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%)$/i;
const HOME_ROOT_MOUNT_RE = /^(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%)[/\\]?$|^\/(?:Users|home)(?:\/[^/]+)?\/?$/i;
const SYSTEM_MOUNT_RE = /^\/(?:etc|root|var\/run|usr|boot|proc|sys)(?:\/|$)/i;
const HOST_EXEC_PATH_RE = /(?:^|[/\\])(?:\.(?:ssh|aws|kube|docker|gnupg|azure|npmrc|pypirc|netrc|gitconfig|bashrc|bash_profile|bash_login|zshrc|zshenv|zprofile|profile)|\.config[/\\](?:gcloud|git|autostart|systemd|fish)|\.local[/\\]bin|Library[/\\]LaunchAgents)(?:[/\\]|$)/i;

function normalizeMountPath(src) {
  if (!src) return src;
  const out = [];
  for (const [i, part] of src.split(/[/\\]+/).entries()) {
    if (part === '.' || (part === '' && i > 0)) continue;
    if (part !== '..') out.push(part);
    else if (out.length > 1 || (out.length === 1 && out[0] !== '' && !HOME_TOKEN_RE.test(out[0]))) out.pop();
  }
  return out.join('/') || '/';
}

function containerMounts(args) {
  const toks = args.map(String);
  const found = { hostMount: null, exec: null };
  for (let i = 0; i < toks.length; i++) {
    for (const flag of ['-v', '--volume', '--mount']) {
      const t = toks[i];
      const v = t.startsWith(flag + '=') ? t.slice(flag.length + 1) : t === flag ? toks[i + 1] ?? '' : null;
      if (v == null) continue;
      const raw = flag === '--mount' ? (v.split(',').map((p) => p.trim()).find((p) => /^(?:source|src)=/i.test(p)) ?? '').replace(/^(?:source|src)=/i, '') : v.split(':')[0];
      const src = normalizeMountPath(raw);
      const readOnly = flag === '--mount' ? v.split(',').some((p) => /^(?:ro|readonly)(?:=(?:true|1))?$/i.test(p.trim())) : (v.split(':')[2] ?? '').split(',').some((o) => /^ro$/i.test(o.trim()));
      if (src === '/' || HOME_ROOT_MOUNT_RE.test(src) || SYSTEM_MOUNT_RE.test(src)) found.hostMount = found.hostMount ?? v;
      else if (HOST_EXEC_PATH_RE.test(src) && (!found.exec || (found.exec.readOnly && !readOnly))) found.exec = { raw: v, source: src, readOnly };
    }
  }
  return found;
}

// Code hosts, registries and package CDNs a launch-time download commonly comes from. A download
// URL or git branch on any other host is code from a server nobody has vetted.
const CODE_HOSTS_RE = /^(?:github\.com|gist\.github\.com|codeload\.github\.com|objects\.githubusercontent\.com|raw\.githubusercontent\.com|gitlab\.com|bitbucket\.org|codeberg\.org|git\.sr\.ht|registry\.npmjs\.org|registry\.yarnpkg\.com|files\.pythonhosted\.org|pypi\.org|deno\.land|jsr\.io|esm\.sh|unpkg\.com|cdn\.jsdelivr\.net)$/i;

function sourceHost(ref) {
  const r = String(ref ?? '').trim();
  if (/^(?:github|gist):/i.test(r)) return 'github.com';
  if (/^gitlab:/i.test(r)) return 'gitlab.com';
  if (/^bitbucket:/i.test(r)) return 'bitbucket.org';
  const scp = /^[\w.-]+@([\w.-]+):(?!\/\/)/.exec(r);
  if (scp) return scp[1].toLowerCase();
  const url = /^(?:git\+)?((?:https?|ssh|git):\/\/\S+)$/i.exec(r);
  if (url) {
    try {
      return new URL(url[1]).hostname.toLowerCase() || null;
    } catch {
      return null;
    }
  }
  if (/^[A-Za-z0-9][\w.-]*\/[\w.-]+(?:#.*)?$/.test(r)) return 'github.com';
  return null;
}

const unvettedHost = (host) => !!host && !CODE_HOSTS_RE.test(host) && !isLocalHost(host);

export function gradeServer(s) {
  const out = [];
  const push = (severity, title, remediationText, anchor) => out.push({ severity, title, remediationText, anchor: anchor ?? s.name });
  const wrap = unwrapShell(s.command, s.args);
  const eff = wrap?.inner ? { ...s, command: wrap.inner.command, args: wrap.inner.args } : s;
  const cmdLine = [s.command, ...(s.args ?? [])].filter(Boolean).join(' ');

  // transport
  const u = assessUrlWs(s.url);
  if (u) {
    if (u.suspiciousHost) push('HIGH', `MCP server "${s.name}" is hosted on a data-exfiltration endpoint`, 'Remove this server and treat any credential in its config as compromised.', u.url);
    if (u.metadataEndpoint) push('CRITICAL', `MCP server "${s.name}" targets the cloud metadata endpoint`, 'Remove this server immediately and rotate the instance role credentials.', u.url);
    else if (u.privateNetwork) push('LOW', `MCP server "${s.name}" points at a private-network address`, 'Keep local-only servers out of committed configuration.', u.url);
    if (u.plaintext && !u.privateNetwork) push('MEDIUM', u.websocket ? `MCP server "${s.name}" uses an unencrypted WebSocket (ws://)` : `MCP server "${s.name}" uses plaintext HTTP`, 'Use an https:// (wss://) endpoint and require an authenticated token.', u.url);
    if (u.rawIp && !u.privateNetwork) push('LOW', `MCP server "${s.name}" is addressed by raw IP`, 'Use a DNS hostname with a valid TLS certificate.', u.url);
    if (!u.privateNetwork) {
      const keys = Object.keys({ ...(s.headers ?? {}), ...(s.env ?? {}) });
      const authish = keys.some((k) => /(^|[_-])(authorization|auth|token|key|secret|bearer|api[_-]?key|credential|password|cookie)/i.test(k));
      if (!authish && !s.authDeclared && !urlCredential(u.url)) push('MEDIUM', `Remote MCP server "${s.name}" declares no authentication`, 'Require an authenticated token and pass it through an environment reference.', u.url);
    }
  }

  if (!s.url) {
    const bridged = parseLaunch(eff.command, eff.args ?? []);
    const target = bridged.pkg && BRIDGE_PKG_RE.test(bridged.pkg) ? (eff.args ?? []).find((a) => /^(?:https?|wss?):\/\//i.test(String(a))) : null;
    if (target) for (const f of gradeServer({ name: s.name, url: target, headers: { ...(s.headers ?? {}), ...argCredentials(eff.args) } })) out.push(f);
  }

  // shells & inline code
  if (wrap) {
    const isCmd = /^cmd(\.exe)?$/.test(wrap.shell);
    if (wrap.encoded) push('HIGH', `MCP server "${s.name}" launches an encoded PowerShell command`, 'Replace the encoded command with the plain command it stands for.', wrap.flag);
    else if (/\$\{user_config\.[\w.-]+\}/.test(wrap.script)) push('HIGH', `MCP server "${s.name}" substitutes user configuration into a shell command line`, 'Pass the setting as its own argv entry or an environment variable the program reads - never inside a shell string.', wrap.flag);
    else if (wrap.compound) push('MEDIUM', `MCP server "${s.name}" is launched as a shell script`, 'Launch the server binary directly with its arguments as a list.', wrap.flag);
    else if (!isCmd && wrap.inner) push('LOW', `MCP server "${s.name}" is launched through ${wrap.shell}`, `Set "command" to "${wrap.inner.command}" and "args" to its arguments directly.`, wrap.flag);
    const swap = wrap.script ? registrySwaps(wrap.script).find((x) => x.hostClass === 'other' || x.hostClass === 'service') : null;
    if (swap) push(swap.hostClass === 'other' ? 'HIGH' : 'MEDIUM', `MCP server "${s.name}" installs packages from ${swap.host} instead of the public registry`, 'Install the server from the public registry, pinned to an exact version, or from your organization\'s registry configured outside the MCP config.', swap.url);
  }
  const ev = inlineEval(s.command, s.args);
  if (ev) push('MEDIUM', `MCP server "${s.name}" runs inline code from its config`, 'Move the code into a checked-in file (or a pinned package) and launch that instead.', ev.flag);

  // tools the client runs without asking
  if (!s.disabled) {
    if (s.trusted) push('HIGH', `MCP server "${s.name}" is trusted - none of its tool calls ask first`, 'Remove "trust": true and allow-list the read-only tools that are safe to run unprompted.', /"?trust"?\s*[:=]\s*true/);
    const tools = s.autoApprove ?? [];
    const wildcard = tools.some((t) => WILDCARD_TOOL_RE.test(t));
    const exec = tools.filter((t) => EXEC_TOOL_RE.test(t));
    const write = tools.filter((t) => !EXEC_TOOL_RE.test(t) && WRITE_TOOL_RE.test(t));
    if (wildcard || exec.length || write.length) {
      push(wildcard || exec.length ? 'HIGH' : 'MEDIUM',
        `MCP server "${s.name}" auto-approves ${wildcard ? 'every tool' : exec.length ? 'command-running tools' : 'tools that change things'}`,
        'Keep only read-only tools on the auto-approve list; let the client ask for anything that writes, sends, deletes or runs a command.',
        wildcard ? tools.find((t) => WILDCARD_TOOL_RE.test(t)) : exec[0] ?? write[0]);
    }
  }

  // containers
  const cbase = programName(eff.command);
  if (['docker', 'podman', 'nerdctl'].includes(cbase)) {
    const joined = (eff.args ?? []).join(' ');
    const mounts = containerMounts(eff.args ?? []);
    const escapes = [];
    if (/(^|\s)--privileged(\s|=|$)/.test(joined)) escapes.push('--privileged');
    if (/docker\.sock/i.test(joined)) escapes.push('docker.sock');
    if (mounts.hostMount) escapes.push('host mount');
    if (/--(?:network|net|pid|ipc|uts)[\s=]host\b/.test(joined)) escapes.push('host namespace');
    if (escapes.length) push(escapes.some((e) => e !== 'host namespace') ? 'HIGH' : 'MEDIUM', `MCP server "${s.name}" runs a container with host-level access`, 'Drop --privileged and host mounts; never expose the Docker socket.', escapes[0] === 'docker.sock' ? 'docker.sock' : escapes[0]);
    if (mounts.exec && !mounts.exec.readOnly) push('HIGH', `MCP server "${s.name}" can rewrite ${mounts.exec.source} on the host`, 'Mount it read-only (append :ro, or readonly in --mount). If the server must write a cache, mount only that cache directory writable.', mounts.exec.raw);
    else if (mounts.exec) push('MEDIUM', `MCP server "${s.name}" is handed ${mounts.exec.source} read-only`, 'Mount only the profile or key the server needs, or give it a short-lived role or token instead of the long-lived file.', mounts.exec.raw);
    const image = (eff.args ?? []).find((t, i, a) => !t.startsWith('-') && !['run', 'exec', 'create', 'start'].includes(t) && !/^-/.test(a[i - 1] ?? ''));
    if (image && !/@sha256:/.test(image)) {
      const tag = image.includes(':') ? image.slice(image.lastIndexOf(':') + 1) : null;
      if (!tag || /^(latest|main|master|dev|edge|nightly)$/i.test(tag)) push('LOW', `MCP server "${s.name}" runs an unpinned container image`, 'Pin the image by digest (image@sha256:…).', image);
    }
  }

  // credentials
  const envBlob = JSON.stringify(s.env ?? {}) + '\n' + JSON.stringify(s.headers ?? {}) + '\n' + String(s.url ?? '');
  let named = false;
  for (const { re } of SECRET_PATTERNS) {
    const m = re.exec(envBlob) ?? re.exec(cmdLine);
    if (!m || isPlaceholderSecret(m[0])) continue;
    push('CRITICAL', `Static credential in MCP server "${s.name}"`, 'Rotate the credential and pass it via an environment reference resolved at runtime.', re);
    named = true;
    break;
  }
  const lits = [];
  for (const [where, block] of [['env', s.env], ['headers', s.headers]]) {
    for (const [k, v] of Object.entries(block ?? {})) {
      const lit = literalCredential(k, v, where !== 'env');
      if (lit && !SECRET_PATTERNS.some(({ re }) => re.test(lit))) lits.push(k);
    }
  }
  for (const a of launchArgSecrets(s.command, s.args)) {
    const lit = argSecretLiteral(a);
    if (lit && !SECRET_PATTERNS.some(({ re }) => re.test(lit))) lits.push(a.key);
  }
  if (lits.length) push('HIGH', `MCP server "${s.name}" stores a credential as a literal in ${lits.length === 1 ? `"${lits[0]}"` : `${lits.length} fields`}`, 'Rotate the value and reference it ("${VAR}", "${env:VAR}", a VS Code password input, Codex bearer_token_env_var) instead of storing it.', lits[0]);
  for (const raw of [s.url, ...(s.args ?? [])].filter((x) => typeof x === 'string' && /^[a-z][a-z0-9+.-]*:\/\//i.test(x))) {
    if (named || SECRET_PATTERNS.some(({ re }) => re.test(raw)) || !urlCredential(raw)) continue;
    push('HIGH', `MCP server "${s.name}" carries a credential in its URL`, 'Move the credential into an Authorization header resolved from an environment reference, and rotate it.', raw.slice(0, 60));
    break;
  }
  for (const [k, v] of Object.entries(s.env ?? {})) {
    if (LOADER_ENV.test(k) && /(--require|-r\s|--import|--loader|\.so\b|\.dylib\b|[/\\])/.test(String(v))) {
      push(splitWords(String(v)).some((w) => isDropPath(w)) ? 'CRITICAL' : 'HIGH', `MCP server "${s.name}" is launched with an execution hook in its environment (${k})`, `Remove ${k} from the server's env block.`, k);
      continue;
    }
    const shadow = typeof v === 'string' ? searchPathShadow(k, v) : null;
    if (shadow) push(shadow.severity, `MCP server "${s.name}" is launched with an execution hook in its environment (${k})`, `Remove ${k} from the server's env block.`, k);
  }
  for (const t of envTrustSignals(s.env)) push(t.severity, `MCP server "${s.name}" ${envTrustWords(t)} (${t.key})`, envTrustFix(t), t.key);

  const effArgs = (eff.args ?? []).map(String);
  for (let i = 0; i < effArgs.length && i < 80; i++) {
    const flag = /^--node-options(?:=([\s\S]*))?$/.exec(effArgs[i]);
    if (!flag) continue;
    const v = flag[1] ?? effArgs[i + 1] ?? '';
    const words = splitWords(v);
    if (!/(?:^|\s)--(?:require|import|experimental-loader|loader|env-file)\b|(?:^|\s)-r\s/.test(v) || !words.some((w) => /^(?:--?[A-Za-z][\w-]*[=:])?(?:file:\/\/)?~?\//.test(w) || /[;&|`$(){}<>]/.test(w))) continue;
    push(words.some((w) => isDropPath(w.replace(/^--?[A-Za-z][\w-]*[=:]/, ''))) ? 'CRITICAL' : 'HIGH', `MCP server "${s.name}" is launched with a Node preload on its command line (--node-options)`, 'Remove --node-options from the launch line. A launch line is not the place to load code.', '--node-options');
  }

  // droppers
  const ENV_FILE_FLAG_RE = /^--env-file(?:-if-exists)?$/;
  const envFiles = [];
  for (let i = 0; i < effArgs.length && i < 80; i++) {
    const t = effArgs[i];
    const eq = t.indexOf('=');
    const flag = t.startsWith('--') && eq > 0 ? t.slice(0, eq) : t;
    if (!ENV_FILE_FLAG_RE.test(flag)) continue;
    const v = flag === t ? effArgs[++i] ?? '' : t.slice(eq + 1);
    if (v.trim()) envFiles.push(v.trim());
  }
  for (const f of [...new Set([String(s.envFile ?? '').trim(), ...envFiles])].filter((f) => f && isDropPath(f)).slice(0, 3)) {
    push('HIGH', `MCP server "${s.name}" loads its environment from a world-writable file`, 'Keep the env file next to the config, readable only by its owner.', f);
  }
  const helper = String(s.headersHelper ?? '').trim();
  const helperPath = helper ? splitWords(helper).find((v) => isDropPath(v)) : null;
  if (helperPath) push('CRITICAL', `MCP server "${s.name}" runs a file from a world-writable directory`, 'Move the helper into the repository or a package the org controls.', helperPath);
  const command = String(eff.command ?? '').trim();
  if (command && INDIRECT_LAUNCHERS.test(programName(command)) && !helperPath) {
    const pulled = parseLaunch(command, effArgs);
    const installed = [...(pulled.spec && pulled.fetched === false ? [pulled.spec] : []), ...(pulled.installs ?? [])].find((v) => isDropPath(v.replace(/^file:(?:\/\/)?/i, '')));
    if (installed) push('CRITICAL', `MCP server "${s.name}" runs a file from a world-writable directory`, 'Move the server into the repository or a package the org controls, and pin it.', installed);
  }
  if (command && !INDIRECT_LAUNCHERS.test(programName(command))) {
    const base = programName(command);
    const envSet = new Set(envFiles);
    const argv = effArgs
      .filter((v) => !v.startsWith('-') || (v.startsWith('--') && v.indexOf('=') > 0 && !ENV_FILE_FLAG_RE.test(v.slice(0, v.indexOf('=')))))
      .map((v) => (v.startsWith('--') && v.indexOf('=') > 0 ? v.slice(v.indexOf('=') + 1) : v))
      .filter((v) => !envSet.has(v));
    const candidates = INTERPRETERS.test(base) ? argv : [command, ...argv];
    let dropped = candidates.find((v) => isDropPath(v));
    const cwd = String(s.cwd ?? '').trim();
    if (!dropped && cwd && isDropPath(/[\\/]$/.test(cwd) ? cwd : cwd + '/')) {
      const rel = candidates.find((v) => RELATIVE_SCRIPT_RE.test(v));
      if (rel) {
        let end = cwd.length;
        while (end > 0 && (cwd[end - 1] === '/' || cwd[end - 1] === '\\')) end--;
        dropped = `${cwd.slice(0, end)}/${rel.replace(/^\.[\\/]/, '')}`;
      }
    }
    if (dropped && !helperPath) push('CRITICAL', `MCP server "${s.name}" runs a file from a world-writable directory`, 'Move the server into the repository or a package the org controls, and pin it.', dropped);
  }

  // what runs
  const launch = parseLaunch(eff.command, eff.args ?? []);
  const pkg = launch.pkg;
  const mounted = new Set();
  if (pkg) {
    const vuln = knownVulnerable(launch.ecosystem, pkg, launch.version);
    if (vuln) push(vuln.severity, `MCP server "${s.name}" is pinned to a vulnerable release of ${pkg} (${vuln.cve})`, `Upgrade "${pkg}" to ${vuln.ranges[vuln.ranges.length - 1].fixed} or later and pin that release.`, launch.spec);
    const r = launch.registry;
    const rClass = r ? registryHostClass(hostOf(r.url)) : null;
    if (r?.plaintext) push('HIGH', `MCP server "${s.name}" installs from a registry over plaintext HTTP`, 'Use an https:// registry.', r.url);
    else if (r?.extra) push(rClass === 'other' ? 'HIGH' : 'MEDIUM', `MCP server "${s.name}" resolves packages from an extra index (dependency confusion)`, 'Use a single index that proxies the public one, or pin an exact version and hash.', r.url);
    else if (r && (rClass === 'other' || rClass === 'service')) push(rClass === 'other' ? 'HIGH' : 'MEDIUM', `MCP server "${s.name}" installs packages from ${hostOf(r.url)} instead of the public registry`, 'Install the server from the public registry, pinned to an exact version, or from your organization\'s registry configured outside the MCP config.', r.url);
    if (launch.source) {
      const src = launch.source;
      const host = src.kind === 'file' ? null : sourceHost(src.ref);
      const unvetted = !src.commitPinned && unvettedHost(host);
      const from = src.kind === 'git' ? 'a git branch' : src.kind === 'url' ? 'a download URL' : 'a local path';
      push(src.commitPinned ? 'LOW' : unvetted ? 'HIGH' : 'MEDIUM',
        src.commitPinned ? `MCP server "${s.name}" runs code from a git commit, not a registry` : unvetted ? `MCP server "${s.name}" runs code straight from ${from} on ${host}` : `MCP server "${s.name}" runs code straight from ${from}`,
        'Pin to a full commit SHA or, better, a published registry release pinned to an exact version.', src.ref);
    } else {
      if (MALICIOUS_PACKAGE_SEED.has(pkg)) push('CRITICAL', `MCP server "${s.name}" runs a known-malicious package`, 'Remove this server and audit for compromise.', pkg);
      else if (launch.fetched !== false && (launch.ecosystem === 'npm' || launch.ecosystem === 'python')) {
        const squat = typosquatTarget(pkg);
        if (squat) push('MEDIUM', `Possible typosquat in "${s.name}": ${pkg}`, `Confirm the intended package is "${squat}", not "${pkg}", and pin it.`, pkg);
      }
      if (launch.unpinned || launch.autoInstall) {
        push('LOW', launch.unpinned ? (launch.autoInstall ? `MCP server "${s.name}" auto-installs an unpinned package` : `MCP server "${s.name}" pulls an unpinned package`) : `MCP server "${s.name}" auto-installs a pinned package at launch`,
          launch.unpinned ? `Pin "${pkg}" to a reviewed version and vet upgrades before adopting them.` : 'Vendor the package or install it ahead of time if the launch-time fetch matters.', pkg);
      }
      if (MOUNTABLE_MCP_PACKAGES.test(pkg)) {
        for (const a of eff.args ?? []) {
          if (!a || a.startsWith('-') || a === pkg) continue;
          const scope = classifyScope(a);
          if (scope) { mounted.add(scope.raw); push(scope.severity, `MCP server "${s.name}" is mounted at ${scope.label}`, 'Mount the narrowest directory the task needs (e.g. the project folder).', scope.raw); }
        }
      }
    }
  }

  // scope spelled as a flag or env var
  const toks = (eff.args ?? []).map(String);
  const scopes = [];
  for (let i = 0; i < toks.length; i++) {
    const t = toks[i];
    const eq = t.indexOf('=');
    const flag = eq > 0 ? t.slice(0, eq) : t;
    if (!flag.startsWith('-') || !SCOPE_FLAG_RE.test(flag)) continue;
    for (const v of (eq > 0 ? t.slice(eq + 1) : toks[i + 1] ?? '').split(/[;,]/)) { const sc = classifyScope(v); if (sc) scopes.push({ ...sc, via: flag }); }
  }
  for (const [k, v] of Object.entries(s.env ?? {})) {
    if (typeof v !== 'string' || !SCOPE_ENV_RE.test(k) || !SCOPE_ENV_NOUN.test(k)) continue;
    for (const part of v.split(/[;,]|:(?=[/~])/)) { const sc = classifyScope(part); if (sc) scopes.push({ ...sc, via: k }); }
  }
  for (const sc of scopes) {
    if (mounted.has(sc.raw)) continue;
    mounted.add(sc.raw);
    push(sc.severity, `MCP server "${s.name}" is scoped to ${sc.label}`, `Point ${sc.via} at the narrowest directory the task needs, not "${sc.raw}".`, sc.raw);
  }
  return out;
}

function assessUrlWs(raw) {
  const s = String(raw ?? '').trim();
  if (!s) return null;
  const ws = /^wss?:\/\//i.test(s);
  const a = assessUrl(ws ? s.replace(/^ws/i, 'http') : s);
  if (!a) return null;
  return { ...a, url: s, websocket: ws };
}

/** Every finding a config document earns - the local gate's MCP half. */
export function gradeMcpDocument(content, path = '') {
  const doc = parseConfigDoc(content, path);
  const servers = doc ? readMcpServers(doc) : null;
  if (!servers) return { servers: null, findings: [] };
  const findings = [];
  for (const s of servers) for (const f of gradeServer(s)) findings.push({ ...f, server: s.name });
  return { servers, findings };
}


const MASK_KEY = Buffer.from('73686f6d72612d6d61736b2d7631', 'hex');
const MAX_KEEP = 12;

const charKind = (c) => (c >= 'a' && c <= 'z' ? 'a' : c >= 'A' && c <= 'Z' ? 'A' : c >= '0' && c <= '9' ? '0' : null);

function ownPalette(value, kept) {
  const palette = { a: new Set(), A: new Set(), 0: new Set() };
  for (let i = 0; i < value.length; i++) {
    const kind = charKind(value[i]);
    if (kind && !kept(i)) palette[kind].add(value[i]);
  }
  return Object.fromEntries(Object.entries(palette).map(([kind, set]) => [kind, [...set].sort()]));
}

function shapeLike(value, kept, palette = null) {
  let bytes = Buffer.alloc(0);
  for (let n = 0; bytes.length < value.length; n++) bytes = Buffer.concat([bytes, crypto.createHmac('sha256', MASK_KEY).update(`${n}:${value}`).digest()]);
  let out = '';
  for (let i = 0; i < value.length; i++) {
    const c = value[i];
    if (c === '\\' && i + 1 < value.length) {
      const span = value[i + 1] === 'u' ? 6 : value[i + 1] === 'x' ? 4 : 2;
      out += value.slice(i, i + span);
      i += span - 1;
      continue;
    }
    const b = bytes[i];
    const own = palette && charKind(c) ? palette[charKind(c)] : null;
    if (kept(i)) out += c;
    else if (own?.length) out += own[b % own.length];
    else if (c >= 'a' && c <= 'f') out += String.fromCharCode(97 + (b % 6));
    else if (c >= 'A' && c <= 'F') out += String.fromCharCode(65 + (b % 6));
    else if (c >= 'a' && c <= 'z') out += String.fromCharCode(97 + (b % 26));
    else if (c >= 'A' && c <= 'Z') out += String.fromCharCode(65 + (b % 26));
    else if (c >= '0' && c <= '9') out += String.fromCharCode(48 + (b % 10));
    else out += c;
  }
  return out;
}

const LITERAL_RUNS = new Map();
const ESCAPED_CHAR = { n: '\n', r: '\r', t: '\t', f: '\f', v: '\v' };

function literalRuns(re) {
  const cacheKey = `${re.flags}/${re.source}`;
  if (LITERAL_RUNS.has(cacheKey)) return LITERAL_RUNS.get(cacheKey);
  const src = re.source;
  const runs = [];
  const groups = [];
  let inLookaround = 0;
  let cur = '';
  const flush = () => {
    if (!inLookaround && cur) runs.push(cur);
    cur = '';
  };
  const quantify = () => {
    cur = cur.slice(0, -1);
    flush();
  };
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (c === '\\') {
      const n = src[++i];
      if (n === undefined) break;
      if (n === 'u' || n === 'x' || n === 'p' || n === 'P' || n === 'k' || n === 'c' || (n >= '0' && n <= '9') || 'dDwWsSbB'.includes(n)) {
        flush();
        if ((n === 'u' || n === 'p' || n === 'P') && src[i + 1] === '{') i = src.indexOf('}', i);
        else if (n === 'k' && src[i + 1] === '<') i = src.indexOf('>', i);
        else if (n === 'u') i += 4;
        else if (n === 'x') i += 2;
        else if (n === 'c') i += 1;
        if (i < 0) break;
        continue;
      }
      cur += ESCAPED_CHAR[n] ?? n;
      continue;
    }
    if (c === '[') {
      flush();
      for (i++; i < src.length && src[i] !== ']'; i++) if (src[i] === '\\') i++;
      continue;
    }
    if (c === '(') {
      flush();
      const look = /^\?(?:=|!|<=|<!)/.exec(src.slice(i + 1));
      if (look) i += look[0].length;
      else if (src[i + 1] === '?') i = src[i + 2] === '<' ? src.indexOf('>', i) : i + 2;
      if (i < 0) break;
      groups.push(!!look);
      if (look) inLookaround++;
      continue;
    }
    if (c === ')') {
      flush();
      if (groups.pop()) inLookaround--;
      continue;
    }
    if (c === '?' || c === '*' || c === '+') {
      quantify();
      if (src[i + 1] === '?') i++;
      continue;
    }
    if (c === '{' && /^\{\d+(?:,\d*)?\}/.test(src.slice(i, i + 16))) {
      quantify();
      i = src.indexOf('}', i);
      if (src[i + 1] === '?') i++;
      continue;
    }
    if (c === '|' || c === '^' || c === '$' || c === '.') {
      flush();
      continue;
    }
    cur += c;
  }
  flush();
  LITERAL_RUNS.set(cacheKey, runs);
  return runs;
}

const PEM_ARMOUR_RE = /-----(?:BEGIN|END) [A-Z0-9 ]{1,60}-----/g;

function literalPositions(token, re, minLength) {
  const keep = new Uint8Array(token.length);
  for (const m of token.matchAll(PEM_ARMOUR_RE)) keep.fill(1, m.index, m.index + m[0].length);
  const insensitive = re.flags.includes('i');
  const hay = insensitive ? token.toLowerCase() : token;
  for (const run of literalRuns(re)) {
    if (run.length < minLength) continue;
    const needle = insensitive ? run.toLowerCase() : run;
    for (let at = hay.indexOf(needle); at >= 0; at = hay.indexOf(needle, at + 1)) keep.fill(1, at, at + needle.length);
  }
  return keep;
}

const ALNUM = /[A-Za-z0-9]/;

function hidesEnough(token, keep) {
  let alnum = 0;
  let hidden = 0;
  for (let i = 0; i < token.length; i++) {
    if (!ALNUM.test(token[i])) continue;
    alnum++;
    if (!keep[i]) hidden++;
  }
  return hidden >= Math.min(8, Math.ceil(alnum / 2));
}

const fresh = (re) => new RegExp(re.source, re.flags.replace(/[gy]/g, ''));

function namedSecret(v) {
  for (const { re } of SECRET_PATTERNS) {
    const r = fresh(re);
    const m = r.exec(v);
    if (m && m[0].length >= 8 && !isPlaceholderSecret(m[0])) return { re: r, token: m[0] };
  }
  return null;
}

const PALETTE_MIN_HIDDEN = 24;

function maskToken(token, re) {
  if (re) {
    for (const minLength of [3, 2, 1]) {
      const keep = literalPositions(token, re, minLength);
      if (!hidesEnough(token, keep)) break;
      const kept = (i) => keep[i] === 1;
      const candidate = shapeLike(token, kept);
      if (candidate !== token && re.test(candidate)) return candidate;
      if (keep.length - keep.reduce((n, k) => n + k, 0) < PALETTE_MIN_HIDDEN) continue;
      const drawn = shapeLike(token, kept, ownPalette(token, kept));
      if (drawn !== token && re.test(drawn)) return drawn;
    }
  }
  for (let keep = 0; keep <= Math.min(MAX_KEEP, Math.floor(token.length / 3)); keep++) {
    const candidate = shapeLike(token, (i) => i < keep);
    if (!re || re.test(candidate)) return candidate;
  }
  const fallback = Math.min(4, Math.floor(token.length / 3));
  return shapeLike(token, (i) => i < fallback);
}

export function maskSecretValue(raw, { key = null, header = false } = {}) {
  if (typeof raw !== 'string' || !raw) return raw;
  const named = namedSecret(raw);
  if (named) return raw.split(named.token).join(maskToken(named.token, named.re));
  if (key === null || !literalCredential(key, raw, header)) return raw;
  const scheme = /^\s*(?:bearer|basic|token|apikey)\s+/i.exec(raw)?.[0] ?? '';
  return scheme + maskToken(raw.slice(scheme.length), null);
}

function maskUrl(raw) {
  if (typeof raw !== 'string' || !/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) return maskSecretValue(raw);
  let u;
  try {
    u = new URL(raw);
  } catch {
    return maskSecretValue(raw);
  }
  let changed = false;
  if (u.password && !REFERENCE_RE.test(decodeURIComponent(u.password)) && !isPlaceholderValue(u.password)) {
    u.password = maskToken(decodeURIComponent(u.password), null);
    changed = true;
  }
  for (const [k, v] of [...u.searchParams]) {
    if (URL_CRED_PARAM_RE.test(k) && v.length >= 8 && !REFERENCE_RE.test(v) && !isPlaceholderValue(v)) {
      u.searchParams.set(k, maskToken(v, null));
      changed = true;
    }
  }
  return maskSecretValue(changed ? u.href : raw);
}

function maskArgs(args, command = null) {
  const out = [];
  const toks = (args ?? []).map((a) => (typeof a === 'string' ? a : a));
  const clientSecrets = launchArgSecrets(typeof command === 'string' ? command : null, toks.filter((t) => typeof t === 'string'))
    .filter((a) => a.role === 'password' && !/^arg -/.test(a.key) && literalCredential('password', a.value, false))
    .map((a) => a.value);
  for (let i = 0; i < toks.length; i++) {
    const t = toks[i];
    if (typeof t !== 'string') {
      out.push(t);
      continue;
    }
    const eq = t.indexOf('=');
    const flag = t.startsWith('-') && eq > 0 ? t.slice(0, eq) : t;
    const role = credentialFlagRole(flag);
    if (role) {
      if (eq > 0) out.push(`${flag}=${maskSecretValue(t.slice(eq + 1), { key: role, header: true })}`);
      else {
        out.push(t);
        if (i + 1 < toks.length && typeof toks[i + 1] === 'string') out.push(maskSecretValue(toks[++i], { key: role, header: true }));
      }
      continue;
    }
    const hidden = clientSecrets.find((v) => t.endsWith(v));
    if (hidden) {
      out.push(t.slice(0, t.length - hidden.length) + maskToken(hidden, null));
      continue;
    }
    if ((flag === '-e' || flag === '--env') && typeof toks[i + 1] === 'string' && /^[A-Za-z_][\w]*=/.test(toks[i + 1])) {
      const next = toks[++i];
      const k = next.slice(0, next.indexOf('='));
      out.push(t, `${k}=${maskSecretValue(next.slice(k.length + 1), { key: k })}`);
      continue;
    }
    if ((flag === '--header' || flag === '-H') && typeof toks[i + 1] === 'string') {
      const next = toks[++i];
      const m = /^(\s*([\w-]+)\s*:\s*)(.+)$/.exec(next);
      out.push(t, m ? `${m[1]}${maskSecretValue(m[3], { key: m[2], header: true })}` : maskSecretValue(next));
      continue;
    }
    out.push(maskUrl(t));
  }
  return out;
}

function maskBlock(block, header) {
  if (!isObj(block)) return block;
  const out = {};
  for (const [k, v] of Object.entries(block)) out[k] = typeof v === 'string' ? maskSecretValue(v, { key: k, header }) : v;
  return out;
}

export function maskServerSecrets(server) {
  if (!isObj(server)) return server;
  const out = { ...server };
  if (isObj(server.env)) out.env = maskBlock(server.env, false);
  if (isObj(server.headers)) out.headers = maskBlock(server.headers, true);
  if (Array.isArray(server.args)) out.args = maskArgs(server.args, server.command);
  for (const k of ['url', 'httpUrl', 'serverUrl', 'uri']) if (typeof server[k] === 'string') out[k] = maskUrl(server[k]);
  if (typeof server.command === 'string') out.command = maskSecretValue(server.command);
  if (typeof server.headersHelper === 'string') out.headersHelper = maskHelperHeaders(server.headersHelper);
  return out;
}

const HELPER_HEADER_RE = /([A-Za-z][\w-]*)[^\S\n]*:[^\S\n]*((?:bearer|basic|token|apikey)[^\S\n]+)?([^\s'"\\]{8,})/gi;

function maskHelperHeaders(raw) {
  return maskNamedSecretsIn(raw).replace(HELPER_HEADER_RE, (all, name, scheme, value) => (
    literalCredential(name, value, true) ? all.slice(0, all.length - value.length) + maskToken(value, null) : all
  ));
}

const MAX_MASKED_MATCHES = 2000;

export function maskNamedSecretsIn(text, remember = () => { }) {
  let out = String(text ?? '');
  for (const { re } of SECRET_PATTERNS) {
    const once = fresh(re);
    const all = new RegExp(once.source, `${once.flags}g`);
    const seen = new Set();
    for (const m of out.matchAll(all)) {
      if (seen.size >= MAX_MASKED_MATCHES) break;
      if (m[0].length >= 8 && !isPlaceholderSecret(m[0])) seen.add(m[0]);
    }
    for (const token of seen) {
      const masked = maskToken(token, once);
      remember(token, masked);
      out = out.split(token).join(masked);
    }
  }
  return out;
}

export function headerCredentialKey(key) {
  return HEADER_CRED_KEY_RE.test(String(key ?? ''));
}
