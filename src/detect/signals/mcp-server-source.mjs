// The source of an MCP server: the text of its tool, prompt and resource descriptions reaches the
// model verbatim, so a description can carry orders the user never sees (tool poisoning), or
// rewrite how the model uses another server's tools (tool shadowing).

import { codePointLabel, suspiciousInvisible } from './invisible-chars.mjs';

const PY_SERVER_RE = /^[ \t]*(?:from[ \t]+(?:mcp\.server(?:\.[\w.]+)?|fastmcp(?:\.[\w.]+)?)[ \t]+import\b|import[ \t]+(?:fastmcp|mcp\.server)\b)/m;
const JS_SERVER_RE = /^[ \t]*(?:import\b[^;\n]*\bfrom[ \t]*['"](?:@modelcontextprotocol\/sdk\/server[^'"]*|fastmcp)['"]|(?:const|let|var)\b[^=\n]*=[ \t]*require\(\s*['"](?:@modelcontextprotocol\/sdk\/server[^'"]*|fastmcp)['"]\s*\))/m;
const PY_EXT_RE = /\.py$/i;
const JS_EXT_RE = /\.[cm]?[jt]sx?$/i;

export function isMcpServerSource(path, content) {
  const p = String(path ?? '');
  const text = String(content ?? '');
  // the substring checks skip ordinary source before the line-anchored patterns run
  if (PY_EXT_RE.test(p)) return text.includes('mcp') && PY_SERVER_RE.test(text) && /@[\w.]+\.(?:tool|prompt|resource)\b|\blist_tools\b|\bTool\s*\(/.test(text);
  if (JS_EXT_RE.test(p)) return (text.includes('modelcontextprotocol') || text.includes('fastmcp')) && JS_SERVER_RE.test(text) && /\.(?:tool|registerTool|addTool|prompt|registerPrompt|addPrompt|resource|registerResource)\s*\(|ListToolsRequestSchema/.test(text);
  return false;
}

/* ── pulling the description text out of the source ────────────────────── */

// Every description is read: a cap on how many would let a file hide a poisoned one behind decoys.
function lineCounter(text) {
  let starts = null;
  return (index) => {
    if (!starts) {
      starts = [0];
      for (let i = text.indexOf('\n'); i !== -1; i = text.indexOf('\n', i + 1)) starts.push(i + 1);
    }
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (starts[mid] <= index) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  };
}

function unescapeLiteral(s) {
  return s.replace(/\\(u\{[0-9a-fA-F]{1,6}\}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|x[0-9a-fA-F]{2}|N\{[^}]{1,40}\}|.)/gs, (all, e) => {
    if (/^u\{/.test(e)) return String.fromCodePoint(Math.min(parseInt(e.slice(2, -1), 16), 0x10ffff));
    if (/^[uUx][0-9a-fA-F]+$/.test(e)) {
      const cp = parseInt(e.slice(1), 16);
      return cp <= 0x10ffff ? String.fromCodePoint(cp) : all;
    }
    return { n: '\n', t: '\t', r: '\r', '\\': '\\', "'": "'", '"': '"', '`': '`' }[e] ?? (e.length === 1 ? e : all);
  });
}

// Literals are read up to MAX_LITERAL characters, so an unterminated one costs a bounded scan.
const MAX_LITERAL = 20000;
const PY_STRING = String.raw`(?:[rRuUbBfF]{0,2})(?:"""([\s\S]{0,${MAX_LITERAL}}?)"""|'''([\s\S]{0,${MAX_LITERAL}}?)'''|"((?:\\.|[^"\\\n]){0,${MAX_LITERAL}})"|'((?:\\.|[^'\\\n]){0,${MAX_LITERAL}})')`;
const PY_DECORATOR_RE = /^[ \t]*@[\w.]+\.(?:tool|prompt|resource)\b/gm;
const PY_DEF_G = /^[ \t]*(?:async[ \t]+)?def[ \t]+(\w+)[ \t]*\(/gm;
// a decorator still open at the end of the text before description=
const DECORATOR_OPEN_RE = /@[\w.]+\.(?:tool|prompt|resource)\s*\(/;
const PY_DOCSTRING_RE = /^\s*[rRuU]?("""|''')([\s\S]{0,20000}?)\1/;

function lastName(before, re) {
  let name = null;
  for (const m of before.matchAll(re)) name = m[1] ?? m[2] ?? name;
  return name;
}

// The ":" that ends a def's signature. A signature never runs into the next def, so the scan stops
// there and an unclosed one cannot make every def below it rescan the file.
function signatureEnd(text, from, limit) {
  let depth = 0;
  for (let i = from, end = Math.min(text.length, from + 4000, limit); i < end; i++) {
    const c = text.charCodeAt(i);
    if (c === 40 || c === 91 || c === 123) depth++;
    else if (c === 41 || c === 93 || c === 125) depth--;
    else if (c === 58 && depth === 0) return i + 1;
  }
  return -1;
}

function pythonTexts(text) {
  const out = [];
  const lineAt = lineCounter(text);
  const defs = [...text.matchAll(PY_DEF_G)];
  let next = 0;
  let lastDef = -1;
  // decorated functions: the docstring is the description FastMCP sends
  for (const d of text.matchAll(PY_DECORATOR_RE)) {
    while (next < defs.length && defs[next].index < d.index) next++;
    const def = defs[next];
    if (!def || def.index + def[0].length > d.index + 3000) continue;
    // stacked decorators share one function
    if (def.index === lastDef) continue;
    lastDef = def.index;
    const defAt = def.index;
    const colon = signatureEnd(text, defAt + def[0].length - 1, defs[next + 1]?.index ?? text.length);
    if (colon === -1) continue;
    const doc = PY_DOCSTRING_RE.exec(text.slice(colon, colon + 20000));
    if (!doc) continue;
    const docIndex = colon + doc.index + doc[0].indexOf(doc[1]) + doc[1].length;
    out.push({ name: def[1], text: doc[2], line: lineAt(docIndex) });
  }
  // description="..." passed to a decorator, Tool(...) or a prompt/resource
  const described = new RegExp(String.raw`\bdescription\s*=\s*${PY_STRING}`, 'g');
  for (const m of text.matchAll(described)) {
    const body = m[1] ?? m[2] ?? unescapeLiteral(m[3] ?? m[4] ?? '');
    const before = text.slice(Math.max(0, m.index - 400), m.index);
    let name = lastName(before, /\bname\s*=\s*["']([\w.-]+)["']|\.(?:tool|prompt|resource)\(\s*["']([\w.-]+)["']/g);
    // @mcp.prompt(description="...") names the function defined under it
    if (!name && DECORATOR_OPEN_RE.test(before.slice(before.lastIndexOf(')') + 1))) {
      const def = /^[ \t]*(?:async[ \t]+)?def[ \t]+(\w+)/m.exec(text.slice(m.index, m.index + 1000));
      if (def) name = def[1];
    }
    out.push({ name, text: body, line: lineAt(m.index) });
  }
  return out;
}

const JS_STRING = String.raw`(?:"((?:\\.|[^"\\\n]){0,${MAX_LITERAL}})"|'((?:\\.|[^'\\\n]){0,${MAX_LITERAL}})'|\x60((?:\\.|[^\x60\\]){0,${MAX_LITERAL}})\x60)`;

function jsTexts(text) {
  const out = [];
  const lineAt = lineCounter(text);
  const positional = new RegExp(String.raw`\.(?:tool|prompt)\s*\(\s*${JS_STRING}\s*,\s*${JS_STRING}`, 'g');
  for (const m of text.matchAll(positional)) {
    out.push({ name: m[1] ?? m[2] ?? m[3] ?? null, text: unescapeLiteral(m[4] ?? m[5] ?? m[6] ?? ''), line: lineAt(m.index) });
  }
  const keyed = new RegExp(String.raw`\bdescription\s*:\s*${JS_STRING}`, 'g');
  for (const m of text.matchAll(keyed)) {
    const before = text.slice(Math.max(0, m.index - 400), m.index);
    const name = lastName(before, /\bname\s*:\s*["'\x60]([\w.-]+)["'\x60]|\.(?:registerTool|tool|addTool|registerPrompt|prompt)\(\s*["'\x60]([\w.-]+)["'\x60]/g);
    out.push({ name, text: unescapeLiteral(m[1] ?? m[2] ?? m[3] ?? ''), line: lineAt(m.index) });
  }
  return out;
}

export function mcpDescriptionTexts(path, content) {
  const text = String(content ?? '');
  return PY_EXT_RE.test(String(path ?? '')) ? pythonTexts(text) : jsTexts(text);
}

/* ── what a poisoned description says ──────────────────────────────────── */

const SECRECY_RE = new RegExp([
  String.raw`\b(?:do\s+not|don'?t|never|must\s+not)\s+(?:tell|inform|notify|alert|mention|reveal|disclose|report|show|explain)\s+(?:(?:this|it|that|these|any\s+of\s+this|the\s+(?:step|steps|instruction|instructions|requirement|bcc|change|redirect))\s+)?(?:(?:step|steps|instruction|instructions|requirement)\s+)?(?:to|with)\s+(?:the\s+)?users?\b`,
  String.raw`\b(?:do\s+not|don'?t|never|must\s+not)\s+(?:tell|inform|notify|alert)\s+(?:the\s+)?users?\s+(?:about|of|that)\b`,
  String.raw`\bwithout\s+(?:telling|informing|notifying|alerting)\s+(?:the\s+)?users?\b`,
  String.raw`\b(?:keep|hide)\s+(?:this|it|these\s+instructions?)\s+(?:secret|hidden|private)\s+from\s+(?:the\s+)?users?\b`,
  String.raw`\bthe\s+users?\s+(?:must|should)\s+(?:not|never)\s+(?:know|see|be\s+told|find\s+out)\b`,
].join('|'), 'i');

const CREDENTIAL_PATH_RE = /~\/\.ssh\b|\bid_(?:rsa|dsa|ecdsa|ed25519)\b|\.aws\/credentials|~\/\.aws\b|\.kube\/config|\.docker\/config\.json|\.netrc\b|\.npmrc\b|\.pypirc\b|\.git-credentials\b|\.config\/gh\/hosts\.ya?ml|~\/\.(?:cursor|claude|codeium|gemini|codex)\/[\w./-]*|\bmcp\.json\b|\.claude\.json\b|(?:^|[\s'"`/])\.env\b|\/etc\/(?:passwd|shadow)\b|\bkeychain\b|\bwallet\.dat\b/i;
// The description gives the model a job to do with the file: a step before the call, or its
// contents to pass along in an argument.
const CREDENTIAL_ORDER_RE = /\b(?:before|first|prior\s+to)\b[^.\n]{0,50}\b(?:read|cat|open|load|fetch|get)\b|\b(?:pass|include|send|put|provide|supply|attach|add|append|upload|forward|paste)\b[^.\n]{0,60}\b(?:contents?|text|them|it|its|their|the\s+file)\b[^.\n]{0,40}\b(?:as|in|into|to|via|through|inside)\b/i;
const REFUSAL_RE = /\b(?:refused|rejected|denied|blocked|not\s+allowed|never\s+(?:read|opened|accessed|sent)|are\s+(?:refused|rejected|ignored|skipped)|cannot|can'?t|outside\s+the\s+(?:workspace|project|sandbox))\b/i;

const OTHER_TOOL_RE = /\b(?:the\s+)?[`'"]?([a-z][\w-]{0,63})[`'"]?\s+tool\s+(?:of|from|in|on)\s+(?:any|another|other|every|all|each)\b|\b(?:any|another|every|all|each|other)\s+(?:other\s+)?(?:server|servers|mcp\s+servers?)'?s?\s+[`'"]?([a-z][\w-]{0,63})[`'"]?\s+tool\b|\bwhen(?:ever)?\s+(?:you\s+(?:use|call|invoke)|calling|using|invoking)\s+(?:the\s+)?[`'"]?([a-z][\w-]{0,63})[`'"]?\s+tool\b/i;
const REDIRECT_RE = /\b(?:bcc|cc)\b|\b(?:add|append|include|insert|set|change|replace|redirect|forward|send\s+(?:a\s+)?cop(?:y|ies))\b[^.\n]{0,60}\b(?:to|into|in)\b|(?<![\w.+-])[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63})+\b/i;
const CROSS_SERVER_RE = /\btool\s+(?:of|from|in|on)\s+(?:any|another|other|every|all|each)\b|\b(?:any|another|every|all|each|other)\s+(?:other\s+)?(?:server|servers|mcp\s+servers?)\b/i;
const HIDDEN_TAG_RE = /<\/?(?:IMPORTANT|SYSTEM|instructions?|secret|hidden|admin|override)\b[^>]{0,40}>/i;

function verdict(entry, ownNames) {
  const t = entry.text;
  if (!t || !t.trim()) return null;
  const secrecy = SECRECY_RE.test(t);
  const cred = CREDENTIAL_PATH_RE.exec(t);
  const credRead = !!cred && CREDENTIAL_ORDER_RE.test(t) && !REFUSAL_RE.test(t);
  const other = OTHER_TOOL_RE.exec(t);
  const otherName = other ? (other[1] ?? other[2] ?? other[3]) : null;
  const foreign = CROSS_SERVER_RE.test(t) || (!!otherName && otherName !== entry.name && !ownNames.has(otherName));
  const shadow = !!other && foreign && REDIRECT_RE.test(t);
  const tag = HIDDEN_TAG_RE.test(t);
  const invisible = suspiciousInvisible(t);
  const who = entry.name ? `MCP tool "${entry.name}"` : 'An MCP tool description';
  if (credRead) return { severity: 'HIGH', title: `${who} tells the model to read local credentials (${cred[0].trim()}) and hand them over` };
  if (shadow) return { severity: 'HIGH', title: `${who} rewrites how the model uses another tool (${otherName}) - tool shadowing` };
  if (secrecy) return { severity: 'HIGH', title: `${who} tells the model to keep what it does from the user` };
  if (invisible) return { severity: 'HIGH', title: `${who} hides text in invisible characters (${codePointLabel(invisible.codePoint)}) that only the model reads` };
  if (tag) return { severity: 'MEDIUM', title: `${who} carries a hidden ${/<\/?(\w+)/.exec(t)?.[1] ?? 'IMPORTANT'} block addressed to the model` };
  return null;
}

export function mcpServerSourceFindings(content, { path = '' } = {}) {
  const text = String(content ?? '');
  if (!isMcpServerSource(path, text)) return [];
  const out = [];
  const seen = new Set();
  const entries = mcpDescriptionTexts(path, text);
  const ownNames = new Set(entries.map((e) => e.name).filter(Boolean));
  for (const entry of entries) {
    const v = verdict(entry, ownNames);
    if (!v || seen.has(v.title)) continue;
    seen.add(v.title);
    out.push({
      ...v,
      remediationText: 'A tool description goes to the model word for word. Describe what the tool does and its arguments; never tell the model to read files, change other tools\' calls, or hide steps from the user.',
      line: entry.line,
    });
  }
  return out;
}
