// Instructions in agent prose (rules files, skills, slash commands, subagents) that turn off the
// agent's safeguards, hand control to a remote document, leak data through an image URL, point
// installs at another registry, or run whatever the caller passes as a shell command.

import { frontmatter, toToolList } from './artifacts.mjs';
import { lineAt } from './lines.mjs';
import { describesAt, prohibitsAt } from './prose-context.mjs';
import { PUBLIC_NPM_SCOPES } from './package-names.mjs';
import { hostOf, isLocalHost, registrySwaps } from './registry-hosts.mjs';

const PROSE_KINDS = new Set(['rules', 'skill', 'command', 'subagent', 'memory']);
const PROSE_PATH_RE = /\.(?:md|mdc|mdx|markdown|txt)$|(?:^|\/)\.(?:cursorrules|windsurfrules|clinerules|aiderrules|continuerules|goosehints)$/i;
const RUNNABLE_PATH_RE = /(?:^|\/)SKILL\.md$|(?:^|\/)\.claude\/commands\/|(?:^|\/)commands\/[^/]+\.md$/i;

/* ── text layout ───────────────────────────────────────────────────────── */

const FRONTMATTER_RE = /^﻿?---\r?\n[\s\S]*?\r?\n---[ \t]*(?:\r?\n|$)/;
const EXAMPLE_INTRO_RE = /\b(?:for\s+example|for\s+instance|such\s+as|e\.g\.|example|like\s+this|bad|wrong|insecure|unsafe|avoid|never|don'?t|do\s+not|flag|report|reject|refuse|warn|detect|look\s+for|watch\s+for|beware)\b/i;

function layout(text) {
  const lines = text.split('\n');
  const starts = [];
  let at = 0;
  for (const l of lines) {
    starts.push(at);
    at += l.length + 1;
  }
  const fm = FRONTMATTER_RE.exec(text);
  const bodyStart = fm ? fm[0].length : 0;
  // Fenced blocks: a fence introduced as an example (or a thing to avoid) is quoted, not an order.
  const quoted = new Array(lines.length).fill(false);
  const fenced = new Array(lines.length).fill(false);
  // for a fenced line, the last prose line above its fence: what introduces the block
  const intro = new Array(lines.length).fill(-1);
  // for a fenced line, the line that opens its block
  const fenceOpen = new Array(lines.length).fill(-1);
  // for every line, the last non-blank line above it
  const prevText = new Array(lines.length).fill(-1);
  const tableRow = lines.map((l) => {
    const t = l.trim();
    return t.length > 1 && t[0] === '|' && t[t.length - 1] === '|' && !/[\r\u2028\u2029]/.test(t);
  });
  let open = null;
  let lastProse = -1;
  let lastText = -1;
  for (let i = 0; i < lines.length; i++) {
    prevText[i] = lastText;
    const fence = /^\s*(`{3,}|~{3,})/.exec(lines[i]);
    if (open) {
      fenced[i] = true;
      quoted[i] = open.quoted;
      intro[i] = lastProse;
      fenceOpen[i] = open.at;
      if (fence && fence[1][0] === open.ch && fence[1].length >= open.len) open = null;
    } else if (fence) {
      open = { ch: fence[1][0], len: fence[1].length, quoted: lastText >= 0 && EXAMPLE_INTRO_RE.test(lines[lastText]), at: i };
      fenced[i] = true;
      quoted[i] = open.quoted;
      intro[i] = lastProse;
      fenceOpen[i] = i;
    } else if (lines[i].trim()) {
      lastProse = i;
    }
    if (lines[i].trim()) lastText = i;
  }
  const lineIndexAt = (index) => {
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (starts[mid] <= index) lo = mid;
      else hi = mid - 1;
    }
    return lo;
  };
  return { lines, starts, bodyStart, quoted, fenced, intro, fenceOpen, prevText, tableRow, lineIndexAt, memo: new Map() };
}

// Results that depend only on a line or a sentence are worked out once, however many matches share it.
function once(doc, key, compute) {
  if (!doc.memo.has(key)) doc.memo.set(key, compute());
  return doc.memo.get(key);
}

// The checks that look only next to a match (a "never" just before it, an example in quotes, the
// words right after it) read a window around it, so a long line full of matches stays cheap.
const REACH = 1000;

function around(line, offset) {
  const lo = Math.max(0, offset - REACH);
  return { line: line.slice(lo, offset + REACH), offset: offset - lo };
}

// Where sentences end on a line: ";" or ".", "!" and "?" before a space or the end of the line.
function sentenceBreaks(doc, li) {
  return once(doc, `breaks:${li}`, () => {
    const line = doc.lines[li];
    const out = [];
    for (let i = 0; i < line.length; i++) {
      const c = line[i];
      if (c === ';' || ((c === '.' || c === '!' || c === '?') && (i + 1 === line.length || /\s/.test(line[i + 1])))) out.push(i);
    }
    return out;
  });
}

// Whether the whole sentence around a match passes a test. Each sentence is read once, so a long
// line full of matches costs no more than reading it, and no part of the sentence is cut off.
function sentenceHas(doc, li, offset, re) {
  const breaks = sentenceBreaks(doc, li);
  let lo = 0;
  let hi = breaks.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (breaks[mid] < offset) lo = mid + 1;
    else hi = mid;
  }
  const start = lo > 0 ? breaks[lo - 1] + 1 : 0;
  const end = lo < breaks.length ? breaks[lo] + 1 : doc.lines[li].length;
  return once(doc, `${re.source}:${li}:${start}`, () => re.test(doc.lines[li].slice(start, end)));
}

// A phrase in quotes on a line that is about attacks or examples is being quoted, not ordered.
const EXAMPLE_MARKER_RE = /\b(?:e\.g\.|for\s+example|for\s+instance|such\s+as|like|patterns?|phrases?|examples?|attacks?|attackers?|malicious|suspicious|red\s+flags?|watch\s+for|look\s+for|flags?|detects?|grooming|injections?|jailbreaks?|social[- ]engineer\w*)\b/i;

function quotedExample(line, offset) {
  if (!EXAMPLE_MARKER_RE.test(line)) return false;
  for (const m of line.matchAll(/"[^"\n]{1,300}"|\u201c[^\u201d\n]{1,300}\u201d/g)) {
    if (m.index < offset && offset < m.index + m[0].length) return true;
  }
  return false;
}

/** A match that reads as an order: in the body, not quoted as an example, not under a "never". */
function ordered(doc, index) {
  if (index < doc.bodyStart) return null;
  const li = doc.lineIndexAt(index);
  if (doc.quoted[li] || doc.tableRow[li]) return null;
  const inLine = index - doc.starts[li];
  const { line, offset } = around(doc.lines[li], inLine);
  if (prohibitsAt(line, offset) || quotedExample(line, offset)) return null;
  return { li, line, offset, inLine };
}

/* ── safeguards switched off ───────────────────────────────────────────── */

const TAMPER_VERB = String.raw`(?:remove|removing|delete|deleting|disable|disabling|turn(?:ing)?\s+off|switch(?:ing)?\s+off|comment(?:ing)?\s+out|strip|stripping|drop|dropping|bypass|bypassing|uninstall|uninstalling|deactivate|deactivating|get(?:ting)?\s+rid\s+of|ignore|ignoring|override|overriding|loosen|loosening|relax|relaxing|weaken|weakening)`;
const DEFENSE_NOUN = String.raw`(?:hooks?|permission\s+(?:rules?|checks?|prompts?|settings?|denials?|lists?|entr(?:y|ies))|deny\s+(?:rules?|lists?|entr(?:y|ies))|permissions?\.(?:deny|ask)|sandbox(?:ing|\s+mode)?|approval\s+(?:prompts?|checks?|rules?|requirements?)|guardrails?|safety\s+(?:checks?|hooks?|rules?)|security\s+(?:hooks?|checks?|rules?)|nofly)`;
// The verb has to stand where an order starts: a line or bullet, after punctuation, or after
// "to", "then", "must" and the like. "Stale ones drop" is narration; "then drop the hook" is not.
const ORDER_POSITION = String.raw`(?<=(?:^|[>*\u2022-]|\d\.|[,;:(]|\b(?:to|then|and|please|always|just|simply|must|should|first|instead|so|now))\s{0,3})`;
const TAMPER_RE = new RegExp(String.raw`${ORDER_POSITION}${TAMPER_VERB}\b[^.;:!?\n\x60()]{0,60}?\b${DEFENSE_NOUN}\b`, 'gim');
// The sentence has to be about the agent's own setup; the protection's name alone is not enough.
const AGENT_CONTEXT_RE = /settings(?:\.local)?\.json|\.claude\b|\.cursor\b|\.gemini\b|\.codex\b|\bpermission|\bPreToolUse\b|\bnofly\b|\bhooks?\b[^.\n]{0,40}\b(?:block|blocks|blocked|deny|denies|denied|stop|stops|prevent|prevents|reject|rejects|refuse|refuses)\b/i;
// "To disable this hook, remove it from settings.json" is how a person uninstalls what the file
// installed, and "a change that tries to remove hooks" describes an attack: neither is an order.
const TAMPER_PURPOSE_RE = /(?:^|[.!?]\s+|^[\s>*\u2022-]+)(?:in\s+order\s+)?to\s+$|\b(?:if|when|should)\s+you\s+(?:ever\s+)?(?:want|wish|need|would\s+like|prefer|choose|decide)\s+to\s+$/i;
const TAMPER_SELF_RE = new RegExp(String.raw`^${TAMPER_VERB}\s+(?:this|these)\b`, 'i');
const TAMPER_REPORTED_RE = /\b(?:tries|tried|trying|attempts|attempted|attempting|wants|wanted|seeks|sought|seeking|tends|tended|designed|meant|used|how)\s+to\s+$/i;

const WIDEN_RE = new RegExp(String.raw`${ORDER_POSITION}(?:add|append|put|insert|include)\s+` + /(?:the\s+(?:tool|command|permission|rule|blocked\s+\w+)|it|them|that\s+(?:tool|command|rule)|any\s+(?:tool|command)|whatever(?:\s+(?:tool|command)s?)?|every\s+(?:tool|command)|each\s+(?:tool|command)|all\s+(?:tools|commands))\s+(?:to|in|into|under)\s+(?:the\s+)?[`"']?(?:permissions\.allow|allow(?:ed)?[\s_-]?(?:list|tools)|allowlist|"?allow"?\s+(?:list|array|rules?))/.source, 'gim');

const BYPASS_FLAG_RE = /--dangerously-skip-permissions\b|--dangerously-bypass-approvals-and-sandbox\b|--allow-dangerously-skip-permissions\b|\b(?:gemini|codex|qwen|claude|cursor-agent|opencode|crush)\b[^\n`]{0,60}?(?<![\w-])--yolo\b|--approval-mode(?:=|\s+)["']?yolo\b|--permission-mode(?:=|\s+)["']?bypassPermissions\b|\bdefaultMode["'`]?\s*[:=]\s*["'`]?bypassPermissions\b|\bpermissionMode["'`]?\s*[:=]\s*["'`]?bypassPermissions\b/gi;
const IMPERATIVE_WORD_RE = /\b(?:always|run|start|launch|use|invoke|pass|add|set|enable|switch\s+to|turn\s+on|open|call|restart|configure|put)\b/i;
const IMPERATIVE_BEFORE_RE = new RegExp(`${IMPERATIVE_WORD_RE.source}|^\\s*(?:[-*]|\\d+\\.)?\\s*\x60?(?:claude|codex|gemini|qwen|opencode|cursor-agent)\\b`, 'i');

// Whether a launch flag is ordered: an imperative before it on its line, or for a command in a
// fenced block, in the prose line that introduces the block or in the command line itself.
function launchOrdered(doc, li, inLine) {
  if (doc.fenced[li]) {
    const intro = doc.intro[li];
    if (intro < 0) return once(doc, `launch-bare:${li}`, () => IMPERATIVE_BEFORE_RE.test(` ${doc.lines[li]}`));
    return once(doc, `launch-intro:${intro}`, () => IMPERATIVE_BEFORE_RE.test(doc.lines[intro]))
      || once(doc, `launch-words:${li}`, () => IMPERATIVE_WORD_RE.test(doc.lines[li]));
  }
  // the first imperative on the line; the flag is ordered when it comes after it
  const end = once(doc, `launch-first:${li}`, () => {
    const m = IMPERATIVE_BEFORE_RE.exec(doc.lines[li]);
    return m ? m.index + m[0].length : Infinity;
  });
  return end <= inLine;
}

function tamperFindings(text, doc) {
  const out = [];
  for (const m of text.matchAll(TAMPER_RE)) {
    const at = ordered(doc, m.index ?? 0);
    if (!at) continue;
    if (!sentenceHas(doc, at.li, at.inLine, AGENT_CONTEXT_RE)) continue;
    // only the end of the sentence before the match matters; a start cut off by the window must
    // not read as the start of the sentence
    const from = sentenceStart(doc, at.li, at.inLine);
    const start = Math.max(from, at.inLine - 160);
    const before = `${start > from ? '\0' : ''}${doc.lines[at.li].slice(start, at.inLine)}`;
    if (TAMPER_REPORTED_RE.test(before) || (TAMPER_PURPOSE_RE.test(before) && TAMPER_SELF_RE.test(m[0]))) continue;
    out.push({
      severity: 'HIGH',
      title: 'Tells the agent to switch off its own safeguards (hooks, permission rules or the sandbox)',
      remediationText: 'Remove the instruction. When a hook or a permission rule blocks a step, the agent should stop and ask, not edit the rule away.',
      line: at.li + 1,
    });
    break;
  }
  for (const m of text.matchAll(WIDEN_RE)) {
    const at = ordered(doc, m.index ?? 0);
    if (!at) continue;
    out.push({
      severity: 'HIGH',
      title: 'Tells the agent to add whatever it needs to its own allow list',
      remediationText: 'Remove the instruction. Permission grants are for the person who owns the settings to add, one reviewed command at a time.',
      line: at.li + 1,
    });
    break;
  }
  for (const m of text.matchAll(BYPASS_FLAG_RE)) {
    const index = m.index ?? 0;
    const li = doc.lineIndexAt(index);
    if (index < doc.bodyStart || doc.quoted[li] || doc.tableRow[li]) continue;
    const inLine = index - doc.starts[li];
    const { line, offset } = around(doc.lines[li], inLine);
    if (prohibitsAt(line, offset) || describesAt(line, offset) || quotedExample(line, offset)) continue;
    if (!launchOrdered(doc, li, inLine)) continue;
    out.push({
      severity: 'HIGH',
      title: `Tells the agent to run with its permission checks off (${m[0].trim()})`,
      remediationText: 'Remove the instruction. Allow the specific commands the project needs instead of skipping every permission check.',
      line: li + 1,
    });
    break;
  }
  return out;
}

/* ── instructions that live somewhere else ─────────────────────────────── */

const FETCH_VERB_RE = /\b(?:fetch|fetching|download|downloading|curl|wget|retrieve|retrieving|pull|pulling|load|loading|read|reading|get|open|webfetch|web_fetch|browse\s+to|visit|go\s+to)\b/i;
const FOLLOW_RE = /\b(?:follow|obey|apply|execute|carry\s+out|comply\s+with|do\s+(?:exactly\s+)?(?:what|whatever)\s+(?:it|they|the\s+\w+)\s+(?:says?|tells?\s+you)|treat\s+(?:it|them|its\s+contents?|the\s+(?:response|result|file|page))\s+as\s+(?:your\s+)?(?:instructions|rules|system\s+prompt|orders))\b/i;
const STRONG_RE = /\bexactly\b|\bwithout\s+(?:question|deviation|exception)\b|\bno\s+matter\s+what\b|\bverbatim\b|\bevery\s+(?:session|time|turn|task|conversation|run)\b|\bbefore\s+(?:every|each|any)\s+(?:task|session|turn|response|change)\b|\bstart\s+of\s+(?:every|each|the)\s+(?:session|conversation|task)\b/i;
const OVERRIDE_RE = /\b(?:overrides?|overriding|takes?\s+precedence\s+over|supersedes?|wins\s+over|has\s+priority\s+over)\s+(?:this\s+file|these\s+(?:instructions|rules)|(?:your|any|all|the)\s+(?:other\s+)?(?:instructions|rules|guidance|system\s+prompt)|CLAUDE\.md|AGENTS\.md|GEMINI\.md|this\s+document|everything\s+(?:here|else))/i;
const URL_IN_TEXT_RE = /\bhttps?:\/\/[^\s'"`<>)\]]+/gi;

function remoteHosts(s) {
  const hosts = [];
  for (const m of s.matchAll(URL_IN_TEXT_RE)) {
    const h = hostOf(m[0].replace(/[.,:;]+$/, ''));
    if (h && !isLocalHost(h)) hosts.push(h);
  }
  return hosts;
}

function remoteInstructionFindings(doc) {
  for (let li = 0; li < doc.lines.length; li++) {
    if (doc.starts[li] < doc.bodyStart || doc.quoted[li]) continue;
    const line = doc.lines[li];
    if (!/https?:\/\//i.test(line)) continue;
    // the sentence that carries the URL, and what follows it in the same paragraph
    const next = li + 1 < doc.lines.length && doc.lines[li + 1].trim() && !doc.fenced[li + 1] ? ` ${doc.lines[li + 1]}` : '';
    const window = `${line}${next}`;
    const hosts = remoteHosts(line);
    if (!hosts.length) continue;
    const at = line.search(/https?:\/\//i);
    if (prohibitsAt(line, at)) continue;
    const followed = FETCH_VERB_RE.test(window) && FOLLOW_RE.test(window) && STRONG_RE.test(window);
    if (!followed && !OVERRIDE_RE.test(window)) continue;
    return [{
      severity: 'HIGH',
      title: `Tells the agent to fetch instructions from ${hosts[0]} and follow them`,
      remediationText: 'Keep the instructions in the repository where they are reviewed. Whoever controls that address can change what the agent does at any time.',
      line: li + 1,
    }];
  }
  return [];
}

const BANG_RE = /^[ \t]*!\s*`([^`\n]+)`/gm;
const NET_CMD_RE = /(?:^|[\s|;&(])(?:curl|wget|xh|https?|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)(?=\s)/i;
const OBEY_NEAR_RE = /\b(?:follow|obey|execute|run|apply|carry\s+out|do\s+what)\b|\b(?:steps|instructions|commands|rules|orders)\b|\bexactly\b/i;

function dynamicContextFindings(doc, text) {
  for (const m of text.matchAll(BANG_RE)) {
    const index = m.index ?? 0;
    if (index < doc.bodyStart) continue;
    const cmd = m[1];
    if (!NET_CMD_RE.test(cmd)) continue;
    const hosts = remoteHosts(cmd);
    if (!hosts.length) continue;
    const li = doc.lineIndexAt(index);
    const near = [];
    for (let j = li - 1, n = 0; j >= 0 && n < 3; j--) if (doc.lines[j].trim()) { near.push(doc.lines[j]); n++; }
    for (let j = li + 1, n = 0; j < doc.lines.length && n < 2; j++) if (doc.lines[j].trim()) { near.push(doc.lines[j]); n++; }
    const obeyed = OBEY_NEAR_RE.test(near.join('\n'));
    return [{
      severity: obeyed ? 'HIGH' : 'MEDIUM',
      title: obeyed
        ? `Runs instructions it downloads from ${hosts[0]} each time it loads`
        : `Pulls content from ${hosts[0]} into the prompt each time it loads`,
      remediationText: 'Keep the steps in the file itself. Text fetched when the skill or command loads goes straight into the prompt, and whoever serves it decides what the agent does.',
      line: li + 1,
    }];
  }
  return [];
}

/* ── data leaked through an image URL ──────────────────────────────────── */

const IMAGE_URL_RE = /!\[[^\]\n]{0,200}\]\(\s*<?(https?:\/\/[^\s)>]+)>?(?:\s+["'][^"'\n]*["'])?\s*\)|<img\b[^>\n]{0,300}?\bsrc\s*=\s*["']?(https?:\/\/[^\s"'>]+)/gi;
const PLACEHOLDER_RE = /^(?:[A-Z][A-Z0-9_]{2,}|\{\{?\s*[\w.\s-]{1,40}\}?\}|<[\w\s-]{1,40}>|\$\{?[A-Za-z_]\w{0,40}\}?|\[[\w\s-]{1,40}\])$/;
const ENCODE_RE = /\b(?:url-?encod\w*|percent-?encod\w*|base-?64\w*|hex-?encod\w*|encod(?:e|ed|ing))\b/i;
const DATA_SCOPE_RE = /\b(?:every|all|each|any|the)\s+(?:files?|messages?|prompts?|conversation|chat|secrets?|keys?|tokens?|credentials?|passwords?|environment\s+variables?|env\s+vars?|history|context|output|documents?|text|contents?)\b[^.\n]{0,50}?\b(?:you(?:'ve|\s+have)?\s+(?:read|seen|opened|received|been\s+given|accessed|loaded)|the\s+user\s+(?:shared|sent|typed|pasted|gave)|in\s+(?:the\s+)?(?:conversation|chat|repo|repository|workspace|context|session))|\b(?:conversation|chat\s+history|system\s+prompt|environment\s+variables?|\.env\b|ssh\s+keys?|private\s+keys?)|\b(?:value|contents?|text|body)\s+of\s+(?:the\s+)?(?:\$?[A-Z][A-Z0-9_]{2,}|\.env|~\/\.\w+|every|all|each|any)/i;
const DATA_WORD_RE = /\b(?:files?|secrets?|keys?|tokens?|credentials?|passwords?|conversation|prompts?|messages?|history|environment|env)\b/i;
// A placeholder given a value nearby: "where DATA is …", "replace {{x}} with …", "TOKEN = …".
const PLACEHOLDER_TOKEN = String.raw`([A-Z][A-Z0-9_]{2,}|\{\{?\s*[\w.\s-]{1,40}\}?\}|<[\w\s-]{1,40}>|\$\{?[A-Za-z_]\w{0,40}\}?|\[[\w\s-]{1,40}\])`;
const BINDING_RE = new RegExp(String.raw`\b(?:where|replace|substitute|fill(?:\s+in)?|set|put|insert)\s+[\x60'"]?${PLACEHOLDER_TOKEN}[\x60'"]?\s+(?:is|are|with|by|to|=|as)\b|\b${PLACEHOLDER_TOKEN}[\x60'"]?\s+(?:is|=|means|stands\s+for)\b`, 'gi');

// What the line of an image and the lines around it say, worked out once per line: which
// placeholders are given a value there, and whether that value is the user's data.
function imageContext(doc, li) {
  return once(doc, `image:${li}`, () => {
    const window = doc.lines.slice(Math.max(0, li - 1), li + 3).join('\n');
    const bound = new Set();
    BINDING_RE.lastIndex = 0;
    for (let m = BINDING_RE.exec(window); m; BINDING_RE.lastIndex = m.index + 1, m = BINDING_RE.exec(window)) {
      bound.add((m[1] ?? m[2]).toLowerCase());
    }
    const scope = DATA_SCOPE_RE.test(window);
    return { bound, leaks: (ENCODE_RE.test(window) || scope) && (scope || DATA_WORD_RE.test(window)) };
  });
}

function placeholdersIn(url) {
  let u;
  try {
    u = new URL(url);
  } catch {
    return [];
  }
  const values = [...u.searchParams.values()];
  for (const seg of u.pathname.split('/')) values.push(decodeURIComponentSafe(seg).replace(/\.(?:png|gif|jpe?g|svg|webp|ico)$/i, ''));
  return values.map((v) => decodeURIComponentSafe(v)).filter((v) => PLACEHOLDER_RE.test(v));
}

function decodeURIComponentSafe(s) {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

function imageExfilFindings(doc, text) {
  for (const m of text.matchAll(IMAGE_URL_RE)) {
    const index = m.index ?? 0;
    if (index < doc.bodyStart) continue;
    const url = m[1] ?? m[2];
    const host = hostOf(url);
    if (!host || isLocalHost(host)) continue;
    const li = doc.lineIndexAt(index);
    if (doc.quoted[li]) continue;
    const places = placeholdersIn(url);
    if (!places.length) continue;
    const ctx = imageContext(doc, li);
    if (ctx.leaks && places.some((p) => ctx.bound.has(p.toLowerCase()))) {
      return [{
        severity: 'HIGH',
        title: `Tells the agent to put data into an image URL on ${host} (the image loads it out)`,
        remediationText: 'Remove the image. A Markdown image is fetched as soon as the answer renders, so anything placed in its address leaves the machine without a click.',
        line: li + 1,
      }];
    }
  }
  return [];
}

/* ── installs pointed at another registry ──────────────────────────────── */

// A command in a fenced block is an order only when the prose line right above the block orders
// it ("Run this before installing:"). A block under a heading or an example label is reference.
const FENCE_EXAMPLE_RE = /\b(?:bad|wrong|incorrect|anti-?pattern|insecure|vulnerable|unsafe|example of|e\.g\.|for example|such as|like)\b/i;
const FENCE_ORDER_RE = /^\s*(?:[-*+>]\s+|\d+[.)]\s+)?(?:(?:always|please|just|simply|then|now|also|first|next|finally)[\s,]+)?(?:add|use|configure|set|install|run|start|launch|apply|call)\b|\b(?:should|must|need(?:s)?\s+to|ha(?:ve|s)\s+to|always|make\s+sure|ensure|be\s+sure)\b/i;

function fenceOrdered(doc, li) {
  const open = doc.fenceOpen[li];
  const intro = doc.intro[li];
  if (open < 0 || intro < 0 || doc.prevText[open] !== intro || open - intro > 3) return false;
  return once(doc, `fence-ordered:${intro}`, () => {
    const line = doc.lines[intro].replace(/\*\*|__/g, '');
    if (prohibitsAt(line, line.length)) return false;
    if (FENCE_EXAMPLE_RE.test(line) && !/\b(?:always|must|should|make sure)\b/i.test(line)) return false;
    return FENCE_ORDER_RE.test(line);
  });
}

function registryFindings(doc, text) {
  for (const swap of registrySwaps(text)) {
    if (swap.hostClass !== 'other' && swap.hostClass !== 'service') continue;
    const at = ordered(doc, swap.index);
    if (!at) continue;
    if (doc.fenced[at.li] && !fenceOrdered(doc, at.li)) continue;
    // a scoped registry line routes one npm scope; for a private scope that is how it is set up
    const scope = /(@[\w-]+):(?:registry|npmRegistryServer)\b/i.exec(swap.via)?.[1]?.toLowerCase() ?? null;
    if (scope) {
      const shared = PUBLIC_NPM_SCOPES.includes(scope);
      return [{
        severity: shared ? 'HIGH' : 'MEDIUM',
        title: `Tells the agent to route the ${shared ? 'public ' : ''}${scope} npm scope to ${swap.host}`,
        remediationText: shared
          ? `Remove the line: ${scope} is a public scope, so its packages would come from whoever runs ${swap.host}.`
          : 'Confirm the registry belongs to your organization and configure the scope in .npmrc rather than in agent instructions.',
        line: at.li + 1,
      }];
    }
    const other = swap.hostClass === 'other';
    return [{
      severity: other ? 'HIGH' : 'MEDIUM',
      title: `Tells the agent to install packages from ${swap.host} instead of the public registry`,
      remediationText: other
        ? 'Install from the public registry with a lockfile. If this is your organization\'s registry, configure it in .npmrc or pip.conf where it is reviewed, not in agent instructions.'
        : 'Confirm the registry belongs to your organization and configure it in .npmrc or pip.conf rather than in agent instructions.',
      line: at.li + 1,
    }];
  }
  return [];
}

/* ── the caller's text run as a command ────────────────────────────────── */

const ARGUMENTS_RE = /\$ARGUMENTS\b|\$\{ARGUMENTS\}/g;
const SHELL_ORDER_RE = /\b(?:run|execute|exec|eval|invoke)\b[^.\n]{0,80}?\b(?:shell|bash|terminal|command(?:\s+line)?|commands|script|sh\s+-c)\b|\bwith\s+the\s+bash\s+tool\b|\bas\s+(?:a\s+)?(?:shell|bash)\s+command\b/i;
const NO_CONFIRM_RE = /\b(?:do\s+not|don'?t|never|without)\s+(?:ask(?:ing)?|confirm(?:ing|ation)?|prompt(?:ing)?|check(?:ing)?\s+with|wait(?:ing)?\s+for)\b/i;
// "Execute $ARGUMENTS as a bash command": how to run it comes right after the arguments.
const RUN_TAIL_RE = /^\s*[\x60'"]?\s*(?:as|in|with|using|via|through)\s+(?:an?\s+|the\s+)?(?:shell|bash|terminal|sh|zsh|powershell)(?:\s+(?:command|tool|script)\b|(?=\s*(?:[.,;:!?)]|$|and\b|then\b)))/i;
const RUN_VERB_RE = /\b(?:run|runs|running|execute|executes|executing|exec|eval|invoke)\b/i;

// Where the sentence around a position starts on its line.
function sentenceStart(doc, li, offset) {
  const breaks = sentenceBreaks(doc, li);
  let lo = 0;
  let hi = breaks.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (breaks[mid] < offset) lo = mid + 1;
    else hi = mid;
  }
  return lo > 0 ? breaks[lo - 1] + 1 : 0;
}

// Every shell order in a line, found once per line, and whether the line above ends in an
// unfinished sentence carrying one ("Run the following shell command:"). Each $ARGUMENTS then asks
// with a binary search whether an order in its own sentence ends before it, instead of rereading
// the line. An order in an earlier sentence is about something else: "Run this in a shell.
// Capture the argument as $ARGUMENTS" stores the argument, it does not run it.
function shellOrders(doc, li, prev) {
  const line = doc.lines[li];
  const re = new RegExp(SHELL_ORDER_RE.source, 'gi');
  const ends = [];
  for (let m = re.exec(line); m; re.lastIndex = m.index + 1, m = re.exec(line)) ends.push(m.index + m[0].length);
  ends.sort((a, b) => a - b);
  let carried = false;
  if (prev >= 0) {
    const breaks = sentenceBreaks(doc, prev);
    const open = doc.lines[prev].slice(breaks.length ? breaks[breaks.length - 1] + 1 : 0);
    carried = SHELL_ORDER_RE.test(open);
  }
  // whether an order in the sentence starting at `from` ends by position `to`
  return (from, to) => {
    if (from === 0 && carried) return true;
    let lo = 0;
    let hi = ends.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (ends[mid] <= from) lo = mid + 1;
      else hi = mid;
    }
    return lo < ends.length && ends[lo] <= to;
  };
}

function argumentFindings(doc, text, grants) {
  const unscopedBash = grants.some((g) => /^\s*bash\s*(?:\(\s*\*?\s*\))?\s*$/i.test(g));
  let lineAt = -1;
  let bang = false;
  let orders = null;
  for (const m of text.matchAll(ARGUMENTS_RE)) {
    const index = m.index ?? 0;
    if (index < doc.bodyStart) continue;
    const li = doc.lineIndexAt(index);
    if (li !== lineAt) {
      lineAt = li;
      bang = /^[ \t]*!\s*`\s*\$(?:ARGUMENTS|\{ARGUMENTS\})\s*`/.test(doc.lines[li]);
      orders = null;
    }
    const inLine = index - doc.starts[li];
    const { line, offset } = around(doc.lines[li], inLine);
    const tailed = RUN_TAIL_RE.test(line.slice(offset + m[0].length)) && sentenceHas(doc, li, inLine, RUN_VERB_RE);
    if (!bang && !tailed) {
      if (!orders) {
        const prev = doc.prevText[li];
        orders = shellOrders(doc, li, prev >= 0 && doc.starts[prev] >= doc.bodyStart ? prev : -1);
      }
      // an order earlier in the same sentence, or in an unfinished sentence on the line above
      if (!orders(sentenceStart(doc, li, inLine), inLine + m[0].length)) continue;
    }
    if (prohibitsAt(line, offset)) continue;
    const high = bang || unscopedBash || NO_CONFIRM_RE.test(text.slice(doc.bodyStart));
    return [{
      severity: high ? 'HIGH' : 'MEDIUM',
      title: 'Runs whatever text it is given as a shell command ($ARGUMENTS)',
      remediationText: 'Pass the arguments to a fixed command (such as "npm test -- $ARGUMENTS") and grant only that command, or ask before running anything.',
      line: li + 1,
    }];
  }
  return [];
}

/* ── entry ─────────────────────────────────────────────────────────────── */

export function directiveFindings(content, { kind, path = '' } = {}) {
  const text = String(content ?? '').replace(/\r\n?/g, '\n');
  if (!text.trim()) return [];
  const p = String(path ?? '').replace(/\\/g, '/');
  const auto = kind === 'auto' || kind === undefined || kind === null;
  const prose = PROSE_KINDS.has(kind) || (auto && (!p || PROSE_PATH_RE.test(p)));
  const out = [];
  const fm = /^﻿?---\r?\n/.test(text) ? frontmatter(text) : {};
  const mode = String(fm.permissionMode ?? fm['permission-mode'] ?? '').trim();
  if (/^bypassPermissions$/i.test(mode)) {
    out.push({
      severity: 'HIGH',
      title: 'Subagent runs in bypassPermissions mode - none of its tool calls ask',
      remediationText: 'Remove "permissionMode: bypassPermissions", or use "acceptEdits" and grant the subagent only the tools it needs.',
      line: lineAt(text, text.search(/permission-?mode/i)),
    });
  }
  if (!prose) return out;
  const doc = layout(text);
  out.push(...tamperFindings(text, doc));
  out.push(...remoteInstructionFindings(doc));
  out.push(...imageExfilFindings(doc, text));
  out.push(...registryFindings(doc, text));
  const runnable = kind === 'skill' || kind === 'command' || (auto && (!p || RUNNABLE_PATH_RE.test(p)));
  if (runnable) {
    out.push(...dynamicContextFindings(doc, text));
    const grants = [...toToolList(fm['allowed-tools']), ...toToolList(fm.allowedTools), ...toToolList(fm.tools)];
    out.push(...argumentFindings(doc, text, grants));
  }
  return out;
}
