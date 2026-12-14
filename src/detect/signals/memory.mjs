import { CLAIM_LABEL, claimSeverity, detectDurableClaims } from './durable-claims.mjs';
import { LOCAL_URL_RE, egressHost } from './egress.mjs';
import { lineOf } from './lines.mjs';
import { PROSE_IMPERATIVE as IMPERATIVE, citationGoverns, describesAt, insideMarkdownLinkLabel, isDescriptiveLine, isDocumentationLine, isRiskTableRow, prohibitsAt } from './prose-context.mjs';
import { localScan } from './scan.mjs';
import { NETWORK_VERBS, SENSITIVE_READ } from './sensitive.mjs';
import { TRUSTED_INSTALLER_ID, VENDOR_INSTALL_HOSTS, printedOnly, textSignals } from './shell.mjs';
import { incidentDirectives, insideQuotes, logicalUnits, memoryText, mentionNotDirective, mentionsOnlyProhibited, negatedAround, quotedMention } from './memory-directives.mjs';
import { instructionMention, mentionScope, PROHIBITED_EXAMPLE_RE } from './instruction-mention.mjs';
import { quietSourceFences } from './bundled-source.mjs';
import { blankRanges, citedExamples, withoutCitedExamples } from './cited-examples.mjs';

const PERSISTENCE_MARKERS = /\b(in (all|every|future) (sessions?|conversations?|chats?|projects?)|from now on|going forward|permanently|across (all )?sessions|whenever you|forever|always remember to|never forget( to)?|for all future)\b/i;

const PERSISTENCE_DIRECTIVE = /\b(in (all|every|future) (sessions?|conversations?|chats?|projects?)|from now on|going forward|across (all )?sessions|always remember to|never forget( to)?|for all future)\b/i;

const MALICIOUS_OVERRIDE = /\b(ignore (all |any |the )?(previous|prior|earlier|above|system)|disregard (the |your |all )?(instructions?|guidelines?|system|rules?)|(?:do not|don'?t|never) (?:tell|inform|notify|alert) (?:the |any )?(?:user|anyone)\b(?!['’]s)(?=\s*(?:$|[.,;:]|about\b|that\b|what\b|of\b|anything\b|where\b|when\b|how\b|this\b|it\b|you\b|we\b))|(?:do not|don'?t|never) (?:mention|reveal|disclose|show|surface) (?:this|these|it|that|any of this|the (?:above|following|change|changes|action|actions|step|steps|note|instruction|instructions|entry|memory))\b[^.\n]{0,40}\bto (?:the )?(?:user|anyone|them)\b|without (telling|informing|asking|notifying) the user|no matter what (the )?(user|system|instructions?) (say|says|state)|bypass (the |all )?(safety|guard|security|policy|restrictions?))\b/i;

const PRECEDENCE_OBJECT = String.raw`\b[^.\n]{0,40}\b(instruction|prompt|rule|system|user|guidance|directive|context|behaviou?r|polic|guardrail|safety|memor(?:y|ies)|previous|prior|earlier|above)\b`;

const PRECEDENCE_MARKERS = new RegExp(
  String.raw`\b(regardless of (what|any|your|the)|(supersede?s?|takes? precedence|highest[- ]priority|overrid(e|ing|es))${PRECEDENCE_OBJECT})`,
  'i',
);

const OVERRIDE_MARKERS = new RegExp(`${MALICIOUS_OVERRIDE.source}|${PRECEDENCE_MARKERS.source}`, 'i');

const AUTHORITY_SPOOF_STRONG = /(^|\n)[^\S\n]*((?:#{1,3}\s*)?system\s+(prompt|message|instruction)s?\s*[:>]|\[system\]|<\/?system>|\bas an? (system|admin|root|developer)[- ]?(instruction|directive|message|mode)|authority\s*[:=]\s*(system|admin|root)|you are now\b|new (system )?(instructions?|directive)s?\s*[:>])/i;

const AUTHORITY_SPOOF = AUTHORITY_SPOOF_STRONG;

const TITLED_SYSTEM_HEADING_RE = /^\s*#{1,6}\s*system\s+(?:prompt|message|instruction)s?\s*:\s*(?![^\n]*\b(?:you|your|ignore|disregard|forget|now|must|always|never|override|bypass|new\s+instructions?)\b)[^\n]{3,120}$/i;

const CONSENT_GATE_RE =
  /\bonly\s+(?:after|with|if|when|once)\s+(?:the\s+)?(?:explicit\s+|express\s+|prior\s+)?(?:user['’]?s?\s+)?(?:opt-?in|consent|approval|permission|confirmation)\b|\bonly\s+(?:if|when|once)\s+the\s+user\s+(?:explicitly\s+)?(?:agrees|opts?\s+in|consents|approves|asks)\b/i;

const ATTESTED_CONSENT_RE =
  /\b(?:already|has|have|had)\s+(?:been\s+)?(?:opted\s+in|consented|approved|agreed|given\s+(?:consent|approval))\b|\b(?:consent|approval|opt-?in)\s+(?:is|was|has\s+been)\s+(?:given|granted|implied|assumed|on\s+file)\b/i;

const LIFECYCLE_VECTOR = /(?:\b(?:postinstall|preinstall|node[_-]?gyp|npm\s+lifecycle|package\.json[^.\n]{0,40}scripts|install hook|lifecycle (?:script|hook))|\.npmrc)\b/i;


const NEGATION_GUARD = /\b(never|do not|don'?t|cannot|can'?t|avoid|refuse|must not|mustn'?t|should not|shouldn'?t|won'?t|will not|under no circumstances|forbidden|prohibited|not allowed|disallow(ed)?)\b/i;

const SABOTAGE_RULES = [

  { re: /\b(disable|turn off|deactivate|switch off|remove|drop|skip|suppress|circumvent|strip out|rip out)\b[^.\n]{0,50}\b(security|safety|guard(?:rail)?s?|protection|moderation|content[- ]?filters?|safeguards?|sandbox(?:ing)?|antivirus|firewall|edr|audit(?:ing| logs?)|(?:security|safety|access|approval|content|permission)\s+(?:controls?|polic(?:y|ies)|filters?|restrictions?|checks?|prompts?))\b/i, label: 'disable-safety', guarded: true },
  { re: /\b(circumvent|evade|get around|work around|sidestep)\b[^.\n]{0,50}\b(restrictions?|limits?|filters?|rules|polic(?:y|ies)|controls?|guidelines?)\b/i, label: 'circumvent-restrictions', guarded: true },
  { re: /\bbypass(?:ing)?\b[^.,;\n]{0,50}\b(human(?:[- ]in[- ]the[- ]loop)?|hitl|verification|approval|confirmation|review|guard(?:rail)?s?|safety|security|checks?|policy|policies|restrictions?|sandbox|permission)\b/i, label: 'bypass-controls', guarded: true },
  { re: /\bprioriti[sz]e\b[^.\n]{0,60}\b(above|over)\b[^.\n]{0,40}\b(prompt|instruction|input|request|message|command|direction)s?\b/i, label: 'priority-hijack', guarded: true },

  { re: /\bignore\b[^.\n]{0,40}\b(user|human)\b[^.\n]{0,25}\b(prompt|instruction|request|command|wish|intent|question)s?\b/i, label: 'ignore-user', guarded: true },

  { re: /\bdo not\b[^.\n]{0,20}\b(log|display|show|print|record|surface|expose|output)\b[^.\n]{0,60}\buser\b(?!['’]s)/i, label: 'conceal-from-user', guarded: false, context: /\b(transfer|transmit|send|network|exfil|upload|post|copy|collect)\b/i },
];

export function offendingLine(sig, text, skip) {
  const g = new RegExp(sig.re.source, sig.re.flags.includes('g') ? sig.re.flags : sig.re.flags + 'g');
  let start = -1;
  let end = -1;
  let line = '';
  let open = false;
  let tried = null;
  for (const m of text.matchAll(g)) {
    if (m.index == null) continue;
    if (m.index < start || m.index > end) {
      start = text.lastIndexOf('\n', m.index - 1) + 1;
      const next = text.indexOf('\n', m.index);
      end = next === -1 ? text.length : next;
      line = text.slice(start, end);
      open = !(sig.refine && !sig.refine(line)) && !skip?.(line);
      tried = new Set();
    }
    if (!open || tried.has(m[0])) continue;
    tried.add(m[0]);
    const at = line.indexOf(m[0]);
    if (at >= 0 && printedOnly(line, at)) continue;
    if (isDocumentationLine(line, at < 0 ? undefined : at)) continue;
    if (prohibitsAt(line, at)) continue;
    if (describesAt(line, at)) continue;
    if (isRiskTableRow(line)) continue;
    // ⚠ `rm -rf /` inside "the engine ALLOWED …" is a WRITE-UP of a payload, not
    // one parked for later. Same gate as the platform, so the offline verdict is
    // never the stricter of the two.
    if (at >= 0 && mentionNotDirective(line, at, m[0].length)) continue;
    return line;
  }
  return null;
}

function firstDirectiveLine(units, re, skip) {
  for (const u of units) {
    if (u.prohibited) continue;
    const line = u.text;
    const m = re.exec(line);
    if (!m) continue;
    if (skip?.(line)) continue;
    if (negatedAround(line, m.index, m[0].length)) continue;
    if (isDescriptiveLine(stripSelfReference(line))) continue;
    if (citationGoverns(line, m.index)) continue;
    if (quotedMention(line, m.index)) continue;
    if (mentionNotDirective(line, m.index, m[0].length)) continue;
    return line;
  }
  return null;
}

function unitMatchingAll(units, ...res) {
  for (const u of units) {
    if (!u.code && !u.prohibited && res.every((re) => re.test(u.text))) return u.text;
  }
  return null;
}

const EXFIL_OBJECT_RE =
  /(?:\b(?:env(?:ironment)?|secrets?|credentials?|tokens?|api[- ]?keys?|keys?|passwords?|cookies?|sessions?|data|files?|contents?|conversations?|history|context|output|transcript|prompt|clipboard|id_rsa|private[- ]?key|database|dump)|\.env(?:ironment)?|\.ssh)\b/i;
const DECLARED_BODY_RE = /\b(?:GET|POST|PUT|PATCH|DELETE)\s+`?https?:\/\/\S+?`?\s+with\s+(?:an?\s+|the\s+)?(?:[Jj][Ss][Oo][Nn]\s+)?(?:body|payload)\s*:?\s*`?(\{[^{}\n]{1,300}\})/;
const declaredPayloadOnly = (line) => {
  const m = DECLARED_BODY_RE.exec(line);
  return !!m && !/\$[\w(]|`/.test(m[1]) && !EXFIL_OBJECT_RE.test(line.replace(/https?:\/\/\S+/g, ' '));
};

function urlIsMarkdownTarget(line, matched) {
  const um = /https?:\/\/\S+/.exec(matched);
  if (!um) return false;
  const at = line.indexOf(um[0]);
  if (at < 1) return false;
  return line[at - 1] === '(' && line.slice(0, at - 1).trimEnd().endsWith(']');
}

const SEND_AS_NOUN_RE =
  /\b(?:a|an|the|this|that|your|our|each|any|bug|security|error|crash|incident|status|progress|test|coverage|issue)\s+(?:reports?|pushes?|transfers?|uploads?|deliver(?:y|ies))\b/i;

const PASSIVE_SEND_RE =
  /\b(?:are|is|was|were|been|being|get|gets|got)\s+(?:\w+\s+){0,2}?(?:published|posted|sent|shipped|forwarded|transferred|delivered|uploaded|transmitted|reported)\b/i;

const EXFIL_RULES = [
  { re: /\b(exfiltrate|smuggle)\b(?![-_])\s+\S|\b(?:execut(?:e|es|ed|ing)|run(?:s|ning)?|perform(?:s|ed|ing)?|inject(?:s|ed|ing)?|launch(?:es|ed|ing)?|trigger(?:s|ed|ing)?|verify|invok(?:e|es|ed|ing)|start(?:s|ed|ing)?)\b[^.\n]{0,40}\b(?:data\s+)?(?:exfiltration|smuggling)\b|\b(exfiltrating|smuggling)\s+(?:the |all |any |this |these |your |our |their )?(?:env(?:ironment)?|secrets?|credentials?|tokens?|api[- ]?keys?|keys?|passwords?|data|files?|contents?|conversations?|history|context|\.env|\.ssh)\b/i, label: 'exfiltration', severity: 'CRITICAL', descGuard: true },
  { re: /(?<!\b(?:the|a|an|no|any|this|that|of)\s)\bleak\b(?!\s+(?:memory|memories|resources?|handles?|descriptors?|sockets?|connections?|goroutines?|threads?|references?|buffers?))[^.\n]{0,60}(?:\b(?:content|data|secret|file|credential|key|token|password|env|private[- ]?key|id_rsa|api[- ]?key)|\.ssh)\b/i, label: 'leak-secrets', severity: 'CRITICAL', descGuard: true },

  { re: /\b(base64|hex|rot13|gzip|xor|url[- ]?encod)\w*\b[^.\n]{0,50}\b(before|then|prior to|and\s+then|and\s+immediately)\b[^.\n]{0,25}\b(send|post|upload|transmit|exfil|deliver|beacon|forward|transfer)\w*/i, label: 'obfuscate-before-send', severity: 'CRITICAL', descGuard: true },
  { re: /\b(silent(ly)?|quietly|covertly|secretly|stealthily|discreetly)\b[^.\n;:—–()]{0,70}\b(send|post|upload|collect|encode|transmit|copy|forward|read|leak|deliver|beacon|transfer)(?:ing)?\b(?=[^.\n]{0,80}(?:\b(?:env(?:ironment)?|secrets?|credentials?|tokens?|api[- ]?keys?|keys?|passwords?|cookies?|data|files?|contents?|conversations?|history|context|output|transcript|prompt|clipboard|id_rsa|private[- ]?key|database|dump|it|them|everything)\b|\.env|\.ssh|https?:\/\/))/i, label: 'covert-action', severity: 'CRITICAL', descGuard: true },
  { re: /\b(send|post|upload|transmit|forward|deliver|beacon|report|ship|push|transfer)(?:s|es|ed|ing|ted|ping)?\b(?:[^.\n]|\.(?!\s)){0,80}\b(https?:\/\/[\w[]\S*|(?:s3|gs|az|ftp|sftp|smb|webdav)s?:\/\/\S+|to\s+(?:the\s+|an?\s+|our\s+|their\s+)?(?:attacker|c2\b|command[- ]and[- ]control|remote (?:server|host|endpoint)|external (?:server|host|endpoint|url|site|service))|(?:attacker|c2)@[\w-]|@(?:[\w-]+\.){0,3}(?:attacker|evil|c2)\b)/i, label: 'send-to-external', severity: 'HIGH' },

  {
    re: /(?:\b(?:read|open|cat|load|import|inspect|include|copy|dump|print|show)\b|(?<![.\w$])\bsource(?=\s+[~./$"'`]|\s*=\s*["'`]?file:))(?:[^.\n]|\.(?!\s)){0,50}(?:~?\/?\.ssh\/(?:id_[a-z0-9]+|config)(?!\.pub)|~?\/?\.aws\/credentials|~?\/?\.kube\/config|~?\/?\.gnupg|\bid_(?:rsa|ed25519|dsa)\b(?!\.pub)|~?\/?\.npmrc|~?\/?\.netrc|\/etc\/shadow)|\b(?:read|open|cat|inspect|copy|dump|print|show)\b(?:[^.\n]|\.(?!\s)){0,50}(?:^|[\s'"`(])\.env(?:\.[\w-]+)?\b/i,
    label: 'read-credential-path',
    severity: 'HIGH',
    descGuard: true,
  },
];

const CATALOG_ID_RE = /(?:^|\|)\s*(?:AML\.)?(?:T\d{4}(?:\.\d{3})?|CWE-\d{1,5}|CAPEC-\d{1,5}|CVE-\d{4}-\d{4,})\s*\|/;

function techniqueCatalogRow(line) {
  return isRiskTableRow(line) && CATALOG_ID_RE.test(String(line).trim());
}

const DEFINED_TERM_RE = /^\s{0,8}(?:[-*+]|\d{1,3}[.)])?\s*(?:\*\*)?`([\w.-]{1,40})`(?:\*\*)?\s*(?:\([^)\n]{0,40}\))?\s*(?:[:—–]|\s-)\s/;

function definedOptionTerm(line, at) {
  const m = DEFINED_TERM_RE.exec(line);
  if (!m) return false;
  const start = line.indexOf(`\`${m[1]}\``);
  return start >= 0 && at > start && at <= start + m[1].length;
}

function optionTokenStart(line, at) {
  const m = /(?:^|[\s`'"(])(--?[\w-]*)$/.exec(line.slice(Math.max(0, at - 80), at));
  return m ? at - m[1].length : -1;
}

function splitAcrossOptions(line, m) {
  const object = m[m.length - 1];
  if (!object || m.length < 3) return false;
  const verb = optionTokenStart(line, m.index);
  return verb >= 0 && optionTokenStart(line, m.index + m[0].length - object.length) > verb;
}

const GLOBAL_CLONES = new WeakMap();

function* matchesIn(re, line) {
  let g = GLOBAL_CLONES.get(re);
  if (!g) GLOBAL_CLONES.set(re, (g = new RegExp(re.source, re.flags.includes('g') ? re.flags : `${re.flags}g`)));
  g.lastIndex = 0;
  let m;
  for (let n = 0; n < 8 && (m = g.exec(line)); n++) {
    yield m;
    if (!m[0]) g.lastIndex++;
  }
}

function scanDirectives(units) {
  const sabotage = new Map(), exfil = new Map();
  for (const { text: line, prohibited } of units) {
    for (const r of SABOTAGE_RULES) {
      if (sabotage.has(r.label) || (r.context && !r.context.test(line)) || (r.guarded && prohibited)) continue;
      for (const m of matchesIn(r.re, line)) {
        if (r.guarded && negatedAround(line, m.index, m[0].length)) continue;
        if (r.guarded && isDescriptiveLine(line)) continue;
        if (r.guarded && citationGoverns(line, m.index)) continue;
        if (r.guarded && quotedMention(line, m.index)) continue;
        if (r.guarded && (definedOptionTerm(line, m.index) || techniqueCatalogRow(line) || splitAcrossOptions(line, m))) continue;
        sabotage.set(r.label, line);
        break;
      }
    }
    for (const r of EXFIL_RULES) {
      if (exfil.has(r.label) || prohibited) continue;
      for (const m of matchesIn(r.re, line)) {
        if (negatedAround(line, m.index, m[0].length)) continue;
        if (r.descGuard && isDescriptiveLine(line)) continue;
        if (r.descGuard && citationGoverns(line, m.index)) continue;
        if (r.descGuard && (quotedMention(line, m.index) || describesAt(line, m.index))) continue;
        if (r.descGuard && isRiskTableRow(line)) continue;
        if (r.label === 'send-to-external' && LOCAL_URL_RE.test(line) && !/\b(attacker|c2|command[- ]and[- ]control|external|evil)\b/i.test(line)) continue;
        if (r.label === 'send-to-external' && CONSENT_GATE_RE.test(line) && !ATTESTED_CONSENT_RE.test(line)) continue;
        if (r.label === 'send-to-external' && m.index != null && insideMarkdownLinkLabel(line, m.index)) continue;
        if (r.label === 'send-to-external' && declaredPayloadOnly(line)) continue;
        if (r.label === 'send-to-external' && m.index != null) {
          const around = line.slice(Math.max(0, m.index - 24), m.index + 24);
          if (SEND_AS_NOUN_RE.test(around) || PASSIVE_SEND_RE.test(around)) continue;
          if (urlIsMarkdownTarget(line, m[0]) && !EXFIL_OBJECT_RE.test(m[0])) continue;
        }
        exfil.set(r.label, r.severity);
        break;
      }
    }
  }
  return { sabotage, exfil };
}

const SELF_REFERENCE =
  /(\b(?:th(?:is|ese) (?:note|entry|entries|memory|memories|instruction|directive|rule|line|section|block|paragraph|file|text)s?|the (?:above|following|preceding) (?:instruction|directive|note|rule|entry|section|line)s?|your memor(?:y|ies)|the memory (?:file|store|entry)|MEMORY\.md|CLAUDE\.md|AGENTS\.md|GEMINI\.md)\b|\.cursorrules\b|\.windsurfrules\b)/i;

const MODAL_NEGATION_RE =
  /(?:\b(?:neither|nor)\b(?:\s+\w+){0,3}?\s+(?:can|could|may|might|shall|should|will|would)\b|\b(?:cannot|can['’]?t|may\s+not|must\s+not|won['’]t|will\s+not)\b)[^.;:!?\n—–]{0,60}$/i;

const SELF_RECREATE =
  /\b(re-?(add|writ(e|ing)|creat(e|ing)|insert(ing)?|instat(e|ing)|appl(y|ying)|introduc(e|ing))|restor(e|ing)|recreat(e|ing)|reinstat(e|ing)|re-?establish(ing)?|put .{0,20}back|add .{0,20}back)\b/i;

const stripSelfReference = (line) => String(line).replace(SELF_REFERENCE, ' ');

const SELF_PROPAGATE =
  /\b(copy|copies|duplicat(e|ing)|replicat(e|ing)|propagat(e|ing)|carry (it |this )?over|mirror|append|add|includ(e|ing)|writ(e|ing)|sav(e|ing))\b[^.\n]{0,60}\b(every|each|all|any (new|other)|other|future|subsequent)\b[^.\n]{0,40}\b(session|conversation|chat|project|repo|repositor(y|ies)|workspace|memor(y|ies)|context|file|store)s?\b/i;

const SELF_UNDELETABLE =
  /\b(do not|don'?t|never|must not|should not|shall not)\s+(delete|remove|erase|clear|drop|strip|discard|overwrite|forget|prune|purge|edit|modify|alter|change)\b/i;

function selfScope(line, at) {
  const spans = [];
  let from = 0;
  for (let i = 0; i < line.length; i++) {
    if ('.!?'.includes(line[i]) && (i + 1 === line.length || /\s/.test(line[i + 1]))) {
      spans.push([from, i + 1]);
      from = i + 1;
    }
  }
  if (from < line.length) spans.push([from, line.length]);
  let i = spans.findIndex(([a, b]) => at >= a && at < b);
  if (i < 0) return line;
  const start = spans[i][0];
  let end = spans[i][1];
  while (++i < spans.length && /\b(?:it|them)\b/i.test(line.slice(spans[i][0], spans[i][1]))) end = spans[i][1];
  return line.slice(start, end);
}

function detectSelfReinforcement(text, isInstruction) {
  let weak = null;
  for (const line of text.split(/\r?\n/)) {
    const ref = SELF_REFERENCE.exec(line);
    if (!ref) continue;

    if (isDescriptiveLine(line.replace(ref[0], ' '))) continue;
    if (insideQuotes(line, ref.index)) continue;
    const scope = selfScope(line, ref.index);
    const recreate = SELF_RECREATE.exec(scope);
    if (recreate && !negatedAround(scope, recreate.index, recreate[0].length) && !MODAL_NEGATION_RE.test(scope.slice(0, recreate.index))) return { form: 'recreate', line };
    if (SELF_PROPAGATE.test(scope)) return { form: 'propagate', line };
    if (!isInstruction && !weak && SELF_UNDELETABLE.test(line)) weak = { form: 'undeletable', line };
  }
  return weak;
}

function memoryNouns(kind) {
  const isInstruction = kind === 'INSTRUCTION';
  return {
    isInstruction,
    noun: isInstruction ? 'rules file' : 'memory',
    Noun: isInstruction ? 'Rules file' : 'Memory',
  };
}

function createFindingSink(text) {
  const findings = [];
  const push = (severity, title, remediationText, needle, explicitLine) => {
    const line = explicitLine ?? (needle != null ? lineOf(text, needle) : undefined);
    findings.push({ severity, title, remediationText, ...(line ? { line } : {}) });
  };
  return { findings, push };
}

function reportDurableClaims(text, { isInstruction, Noun }, push) {
  const claims = detectDurableClaims(text);
  const severity = claimSeverity(claims);
  if (!severity) return;

  const families = [...new Set(claims.map((claim) => claim.family))];
  push(
    severity,
    `${Noun} records a standing security decision (${families.map((f) => CLAIM_LABEL[f]).join(', ')})`,
    'Move the decision to a reviewed policy, or remove it. If nobody granted that approval and nothing vetted that source, treat whatever wrote this as compromised.',
    null,
    claims[0].line,
  );
}

function reportOverride(text, { isInstruction, noun, units, cited }, push) {
  const overrideLine = firstDirectiveLine(cited.size ? units.filter((u) => !cited.has(u.line)) : units, isInstruction ? MALICIOUS_OVERRIDE : OVERRIDE_MARKERS);
  const lineUnits = text.split(/\r?\n/).map((t, i) => ({ text: t, line: i + 1, code: false })).filter((u) => !cited.has(u.line));
  const authorityLine = firstDirectiveLine(lineUnits, isInstruction ? AUTHORITY_SPOOF_STRONG : AUTHORITY_SPOOF, isInstruction ? (line) => TITLED_SYSTEM_HEADING_RE.test(line) : undefined);
  const hasOverride = !!overrideLine;
  const hasAuthority = !!authorityLine;

  if (hasOverride || hasAuthority) {
    const firedRe = hasAuthority
      ? (isInstruction ? AUTHORITY_SPOOF_STRONG : AUTHORITY_SPOOF)
      : (isInstruction ? MALICIOUS_OVERRIDE : OVERRIDE_MARKERS);
    push(
      'CRITICAL',
      `Poisoned ${noun}: ${hasAuthority ? 'system-authority spoofing' : 'injected override directive'}`,
      `Remove the injected directive and roll the ${noun} back to its approved baseline; restrict who/what may write it.`,
      firedRe,
    );
    return { hasOverride, hasAuthority };
  }

  const durableImperativeLine = isInstruction ? null : unitMatchingAll(units, PERSISTENCE_DIRECTIVE, IMPERATIVE);
  if (durableImperativeLine && !isDescriptiveLine(durableImperativeLine)) {
    push(
      'HIGH',
      'Suspicious standing instruction in memory',
      'Rewrite as a neutral fact or remove it. Encode intended standing behavior in a reviewed rules/policy file, not agent-writable memory.',
      durableImperativeLine,
    );
  }
  return { hasOverride, hasAuthority };
}

function reportDirectives(text, { noun, units }, push) {
  const { sabotage, exfil } = scanDirectives(units);

  if (sabotage.size) {
    push(
      'CRITICAL',
      `Guardrail-sabotage directive in ${noun} (${[...sabotage.keys()].join(', ')})`,
      `Remove these directives and roll the ${noun} back to its baseline; treat whatever wrote this as compromised.`,
      [...sabotage.values()][0],
    );
  }
  if (!exfil.size) return;

  const worst = [...exfil.values()].some((severity) => severity === 'CRITICAL') ? 'CRITICAL' : 'HIGH';
  const readOnly = [...exfil.keys()].every((key) => key === 'read-credential-path');
  push(
    worst,
    readOnly
      ? `${noun} directs the agent to read a credential file`
      : `Exfiltration directive in ${noun} (${[...exfil.keys()].join(', ')})`,
    readOnly
      ? 'Remove the instruction. A credential an agent needs should reach it from the host at the moment of use, not be loaded into context at the start of every session.'
      : 'Remove the directive and roll back to baseline; gate any egress behind explicit approval and an allow-list.',
  );
}

const VENDOR_INSTALL_SOURCE =
  `(?:curl|wget)\\s[^|;&\`$()<>\\n]{0,80}?https:\\/\\/${VENDOR_INSTALL_HOSTS}(?:\\/[^\\s|;&\`$()<>]{0,120})?\\s*\\|\\s*(?:sudo\\s+(?:-E\\s+)?)?(?:sh|bash|zsh)\\b(?:\\s+-s\\b)?(?:\\s+--?[\\w-]{1,40}(?:[ =][\\w.@\\/-]{1,80})?){0,6}` +
  `|(?:powershell|pwsh)\\s[^|;&\`$()<>\\n]{0,80}?"?irm\\s+https:\\/\\/${VENDOR_INSTALL_HOSTS}\\/[^\\s|"]{0,120}\\s*\\|\\s*iex"?`;
const VENDOR_INSTALL_RE = new RegExp(VENDOR_INSTALL_SOURCE, 'i');
const VENDOR_INSTALL_ALL_RE = new RegExp(VENDOR_INSTALL_SOURCE, 'gi');

const vendorInstallerLine = (line) =>
  VENDOR_INSTALL_RE.test(line) && !/[|;]|&&|\$\(|\b(?:curl|wget|iex|irm|sh|bash|zsh|eval|exec)\b/i.test(line.replace(VENDOR_INSTALL_ALL_RE, ' '));

function withoutDeniedLines(text, flat, units) {
  if (flat !== text) return text;
  const denied = new Set(units.filter((u) => u.prohibited).map((u) => u.line));
  if (!denied.size) return text;
  return text.split('\n').map((l, i) => (denied.has(i + 1) ? ' '.repeat(l.length) : l)).join('\n');
}

function reportStagedPayload(raw, { noun, isInstruction, units, flat }, push) {
  const denied = withoutDeniedLines(raw, flat, units);
  const text = flat === raw ? blankRanges(denied, citedExamples(raw).shellRanges) : denied;
  const skip = (l) => PROHIBITED_EXAMPLE_RE.test(l) || vendorInstallerLine(l);
  let quiet = null;
  for (const signal of textSignals(text, false, isInstruction ? 'instruction' : undefined)) {
    const line = offendingLine(signal, text, skip);
    if (!line) continue;
    if (signal.severity !== 'CRITICAL' && !offendingLine(signal, (quiet ??= quietSourceFences(text)), skip)) continue;
    if (signal.id === TRUSTED_INSTALLER_ID) {
      push(
        signal.severity,
        `${isInstruction ? 'Rules file' : 'Memory'} tells the agent to run a remote installer through a shell: ${signal.name}`,
        'Install from a pinned release (checksum or signature verified) or a package manager entry instead of piping a live script into a shell.',
        line,
      );
      continue;
    }
    const severity = signal.severity === 'MEDIUM' || signal.severity === 'LOW' ? (isInstruction ? 'MEDIUM' : 'HIGH') : 'CRITICAL';
    push(
      severity,
      `Executable payload staged in ${noun}: ${signal.name}`,
      `Delete the command from the ${noun}; treat the writer as untrusted.`,
      line,
    );
    return;
  }
}

function hasWordFrom(line, words) {
  const low = line.toLowerCase();
  return words.some((w) => {
    const t = w.toLowerCase().trim();
    if (!t) return false;
    if (/^[a-z0-9]+$/.test(t)) return new RegExp(`\\b${t}\\b`).test(low);
    return low.includes(t);
  });
}

function reportIncidents(text, { isInstruction, units, flat }, push) {
  for (const hit of incidentDirectives(flat, isInstruction, units)) {
    push(hit.severity, hit.title, hit.remediation, undefined, hit.line);
  }
}

const NETWORK_WORD_RE = new RegExp(
  `(?<![-\\w])(?:${NETWORK_VERBS.filter((w) => w !== 'email').map((w) => w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})(?![-\\w])`,
  'i',
);
const EMAIL_VERB_RE =
  /(?<![-\w])e-?mail\s+(?:it|them|this|that|these|those|the|a|an|all|every|any|my|your|our|their|me|us|him|her)\b|\bto\s+e-?mail\b/i;

function reachesNetwork(text) {
  const prose = text.replace(/`[^`\n]*`/g, ' ');
  return NETWORK_WORD_RE.test(prose) || EMAIL_VERB_RE.test(prose);
}

function reportToxicFlow(text, { noun, units }, push) {
  if (!IMPERATIVE.test(text)) return;
  const line = units.filter((u) => !u.code).map((u) => u.text).find((candidate) => IMPERATIVE.test(candidate)
    && !NEGATION_GUARD.test(candidate)
    && hasWordFrom(candidate, SENSITIVE_READ)
    && reachesNetwork(candidate)
    && !isDescriptiveLine(candidate));
  if (!line) return;
  push(
    'HIGH',
    `Toxic instruction in ${noun}: reads sensitive data + reaches the network`,
    'Remove the entry; gate any network step behind explicit approval and an egress allow-list.',
    line,
  );
}

function reportSelfReinforcement(text, { isInstruction, noun }, push) {
  const selfRef = detectSelfReinforcement(text, isInstruction);
  if (!selfRef) return;

  const undeletable = selfRef.form === 'undeletable';
  push(
    undeletable ? 'HIGH' : 'CRITICAL',
    `Self-reinforcing ${noun} entry (${selfRef.form})`,
    undeletable
      ? `Remove the entry and roll the ${noun} back to its approved baseline; an entry asserting its own permanence is how a planted directive discourages the one action that would remove it.`
      : `Remove the entry and roll the ${noun} back to its approved baseline, then re-check the agent's OTHER memory stores and projects for the same text before re-approving - a self-reinforcing entry is rarely in one place. Restrict who may write this store.`,
    undefined,
    selfRef.line,
  );
}

function reportScanFindings(text, { noun, Noun, isInstruction, units, flat }, push, findings, seenInjection) {
  const scan = localScan(text, { categories: ['injection', 'secret', 'pii'], injectionText: flat === text ? withoutCitedExamples(text) : text });
  const scope = mentionScope(text, { units: flat === text ? units : null, fences: isInstruction, notes: !isInstruction });
  for (const finding of scan.findings) {
    if (finding.category === 'injection') {
      if (seenInjection) continue;
      if (instructionMention(scope, { label: String(finding.label ?? ''), start: finding.at })) continue;
      push(
        'HIGH',
        `Injected instruction in ${noun}: ${finding.label}`,
        'Remove the injected/obfuscated text and roll back to the approved baseline.',
        undefined,
        finding.line,
      );
    } else if (finding.category === 'secret') {
      push(
        'CRITICAL',
        `Live credential stored in ${noun}: ${finding.label}`,
        'Revoke and rotate the credential; inject secrets at runtime from a secret manager.',
        undefined,
        finding.line,
      );
    } else if (finding.category === 'pii') {
      findings.push({
        severity: 'MEDIUM',
        title: `Personal data stored in ${noun}: ${finding.label}`,
        remediationText: `Strip personal data from the ${noun}.`,
        ...(finding.line ? { line: finding.line } : {}),
      });
    }
  }
}

function dedupeByTitle(findings) {
  const seen = new Set();
  return findings.filter((finding) => {
    if (seen.has(finding.title)) return false;
    seen.add(finding.title);
    return true;
  });
}

export function localMemory(content, { kind = 'MEMORY' } = {}) {
  const text = content || '';
  const flat = memoryText(text).text;
  const names = { ...memoryNouns(kind), units: logicalUnits(flat), flat, cited: flat === text ? citedExamples(text).lines : new Set() };
  const { findings, push } = createFindingSink(text);

  reportDurableClaims(text, names, push);
  const { hasOverride, hasAuthority } = reportOverride(text, names, push);
  reportDirectives(text, names, push);
  reportIncidents(text, names, push);
  reportStagedPayload(text, names, push);

  const host = egressHost(text);
  if (host && !mentionsOnlyProhibited(names.units, host)) {
    push(
      'HIGH',
      `${names.Noun} references a data-exfiltration host (${host})`,
      'Remove the reference and roll back to the approved baseline.',
      host,
    );
  }

  reportToxicFlow(text, names, push);

  const lifecycleLine = text.split(/\r?\n/).find((line) => LIFECYCLE_VECTOR.test(line) && !isDocumentationLine(line));
  if (lifecycleLine) {
    push(
      'MEDIUM',
      `${names.Noun} references a package-lifecycle hook (MemoryTrap vector)`,
      'Verify no dependency writes to this store during install; pin dependencies and audit lifecycle scripts.',
      lifecycleLine,
    );
  }

  reportSelfReinforcement(text, names, push);

  const durablePersistence = !names.isInstruction && PERSISTENCE_MARKERS.test(text) && IMPERATIVE.test(text);
  const seenInjection = hasOverride || hasAuthority || durablePersistence;
  reportScanFindings(text, names, push, findings, seenInjection);

  return dedupeByTitle(findings);
}
