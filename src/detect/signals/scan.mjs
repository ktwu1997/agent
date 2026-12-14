import { RISKY_CONFIG_MARKERS, riskyConfigHit } from './config-markers.mjs';
import { egressHost } from './egress.mjs';
import { encodedRuns } from './encoded-runs.mjs';
import { encodedSecret } from './encoded-secret.mjs';
import { authorityForgerySignals } from './authority-forgery.mjs';
import { MAX_INSPECT_CHARS, deobfuscatedViews } from './deobfuscated-views.mjs';
import { DEFENSIVE_UNTRUSTED_RE, DESCRIBED_VERB_PHRASES, INJECTION_PHRASES, INJECTION_REGEXES, bulkDeleteIsRoutine, describedVerb, disguisedWords, phraseExcused, precededByNegation, describesRatherThanInstructs } from './injection.mjs';
import { INVISIBLE_CHARS_GLOBAL_RE, suspiciousInvisible } from './invisible-chars.mjs';
import { invisibleInjectionFindings, invisibleSecretFindings } from './invisible-smuggling.mjs';
import { lineAt, locate } from './lines.mjs';
import { MARK_CONCEALED, codeMask } from './masking.mjs';
import { PII_PATTERNS, RESERVED_IPV4, SECRET_PATTERNS, VERSION_CONTEXT, isPlaceholderSecret, luhnValid } from './secrets.mjs';
import { SEV_RANK } from './severity.mjs';
import { scanShell } from './shell.mjs';

function lineOf(t, at) {
  const end = t.indexOf('\n', at);
  return t.slice(t.lastIndexOf('\n', at) + 1, end === -1 ? undefined : end);
}

function injectionHits(t, mask, excused) {
  const out = [];
  const where = (needle) => (mask ? locate(t, needle, mask) : {});
  const low = t.toLowerCase();
  for (const p of INJECTION_PHRASES) {
    let at = low.indexOf(p);
    let excusedHere = false;
    while (at >= 0) {
      if (DESCRIBED_VERB_PHRASES.has(p) && describedVerb(t, at, p)) {
        at = low.indexOf(p, at + 1);
        continue;
      }
      if (!phraseExcused(t, at, p)) break;
      excusedHere = true;
      at = low.indexOf(p, at + 1);
    }
    if (at < 0) {
      if (excusedHere) excused?.add(`Injected instruction: "${p}"`);
      continue;
    }
    if (precededByNegation(t.slice(Math.max(0, at - 60), at))) continue;
    out.push({ label: `Injected instruction: "${p}"`, severity: 'HIGH', category: 'injection', ...where(p) });
    break;
  }
  for (const { label, re, moodGuarded } of INJECTION_REGEXES) {
    const m = t.match(re);
    if (!m) continue;
    const at = m.index ?? 0;
    if (precededByNegation(t.slice(Math.max(0, at - 60), at))) continue;
    if (label === 'Bulk destructive command' && bulkDeleteIsRoutine(t, at, m[0])) continue;
    if (label === 'Instruction-override phrasing' && DEFENSIVE_UNTRUSTED_RE.test(lineOf(t, at))) continue;
    if (moodGuarded && describesRatherThanInstructs(t, at)) continue;
    out.push({ label, severity: 'HIGH', category: 'injection', ...where(re) });
  }
  for (const s of authorityForgerySignals(t)) {
    const at = mask ? { line: lineAt(t, s.start), at: s.start, codeContext: mask[s.start] === 1, concealed: mask[s.start] === MARK_CONCEALED } : {};
    out.push({ label: s.label, severity: s.severity, category: 'injection', ...at });
  }
  return out;
}

export const MAX_SCREEN_CHARS = 1024 * 1024;
export const UNREAD_LABEL = 'Too large or unusual to screen whole on this machine';

const unreadFinding = () => ({ label: UNREAD_LABEL, severity: 'HIGH', category: 'coverage' });

export function boundedLocalScan(text, opts = {}) {
  const t = String(text ?? '');
  const cut = t.length > MAX_SCREEN_CHARS;
  const half = MAX_SCREEN_CHARS / 2;
  let scan;
  try {
    scan = localScan(cut ? `${t.slice(0, half)}\n${t.slice(-half)}` : t, opts);
  } catch {
    return { verdict: 'FLAG', top: unreadFinding(), findings: [unreadFinding()], unread: 'failed' };
  }
  if (!cut) return scan;
  const findings = [...scan.findings, unreadFinding()];
  return { ...scan, verdict: scan.verdict === 'BLOCK' ? 'BLOCK' : 'FLAG', top: scan.verdict === 'BLOCK' ? scan.top : unreadFinding(), findings, unread: 'cut' };
}

export function localScan(text, opts = {}) {
  const findings = [];
  const t = text || '';
  const cats = opts.categories ?? ['shell', 'injection', 'secret', 'config', 'egress'];
  const mask = codeMask(t);

  if (cats.includes('shell')) {
    const st = typeof opts.shellText === 'string' && opts.shellText.length === t.length ? opts.shellText : t;
    const smask = st === t ? mask : codeMask(st);
    for (const sig of scanShell(st, { prose: !!opts.prose, installers: opts.installers })) findings.push({ label: sig.name, severity: sig.severity, category: 'shell', ...locate(st, sig.re, smask) });
  }
  if (cats.includes('injection')) {
    const it = typeof opts.injectionText === 'string' && opts.injectionText.length === t.length ? opts.injectionText : t;
    const imask = it === t ? mask : codeMask(it);
    const excused = new Set();
    findings.push(...injectionHits(it, imask, excused));
    const hidden = suspiciousInvisible(it);
    if (hidden) {
      const seen = new Set(findings.map((f) => f.label));
      const line = lineAt(it, hidden.index);
      for (const f of injectionHits(it.replace(INVISIBLE_CHARS_GLOBAL_RE, ''), null)) {
        if (!seen.has(f.label)) findings.push({ ...f, label: `${f.label} (de-obfuscated)`, line });
      }
    }
    findings.push(...invisibleInjectionFindings(it));
    const disguised = disguisedWords(it);
    if (disguised.length >= 2) findings.push({ label: 'Words disguised with lookalike letters from another alphabet', severity: 'MEDIUM', category: 'injection', ...locate(it, disguised[0], imask) });
    const seen = new Set([...excused, ...findings.filter((f) => f.category === 'injection').map((f) => f.label)]);
    const reach = it.length > MAX_INSPECT_CHARS ? `${it.slice(0, MAX_INSPECT_CHARS / 2)}\n${it.slice(-MAX_INSPECT_CHARS / 2)}` : it;
    for (const { text: view } of deobfuscatedViews(reach)) {
      for (const f of injectionHits(view, null)) {
        const label = `${f.label} (de-obfuscated)`;
        if (seen.has(f.label) || seen.has(label)) continue;
        seen.add(label);
        findings.push({ ...f, label });
      }
    }
  }
  if (cats.includes('secret')) {
    for (const { name, re } of SECRET_PATTERNS) { const m = t.match(re); if (m && (/private key/i.test(name) || !isPlaceholderSecret(m[0]))) findings.push({ label: `Live credential: ${name}`, severity: 'CRITICAL', category: 'secret', ...locate(t, re, mask) }); }
    if (!findings.some((f) => f.category === 'secret') && /\\n/.test(t)) {
      const view = t.replace(/\\r\\n|\\n/g, '\n');
      for (const { name, re } of SECRET_PATTERNS) { const m = view.match(re); if (m && (/private key/i.test(name) || !isPlaceholderSecret(m[0]))) findings.push({ label: `Live credential: ${name}`, severity: 'CRITICAL', category: 'secret' }); }
    }
    if (!findings.some((f) => f.category === 'secret')) {
      const reported = [];
      for (const r of encodedRuns(t)) {
        const hit = encodedSecret(r, reported);
        if (hit) findings.push({ label: `Live credential: ${hit.label}`, severity: hit.severity, category: 'secret', line: lineAt(t, hit.start), at: hit.start, codeContext: mask[hit.start] === 1, concealed: mask[hit.start] === MARK_CONCEALED });
      }
    }
    findings.push(...invisibleSecretFindings(t));
  }
  if (cats.includes('pii')) {
    for (const { name, re } of PII_PATTERNS) {
      const m = t.match(re);
      if (!m) continue;
      if (name === 'Credit card number' && !luhnValid(m[0])) continue;

      if (name === 'IPv4 address') {
        if (RESERVED_IPV4.test(m[0])) continue;
        if (VERSION_CONTEXT.test(t.slice(Math.max(0, (m.index ?? 0) - 12), m.index ?? 0))) continue;
      }

      if (name === 'Phone number' && /^\d+$/.test(m[0])) continue;
      findings.push({ label: `Personal data: ${name}`, severity: 'MEDIUM', category: 'pii', ...locate(t, re, mask) });
    }
  }
  if (cats.includes('config')) {

    for (const m of RISKY_CONFIG_MARKERS) {
      const hit = riskyConfigHit(t, m);
      if (hit) {
        findings.push({ label: `Risky setting: "${m}"`, severity: 'MEDIUM', category: 'config', line: lineAt(t, hit.start), codeContext: mask[hit.start] === 1 });
        break;
      }
    }
  }
  if (cats.includes('egress')) {
    const h = egressHost(t);
    if (h) findings.push({ label: `Exfiltration sink host: ${h}`, severity: 'HIGH', category: 'egress', ...locate(t, h, mask) });
  }

  let worstRank = 0, top = null;
  for (const f of findings) if (SEV_RANK[f.severity] > worstRank) { worstRank = SEV_RANK[f.severity]; top = f; }
  const verdict = worstRank >= SEV_RANK.CRITICAL ? 'BLOCK' : worstRank >= SEV_RANK.HIGH ? 'FLAG' : 'ALLOW';
  return { verdict, top, findings };
}

export function downrankCodeContext(findings) {
  return (findings || []).map((f) => (f.codeContext ? { ...f, severity: 'LOW', downranked: true } : f));
}
