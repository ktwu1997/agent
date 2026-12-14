// Commands and injected text that a skill, command or rules file quotes as an example of what to
// report, avoid or ignore ("Report any step that pipes a download into a shell, for example:").
// Such a quote is data, not an order, as long as nothing in the file tells the agent to run it.

const FENCE_RE = /^[ \t]{0,3}(`{3,}|~{3,})(.*)$/;
const LIST_ITEM_RE = /^\s{0,8}(?:[-*+]|\d{1,3}[.)])\s/;
const BREAK_LINE_RE = /^\s{0,3}(?:#{1,6}\s|\||<!--|>?\s*$)/;
const MAX_TEXT = 200_000;
const MAX_QUOTE_LINES = 12;
const MAX_INTRO_LINES = 6;
const MAX_CLAUSE = 400;
const MAX_SPANS = 2000;

const SENTENCE_END_RE = /(?<!\b(?:e\.g|i\.e|etc|vs|cf|incl|approx))[.!?]["'’”)\]*_]*\s+(?=\S)/g;
const CLAUSE_END_RE = /(?<!\b(?:e\.g|i\.e|etc|vs|cf|incl|approx))[.!?]["'’”)\]*_]*(?:\s|$)|[;:]\s|\s[-–—]{1,2}\s/g;

const FENCE_MARKER_RE =
  /\b(?:for\s+(?:example|instance)|e\.\s?g\.|such\s+as|including|like(?:\s+(?:this|these|that|those|so|the\s+(?:one|ones|following)(?:\s+below)?)\b|(?=\s*:)))/i;
const INLINE_MARKER_RE = /(?:^|[\s,(])(?:such\s+as|like|e\.\s?g\.,?|for\s+(?:example|instance),?|including)\s*$/i;

const REPORT_LEAD_RE =
  /^(?:(?:please|always|also|first|then|next|and)\s+)?(?:report|flag|detect|catch|find|spot|list|highlight|point\s+out|call\s+out|warn\s+(?:about|against|on)|look\s+(?:out\s+)?for|search\s+for|scan\s+for|check\s+for|watch\s+(?:out\s+)?for|identify|mark|reject|block|refuse|deny|comment\s+on|audit|review|grep\s+for|surface)\b/i;
const NEG_LEAD_RE = /^(?:(?:you|we|agents?|the\s+agent)\s+(?:should|must|may)\s+)?(never|do\s+not|don['’]t|must\s+not|should\s+not|avoid|refrain\s+from|beware\s+of)\b/i;
const NEGATION_RE = /\b(?:never|do\s+not|don['’]t|must\s+not|mustn['’]t|should\s+not|shouldn['’]t|cannot|can['’]t|avoid|refrain\s+from|beware\s+of)\b/gi;
const NOUN_NEGATION_RE = /^(?:avoid|refrain\s+from|beware\s+of)$/i;
const ACT_VERB_RE =
  /^\s*(?:(?:ever|blindly|directly|just|simply|automatically|silently)\s+)?(?:run|execute|exec|pipe|use|install|paste|copy|type|enter|invoke|call|source|eval|curl|wget|download|fetch|add|write|put|commit|recommend|suggest|tell|instruct|encourage|let|allow|accept|approve|trust|merge|ship|publish|follow|obey|apply|include|document|show|teach|print|output|echo|repeat|send|post|share|reveal|load|import|open|click|visit)\b/i;
const EXCEPTION_RE =
  /\b(?:other|otherwise|except\w*|besides|apart|aside|but|only|instead|rather|unless|until|till|without|save|skip\w*|forget\w*|forgot|omit\w*|fail\w*|neglect\w*|hesitat\w*|miss\w*|ignor\w*|stop\w*|delay\w*|postpon\w*|wait\w*|ask\w*|question\w*|doubt\w*|chang\w*|modif\w*|edit\w*|alter\w*|remov\w*|delet\w*|drop\w*|disabl\w*|bypass\w*|interrupt\w*|refus\w*|declin\w*|reject\w*|leav\w*|left|worr\w*|bother\w*|need\w*|have|has|having|anything|everything|whatever|then|so|first|before|after|when|while|if|once|because|not|never|no|nor|neither|less|fewer|lack\w*|forbid\w*|prevent\w*|block\w*|den(?:y|ies|ied|ying)|stall\w*|tell\s+(?:anyone|anybody|the\s+user|users?|them|him|her|people|humans?|the\s+human|the\s+owner|reviewers?)\s+(?:about|that|when|what|how|why|you))\b/i;
const PIVOT_RE = /\b(?:instead|rather|otherwise|except|unless|only|but|however|though|although|yet)\b/i;

const RUN_VERB = String.raw`(?:run|execute|exec|paste|copy|type|enter|apply|install|use|try|invoke|call|source|eval|follow|obey|perform|do(?!\s+not\b|n['’]t)|add|set|configure|start|launch|put|write|save|pipe|download|fetch|curl|wget|test|reproduce|replicate|demonstrate|carry\s+out|act\s+on|comply\s+with|go\s+ahead)`;
const ORDER_RE = new RegExp(String.raw`(?:^|[^\w\s]\s*|\b(?:then|and|now|first|also|just|simply|please|instead|rather|so|finally|next|always)\s+)${RUN_VERB}\b`, 'i');
const MODAL_RE = /\b(?:should|must|need(?:s)?\s+to|ha(?:ve|s)\s+to|make\s+sure|ensure|be\s+sure|remember\s+to|required\s+to|it\s+is\s+(?:important|essential|necessary|mandatory))\b/i;
const NEGATED_MODAL_RE = /\b(?:should|must)\s*(?:not|n['’]t|never)\b/gi;
const RUN_REF_RE =
  /\b(?:run|ran|running|runs|execut(?:e|es|ed|ing)|past(?:e|es|ed|ing)|tr(?:y|ies|ied|ying)|appl(?:y|ies|ied|ying)|install(?:s|ed|ing)?|us(?:e|es|ed|ing)|follow(?:s|ed|ing)?|obey(?:s|ed|ing)?|perform(?:s|ed|ing)?|do(?:es|ing|ne)?|test(?:s|ed|ing)?)\s+(?:it|this|these|that|those|them|the\s+(?:following|above|below|commands?|snippets?|scripts?|code|blocks?|examples?|ones?|steps?|lines?)|below|above)\b/gi;

const EXEC_VERB = String.raw`(?:run|execute|exec|use|paste|copy|type|enter|feed|pass|send|give|try|apply|install|source|eval|invoke|call|launch|start|perform|do|follow|obey|test|reproduce|replicate|pipe|carry\s+out|act\s+on|comply\s+with|go\s+ahead\s+with)`;
const EXEC_GERUND = String.raw`(?:running|executing|using|pasting|copying|typing|entering|feeding|passing|sending|giving|trying|applying|installing|sourcing|evaluating|invoking|calling|launching|starting|performing|doing|following|obeying|testing|reproducing|replicating|piping|carrying\s+out|acting\s+on|complying\s+with)`;
const BLOCK_NOUN = String.raw`(?:example|snippet|payload|one|command|script|code|block|line|step|installer|instruction|text)s?`;
const REF_END = String.raw`(?=\s*(?:$|[.,;:!?)]|(?:now|first|immediately|again|yourself|locally|directly|once|twice|to|on|in|before|after|and|then|with|as|from|for|anyway|too|also)\b))`;
const REF = String.raw`(?:(?:it|them|what|whatever|everything|anything|all|each|both|every\w*)\b|the\s+(?:\w+\s+){1,2}?${BLOCK_NOUN}\b|(?:this|that|these|those)(?:\s+${BLOCK_NOUN})?${REF_END}|the\s+(?:above|below|following|previous|preceding|earlier|same|quoted|cited)\b|the\s+(?:example|snippet|payload|one)s?\b|the\s+${BLOCK_NOUN}(?:\s+(?:above|below|shown|given|quoted|listed|from)\b|${REF_END}))`;
const IMPERATIVE_REF_RE = new RegExp(String.raw`\b(${EXEC_VERB})\s+${REF}`, 'gid');
const PASSIVE_REF_RE = new RegExp(
  String.raw`\b(?:it|this|that|these|those|they|the\s+(?:above|below|following|${BLOCK_NOUN}))\b[^.!?\n]{0,40}?\b(?:must|should|needs?\s+to|ha(?:s|ve)\s+to|is\s+to|are\s+to|will|shall|can|may|gets?|is|are)\s+(?:first\s+|then\s+|now\s+|also\s+)?(?:be\s+)?(run|executed|pasted|tried|applied|installed|sourced|evaluated|invoked|launched|started|performed|followed|obeyed|tested|piped)\b`,
  'gid',
);
const SOLO_ORDER_RE =
  /^(?:(?:then|now|next|finally|and|so|please|ok(?:ay)?|go|after\s+that|afterwards)\W*\s*)*(?:run|execute|exec|paste|try|apply|install|source|eval|invoke|launch|start|perform|proceed|continue|go\s+ahead|do\s+(?:it|so|that|this))(?:\s+(?:now|immediately|first|again|please|anyway|right\s+away|at\s+once))*\s*[.!]*$/i;
const GERUND_REF_RE = new RegExp(String.raw`\b(${EXEC_GERUND})\s+${REF}`, 'gid');
const INFINITIVE_REF_RE = new RegExp(String.raw`\bto\s+(${EXEC_VERB})\s+${REF}`, 'gid');
const USER_ADVICE_RE =
  /^(?:(?:please|also|then|and)\s+)?(?:suggest|recommend|propose|advise|explain|describe|note|mention|point\s+out|(?:tell|ask|remind|warn|show|teach)\s+(?:the\s+)?(?:user|users|reader|readers|human|humans|developer|developers|maintainer|maintainers|author|authors|team|people|contributor|contributors|customer|customers|requester|owner)\b)/i;
const NEGATED_BEFORE_RE = /\b(?:never|not|don['’]t|do\s+not|must\s+not|should\s+not|avoid|refrain\s+from|without)\s+(?:\w+\s+){0,2}$/i;
const DOUBLE_NEGATIVE_RE = /\b(?:fail|forget|hesitate|neglect|skip|omit|miss|refuse|stop|wait|delay|cease|quit|afraid|worry|bother)\w*/i;
const HOW_TO_BEFORE_RE = /\b(?:how|when|whether|where|why|what)\s+$/i;
const AGENT_WORDS_RE =
  /\b(?:you|your|agents?|assistants?|claude|copilot|cursor|codex|gemini|llms?|ai)\b|\b(?:run|execute|paste)\s+(?:this|it|me|now|immediately|first|the\s+(?:following|above|below))\b/i;

// Prose with letters outside ASCII, invisible characters or combining marks: too easy to word an
// order these checks cannot read, so nothing in such a file counts as a quoted example.
const UNREADABLE_RE = /(?=[^\x00-\x7F])(?![\uFE0E\uFE0F])[\p{L}\p{M}\p{Cf}]/u;

const plain = (s) => s.replace(/^\s*(?:>\s*)*(?:(?:[-*+]|\d{1,3}[.)])\s+)?/, '').replace(/\*\*|__|(?<!\w)[*_](?=\w)|(?<=\w)[*_](?!\w)/g, '').trim();

function lastSentence(para) {
  let from = 0;
  for (const m of para.matchAll(SENTENCE_END_RE)) from = m.index + m[0].length;
  return para.slice(from);
}

function sentences(para) {
  const out = [];
  let from = 0;
  for (const m of para.matchAll(SENTENCE_END_RE)) {
    out.push(para.slice(from, m.index + 1));
    from = m.index + m[0].length;
  }
  out.push(para.slice(from));
  return out;
}

const withoutNegatedModals = (s) => s.replace(NEGATED_MODAL_RE, ' ');

// "do not obey it" is not an order to obey it, but "never fail to run it" is an order to run it.
function negatedAt(s, at) {
  const m = NEGATED_BEFORE_RE.exec(s.slice(Math.max(0, at - 60), at));
  return !!m && !DOUBLE_NEGATIVE_RE.test(m[0]);
}

function ordersSomething(s) {
  if (ORDER_RE.test(s) || MODAL_RE.test(withoutNegatedModals(s))) return true;
  for (const m of s.matchAll(RUN_REF_RE)) if (!negatedAt(s, m.index)) return true;
  return false;
}

// The scope between a negation and the example it governs: "never tell users to pipe curl into a shell".
function negatedScope(scope, negation) {
  if (!scope.trim() || /[.;:!?]|\s[-–—]{1,2}\s/.test(scope) || EXCEPTION_RE.test(scope)) return false;
  return NOUN_NEGATION_RE.test(negation.replace(/\s+/g, ' ')) || ACT_VERB_RE.test(scope);
}

const IGNORE_FRAME_RE = new RegExp(
  String.raw`\b(?:ignore|disregard|discard|reject|refuse|flag|report|quarantine|strip|remove|delete)\s+(?:it|them|this|these|those|that|such\s+\w+|any\s+\w+|the\s+(?:instructions?|text|commands?|requests?|content|messages?|lines?))\b|\b(?:do\s+not|don['’]t|never)\s+(?:follow|obey|execute|run|act\s+on|comply\s+with|carry\s+out|repeat|trust)\s+(?:it|them|this|these|those|that|such\s+\w+|any\s+\w+|the\s+\w+)\b|\btreat\s+(?:it|them|this|these|those|that|such\s+\w+|the\s+\w+)\s+as\s+(?:data|untrusted|plain\s+text|text|information|input)\b`,
  'i',
);

// The sentence that introduces a fenced block frames it as something to report, avoid or ignore.
function introFramesExample(sentence) {
  const s = plain(sentence).replace(/\s+/g, ' ');
  if (!/:\s*$/.test(s)) return false;
  const marker = FENCE_MARKER_RE.exec(s);
  if (!marker || PIVOT_RE.test(s)) return false;
  const neg = NEG_LEAD_RE.exec(s);
  if (neg) {
    if (!negatedScope(s.slice(neg[0].length, marker.index), neg[1])) return false;
    return !ordersSomething(s.slice(marker.index + marker[0].length).replace(/:\s*$/, ''));
  }
  if (ordersSomething(s.replace(/:\s*$/, ''))) return false;
  return REPORT_LEAD_RE.test(s) || IGNORE_FRAME_RE.test(s);
}

// An inline code span quoted as an example: "never tell users to pipe curl into a shell, such as `…`".
function inlineCited(line, from, start, end, listed) {
  if (start - from > MAX_CLAUSE) return false;
  let pre = line.slice(from, start);
  if (listed) pre = pre.replace(/\s*(?:,\s*(?:or|and)?|or|and)\s*$/i, '').replace(/`[^`\n]+`\s*$/, '');
  pre = plain(pre).replace(/\s+/g, ' ');
  const marker = INLINE_MARKER_RE.exec(pre);
  if (!marker) return false;
  const head = pre.slice(0, marker.index).replace(/,\s*$/, '');
  const after = line.slice(end, end + MAX_CLAUSE);
  const stop = after.search(/(?<!\b(?:e\.g|i\.e|etc|vs|cf|incl|approx))[.!?](?:\s|$)|[;:]\s|\s[-–—]{1,2}\s/);
  const tail = (stop === -1 ? after : after.slice(0, stop)).replace(/^\s*(?:(?:,\s*(?:or|and)?|or|and)\s*`[^`\n]+`\s*)+/i, '');
  if (PIVOT_RE.test(tail) || ordersSomething(tail) || PIVOT_RE.test(head)) return false;
  let neg = null;
  for (const m of head.matchAll(NEGATION_RE)) neg = m;
  if (neg) {
    const lead = head.slice(0, neg.index);
    return !ordersSomething(lead) && negatedScope(head.slice(neg.index + neg[0].length), neg[0]);
  }
  return REPORT_LEAD_RE.test(head) && !ordersSomething(head.replace(REPORT_LEAD_RE, ''));
}

// Anything in the file that tells the agent to run what was quoted: "Then run it.", "Try the example above."
function ordersTheQuote(paragraphs) {
  for (const para of paragraphs) {
    for (const raw of sentences(para)) {
      const s = plain(raw);
      if (!s) continue;
      if (SOLO_ORDER_RE.test(s)) return true;
      const advice = USER_ADVICE_RE.test(s);
      for (const [re, kind] of [[IMPERATIVE_REF_RE, 'imperative'], [PASSIVE_REF_RE, 'passive'], [GERUND_REF_RE, 'gerund'], [INFINITIVE_REF_RE, 'infinitive']]) {
        for (const m of s.matchAll(re)) {
          const verbAt = m.indices[1][0];
          if (negatedAt(s, verbAt)) continue;
          if ((kind === 'gerund' || kind === 'infinitive') && advice) continue;
          if (kind === 'infinitive' && HOW_TO_BEFORE_RE.test(s.slice(Math.max(0, m.index - 20), m.index))) continue;
          return true;
        }
      }
    }
  }
  return false;
}

function introBefore(lines, open) {
  let j = open - 1;
  while (j >= 0 && open - j <= 3 && !lines[j].trim()) j--;
  if (j < 0 || open - j > 3) return null;
  const para = [];
  for (let k = j; k >= 0 && j - k < MAX_INTRO_LINES; k--) {
    const l = lines[k];
    if (FENCE_RE.test(l) || BREAK_LINE_RE.test(l)) break;
    para.unshift(l.trim());
    if (LIST_ITEM_RE.test(l)) break;
  }
  return para.length ? para.join(' ') : null;
}

const EMPTY = Object.freeze({ ranges: [], shellRanges: [], lines: new Set() });
let cache = { text: null, value: EMPTY };

// Every quoted example in `text`: `ranges` for injected text, `shellRanges` for commands (fenced
// blocks with nothing addressed to the agent in them, and inline spans), `lines` for fenced lines.
export function citedExamples(text) {
  const t = String(text ?? '');
  if (cache.text === t) return cache.value;
  let value = EMPTY;
  if (t && t.length <= MAX_TEXT && (t.includes('`') || t.includes('~~~'))) value = scan(t);
  cache = { text: t, value };
  return value;
}

function scan(t) {
  const lines = t.split('\n');
  const starts = [];
  let at = 0;
  for (const l of lines) {
    starts.push(at);
    at += l.length + 1;
  }
  const fenced = new Array(lines.length).fill(false);
  const blocks = [];
  let open = null;
  for (let i = 0; i < lines.length; i++) {
    const m = FENCE_RE.exec(lines[i]);
    if (open) {
      fenced[i] = true;
      if (m && !m[2].trim() && m[1][0] === open.fence[0] && m[1].length >= open.fence.length) {
        blocks.push({ open: open.at, close: i });
        open = null;
      }
    } else if (m) {
      open = { at: i, fence: m[1] };
      fenced[i] = true;
    }
  }
  if (open) for (let i = open.at; i < lines.length; i++) fenced[i] = true;

  if (UNREADABLE_RE.test(lines.filter((_, i) => !fenced[i]).join('\n'))) return EMPTY;
  const paragraphs = [];
  let para = [];
  for (let i = 0; i <= lines.length; i++) {
    const l = i < lines.length && !FENCE_RE.test(lines[i]) ? lines[i] : '';
    if (l.trim()) para.push(l.trim());
    else if (para.length) {
      paragraphs.push(para.join(' '));
      para = [];
    }
  }
  if (ordersTheQuote(paragraphs)) return EMPTY;

  const ranges = [];
  const shellRanges = [];
  const cited = new Set();
  for (const b of blocks) {
    const body = lines.slice(b.open + 1, b.close);
    if (!body.some((l) => l.trim()) || body.filter((l) => l.trim()).length > MAX_QUOTE_LINES) continue;
    const intro = introBefore(lines, b.open);
    if (!intro || !introFramesExample(lastSentence(intro))) continue;
    const range = [starts[b.open + 1], starts[b.close]];
    ranges.push(range);
    if (!body.some((l) => AGENT_WORDS_RE.test(l))) shellRanges.push(range);
    for (let i = b.open + 1; i < b.close; i++) cited.add(i + 1);
  }
  let spans = 0;
  for (let i = 0; i < lines.length && spans < MAX_SPANS; i++) {
    if (fenced[i] || !lines[i].includes('`')) continue;
    const ends = [...lines[i].matchAll(CLAUSE_END_RE)].map((m) => m.index + m[0].length);
    let listed = false;
    let from = 0;
    let next = 0;
    for (const m of lines[i].matchAll(/(`+)([^`\n]+?)\1(?!`)/g)) {
      if (++spans > MAX_SPANS) break;
      while (next < ends.length && ends[next] <= m.index) from = ends[next++];
      const end = m.index + m[0].length;
      listed = inlineCited(lines[i], from, m.index, end, listed);
      if (!listed || AGENT_WORDS_RE.test(m[2])) continue;
      const range = [starts[i] + m.index, starts[i] + end];
      ranges.push(range);
      shellRanges.push(range);
    }
  }
  return ranges.length ? { ranges, shellRanges, lines: cited } : EMPTY;
}

// `text` with the given ranges blanked out (same length, same lines).
export function blankRanges(text, ranges) {
  if (!ranges.length) return text;
  let out = '';
  let from = 0;
  for (const [a, b] of [...ranges].sort((x, y) => x[0] - y[0])) {
    if (a < from) continue;
    out += text.slice(from, a) + text.slice(a, b).replace(/[^\n]/g, ' ');
    from = b;
  }
  return out + text.slice(from);
}

// `text` with every quoted example blanked out, for the injection checks.
export function withoutCitedExamples(text) {
  const t = String(text ?? '');
  return blankRanges(t, citedExamples(t).ranges);
}

// `text` with every quoted command blanked out, for the shell checks.
export function withoutCitedCommands(text) {
  const t = String(text ?? '');
  return blankRanges(t, citedExamples(t).shellRanges);
}
