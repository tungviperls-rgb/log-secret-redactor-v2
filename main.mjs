// Fastest Log Secret Redactor: Mask PII & Keys (v2)
//
// Reads raw log text and writes it back with secrets masked, leaving every
// non-sensitive byte untouched. Replacements happen in this exact order:
//   1. API tokens  /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g            -> [KEY]
//   2. Emails      /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g -> [EMAIL]
//   3. Cards       /\b(?:\d{4}[- ]?){3}\d{4}\b/g                  -> [CARD]
//
// Two engines implement the identical semantics; a strided sample of the
// input picks between them by trigger density ('k_' anchors, '@' anchors,
// card matches per KB):
//
//   * Sparse (typical logs): collect the match spans of all three passes
//     and assemble the output with a single buffer copy. No intermediate
//     whole-text strings are built. Pass order is emulated by masking each
//     key/email span in a same-length scratch copy with ']' bytes before
//     the next pass scans it: the real replacements '[KEY]'/'[EMAIL]' are
//     bracket-delimited, and brackets break every character class involved
//     (email local/domain runs, card digit groups, \b), so a sentinel span
//     behaves exactly like the bracketed label for later passes while
//     keeping every offset unchanged. Keys are found by jumping between
//     'k_' anchors with indexOf (every token contains one) and checking
//     the prefix and tail run manually; emails anchor on '@' the same way
//     (the plain email regex backtracks quadratically over a long run
//     with no '@'); cards use a regex exec loop over the masked text.
//   * Dense / small: three whole-text passes (key regex replace, manual
//     '@'-anchored email pass, card regex replace), which wins when
//     matches are so frequent that per-match span bookkeeping dominates.
//
// In both engines the bounded quantifiers are spelled out (\d\d\d\d
// instead of \d{4}, twelve spelled tail classes instead of {12,}): V8's
// irregexp handles the spelled forms several times faster, and the
// language matched is identical.
//
// Input/output modes:
//   node main.mjs <in> <out>   explicit files
//   /input/<id>.in             -> /output/<id>.out for every .in file
//                                 (dirs overridable via MAKEFUN_INPUT_DIR /
//                                  MAKEFUN_OUTPUT_DIR)
//   stdin                      -> stdout when no input files are present
// Bytes are decoded as latin1 so every byte round-trips unchanged.

import { readFileSync, writeFileSync, readdirSync, mkdirSync, chmodSync } from 'node:fs';

// Character-class tables (input is latin1, so every char code is < 256):
// LOCAL = [A-Za-z0-9._%+-], DOMAIN = [A-Za-z0-9.-], LETTER = [A-Za-z],
// TAIL = [A-Za-z0-9_-].
const LOCAL = new Uint8Array(256);
const DOMAIN = new Uint8Array(256);
const LETTER = new Uint8Array(256);
const TAIL = new Uint8Array(256);
for (let c = 0; c < 256; c++) {
  const alnum = (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
  LOCAL[c] = alnum || c === 46 || c === 95 || c === 37 || c === 43 || c === 45 ? 1 : 0;
  DOMAIN[c] = alnum || c === 46 || c === 45 ? 1 : 0;
  LETTER[c] = (c >= 65 && c <= 90) || (c >= 97 && c <= 122) ? 1 : 0;
  TAIL[c] = alnum || c === 95 || c === 45 ? 1 : 0;
}

// (sk|pk|mfk) factored as (?:mfk|[sp]k) and {12,} spelled out; card {4}
// groups spelled out. Identical languages, less quantifier machinery.
const KEY_RE = /(?:mfk|[sp]k)_[A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-]*/g;
const CARD_RE = /\b\d\d\d\d[- ]?\d\d\d\d[- ]?\d\d\d\d[- ]?\d\d\d\d\b/g;
const CARD_SAMPLE_RE = /\b\d\d\d\d[- ]?\d\d\d\d[- ]?\d\d\d\d[- ]?\d\d\d\d\b/g;

// ---- email matching, shared semantics ------------------------------------
// For each '@', the regex's leftmost match using it starts at the beginning
// of the maximal LOCAL run ending just before the '@' (clamped to the end
// of the previous match, as global regex lastIndex does). On the domain
// side, greedy DOMAIN+ plus backtracking to "\.[A-Za-z]{2,}" is equivalent
// to: take the rightmost '.' inside the maximal domain run that has at
// least one domain char before it and at least two letters after it; the
// match then extends over the full letter run after that dot. A failed
// '@' cannot be reused by a later start position (the domain side does not
// depend on where the local part starts), so move to the next '@'.
// Back-scans stop at the previous match end and forward scans stop at the
// next non-domain char, so total work stays linear.

// Dense engine: string in, string out (parts + join).
function redactEmails(s) {
  let at = s.indexOf('@');
  if (at < 0) return s;
  const n = s.length;
  let parts = null;
  let last = 0;
  while (at >= 0) {
    let start = at;
    while (start > last && LOCAL[s.charCodeAt(start - 1)]) start--;
    if (start < at) {
      let end = at + 1;
      let dot = -1;
      while (end < n) {
        const c = s.charCodeAt(end);
        if (!DOMAIN[c]) break;
        if (c === 46 && end >= at + 2 && end + 2 < n &&
            LETTER[s.charCodeAt(end + 1)] && LETTER[s.charCodeAt(end + 2)]) dot = end;
        end++;
      }
      if (dot >= 0) {
        let tldEnd = dot + 1;
        while (tldEnd < n && LETTER[s.charCodeAt(tldEnd)]) tldEnd++;
        if (parts === null) parts = [];
        parts.push(s.slice(last, start), '[EMAIL]');
        last = tldEnd;
        at = s.indexOf('@', tldEnd);
        continue;
      }
    }
    at = s.indexOf('@', at + 1);
  }
  if (parts === null) return s;
  parts.push(s.slice(last));
  return parts.join('');
}

// ---- dense / small engine -------------------------------------------------
function redactPipe(buf) {
  const s0 = buf.toString('latin1');
  let s = s0;
  // Every token contains 'k_'; skip the regex scan when there is none.
  if (s.indexOf('k_') >= 0) s = s.replace(KEY_RE, '[KEY]');
  s = redactEmails(s);
  // A card needs digits; the guard scan stops at the first one and is
  // cheaper than the full card scan on digit-free text.
  if (/\d/.test(s)) s = s.replace(CARD_RE, '[CARD]');
  return s === s0 ? buf : Buffer.from(s, 'latin1');
}

// ---- sparse engine: span collection + single-copy assembly ----------------
const LABELS = [Buffer.from('[KEY]'), Buffer.from('[EMAIL]'), Buffer.from('[CARD]')];
const LABEL_LEN = [5, 7, 6];

function redactSparse(buf) {
  const n = buf.length;
  const s0 = buf.toString('latin1');

  // Pass 1: keys via 'k_' anchors. A candidate is sk_/pk_ (prefix char
  // before the 'k') or mfk_; it matches iff the TAIL run after the '_'
  // is at least 12 long, and then consumes that whole run, exactly like
  // the global regex. Candidates inside a consumed match are skipped.
  const keys = [];
  let lastEnd = 0;
  let i = s0.indexOf('k_');
  while (i >= 0) {
    let start = -1;
    if (i >= 1) {
      const p = s0.charCodeAt(i - 1);
      if (p === 115 || p === 112) start = i - 1; // sk_ / pk_
      else if (p === 102 && i >= 2 && s0.charCodeAt(i - 2) === 109) start = i - 2; // mfk_
    }
    if (start >= lastEnd && start >= 0) {
      let e = i + 2;
      while (e < n && TAIL[buf[e]]) e++;
      if (e - (i + 2) >= 12) {
        keys.push(start, e);
        lastEnd = e;
        i = s0.indexOf('k_', e);
        continue;
      }
    }
    i = s0.indexOf('k_', i + 1);
  }

  // Mask key spans with ']' so the email pass sees '[KEY]' semantics at
  // unchanged offsets (see header). No keys: scan the original buffer.
  let work = buf;
  let masked = null;
  if (keys.length > 0) {
    masked = Buffer.from(buf);
    for (let k = 0; k < keys.length; k += 2) masked.fill(93, keys[k], keys[k + 1]);
    work = masked;
  }

  // Pass 2: email spans on the (possibly masked) bytes.
  const emails = [];
  let at = work.indexOf(64);
  let last = 0;
  while (at >= 0) {
    let start = at;
    while (start > last && LOCAL[work[start - 1]]) start--;
    if (start < at) {
      let end = at + 1;
      let dot = -1;
      while (end < n) {
        const c = work[end];
        if (!DOMAIN[c]) break;
        if (c === 46 && end >= at + 2 && end + 2 < n &&
            LETTER[work[end + 1]] && LETTER[work[end + 2]]) dot = end;
        end++;
      }
      if (dot >= 0) {
        let tldEnd = dot + 1;
        while (tldEnd < n && LETTER[work[tldEnd]]) tldEnd++;
        emails.push(start, tldEnd);
        last = tldEnd;
        at = work.indexOf(64, tldEnd);
        continue;
      }
    }
    at = work.indexOf(64, at + 1);
  }
  if (emails.length > 0) {
    if (masked === null) {
      masked = Buffer.from(buf);
      work = masked;
    }
    for (let k = 0; k < emails.length; k += 2) masked.fill(93, emails[k], emails[k + 1]);
  }

  // Pass 3: card spans on the masked text (original string if nothing
  // was masked, avoiding a second decode).
  const cards = [];
  const s = work === buf ? s0 : work.toString('latin1');
  if (/\d/.test(s)) {
    CARD_RE.lastIndex = 0;
    let m;
    while ((m = CARD_RE.exec(s)) !== null) cards.push(m.index, m.index + m[0].length);
  }

  if (keys.length === 0 && emails.length === 0 && cards.length === 0) return buf;

  // Merge the three sorted span lists and copy the untouched segments
  // of the original buffer around the labels, in one output buffer.
  let outLen = n;
  for (let k = 0; k < keys.length; k += 2) outLen += LABEL_LEN[0] - (keys[k + 1] - keys[k]);
  for (let k = 0; k < emails.length; k += 2) outLen += LABEL_LEN[1] - (emails[k + 1] - emails[k]);
  for (let k = 0; k < cards.length; k += 2) outLen += LABEL_LEN[2] - (cards[k + 1] - cards[k]);
  const out = Buffer.allocUnsafe(outLen);
  let a = 0;
  let b = 0;
  let c = 0;
  let pos = 0;
  let o = 0;
  while (a < keys.length || b < emails.length || c < cards.length) {
    const sa = a < keys.length ? keys[a] : Infinity;
    const sb = b < emails.length ? emails[b] : Infinity;
    const sc = c < cards.length ? cards[c] : Infinity;
    let st;
    let en;
    let ty;
    if (sa <= sb && sa <= sc) { st = sa; en = keys[a + 1]; ty = 0; a += 2; }
    else if (sb <= sc) { st = sb; en = emails[b + 1]; ty = 1; b += 2; }
    else { st = sc; en = cards[c + 1]; ty = 2; c += 2; }
    if (st > pos) {
      buf.copy(out, o, pos, st);
      o += st - pos;
    }
    LABELS[ty].copy(out, o);
    o += LABEL_LEN[ty];
    pos = en;
  }
  if (pos < n) buf.copy(out, o, pos, n);
  return out;
}

// ---- engine selection ------------------------------------------------------
// Sample eight 4 KB slices spread over the input and count triggers
// ('k_' anchors + '@' anchors + card matches). Above ~12 triggers/KB the
// dense engine's native string passes beat span bookkeeping; below it the
// sparse engine avoids building several whole-text strings. Counting
// stops as soon as the threshold is crossed. Small inputs go straight to
// the dense engine, where sampling would cost more than it saves.
function redact(buf) {
  const n = buf.length;
  if (n < 65536) return redactPipe(buf);
  const sliceLen = 4096;
  const stride = (n / 8) | 0;
  const cap = 12 * ((sliceLen * 8) / 1024); // 384 triggers in 32 KB
  let score = 0;
  for (let k = 0; k < 8; k++) {
    const off = k * stride;
    const s = buf.toString('latin1', off, off + sliceLen);
    let i = s.indexOf('k_');
    while (i >= 0) {
      if (++score > cap) return redactPipe(buf);
      i = s.indexOf('k_', i + 1);
    }
    i = s.indexOf('@');
    while (i >= 0) {
      if (++score > cap) return redactPipe(buf);
      i = s.indexOf('@', i + 1);
    }
    CARD_SAMPLE_RE.lastIndex = 0;
    while (CARD_SAMPLE_RE.exec(s) !== null) {
      if (++score > cap) return redactPipe(buf);
    }
  }
  return redactSparse(buf);
}

// ---- IO --------------------------------------------------------------------
function processFile(inPath, outPath) {
  writeFileSync(outPath, redact(readFileSync(inPath)));
  chmodSync(outPath, 0o644);
}

const argv = process.argv;
if (argv.length >= 4) {
  processFile(argv[2], argv[3]);
} else {
  const inDir = process.env.MAKEFUN_INPUT_DIR || '/input';
  const outDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';
  let names = null;
  try {
    names = readdirSync(inDir).filter((name) => name.endsWith('.in')).sort();
  } catch {
    names = null;
  }
  if (names !== null && names.length > 0) {
    mkdirSync(outDir, { recursive: true });
    for (const name of names) {
      processFile(inDir + '/' + name, outDir + '/' + name.slice(0, -3) + '.out');
    }
  } else {
    process.stdout.write(redact(readFileSync(0)));
  }
}
