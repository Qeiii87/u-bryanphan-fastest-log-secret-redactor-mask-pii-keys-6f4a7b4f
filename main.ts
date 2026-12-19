// Fastest Log Secret Redactor: Mask PII & Keys
//
// Reads the single log file in /input/<id>.in and writes the sanitized
// text to /output/<id>.out, byte for byte apart from the replacements.
// (If /input does not exist, reads stdin and writes stdout, which is how
// the brief's sample check pipes the program.)
//
// The three replacements run in the brief's exact order, each pass seeing
// the text the previous pass produced:
//   1. /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g            -> [KEY]
//   2. /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g -> [EMAIL]
//   3. /\b(?:\d{4}[- ]?){3}\d{4}\b/g                -> [CARD]
//
// Speed notes:
// - The file is decoded as latin1, so one byte is one code unit and every
//   non-ASCII byte (>= 0x80) is a non-word character that no pattern can
//   take, exactly as the multi-byte UTF-8 sequences behave under these
//   ASCII-only patterns. Writing back as latin1 restores every untouched
//   byte, and the decode/encode round trip is far cheaper than UTF-8.
// - Pass 2 is the expensive one as a regex (it retries the local-part
//   class at almost every position), so it is a hand scanner anchored on
//   '@' via indexOf. It reproduces the regex's leftmost, greedy match
//   exactly: for the first '@' that can form a match, the local part is
//   the maximal run of local characters ending at that '@' (a shorter
//   local part cannot change whether the domain matches), and the domain
//   ends at the rightmost dot that still has two or more letters after
//   it, which is where the greedy domain class backtracks to. After a
//   match, scanning resumes right after it; after a failed '@', the next
//   '@' is tried, and its local run may reach back into the failed
//   domain, just as the regex would find a match starting there.
// - Passes 1 and 3 stay as regex replaces, which V8 runs faster than a
//   per-character JavaScript loop; [\w-] is [A-Za-z0-9_-] spelled short
//   and the card groups are unrolled.

import { readFileSync, readdirSync, writeFileSync } from 'node:fs';

// Character classes for the email scanner, indexed by latin1 code unit.
const LOCAL = new Uint8Array(256); // [A-Za-z0-9._%+-]
const DOMAIN = new Uint8Array(256); // [A-Za-z0-9.-]
const LETTER = new Uint8Array(256); // [A-Za-z]
for (let c = 48; c <= 57; c++) LOCAL[c] = DOMAIN[c] = 1; // 0-9
for (let c = 65; c <= 90; c++) LOCAL[c] = DOMAIN[c] = LETTER[c] = 1; // A-Z
for (let c = 97; c <= 122; c++) LOCAL[c] = DOMAIN[c] = LETTER[c] = 1; // a-z
for (const ch of '._%+-') LOCAL[ch.charCodeAt(0)] = 1;
for (const ch of '.-') DOMAIN[ch.charCodeAt(0)] = 1;

// Replace every email match in `s` with [EMAIL], regex-exactly.
function redactEmails(s) {
  const n = s.length;
  let parts = null; // output pieces, allocated on the first match
  let last = 0; // start of the not-yet-copied span (end of last match)
  let pos = 0; // where the search for the next '@' resumes
  for (;;) {
    const at = s.indexOf('@', pos);
    if (at < 0) break;
    // Local part: maximal run of LOCAL characters ending at the '@',
    // never reaching back before the end of the previous match.
    let start = at;
    while (start > last && LOCAL[s.charCodeAt(start - 1)]) start--;
    if (start === at) {
      pos = at + 1; // no local part: this '@' cannot start a match
      continue;
    }
    // Domain: maximal run of DOMAIN characters after the '@'.
    let domEnd = at + 1;
    while (domEnd < n && DOMAIN[s.charCodeAt(domEnd)]) domEnd++;
    // The greedy domain class backtracks to the rightmost dot (with at
    // least one domain character before it) that is followed by two or
    // more letters; the match then takes every consecutive letter.
    let end = -1;
    for (let p = domEnd - 1; p > at + 1; p--) {
      if (
        s.charCodeAt(p) === 46 && // '.'
        p + 2 < n &&
        LETTER[s.charCodeAt(p + 1)] &&
        LETTER[s.charCodeAt(p + 2)]
      ) {
        end = p + 3;
        while (end < n && LETTER[s.charCodeAt(end)]) end++;
        break;
      }
    }
    if (end < 0) {
      pos = at + 1; // domain cannot match; try the next '@'
      continue;
    }
    if (parts === null) parts = [];
    parts.push(s.slice(last, start), '[EMAIL]');
    last = end;
    pos = end;
  }
  if (parts === null) return s;
  parts.push(s.slice(last));
  return parts.join('');
}

// The three passes, in the brief's order.
function redact(text) {
  const keyed = text.replace(/(sk|pk|mfk)_[\w-]{12,}/g, '[KEY]');
  const emailed = redactEmails(keyed);
  return emailed.replace(
    /\b\d\d\d\d[- ]?\d\d\d\d[- ]?\d\d\d\d[- ]?\d\d\d\d\b/g,
    '[CARD]',
  );
}

// Grading: the only file in /input is the test, answered in /output.
// The sample check instead pipes stdin, so fall back to that when
// there is no /input directory to read.
let names = null;
try {
  names = readdirSync('/input');
} catch {
  names = null;
}

if (names !== null && names.length > 0) {
  const name = names[0];
  const input = readFileSync('/input/' + name, 'latin1');
  const output = redact(input);
  writeFileSync('/output/' + name.replace(/\.in$/, '.out'), output, 'latin1');
} else {
  const input = readFileSync(0, 'latin1');
  writeFileSync(1, redact(input), 'latin1');
}
