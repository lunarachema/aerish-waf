'use strict';
// ---------------------------------------------------------------------------
// Takes the certificates out of a text. A regular expression would search for an end
// again from every -----BEGIN and could stand still for seconds on a text of a few
// hundred kilobytes; this walks through the text once.
// ---------------------------------------------------------------------------
const BEGIN = '-----BEGIN CERTIFICATE-----';
const END = '-----END CERTIFICATE-----';
// More than any chain has. A list of authorities may be longer, so those pass no limit
// of their own; the size of their text is limited where they are read.
const MAX_CHAIN = 100;

// Every "-----BEGIN ... END-----" in the text, in order. Stops after max + 1, so that the
// caller can see that there are too many.
function pemBlocks(text, max = Infinity) {
  const s = String(text || ''); const out = [];
  for (let from = s.indexOf(BEGIN); from !== -1 && out.length <= max;) {
    const end = s.indexOf(END, from + BEGIN.length + 1);
    if (end === -1) break;
    out.push(s.slice(from, end + END.length));
    from = s.indexOf(BEGIN, end + END.length);
  }
  return out;
}

module.exports = { MAX_CHAIN, pemBlocks };
