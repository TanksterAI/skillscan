// Invisible / format code point classes, written as numeric ranges (never raw characters).
// Based on Unicode Default_Ignorable_Code_Point plus bidi controls and the tag block.

/** @typedef {{cls:string, id:string, severity:'info'|'low'|'medium'|'high', label:string, ranges:Array<[number,number]>}} HiddenClass */

/** @type {HiddenClass[]} */
export const HIDDEN_CLASSES = [
  { cls: 'bidi', id: 'HID-BIDI', severity: 'high', label: 'bidirectional control character (Trojan Source style reordering)',
    ranges: [[0x061c, 0x061c], [0x200e, 0x200f], [0x202a, 0x202e], [0x2066, 0x2069]] },
  { cls: 'tag', id: 'HID-TAG', severity: 'high', label: 'Unicode tag character (invisible ASCII smuggling)',
    ranges: [[0xe0000, 0xe007f]] },
  { cls: 'tag-other', id: 'HID-TAG', severity: 'high', label: 'code point in the U+E0000-E0FFF tag/variation block (invisible data channel)',
    ranges: [[0xe0080, 0xe00ff], [0xe01f0, 0xe0fff]] },
  { cls: 'vs-supplement', id: 'HID-VARIATION-SUPP', severity: 'medium', label: 'variation selector supplement (known data-hiding channel)',
    ranges: [[0xe0100, 0xe01ef]] },
  { cls: 'zero-width', id: 'HID-ZEROWIDTH', severity: 'medium', label: 'zero-width / invisible format character',
    ranges: [[0x180e, 0x180e], [0x200b, 0x200b], [0x2060, 0x2064], [0xfeff, 0xfeff]] },
  { cls: 'joiner', id: 'HID-JOINER', severity: 'low', label: 'zero-width joiner/non-joiner (legitimate in emoji and some scripts)',
    ranges: [[0x200c, 0x200d]] },
  { cls: 'variation-selector', id: 'HID-VARIATION', severity: 'low', label: 'variation selector (legitimate after emoji/CJK, otherwise invisible)',
    ranges: [[0xfe00, 0xfe0f]] },
  { cls: 'default-ignorable', id: 'HID-IGNORABLE', severity: 'medium', label: 'other Default_Ignorable code point (renders as nothing)',
    ranges: [
      [0x00ad, 0x00ad], [0x034f, 0x034f], [0x115f, 0x1160], [0x17b4, 0x17b5], [0x180b, 0x180d], [0x180f, 0x180f],
      [0x2065, 0x2065], [0x206a, 0x206f], [0x3164, 0x3164], [0xffa0, 0xffa0], [0xfff0, 0xfff8], [0xfff9, 0xfffb],
      [0x1bca0, 0x1bca3], [0x1d173, 0x1d17a]
    ] }
];

const flat = [];
for (const c of HIDDEN_CLASSES) for (const [lo, hi] of c.ranges) flat.push([lo, hi, c]);
flat.sort((a, b) => a[0] - b[0]);

/** @param {number} cp @returns {HiddenClass|null} */
export function classify(cp) {
  if (cp < 0xad) return null;
  for (const [lo, hi, c] of flat) { if (cp >= lo && cp <= hi) return c; if (lo > cp) break; }
  return null;
}
export const isHidden = (cp) => classify(cp) !== null;
