// Minimal, dependency-free YAML-subset frontmatter parser (scalars, lists, flow lists,
// block scalars, nested maps). Not a full YAML parser: it is deliberately conservative
// and records duplicate keys because parser differentials are a metadata attack surface.
import { splitLines } from './util.mjs';

function scalar(s) {
  s = s.trim();
  if ((s.startsWith('"') && s.endsWith('"') && s.length >= 2) || (s.startsWith("'") && s.endsWith("'") && s.length >= 2)) return s.slice(1, -1);
  if (s.startsWith('[') && s.endsWith(']')) {
    const inner = s.slice(1, -1).trim();
    if (!inner) return [];
    const parts = []; let cur = ''; let depth = 0; let q = null;
    for (const ch of inner) {
      if (q) { cur += ch; if (ch === q) q = null; continue; }
      if (ch === '"' || ch === "'") { q = ch; cur += ch; continue; }
      if (ch === '(' || ch === '[') depth++;
      if (ch === ')' || ch === ']') depth--;
      if (ch === ',' && depth === 0) { parts.push(cur); cur = ''; continue; }
      cur += ch;
    }
    parts.push(cur);
    return parts.map((p) => scalar(p)).filter((p) => p !== '');
  }
  if (s === 'true') return true;
  if (s === 'false') return false;
  return s.replace(/\s+#.*$/, '');
}

function parse(items, state) {
  function parseList(its, i, indent) {
    const arr = [];
    const n = its.length;
    for (;;) {
      while (i < n && its[i].blank) i++;
      if (i >= n || its[i].indent !== indent || !/^-(\s|$)/.test(its[i].text)) break;
      const rest = its[i].text.replace(/^-\s*/, '');
      if (/^[A-Za-z0-9_-]+:(\s|$)/.test(rest)) {
        // "- key: value" starts a map nested one level deeper
        const sub = [{ ...its[i], text: rest, indent: indent + 2 }];
        let j = i + 1;
        while (j < n && (its[j].blank || its[j].indent > indent)) { sub.push(its[j]); j++; }
        arr.push(parseMap(sub, 0, indent + 2)[0]);
        i = j;
      } else { arr.push(scalar(rest)); i++; }
    }
    return [arr, i];
  }

  function parseMap(its, i, indent, top = false) {
    const obj = {};
    const n = its.length;
    for (;;) {
      while (i < n && its[i].blank) i++;
      if (i >= n || its[i].indent < indent) break;
      if (its[i].indent > indent) { i++; continue; }
      const m = /^("[^"]*"|'[^']*'|[^:\s'"#-][^:]*?):(?:\s+(.*))?$/.exec(its[i].text);
      if (!m) { i++; continue; }
      const key = m[1].trim().replace(/^(["'])(.*)\1$/, '$2');
      const rest = (m[2] ?? '').trim();
      if (top) { if (key in obj) state.dupKeys.push(key); state.keyLine[key] = its[i].ln; }
      i++;
      if (rest === '') {
        let k = i;
        while (k < n && its[k].blank) k++;
        if (k < n && its[k].indent > indent) {
          [obj[key], i] = /^-(\s|$)/.test(its[k].text) ? parseList(its, k, its[k].indent) : parseMap(its, k, its[k].indent);
        } else if (k < n && its[k].indent === indent && /^-(\s|$)/.test(its[k].text)) {
          [obj[key], i] = parseList(its, k, indent);
        } else obj[key] = '';
      } else if (/^[|>][+-]?$/.test(rest)) {
        const lines = [];
        while (i < n && (its[i].blank || its[i].indent > indent)) { lines.push(its[i].blank ? '' : its[i].raw.trim()); i++; }
        obj[key] = (rest[0] === '>' ? lines.join(' ') : lines.join('\n')).trim();
      } else obj[key] = scalar(rest);
    }
    return [obj, i];
  }
  return parseMap(items, 0, 0, true)[0];
}

/**
 * @param {string} text
 * @returns {{present:boolean, data:Record<string,any>, endLine:number, error:string|null, dupKeys:string[], keyLine:Record<string,number>}}
 */
export function parseFrontmatter(text) {
  const state = { dupKeys: [], keyLine: {} };
  const lines = splitLines(text.replace(/^\u{FEFF}/u, ''));
  if (!lines.length || lines[0].trim() !== '---') return { present: false, data: {}, endLine: 0, error: null, ...state };
  let end = -1;
  for (let i = 1; i < lines.length; i++) if (lines[i].trim() === '---' || lines[i].trim() === '...') { end = i; break; }
  if (end === -1) return { present: true, data: {}, endLine: lines.length, error: 'unterminated', ...state };
  const items = [];
  for (let i = 1; i < end; i++) {
    const raw = lines[i];
    const trimmed = raw.trim();
    if (trimmed === '') { items.push({ blank: true, raw, ln: i + 1, indent: 0, text: '' }); continue; }
    if (trimmed.startsWith('#')) continue;
    items.push({ blank: false, raw, ln: i + 1, indent: raw.length - raw.trimStart().length, text: trimmed });
  }
  let data = {};
  let error = null;
  try { data = parse(items, state); } catch (e) { error = `parse-error: ${e.message}`; }
  return { present: true, data, endLine: end + 1, error, ...state };
}
