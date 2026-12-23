// Safe, zero-dependency Markdown AST parser for Playground assistant output.
// Raw HTML is never parsed into HTML tags; every literal string is emitted as
// plain text and rendered through Svelte text interpolation (no `{@html}`).

export type TableAlign = 'left' | 'center' | 'right' | null;

export type MdInline =
  | { type: 'text'; value: string }
  | { type: 'code'; value: string }
  | { type: 'strong'; children: MdInline[] }
  | { type: 'em'; children: MdInline[] }
  | { type: 'del'; children: MdInline[] }
  | { type: 'link'; href: string; children: MdInline[] };

export interface MdListItem {
  blocks: MdBlock[];
}

export type MdBlock =
  | { type: 'heading'; level: 1 | 2 | 3 | 4 | 5 | 6; inlines: MdInline[] }
  | { type: 'paragraph'; inlines: MdInline[] }
  | { type: 'code'; lang: string; code: string }
  | { type: 'blockquote'; blocks: MdBlock[] }
  | { type: 'list'; ordered: boolean; start: number; items: MdListItem[] }
  | { type: 'table'; headers: MdInline[][]; alignments: TableAlign[]; rows: MdInline[][][] }
  | { type: 'hr' };

const SAFE_PROTOCOLS = new Set(['http:', 'https:', 'mailto:']);

export function safeHref(raw: string): string | null {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return null;
  }
  try {
    const parsed = new URL(trimmed);
    return SAFE_PROTOCOLS.has(parsed.protocol) ? parsed.href : null;
  } catch {
    return null;
  }
}

const HEADING_RE = /^(#{1,6})\s+(.+?)\s*#*$/;
const FENCE_RE = /^ {0,3}(`{3,}|~{3,})(.*)$/;
const HR_RE = /^ {0,3}(?:(?:\*\s*){3,}|(?:-\s*){3,}|(?:_\s*){3,})$/;
const QUOTE_RE = /^ {0,3}>\s?(.*)$/;
const UL_RE = /^(\s*)([-*+])\s+(.*)$/;
const OL_RE = /^(\s*)(\d+)\.\s+(.*)$/;

function isTableSeparator(line: string): TableAlign[] | null {
  const trimmed = line.trim();
  if (!trimmed.includes('|') && !trimmed.includes('-')) {
    return null;
  }
  const stripped = trimmed.replace(/^\|/, '').replace(/\|$/, '');
  const cells = stripped.split('|').map((cell) => cell.trim());
  if (cells.length === 0) {
    return null;
  }
  const alignments: TableAlign[] = [];
  for (const cell of cells) {
    if (!/^:?-{3,}:?$/.test(cell)) {
      return null;
    }
    const left = cell.startsWith(':');
    const right = cell.endsWith(':');
    if (left && right) {
      alignments.push('center');
    } else if (right) {
      alignments.push('right');
    } else if (left) {
      alignments.push('left');
    } else {
      alignments.push(null);
    }
  }
  return alignments;
}

function splitTableRow(line: string): string[] {
  const trimmed = line.trim().replace(/^\|/, '').replace(/\|$/, '');
  const cells: string[] = [];
  let current = '';
  for (let i = 0; i < trimmed.length; i += 1) {
    if (trimmed[i] === '\\' && trimmed[i + 1] === '|') {
      current += '|';
      i += 1;
    } else if (trimmed[i] === '|') {
      cells.push(current.trim());
      current = '';
    } else {
      current += trimmed[i];
    }
  }
  cells.push(current.trim());
  return cells;
}

function isBlockStart(lines: string[], index: number): boolean {
  const line = lines[index];
  if (line.trim().length === 0) {
    return true;
  }
  if (FENCE_RE.test(line) || HEADING_RE.test(line) || HR_RE.test(line) || QUOTE_RE.test(line)) {
    return true;
  }
  if (UL_RE.test(line) || OL_RE.test(line)) {
    return true;
  }
  if (line.includes('|') && index + 1 < lines.length && isTableSeparator(lines[index + 1]) !== null) {
    return true;
  }
  return false;
}

export function parseMarkdown(source: string): MdBlock[] {
  if (source.length === 0) {
    return [];
  }
  const lines = source.replace(/\r\n?/g, '\n').split('\n');
  return parseBlocks(lines, 0, lines.length);
}

function parseBlocks(lines: string[], start: number, end: number): MdBlock[] {
  const blocks: MdBlock[] = [];
  let i = start;

  while (i < end) {
    const line = lines[i];
    if (line.trim().length === 0) {
      i += 1;
      continue;
    }

    // Fenced code block (unclosed fences extend to EOF for live streaming).
    const fence = FENCE_RE.exec(line);
    if (fence) {
      const marker = fence[1];
      const markerChar = marker[0];
      const lang = fence[2].trim().split(/\s+/)[0] ?? '';
      const closeRe = new RegExp(`^ {0,3}${markerChar}{${marker.length},}\\s*$`);
      const codeLines: string[] = [];
      i += 1;
      while (i < end && !closeRe.test(lines[i])) {
        codeLines.push(lines[i]);
        i += 1;
      }
      if (i < end) {
        i += 1;
      }
      blocks.push({ type: 'code', lang, code: codeLines.join('\n') });
      continue;
    }

    // Heading
    const heading = HEADING_RE.exec(line);
    if (heading) {
      const level = heading[1].length as 1 | 2 | 3 | 4 | 5 | 6;
      blocks.push({ type: 'heading', level, inlines: parseInlines(heading[2]) });
      i += 1;
      continue;
    }

    // Table (header + separator row)
    if (line.includes('|') && i + 1 < end) {
      const alignments = isTableSeparator(lines[i + 1]);
      if (alignments !== null) {
        const rawHeaders = splitTableRow(line);
        const colCount = Math.max(rawHeaders.length, alignments.length);
        const headers = Array.from({ length: colCount }, (_, col) => parseInlines(rawHeaders[col] ?? ''));
        const paddedAligns: TableAlign[] = Array.from({ length: colCount }, (_, col) => alignments[col] ?? null);
        i += 2;
        const rows: MdInline[][][] = [];
        while (i < end && lines[i].trim().length > 0 && lines[i].includes('|')) {
          const rawCells = splitTableRow(lines[i]);
          rows.push(Array.from({ length: colCount }, (_, col) => parseInlines(rawCells[col] ?? '')));
          i += 1;
        }
        blocks.push({ type: 'table', headers, alignments: paddedAligns, rows });
        continue;
      }
    }

    // Horizontal rule
    if (HR_RE.test(line)) {
      blocks.push({ type: 'hr' });
      i += 1;
      continue;
    }

    // Blockquote
    if (QUOTE_RE.test(line)) {
      const quoted: string[] = [];
      while (i < end) {
        const m = QUOTE_RE.exec(lines[i]);
        if (!m) {
          break;
        }
        quoted.push(m[1]);
        i += 1;
      }
      blocks.push({ type: 'blockquote', blocks: parseBlocks(quoted, 0, quoted.length) });
      continue;
    }

    // List (ordered or unordered)
    const ulMatch = UL_RE.exec(line);
    const olMatch = ulMatch ? null : OL_RE.exec(line);
    if (ulMatch || olMatch) {
      const ordered = olMatch !== null;
      const baseIndent = (ulMatch ? ulMatch[1] : olMatch![1]).length;
      const startNum = ordered ? Number.parseInt(olMatch![2], 10) : 1;
      const items: MdListItem[] = [];

      while (i < end) {
        const current = lines[i];
        const m = ordered ? OL_RE.exec(current) : UL_RE.exec(current);
        if (!m || m[1].length !== baseIndent) {
          break;
        }
        const itemLines: string[] = [m[3]];
        i += 1;
        while (i < end) {
          const next = lines[i];
          if (next.trim().length === 0) {
            // Keep blank line only if followed by indented continuation.
            if (i + 1 < end && /^ {2,}/.test(lines[i + 1])) {
              itemLines.push('');
              i += 1;
              continue;
            }
            break;
          }
          const sameLevelUl = UL_RE.exec(next);
          const sameLevelOl = OL_RE.exec(next);
          if ((sameLevelUl && sameLevelUl[1].length <= baseIndent) || (sameLevelOl && sameLevelOl[1].length <= baseIndent)) {
            break;
          }
          const indentMatch = /^(\s+)/.exec(next);
          if (indentMatch && indentMatch[1].length > baseIndent) {
            itemLines.push(next.slice(Math.min(indentMatch[1].length, baseIndent + 2)));
            i += 1;
            continue;
          }
          if (isBlockStart(lines, i)) {
            break;
          }
          itemLines.push(next.trimStart());
          i += 1;
        }
        items.push({ blocks: parseBlocks(itemLines, 0, itemLines.length) });
      }
      blocks.push({ type: 'list', ordered, start: startNum, items });
      continue;
    }

    // Paragraph: collect contiguous non-block lines, preserving single newlines.
    const paraLines: string[] = [line];
    i += 1;
    while (i < end && !isBlockStart(lines, i)) {
      paraLines.push(lines[i]);
      i += 1;
    }
    blocks.push({ type: 'paragraph', inlines: parseInlines(paraLines.join('\n')) });
  }

  return blocks;
}

const ESCAPABLE = new Set(['\\', '`', '*', '_', '{', '}', '[', ']', '(', ')', '#', '+', '-', '.', '!', '~', '|']);

function isWordChar(ch: string | undefined): boolean {
  return ch !== undefined && /[\p{L}\p{N}]/u.test(ch);
}

function pushText(out: MdInline[], text: string): void {
  if (text.length === 0) {
    return;
  }
  const prev = out[out.length - 1];
  if (prev && prev.type === 'text') {
    prev.value += text;
  } else {
    out.push({ type: 'text', value: text });
  }
}

function findDelimClose(input: string, from: number, delim: string, wordBoundary: boolean): number {
  let i = from;
  while (i < input.length) {
    if (input[i] === '\\' && i + 1 < input.length) {
      i += 2;
      continue;
    }
    if (input[i] === '`') {
      let ticks = 1;
      while (input[i + ticks] === '`') {
        ticks += 1;
      }
      const closeTick = input.indexOf('`'.repeat(ticks), i + ticks);
      if (closeTick !== -1) {
        i = closeTick + ticks;
        continue;
      }
    }
    if (input.startsWith(delim, i)) {
      const before = input[i - 1];
      const after = input[i + delim.length];
      // Do not match a closing delimiter preceded by whitespace or inside a longer run.
      if (before !== undefined && !/\s/.test(before) && (!wordBoundary || !isWordChar(after))) {
        return i;
      }
    }
    i += 1;
  }
  return -1;
}

export function parseInlines(input: string): MdInline[] {
  const out: MdInline[] = [];
  let i = 0;

  while (i < input.length) {
    const ch = input[i];

    // Backslash escape
    if (ch === '\\' && i + 1 < input.length && ESCAPABLE.has(input[i + 1])) {
      pushText(out, input[i + 1]);
      i += 2;
      continue;
    }

    // Inline code span (`...` or ``...``)
    if (ch === '`') {
      let ticks = 1;
      while (input[i + ticks] === '`') {
        ticks += 1;
      }
      const marker = '`'.repeat(ticks);
      const close = input.indexOf(marker, i + ticks);
      if (close !== -1) {
        let code = input.slice(i + ticks, close);
        if (code.length >= 2 && code.startsWith(' ') && code.endsWith(' ') && code.trim().length > 0) {
          code = code.slice(1, -1);
        }
        out.push({ type: 'code', value: code });
        i = close + ticks;
        continue;
      }
      pushText(out, marker);
      i += ticks;
      continue;
    }

    // Link: [label](url) (skip image syntax `![alt](url)` so remote images are never rendered)
    if (ch === '[' && input[i - 1] !== '!') {
      const labelEnd = findBracketClose(input, i);
      if (labelEnd !== -1 && input[labelEnd + 1] === '(') {
        const urlEnd = findParenClose(input, labelEnd + 1);
        if (urlEnd !== -1) {
          const rawUrl = input.slice(labelEnd + 2, urlEnd).trim();
          const href = safeHref(rawUrl);
          if (href !== null) {
            const label = input.slice(i + 1, labelEnd);
            out.push({ type: 'link', href, children: parseInlines(label) });
            i = urlEnd + 1;
            continue;
          }
        }
      }
    }

    // Strikethrough: ~~...~~
    if (ch === '~' && input[i + 1] === '~' && input[i + 2] !== undefined && !/\s/.test(input[i + 2])) {
      const close = findDelimClose(input, i + 2, '~~', false);
      if (close > i + 2) {
        out.push({ type: 'del', children: parseInlines(input.slice(i + 2, close)) });
        i = close + 2;
        continue;
      }
    }

    // Bold: **...** or __...__
    if ((ch === '*' && input[i + 1] === '*') || (ch === '_' && input[i + 1] === '_')) {
      const delim = ch + ch;
      const wordBoundary = ch === '_';
      if ((!wordBoundary || !isWordChar(input[i - 1])) && input[i + 2] !== undefined && !/\s/.test(input[i + 2])) {
        const close = findDelimClose(input, i + 2, delim, wordBoundary);
        if (close > i + 2) {
          out.push({ type: 'strong', children: parseInlines(input.slice(i + 2, close)) });
          i = close + 2;
          continue;
        }
      }
    }

    // Italic: *...* or _..._
    if ((ch === '*' && input[i + 1] !== '*') || (ch === '_' && input[i + 1] !== '_')) {
      const wordBoundary = ch === '_';
      if ((!wordBoundary || !isWordChar(input[i - 1])) && input[i + 1] !== undefined && !/\s/.test(input[i + 1])) {
        const close = findDelimClose(input, i + 1, ch, wordBoundary);
        if (close > i + 1) {
          out.push({ type: 'em', children: parseInlines(input.slice(i + 1, close)) });
          i = close + 1;
          continue;
        }
      }
    }

    pushText(out, ch);
    i += 1;
  }

  return out;
}

function findBracketClose(input: string, openIndex: number): number {
  let depth = 0;
  for (let i = openIndex; i < input.length; i += 1) {
    if (input[i] === '\\' && i + 1 < input.length) {
      i += 1;
      continue;
    }
    if (input[i] === '[') {
      depth += 1;
    } else if (input[i] === ']') {
      depth -= 1;
      if (depth === 0) {
        return i;
      }
    }
  }
  return -1;
}

function findParenClose(input: string, openIndex: number): number {
  let depth = 0;
  for (let i = openIndex; i < input.length; i += 1) {
    if (input[i] === '\\' && i + 1 < input.length) {
      i += 1;
      continue;
    }
    if (input[i] === '(') {
      depth += 1;
    } else if (input[i] === ')') {
      depth -= 1;
      if (depth === 0) {
        return i;
      }
    }
  }
  return -1;
}
