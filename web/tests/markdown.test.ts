import { describe, expect, it } from 'vitest';
import { parseInlines, parseMarkdown, safeHref } from '../src/lib/markdown';

describe('markdown parser', () => {
  it('parses headings, paragraphs, blockquotes, and horizontal rules', () => {
    const blocks = parseMarkdown('# Title\n\nFirst line\nsecond line\n\n> Quoted\n> line\n\n---');
    expect(blocks).toEqual([
      { type: 'heading', level: 1, inlines: [{ type: 'text', value: 'Title' }] },
      { type: 'paragraph', inlines: [{ type: 'text', value: 'First line\nsecond line' }] },
      {
        type: 'blockquote',
        blocks: [{ type: 'paragraph', inlines: [{ type: 'text', value: 'Quoted\nline' }] }],
      },
      { type: 'hr' },
    ]);
  });

  it('parses fenced code blocks including unclosed streaming fences', () => {
    expect(parseMarkdown('```rust\nfn main() {}\n```')).toEqual([
      { type: 'code', lang: 'rust', code: 'fn main() {}' },
    ]);
    expect(parseMarkdown('```python\nprint("streaming")')).toEqual([
      { type: 'code', lang: 'python', code: 'print("streaming")' },
    ]);
  });

  it('parses unordered, ordered, and nested lists', () => {
    const blocks = parseMarkdown('- alpha\n  - nested\n- beta\n\n3. third\n4. fourth');
    expect(blocks).toEqual([
      {
        type: 'list',
        ordered: false,
        start: 1,
        items: [
          {
            blocks: [
              { type: 'paragraph', inlines: [{ type: 'text', value: 'alpha' }] },
              {
                type: 'list',
                ordered: false,
                start: 1,
                items: [{ blocks: [{ type: 'paragraph', inlines: [{ type: 'text', value: 'nested' }] }] }],
              },
            ],
          },
          { blocks: [{ type: 'paragraph', inlines: [{ type: 'text', value: 'beta' }] }] },
        ],
      },
      {
        type: 'list',
        ordered: true,
        start: 3,
        items: [
          { blocks: [{ type: 'paragraph', inlines: [{ type: 'text', value: 'third' }] }] },
          { blocks: [{ type: 'paragraph', inlines: [{ type: 'text', value: 'fourth' }] }] },
        ],
      },
    ]);
  });

  it('parses GFM pipe tables with column alignment', () => {
    const blocks = parseMarkdown('| Model | Size | Notes |\n| :--- | ---: | :---: |\n| Qwen4 | 35B | **fast** |');
    expect(blocks).toEqual([
      {
        type: 'table',
        headers: [
          [{ type: 'text', value: 'Model' }],
          [{ type: 'text', value: 'Size' }],
          [{ type: 'text', value: 'Notes' }],
        ],
        alignments: ['left', 'right', 'center'],
        rows: [
          [
            [{ type: 'text', value: 'Qwen4' }],
            [{ type: 'text', value: '35B' }],
            [{ type: 'strong', children: [{ type: 'text', value: 'fast' }] }],
          ],
        ],
      },
    ]);
  });

  it('parses inline emphasis, code spans, strikethrough, escapes, and preserves snake_case', () => {
    expect(parseInlines('**bold** *em* ~~old~~ `code` my_var_name \\*lit\\*')).toEqual([
      { type: 'strong', children: [{ type: 'text', value: 'bold' }] },
      { type: 'text', value: ' ' },
      { type: 'em', children: [{ type: 'text', value: 'em' }] },
      { type: 'text', value: ' ' },
      { type: 'del', children: [{ type: 'text', value: 'old' }] },
      { type: 'text', value: ' ' },
      { type: 'code', value: 'code' },
      { type: 'text', value: ' my_var_name *lit*' },
    ]);
  });

  it('only allows safe link protocols and keeps raw HTML and images as literal text', () => {
    expect(safeHref('https://example.com/path')).toBe('https://example.com/path');
    expect(safeHref('mailto:test@example.com')).toBe('mailto:test@example.com');
    expect(safeHref('javascript:alert(1)')).toBeNull();
    expect(safeHref('data:text/html,<script>alert(1)</script>')).toBeNull();

    expect(parseInlines('[ok](https://example.com) [bad](javascript:alert(1)) ![img](https://example.com/a.png)')).toEqual([
      { type: 'link', href: 'https://example.com/', children: [{ type: 'text', value: 'ok' }] },
      { type: 'text', value: ' [bad](javascript:alert(1)) ![img](https://example.com/a.png)' },
    ]);

    const html = '<img src="x" onerror="alert(1)"><b>bold</b>';
    expect(parseMarkdown(html)).toEqual([{ type: 'paragraph', inlines: [{ type: 'text', value: html }] }]);
  });
});
