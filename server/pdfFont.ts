import fs from 'node:fs';
import zlib from 'node:zlib';

/**
 * Minimal TrueType reader and PDF embedder for the bundled Noto Sans fonts
 * (server/fonts, SIL Open Font License). It reads only what a PDF needs:
 * metrics, glyph widths and the character-to-glyph map, and embeds the
 * whole font as a CIDFontType2 with Identity-H encoding and a ToUnicode map,
 * so non-Latin text (Greek, Cyrillic, Vietnamese, ...) renders and can be
 * copied out of the PDF.
 */

export interface TrueTypeFont {
  postScriptName: string;
  data: Buffer;
  unitsPerEm: number;
  bbox: [number, number, number, number];
  ascent: number;
  descent: number;
  capHeight: number;
  advanceWidths: Uint16Array;
  cmap: Map<number, number>;
}

function readTables(data: Buffer): Record<string, { offset: number; length: number }> {
  const numTables = data.readUInt16BE(4);
  const tables: Record<string, { offset: number; length: number }> = {};
  for (let i = 0; i < numTables; i++) {
    const rec = 12 + 16 * i;
    tables[data.toString('latin1', rec, rec + 4)] = {
      offset: data.readUInt32BE(rec + 8),
      length: data.readUInt32BE(rec + 12),
    };
  }
  for (const tag of ['head', 'hhea', 'maxp', 'hmtx', 'cmap']) {
    if (!tables[tag]) throw new Error(`Font is missing the ${tag} table.`);
  }
  return tables;
}

function readCmap(data: Buffer, cmapOffset: number): Map<number, number> {
  const map = new Map<number, number>();
  const count = data.readUInt16BE(cmapOffset + 2);
  let format4: number | null = null;
  let format12: number | null = null;
  for (let i = 0; i < count; i++) {
    const rec = cmapOffset + 4 + 8 * i;
    const platform = data.readUInt16BE(rec);
    const encoding = data.readUInt16BE(rec + 2);
    const sub = cmapOffset + data.readUInt32BE(rec + 4);
    const format = data.readUInt16BE(sub);
    const unicode = platform === 0 || (platform === 3 && (encoding === 1 || encoding === 10));
    if (!unicode) continue;
    if (format === 12) format12 = sub;
    if (format === 4) format4 = sub;
  }

  if (format12 !== null) {
    const groups = data.readUInt32BE(format12 + 12);
    for (let g = 0; g < groups; g++) {
      const rec = format12 + 16 + 12 * g;
      const start = data.readUInt32BE(rec);
      const end = data.readUInt32BE(rec + 4);
      const glyph = data.readUInt32BE(rec + 8);
      for (let c = start; c <= end; c++) map.set(c, glyph + (c - start));
    }
    return map;
  }
  if (format4 === null) throw new Error('Font has no Unicode character map.');

  const segX2 = data.readUInt16BE(format4 + 6);
  const ends = format4 + 14;
  const starts = ends + segX2 + 2;
  const deltas = starts + segX2;
  const rangeOffsets = deltas + segX2;
  for (let s = 0; s < segX2 / 2; s++) {
    const end = data.readUInt16BE(ends + 2 * s);
    const start = data.readUInt16BE(starts + 2 * s);
    const delta = data.readInt16BE(deltas + 2 * s);
    const roAddr = rangeOffsets + 2 * s;
    const ro = data.readUInt16BE(roAddr);
    for (let c = start; c <= end && c !== 0xffff; c++) {
      let glyph: number;
      if (ro === 0) {
        glyph = (c + delta) & 0xffff;
      } else {
        glyph = data.readUInt16BE(roAddr + ro + 2 * (c - start));
        if (glyph !== 0) glyph = (glyph + delta) & 0xffff;
      }
      if (glyph !== 0) map.set(c, glyph);
    }
  }
  return map;
}

export function parseTrueType(data: Buffer, postScriptName: string): TrueTypeFont {
  const t = readTables(data);
  const head = t.head.offset;
  const hhea = t.hhea.offset;
  const numGlyphs = data.readUInt16BE(t.maxp.offset + 4);
  const numHMetrics = data.readUInt16BE(hhea + 34);
  const advanceWidths = new Uint16Array(numGlyphs);
  let last = 0;
  for (let g = 0; g < numGlyphs; g++) {
    if (g < numHMetrics) last = data.readUInt16BE(t.hmtx.offset + 4 * g);
    advanceWidths[g] = last;
  }
  const ascent = data.readInt16BE(hhea + 4);
  const os2 = t['OS/2'];
  const capHeight = os2 && data.readUInt16BE(os2.offset) >= 2 && os2.length >= 90
    ? data.readInt16BE(os2.offset + 88)
    : ascent;
  return {
    postScriptName,
    data,
    unitsPerEm: data.readUInt16BE(head + 18),
    bbox: [data.readInt16BE(head + 36), data.readInt16BE(head + 38), data.readInt16BE(head + 40), data.readInt16BE(head + 42)],
    ascent,
    descent: data.readInt16BE(hhea + 6),
    capHeight,
    advanceWidths,
    cmap: readCmap(data, t.cmap.offset),
  };
}

const fontCache = new Map<string, TrueTypeFont>();

export function loadBundledFont(style: 'Regular' | 'Bold'): TrueTypeFont {
  const cached = fontCache.get(style);
  if (cached) return cached;
  const data = fs.readFileSync(new URL(`./fonts/NotoSans-${style}.ttf`, import.meta.url));
  const font = parseTrueType(data, `NotoSans-${style}`);
  fontCache.set(style, font);
  return font;
}

/** Tracks the glyphs one document uses from a font, for widths and ToUnicode. */
export class EmbeddedFontUsage {
  readonly font: TrueTypeFont;
  private readonly used = new Map<number, number>(); // glyph -> code point

  constructor(font: TrueTypeFont) {
    this.font = font;
  }

  hasGlyph(codePoint: number): boolean {
    return this.font.cmap.has(codePoint);
  }

  /** Width in points of text at the given size (missing glyphs count as '?'). */
  measure(text: string, size: number): number {
    const fallback = this.font.cmap.get(0x3f) ?? 0;
    let units = 0;
    for (const ch of text) units += this.font.advanceWidths[this.font.cmap.get(ch.codePointAt(0)!) ?? fallback] ?? 0;
    return (units / this.font.unitsPerEm) * size;
  }

  /** Hex string operand (<...>) of 2-byte glyph IDs for Identity-H. */
  encode(text: string): string {
    const fallback = this.font.cmap.get(0x3f) ?? 0;
    let hex = '';
    for (const ch of text) {
      const cp = ch.codePointAt(0)!;
      const glyph = this.font.cmap.get(cp);
      if (glyph === undefined) {
        this.used.set(fallback, 0x3f);
        hex += fallback.toString(16).padStart(4, '0');
      } else {
        if (!this.used.has(glyph)) this.used.set(glyph, cp);
        hex += glyph.toString(16).padStart(4, '0');
      }
    }
    return `<${hex}>`;
  }

  /**
   * PDF object bodies for this font, in order: Type0 font, CIDFont,
   * descriptor, font file, ToUnicode. firstId is the Type0 object's number.
   */
  pdfObjects(firstId: number): string[] {
    const f = this.font;
    const scale = 1000 / f.unitsPerEm;
    const s = (v: number) => Math.round(v * scale);
    const glyphs = [...this.used.keys()].sort((a, b) => a - b);
    const widths = glyphs.map((g) => `${g} [${s(f.advanceWidths[g] ?? 0)}]`).join(' ');

    const toUtf16Hex = (cp: number) => {
      const str = String.fromCodePoint(cp);
      let hex = '';
      for (let i = 0; i < str.length; i++) hex += str.charCodeAt(i).toString(16).padStart(4, '0');
      return hex;
    };
    const entries = glyphs.map((g) => `<${g.toString(16).padStart(4, '0')}> <${toUtf16Hex(this.used.get(g)!)}>`);
    const blocks: string[] = [];
    for (let i = 0; i < entries.length; i += 100) {
      const chunk = entries.slice(i, i + 100);
      blocks.push(`${chunk.length} beginbfchar\n${chunk.join('\n')}\nendbfchar`);
    }
    const cmap = [
      '/CIDInit /ProcSet findresource begin',
      '12 dict begin',
      'begincmap',
      '/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def',
      `/CMapName /${f.postScriptName}-UCS def`,
      '/CMapType 2 def',
      '1 begincodespacerange',
      '<0000> <FFFF>',
      'endcodespacerange',
      ...blocks,
      'endcmap',
      'CMapName currentdict /CMap defineresource pop',
      'end',
      'end',
    ].join('\n');

    const compressed = zlib.deflateSync(f.data);
    const [cidId, descId, fileId, cmapId] = [firstId + 1, firstId + 2, firstId + 3, firstId + 4];
    return [
      `<< /Type /Font /Subtype /Type0 /BaseFont /${f.postScriptName} /Encoding /Identity-H /DescendantFonts [${cidId} 0 R] /ToUnicode ${cmapId} 0 R >>`,
      `<< /Type /Font /Subtype /CIDFontType2 /BaseFont /${f.postScriptName} /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /FontDescriptor ${descId} 0 R /CIDToGIDMap /Identity /DW ${s(f.advanceWidths[0] ?? 0)} /W [${widths}] >>`,
      `<< /Type /FontDescriptor /FontName /${f.postScriptName} /Flags 32 /FontBBox [${f.bbox.map(s).join(' ')}] /ItalicAngle 0 /Ascent ${s(f.ascent)} /Descent ${s(f.descent)} /CapHeight ${s(f.capHeight)} /StemV 80 /FontFile2 ${fileId} 0 R >>`,
      `<< /Length ${compressed.length} /Length1 ${f.data.length} /Filter /FlateDecode >>\nstream\n${compressed.toString('latin1')}\nendstream`,
      `<< /Length ${Buffer.byteLength(cmap, 'latin1')} >>\nstream\n${cmap}\nendstream`,
    ];
  }
}
