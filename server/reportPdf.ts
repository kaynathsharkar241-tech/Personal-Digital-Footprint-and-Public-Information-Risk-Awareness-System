import { formatFindingPriority, formatFindingRisk } from '../src/utils/findingPresentation.ts';
import { EmbeddedFontUsage, loadBundledFont } from './pdfFont.ts';
/**
 * Pure TypeScript PDF 1.4 Report Generator (zero external native binaries or paid services).
 * Produces compliant multi-page PDF documents with standard Helvetica / Courier Type1 fonts.
 */

export interface PdfFindingRow {
  id: number;
  title: string;
  category: string;
  source_name: string;
  source: string;
  found_at: string;
  risk: string;
  evidence: string;
  confidence: number;
  priority: number;
  verification_status: string;
  review_note: string;
}

export interface PdfCaseRow {
  id: number;
  title: string;
  category: string;
  description: string;
  url: string;
  status: string;
  notes: string;
  resolution_summary: string;
  created_at: string;
  resolved_at: string | null;
  evidenceCount: number;
}

export interface PdfEvidenceRow {
  id: number;
  name: string;
  mime: string;
  created_at: string;
}

export interface PdfCaseEventRow {
  event_type: string;
  status: string;
  summary: string;
  created_at: string;
}

const PAGE_WIDTH = 612; // US Letter 8.5in
const PAGE_HEIGHT = 792; // US Letter 11in
const MARGIN_X = 48;
const TOP_Y = 744;
const BOTTOM_Y = 54;
const CONTENT_WIDTH = PAGE_WIDTH - MARGIN_X * 2;

// The standard PDF fonts use WinAnsiEncoding (Windows-1252), which covers
// Latin-1 (é, ñ, ü, ß, ø…) plus these characters in bytes 0x80-0x9F.
const WINANSI_EXTRA: Record<string, number> = {
  '€': 0x80, '‚': 0x82, 'ƒ': 0x83, '„': 0x84, '…': 0x85,
  '†': 0x86, '‡': 0x87, 'ˆ': 0x88, '‰': 0x89, 'Š': 0x8a,
  '‹': 0x8b, 'Œ': 0x8c, 'Ž': 0x8e, '‘': 0x91, '’': 0x92,
  '“': 0x93, '”': 0x94, '•': 0x95, '–': 0x96, '—': 0x97,
  '˜': 0x98, '™': 0x99, 'š': 0x9a, '›': 0x9b, 'œ': 0x9c,
  'ž': 0x9e, 'Ÿ': 0x9f,
};

// Latin letters with no WinAnsi form and no decomposition.
const LATIN_FALLBACK: Record<string, string> = {
  'ł': 'l', 'Ł': 'L', 'đ': 'd', 'Đ': 'D', 'ı': 'i', 'ħ': 'h', 'Ħ': 'H', 'ŧ': 't', 'Ŧ': 'T',
  'ŀ': 'l', 'Ŀ': 'L', 'ĸ': 'k', 'ŉ': "'n", 'ſ': 's', '→': '->', '←': '<-',
  '−': '-', ' ': ' ', ' ': ' ', ' ': ' ',
};

function isWinAnsi(ch: string): boolean {
  const code = ch.codePointAt(0)!;
  return (code >= 0x20 && code <= 0x7e) || (code >= 0xa1 && code <= 0xff) || ch in WINANSI_EXTRA;
}

/**
 * Normalizes text to characters the PDF fonts can draw. Characters outside
 * Windows-1252 are transliterated where possible (ő -> o, ł -> l) and
 * replaced with '?' only when no Latin form exists (e.g. CJK, Cyrillic).
 */
export function sanitizePdfText(input: unknown): string {
  const text = String(input ?? '')
    .replace(/\r?\n/g, ' ')
    .replace(/\t/g, '  ')
    .normalize('NFC');
  let out = '';
  for (const ch of text) {
    if (isWinAnsi(ch)) {
      out += ch;
    } else if (ch in LATIN_FALLBACK) {
      out += LATIN_FALLBACK[ch];
    } else {
      const base = ch.normalize('NFKD').replace(/[̀-ͯ]/g, '');
      out += base && [...base].every(isWinAnsi) ? base : '?';
    }
  }
  return out;
}

/** Maps sanitized text to WinAnsi byte values, as a latin1 string. */
function toWinAnsiBytes(text: string): string {
  let out = '';
  for (const ch of text) {
    const extra = WINANSI_EXTRA[ch];
    out += extra !== undefined ? String.fromCharCode(extra) : ch;
  }
  return out;
}

function escapePdfString(text: string): string {
  return toWinAnsiBytes(sanitizePdfText(text))
    .replace(/\\/g, '\\\\')
    .replace(/\(/g, '\\(')
    .replace(/\)/g, '\\)');
}

function wrapText(text: string, maxChars: number): string[] {
  const clean = sanitizePdfText(text).trim();
  if (!clean) return [];
  const words = clean.split(/\s+/);
  const lines: string[] = [];
  let current = '';

  for (const word of words) {
    if (word.length > maxChars) {
      if (current) {
        lines.push(current);
        current = '';
      }
      for (let i = 0; i < word.length; i += maxChars) {
        lines.push(word.slice(i, i + maxChars));
      }
      continue;
    }
    const candidate = current ? `${current} ${word}` : word;
    if (candidate.length <= maxChars) {
      current = candidate;
    } else {
      lines.push(current);
      current = word;
    }
  }
  if (current) lines.push(current);
  return lines;
}

type FontAlias = 'F1' | 'F2' | 'F3';

/**
 * True when some text cannot be drawn by the standard WinAnsi fonts, so the
 * bundled Noto Sans font has to be embedded (Greek, Cyrillic, Ł, ő, ...).
 */
export function needsEmbeddedFont(value: unknown): boolean {
  for (const ch of JSON.stringify(value ?? '')) {
    const code = ch.codePointAt(0)!;
    if (code < 0x20) continue;
    if (!isWinAnsi(ch)) return true;
  }
  return false;
}

/** Normalizes text for the embedded font, transliterating what it lacks. */
function prepareEmbeddedText(input: unknown, font: EmbeddedFontUsage): string {
  const text = String(input ?? '').replace(/\r?\n/g, ' ').replace(/\t/g, '  ').normalize('NFC');
  let out = '';
  for (const ch of text) {
    if (font.hasGlyph(ch.codePointAt(0)!)) {
      out += ch;
    } else if (ch in LATIN_FALLBACK) {
      out += LATIN_FALLBACK[ch];
    } else {
      const base = ch.normalize('NFKD').replace(/[\u0300-\u036f]/g, '');
      out += base && [...base].every((c) => font.hasGlyph(c.codePointAt(0)!)) ? base : '?';
    }
  }
  return out;
}

class PdfCanvasBuilder {
  private pages: string[][] = [[]];
  private y = TOP_Y;
  private readonly docTitle: string;
  private readonly generatedAt: string;
  // Set when the document embeds Noto Sans; F3 (monospace) shares the regular face.
  private readonly embedded: Record<FontAlias, EmbeddedFontUsage> | null;

  constructor(docTitle: string, generatedAt: string, embedFont = false) {
    this.docTitle = docTitle;
    this.generatedAt = generatedAt;
    if (embedFont) {
      const regular = new EmbeddedFontUsage(loadBundledFont('Regular'));
      this.embedded = { F1: regular, F2: new EmbeddedFontUsage(loadBundledFont('Bold')), F3: regular };
    } else {
      this.embedded = null;
    }
  }

  /** The string operand for a Tj operator, in the document's font encoding. */
  private str(text: string, font: FontAlias): string {
    if (!this.embedded) return `(${escapePdfString(text)})`;
    const usage = this.embedded[font];
    return usage.encode(prepareEmbeddedText(text, usage));
  }

  private wrap(text: string, font: FontAlias, size: number, maxWidth: number): string[] {
    if (!this.embedded) {
      const avgCharWidth = font === 'F3' ? size * 0.6 : size * 0.5;
      return wrapText(text, Math.max(24, Math.floor(maxWidth / avgCharWidth)));
    }
    const usage = this.embedded[font];
    const clean = prepareEmbeddedText(text, usage).trim();
    if (!clean) return [];
    const fits = (t: string) => usage.measure(t, size) <= maxWidth;
    const lines: string[] = [];
    let current = '';
    for (const word of clean.split(/\s+/)) {
      const candidate = current ? `${current} ${word}` : word;
      if (fits(candidate)) {
        current = candidate;
        continue;
      }
      if (current) lines.push(current);
      current = '';
      if (fits(word)) {
        current = word;
        continue;
      }
      // Break a word longer than the line, e.g. a URL.
      let piece = '';
      for (const ch of word) {
        if (piece && !fits(piece + ch)) {
          lines.push(piece);
          piece = '';
        }
        piece += ch;
      }
      current = piece;
    }
    if (current) lines.push(current);
    return lines;
  }

  private get cur(): string[] {
    return this.pages[this.pages.length - 1];
  }

  private ensureSpace(neededHeight: number) {
    if (this.y - neededHeight < BOTTOM_Y) {
      this.pages.push([]);
      this.y = TOP_Y;
    }
  }

  addBanner(title: string, subtitle: string) {
    this.ensureSpace(64);
    const barHeight = 52;
    const rectY = this.y - barHeight + 12;
    this.cur.push(
      `0.082 0.224 0.353 rg ${MARGIN_X} ${rectY} ${CONTENT_WIDTH} ${barHeight} re f`
    );
    this.cur.push(
      `1 1 1 rg BT /F2 15 Tf ${MARGIN_X + 14} ${this.y - 6} Td ${this.str(title, 'F2')} Tj ET`
    );
    this.cur.push(
      `0.85 0.90 0.96 rg BT /F1 9 Tf ${MARGIN_X + 14} ${this.y - 23} Td ${this.str(subtitle, 'F1')} Tj ET`
    );
    this.cur.push('0 0 0 rg');
    this.y -= barHeight + 14;
  }

  addSectionHeading(heading: string) {
    this.ensureSpace(32);
    this.y -= 6;
    this.cur.push(
      `0.082 0.224 0.353 rg BT /F2 12 Tf ${MARGIN_X} ${this.y} Td ${this.str(heading, 'F2')} Tj ET`
    );
    this.cur.push(
      `0.82 0.85 0.89 RG 0.7 w ${MARGIN_X} ${this.y - 5} m ${PAGE_WIDTH - MARGIN_X} ${this.y - 5} l S`
    );
    this.cur.push('0 0 0 rg 0 0 0 RG');
    this.y -= 20;
  }

  addParagraph(text: string, options?: { font?: FontAlias; size?: number; indent?: number; color?: string }) {
    const font = options?.font ?? 'F1';
    const size = options?.size ?? 9.5;
    const indent = options?.indent ?? 0;
    const color = options?.color ?? '0.15 0.18 0.24';
    const lineHeight = Math.round((size + 4) * 10) / 10;
    const lines = this.wrap(text, font, size, CONTENT_WIDTH - indent);

    for (const line of lines) {
      this.ensureSpace(lineHeight + 2);
      this.cur.push(
        `${color} rg BT /${font} ${size} Tf ${MARGIN_X + indent} ${this.y} Td ${this.str(line, font)} Tj ET`
      );
      this.y -= lineHeight;
    }
    this.cur.push('0 0 0 rg');
  }

  addKeyValue(label: string, value: string, indent = 0) {
    this.addParagraph(`${label}: ${value}`, { font: 'F1', size: 9.5, indent });
  }

  addSpacer(height = 8) {
    this.ensureSpace(height);
    this.y -= height;
  }

  addDivider() {
    this.ensureSpace(10);
    this.cur.push(
      `0.88 0.90 0.93 RG 0.5 w ${MARGIN_X} ${this.y} m ${PAGE_WIDTH - MARGIN_X} ${this.y} l S 0 0 0 RG`
    );
    this.y -= 10;
  }

  build(): Buffer {
    const totalPages = this.pages.length;
    const objects: string[] = [];

    const addObj = (body: string): number => {
      objects.push(body);
      return objects.length;
    };

    // 1: Catalog (placeholder updated below), 2: Pages (placeholder), 3..5: Fonts
    const catalogId = addObj('');
    const pagesId = addObj('');
    let fontResources: string;
    let writeEmbeddedFonts = () => {};
    if (!this.embedded) {
      const fontRegularId = addObj('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>');
      const fontBoldId = addObj('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>');
      const fontMonoId = addObj('<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>');
      fontResources = `/F1 ${fontRegularId} 0 R /F2 ${fontBoldId} 0 R /F3 ${fontMonoId} 0 R`;
    } else {
      // Object numbers are reserved now; the font objects are written after
      // the pages, once every glyph the document uses is known.
      const embedded = this.embedded;
      const reserve = () => {
        const first = objects.length + 1;
        for (let i = 0; i < 5; i++) addObj('');
        return first;
      };
      const regularId = reserve();
      const boldId = reserve();
      fontResources = `/F1 ${regularId} 0 R /F2 ${boldId} 0 R /F3 ${regularId} 0 R`;
      writeEmbeddedFonts = () => {
        embedded.F1.pdfObjects(regularId).forEach((body, i) => { objects[regularId - 1 + i] = body; });
        embedded.F2.pdfObjects(boldId).forEach((body, i) => { objects[boldId - 1 + i] = body; });
      };
    }

    const pageIds: number[] = [];
    for (let i = 0; i < totalPages; i++) {
      const pageLines = [...this.pages[i]];
      // Footer on every page
      pageLines.push(
        `0.82 0.85 0.89 RG 0.5 w ${MARGIN_X} 36 m ${PAGE_WIDTH - MARGIN_X} 36 l S`
      );
      pageLines.push(
        `0.42 0.46 0.52 rg BT /F1 8 Tf ${MARGIN_X} 24 Td ${this.str(
          `${this.docTitle} | Generated ${this.generatedAt}`, 'F1'
        )} Tj ET`
      );
      const pageNumLabel = `Page ${i + 1} of ${totalPages}`;
      pageLines.push(
        `0.42 0.46 0.52 rg BT /F1 8 Tf ${PAGE_WIDTH - MARGIN_X - 65} 24 Td ${this.str(
          pageNumLabel, 'F1'
        )} Tj ET`
      );

      const streamStr = pageLines.join('\n');
      const streamBytes = Buffer.byteLength(streamStr, 'latin1');
      const contentId = addObj(`<< /Length ${streamBytes} >>\nstream\n${streamStr}\nendstream`);
      const pageId = addObj(
        `<< /Type /Page /Parent ${pagesId} 0 R /MediaBox [0 0 ${PAGE_WIDTH} ${PAGE_HEIGHT}] /Resources << /Font << ${fontResources} >> >> /Contents ${contentId} 0 R >>`
      );
      pageIds.push(pageId);
    }

    writeEmbeddedFonts();
    objects[catalogId - 1] = `<< /Type /Catalog /Pages ${pagesId} 0 R >>`;
    objects[pagesId - 1] = `<< /Type /Pages /Kids [${pageIds.map((id) => `${id} 0 R`).join(' ')}] /Count ${pageIds.length} >>`;

    const chunks: Buffer[] = [Buffer.from('%PDF-1.4\n%\xE2\xE3\xCF\xD3\n', 'latin1')];
    const offsets: number[] = [0];
    let byteOffset = chunks[0].length;

    for (let i = 0; i < objects.length; i++) {
      offsets.push(byteOffset);
      const objBuf = Buffer.from(`${i + 1} 0 obj\n${objects[i]}\nendobj\n`, 'latin1');
      chunks.push(objBuf);
      byteOffset += objBuf.length;
    }

    const xrefOffset = byteOffset;
    const xrefLines = [`xref`, `0 ${objects.length + 1}`, `0000000000 65535 f `];
    for (let i = 1; i <= objects.length; i++) {
      xrefLines.push(`${String(offsets[i]).padStart(10, '0')} 00000 n `);
    }
    const trailer = [
      `trailer`,
      `<< /Size ${objects.length + 1} /Root ${catalogId} 0 R >>`,
      `startxref`,
      String(xrefOffset),
      `%%EOF\n`,
    ].join('\n');

    chunks.push(Buffer.from(`${xrefLines.join('\n')}\n${trailer}`, 'latin1'));
    return Buffer.concat(chunks);
  }
}

export function buildAccountReportPdf(params: {
  userName: string;
  userEmail: string;
  emailVerified: boolean;
  selfieStatus: string;
  exposureScore: number | null;
  generatedAt: string;
  findings: PdfFindingRow[];
  cases: PdfCaseRow[];
}): Buffer {
  const doc = new PdfCanvasBuilder('Privacy Monitor Exposure & Case Report', params.generatedAt, needsEmbeddedFont(params));

  doc.addBanner(
    'Privacy Monitor - Digital Footprint & Case Report',
    `Account: ${params.userName} (${params.userEmail}) | Generated: ${params.generatedAt}`
  );

  doc.addSectionHeading('1. Executive Summary');
  doc.addKeyValue(
    'Identity Verification',
    `Email ${params.emailVerified ? 'Verified' : 'Unverified'} | Enrollment Selfie: ${params.selfieStatus}`
  );
  doc.addKeyValue(
    'Exposure Questionnaire Index',
    params.exposureScore === null ? 'Not assessed yet' : `${params.exposureScore} / 100`
  );

  const verifiedMatches = params.findings.filter((f) => f.verification_status === 'Verified Match');
  const safeLibrary = params.findings.filter((f) => f.verification_status === 'False Positive');

  doc.addKeyValue(
    'Findings Overview',
    `${params.findings.length} total | ${verifiedMatches.length} Verified Match | ${safeLibrary.length} False Positive | ${params.findings.length - verifiedMatches.length - safeLibrary.length} Potential Match`
  );

  const resolvedCases = params.cases.filter((c) => c.status === 'Resolved').length;
  doc.addKeyValue(
    'Misuse Cases Overview',
    `${params.cases.length} total (${params.cases.length - resolvedCases} Active, ${resolvedCases} Resolved)`
  );

  doc.addSectionHeading(`2. Discovered OSINT Findings (${params.findings.length})`);
  if (params.findings.length === 0) {
    doc.addParagraph('No OSINT findings recorded yet for this account.');
  } else {
    for (const f of params.findings) {
      doc.addParagraph(`[#${f.id}] ${f.title}`, { font: 'F2', size: 10, color: '0.06 0.09 0.16' });
      doc.addParagraph(
        `Category: ${f.category} | Risk: ${formatFindingRisk(f.risk, f.verification_status)} | Status: ${f.verification_status} | Priority: ${formatFindingPriority(f.priority, f.verification_status)}`,
        { size: 8.5, indent: 8, color: '0.28 0.33 0.41' }
      );
      doc.addParagraph(`Source: ${f.source_name || 'External OSINT'} | URL: ${f.source}`, {
        font: 'F3',
        size: 8.2,
        indent: 8,
        color: '0.20 0.25 0.33',
      });
      doc.addParagraph(`Retrieved: ${f.found_at}`, {
        font: 'F3',
        size: 8.2,
        indent: 8,
        color: '0.28 0.33 0.41',
      });
      if (f.evidence) {
        doc.addParagraph(`Evidence: ${f.evidence.slice(0, 350)}`, { size: 8.5, indent: 8 });
      }
      if (f.review_note) {
        doc.addParagraph(`Review Note: ${f.review_note}`, { size: 8.5, indent: 8 });
      }
      doc.addSpacer(5);
    }
  }

  doc.addSectionHeading(`3. Misuse Cases & Resolution Tracking (${params.cases.length})`);
  if (params.cases.length === 0) {
    doc.addParagraph('No misuse cases logged yet.');
  } else {
    for (const c of params.cases) {
      doc.addParagraph(`Case #${c.id}: ${c.title} [${c.status}]`, {
        font: 'F2',
        size: 10,
        color: '0.06 0.09 0.16',
      });
      doc.addParagraph(
        `Category: ${c.category} | Opened: ${c.created_at}${
          c.resolved_at ? ` | Resolved: ${c.resolved_at}` : ''
        } | Encrypted Evidence Files: ${c.evidenceCount}`,
        { size: 8.5, indent: 8, color: '0.28 0.33 0.41' }
      );
      if (c.url) {
        doc.addParagraph(`Reference URL: ${c.url}`, { font: 'F3', size: 8.2, indent: 8 });
      }
      doc.addParagraph(`Description: ${c.description.slice(0, 400)}`, { size: 8.5, indent: 8 });
      if (c.resolution_summary) {
        doc.addParagraph(`Resolution Summary: ${c.resolution_summary}`, { size: 8.5, indent: 8 });
      }
      if (c.notes) {
        doc.addParagraph(`Investigation Notes: ${c.notes.slice(0, 300)}`, { size: 8.5, indent: 8 });
      }
      doc.addSpacer(5);
    }
  }

  return doc.build();
}

export function buildCaseDossierPdf(params: {
  userName: string;
  userEmail: string;
  generatedAt: string;
  caseItem: PdfCaseRow;
  evidence: PdfEvidenceRow[];
  timeline: PdfCaseEventRow[];
}): Buffer {
  const { caseItem } = params;
  const doc = new PdfCanvasBuilder(`Privacy Monitor Case #${caseItem.id}`, params.generatedAt, needsEmbeddedFont(params));

  doc.addBanner(
    `Incident Dossier - Case #${caseItem.id}`,
    `Owner: ${params.userName} (${params.userEmail}) | Status: ${caseItem.status}`
  );

  doc.addSectionHeading('1. Case Metadata & Description');
  doc.addKeyValue('Title', caseItem.title);
  doc.addKeyValue('Category', caseItem.category);
  doc.addKeyValue('Status', caseItem.status);
  doc.addKeyValue('Opened At', caseItem.created_at);
  doc.addKeyValue('Resolved At', caseItem.resolved_at || 'Not yet resolved');
  if (caseItem.url) doc.addKeyValue('Reference URL', caseItem.url);
  doc.addSpacer(4);
  doc.addParagraph(caseItem.description);

  if (caseItem.resolution_summary || caseItem.notes) {
    doc.addSectionHeading('2. Investigation & Resolution Details');
    if (caseItem.resolution_summary) {
      doc.addKeyValue('Resolution Summary', caseItem.resolution_summary);
    }
    if (caseItem.notes) {
      doc.addParagraph(`Investigation Notes: ${caseItem.notes}`);
    }
  }

  doc.addSectionHeading(`3. Encrypted Evidence Manifest (${params.evidence.length})`);
  if (params.evidence.length === 0) {
    doc.addParagraph('No encrypted evidence attachments on this case.');
  } else {
    for (const ev of params.evidence) {
      doc.addParagraph(
        `- [Evidence #${ev.id}] ${ev.name} (${ev.mime}) - Stored AES-256-GCM at ${ev.created_at}`,
        { font: 'F3', size: 8.5, indent: 6 }
      );
    }
  }

  doc.addSectionHeading(`4. Case Audit Timeline (${params.timeline.length})`);
  if (params.timeline.length === 0) {
    doc.addParagraph('No timeline events recorded yet.');
  } else {
    for (const evt of params.timeline) {
      doc.addParagraph(
        `${evt.created_at} [${evt.status}] ${evt.event_type}: ${evt.summary}`,
        { size: 8.5, indent: 6 }
      );
    }
  }

  return doc.build();
}
