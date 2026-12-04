import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildCaseDossierPdf, sanitizePdfText } from '../server/reportPdf.ts';

test('PDF text keeps accented Latin letters and typographic characters', () => {
  assert.equal(sanitizePdfText('José Müller-Søndergård'), 'José Müller-Søndergård');
  assert.equal(sanitizePdfText('“Café” – 5 € … ™'), '“Café” – 5 € … ™');
  assert.equal(sanitizePdfText('Łukasz Wałęsa, Erdoğan, Dvořák, Nguyễn'), 'Lukasz Walesa, Erdogan, Dvorák, Nguyen');
  assert.equal(sanitizePdfText('line1\nline2\tx'), 'line1 line2  x');
  assert.equal(sanitizePdfText('Иван 王'), '???? ?', 'scripts with no Latin form fall back to ?');
  assert.equal(sanitizePdfText('José'), 'José', 'decomposed accents are recombined');
});

test('PDF streams encode text as WinAnsi bytes, not UTF-8', () => {
  const pdf = buildCaseDossierPdf({
    userName: 'José Müller',
    userEmail: 'jose@example.test',
    generatedAt: '2026-12-04T00:00:00Z',
    caseItem: {
      id: 7, title: 'Fake profile – “José”', category: 'Impersonation', description: 'Costs 5 € (approx.)',
      url: '', status: 'Open', notes: '', resolution_summary: '', created_at: '2026-12-01', resolved_at: null, evidenceCount: 0,
    },
    evidence: [],
    timeline: [],
  });
  assert.equal(pdf.subarray(0, 5).toString('latin1'), '%PDF-');
  const raw = pdf.toString('latin1');
  assert.ok(raw.includes('Jos\xe9 M\xfcller'), 'é and ü are single WinAnsi bytes');
  assert.ok(raw.includes('Fake profile \x96 \x93Jos\xe9\x94'), 'en dash and curly quotes map to 0x96, 0x93, 0x94');
  assert.ok(raw.includes('5 \x80 \\(approx.\\)'), '€ maps to 0x80 and parentheses stay escaped');
  assert.ok(!raw.includes('Jos? M?ller'));

  // xref offsets still point at each object.
  const xref = raw.slice(raw.lastIndexOf('xref'));
  const offsets = [...xref.matchAll(/^(\d{10}) 00000 n $/gm)].map((m) => Number(m[1]));
  offsets.forEach((off, i) => assert.ok(raw.startsWith(`${i + 1} 0 obj`, off), `object ${i + 1} offset`));
});

const dossier = (name: string, title: string, description = 'Описание случая. Περιγραφή.') => buildCaseDossierPdf({
  userName: name,
  userEmail: 'owner@example.test',
  generatedAt: '2026-12-04T00:00:00Z',
  caseItem: {
    id: 9, title, category: 'Impersonation', description,
    url: '', status: 'Open', notes: '', resolution_summary: '', created_at: '2026-12-01', resolved_at: null, evidenceCount: 0,
  },
  evidence: [],
  timeline: [],
});

test('PDFs with Cyrillic, Greek or other non-WinAnsi text embed Noto Sans with a ToUnicode map', () => {
  const pdf = dossier('Иван Петров', 'Фальшивый профиль – Łukasz – Nguyễn');
  const raw = pdf.toString('latin1');
  assert.match(raw, /\/Subtype \/Type0 \/BaseFont \/NotoSans-Regular \/Encoding \/Identity-H/);
  assert.match(raw, /\/BaseFont \/NotoSans-Bold/);
  assert.match(raw, /\/FontFile2 \d+ 0 R/);
  assert.ok(!raw.includes('/BaseFont /Helvetica'), 'one font family per document');
  // ToUnicode maps glyphs back to the real characters, so text can be copied and searched.
  for (const cp of ['0418', '0424', '0141', '1EC5', '03A0']) assert.match(raw, new RegExp(`<[0-9a-f]{4}> <${cp.toLowerCase()}>`), `U+${cp}`);

  const xref = raw.slice(raw.lastIndexOf('xref'));
  const offsets = [...xref.matchAll(/^(\d{10}) 00000 n $/gm)].map((m) => Number(m[1]));
  offsets.forEach((off, i) => assert.ok(raw.startsWith(`${i + 1} 0 obj`, off), `object ${i + 1} offset`));
});

test('PDFs that fit WinAnsi keep the small built-in fonts', () => {
  const pdf = dossier('José Müller', 'Fake profile – “José”', 'Plain description – 5 €.');
  const raw = pdf.toString('latin1');
  assert.match(raw, /\/BaseFont \/Helvetica /);
  assert.ok(!raw.includes('NotoSans'));
  assert.ok(pdf.length < 20000, `${pdf.length} bytes`);
});

test('the bundled font files are present and parse', async () => {
  const { loadBundledFont } = await import('../server/pdfFont.ts');
  for (const style of ['Regular', 'Bold'] as const) {
    const font = loadBundledFont(style);
    assert.equal(font.unitsPerEm, 1000);
    for (const ch of 'AzЖжΩωŁő€') assert.ok(font.cmap.has(ch.codePointAt(0)!), `${style} has ${ch}`);
  }
});
