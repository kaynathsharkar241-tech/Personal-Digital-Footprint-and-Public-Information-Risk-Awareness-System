import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import {
  TEST_INSTANCE_DIR,
  apiFetch,
  cleanupTestInstance,
  makeValidPngBuffer,
  makeValidPngDataUrl,
  startIsolatedServer,
} from './helpers.ts';

let baseUrl = '';
let closeServer: (() => Promise<void>) | null = null;

async function register(email: string, fullName = 'Case Tester') {
  const { db } = await import('../server/db.ts');
  db.prepare("DELETE FROM auth_rate_limits WHERE bucket LIKE 'auth_register_ip:%'").run();
  const res = await apiFetch(baseUrl, '/api/auth/register', {
    method: 'POST',
    body: {
      fullName,
      email,
      password: 'correct-horse-battery-1',
      biometricConsent: true,
      selfieDataUrl: makeValidPngDataUrl(),
    },
  });
  assert.equal(res.status, 201, JSON.stringify(res.data));
  return res.data as { token: string; user: { id: number } };
}

async function createCase(token: string, overrides: Record<string, unknown> = {}) {
  return apiFetch(baseUrl, '/api/cases', {
    method: 'POST',
    token,
    body: {
      title: 'Fake profile using my photo',
      category: 'Possible Impersonation',
      description: 'An account is reposting my pictures.',
      url: 'https://social.example/fake',
      ...overrides,
    },
  });
}

function uploadEvidence(token: string, caseId: number, body: Record<string, unknown>) {
  return apiFetch(baseUrl, `/api/cases/${caseId}/evidence`, { method: 'POST', token, body });
}

async function insertFinding(userId: number, title: string, evidence: string, priority: number) {
  const { db, utcNow } = await import('../server/db.ts');
  const scanId = Number(db.prepare(
    `INSERT INTO scans (user_id, created_at, mode, status, findings_count, provider_summary, authorized_at)
     VALUES (?, ?, 'live', 'Completed', 0, '[]', ?)`
  ).run(userId, utcNow(), utcNow()).lastInsertRowid);
  db.prepare(
    `INSERT INTO findings (user_id, scan_id, signature, title, category, source_name, source, found_at, risk,
                           evidence, explanation, confidence, severity, recency_score, priority, verification_status)
     VALUES (?, ?, ?, ?, 'Public Records', 'Example Source', 'https://src.example/p', '2026-02-01T00:00:00Z',
             'Low', ?, 'e', 0.5, 0.5, 0.5, ?, 'Verified Match')`
  ).run(userId, scanId, `sig-${title}`, title, evidence, priority);
}

describe('Cases, evidence and reports', () => {
  before(async () => {
    const { DB_PATH } = await import('../server/db.ts');
    assert.ok(DB_PATH.startsWith(TEST_INSTANCE_DIR), 'Test must never touch live instance DB');
    const srv = await startIsolatedServer(false);
    baseUrl = srv.baseUrl;
    closeServer = srv.close;
  });

  after(async () => {
    if (closeServer) await closeServer();
    cleanupTestInstance();
  });

  it('validates new cases', async () => {
    const { token } = await register('case-validate@example.test');
    assert.equal((await createCase(token, { title: '  ' })).status, 400);
    assert.equal((await createCase(token, { description: '' })).status, 400);
    assert.equal((await createCase(token, { category: 'Made Up' })).status, 400);
    assert.equal((await createCase(token, { url: 'javascript:alert(1)' })).status, 400);
    assert.equal((await createCase(token, { url: 'ftp://files.example/x' })).status, 400);
    const ok = await createCase(token, { url: '', title: 'T'.repeat(400) });
    assert.equal(ok.status, 201);
    assert.equal((ok.data as { caseItem: { title: string } }).caseItem.title.length, 150);
  });

  it('rejects invalid case status changes and records the timeline', async () => {
    const { token } = await register('case-status@example.test');
    const caseId = ((await createCase(token)).data as { caseItem: { id: number } }).caseItem.id;
    const patch = (body: unknown) => apiFetch(baseUrl, `/api/cases/${caseId}`, { method: 'PATCH', token, body });

    assert.equal((await patch({ status: 'Closed' })).status, 400);
    assert.equal((await patch({ status: 'Under Review', notes: 'Reported to the platform' })).status, 200);
    const resolved = await patch({ status: 'Resolved', resolution_summary: 'Profile removed' });
    const resolvedAt = (resolved.data as { resolved_at: string }).resolved_at;
    assert.ok(resolvedAt);
    assert.equal(((await patch({ notes: 'follow-up' })).data as { resolved_at: string }).resolved_at, resolvedAt, 'resolution time is kept');
    assert.equal(((await patch({ status: 'Open' })).data as { resolved_at: string | null }).resolved_at, null, 'reopening clears it');

    const detail = await apiFetch(baseUrl, `/api/cases/${caseId}`, { token });
    const events = (detail.data as { timeline: Array<{ event_type: string }> }).timeline.map((e) => e.event_type);
    assert.deepEqual(events, ['status_changed', 'notes_updated', 'status_changed', 'status_changed', 'created']);
  });

  it('accepts only real PNG, JPEG, PDF and text evidence up to 5 MB', async () => {
    const { token } = await register('evidence-types@example.test');
    const caseId = ((await createCase(token)).data as { caseItem: { id: number } }).caseItem.id;
    const b64 = (buf: Buffer) => buf.toString('base64');
    const png = makeValidPngBuffer();

    const rejected: Array<Record<string, unknown>> = [
      { name: 'a.html', mime: 'text/html', dataBase64: b64(Buffer.from('<script>alert(1)</script>')) },
      { name: 'fake.png', mime: 'image/png', dataBase64: b64(Buffer.from('not a png')) },
      { name: 'fake.jpg', mime: 'image/jpeg', dataBase64: b64(png) },
      { name: 'fake.pdf', mime: 'application/pdf', dataBase64: b64(Buffer.from('hello')) },
      { name: 'empty.txt', mime: 'text/plain', dataBase64: '' },
      { name: 'big.txt', mime: 'text/plain', dataBase64: b64(Buffer.alloc(5 * 1024 * 1024 + 1, 0x61)) },
    ];
    for (const body of rejected) assert.equal((await uploadEvidence(token, caseId, body)).status, 400, String(body.name));

    for (const body of [
      { name: 'shot.png', mime: 'image/png', dataBase64: b64(png) },
      { name: 'photo.jpg', mime: 'image/jpeg', dataBase64: b64(Buffer.from([0xff, 0xd8, 0xff, 0xe0, 1, 2, 3])) },
      { name: 'letter.pdf', mime: 'application/pdf', dataBase64: b64(Buffer.from('%PDF-1.4\n%%EOF')) },
      { name: 'notes.txt', mime: 'text/plain', dataBase64: b64(Buffer.from('timeline notes')) },
    ]) assert.equal((await uploadEvidence(token, caseId, body)).status, 201, body.name);
  });

  it('stores evidence encrypted, strips paths from names, and serves it only via its own case', async () => {
    const { db } = await import('../server/db.ts');
    const owner = await register('evidence-owner@example.test');
    const other = await register('evidence-other@example.test');
    const caseA = ((await createCase(owner.token)).data as { caseItem: { id: number } }).caseItem.id;
    const caseB = ((await createCase(owner.token, { title: 'Second case' })).data as { caseItem: { id: number } }).caseItem.id;
    const secret = 'my home address is 1 Example Street';

    const up = await uploadEvidence(owner.token, caseA, {
      name: '../../etc/passwd "notes".txt', mime: 'text/plain', dataBase64: Buffer.from(secret).toString('base64'),
    });
    assert.equal(up.status, 201);
    const { id: evidenceId, name } = up.data as { id: number; name: string };
    assert.equal(name, 'passwd "notes".txt', 'directory parts are removed');

    const stored = db.prepare('SELECT encrypted FROM evidence WHERE id = ?').get(evidenceId) as { encrypted: Uint8Array };
    assert.ok(!Buffer.from(stored.encrypted).toString('utf8').includes('Example Street'), 'evidence is encrypted at rest');

    const download = await apiFetch(baseUrl, `/api/cases/${caseA}/evidence/${evidenceId}`, { token: owner.token });
    assert.equal(download.status, 200);
    assert.equal(Buffer.from(download.data as Buffer).toString('utf8'), secret);
    const disposition = download.headers.get('content-disposition') || '';
    assert.match(disposition, /^attachment; filename="passwd _notes_.txt"/, 'quotes in the filename are neutralised');
    assert.equal(download.headers.get('x-content-type-options'), 'nosniff');

    assert.equal((await apiFetch(baseUrl, `/api/cases/${caseB}/evidence/${evidenceId}`, { token: owner.token })).status, 404, 'evidence is only reachable through its own case');
    assert.equal((await apiFetch(baseUrl, `/api/cases/${caseA}/evidence/${evidenceId}`, { token: other.token })).status, 404);
    assert.equal((await uploadEvidence(other.token, caseA, { name: 'x.txt', mime: 'text/plain', dataBase64: 'eA==' })).status, 404);
  });

  it('deletes an evidence file, records it in the timeline, and only for the owner', async () => {
    const { db } = await import('../server/db.ts');
    const owner = await register('evidence-delete@example.test');
    const other = await register('evidence-delete-other@example.test');
    const caseId = ((await createCase(owner.token)).data as { caseItem: { id: number } }).caseItem.id;
    const otherCase = ((await createCase(other.token)).data as { caseItem: { id: number } }).caseItem.id;
    const evId = ((await uploadEvidence(owner.token, caseId, { name: 'wrong.txt', mime: 'text/plain', dataBase64: 'eA==' })).data as { id: number }).id;

    assert.equal((await apiFetch(baseUrl, `/api/cases/${caseId}/evidence/${evId}`, { method: 'DELETE', token: other.token })).status, 404);
    assert.equal((await apiFetch(baseUrl, `/api/cases/${otherCase}/evidence/${evId}`, { method: 'DELETE', token: other.token })).status, 404, 'cannot reach it through another case');
    assert.ok(db.prepare('SELECT id FROM evidence WHERE id = ?').get(evId));

    assert.equal((await apiFetch(baseUrl, `/api/cases/${caseId}/evidence/${evId}`, { method: 'DELETE', token: owner.token })).status, 200);
    assert.equal(db.prepare('SELECT id FROM evidence WHERE id = ?').get(evId), undefined);
    assert.equal((await apiFetch(baseUrl, `/api/cases/${caseId}/evidence/${evId}`, { method: 'DELETE', token: owner.token })).status, 404);

    const detail = await apiFetch(baseUrl, `/api/cases/${caseId}`, { token: owner.token });
    const timeline = (detail.data as { timeline: Array<{ event_type: string; summary: string }> }).timeline;
    assert.equal(timeline[0].event_type, 'evidence_deleted');
    assert.match(timeline[0].summary, /wrong\.txt/);
  });

  it('deletes a whole case with its evidence and timeline, only for the owner', async () => {
    const { db } = await import('../server/db.ts');
    const owner = await register('case-delete@example.test');
    const other = await register('case-delete-other@example.test');
    const caseId = ((await createCase(owner.token)).data as { caseItem: { id: number } }).caseItem.id;
    await uploadEvidence(owner.token, caseId, { name: 'a.txt', mime: 'text/plain', dataBase64: 'eA==' });

    assert.equal((await apiFetch(baseUrl, `/api/cases/${caseId}`, { method: 'DELETE', token: other.token })).status, 404);
    assert.equal((await apiFetch(baseUrl, `/api/cases/${caseId}`, { method: 'DELETE', token: owner.token })).status, 200);
    assert.equal((await apiFetch(baseUrl, `/api/cases/${caseId}`, { token: owner.token })).status, 404);
    const count = (table: string) => (db.prepare(`SELECT COUNT(*) AS n FROM ${table} WHERE case_id = ?`).get(caseId) as { n: number }).n;
    assert.equal(count('evidence'), 0, 'evidence files are removed');
    assert.equal(count('case_events'), 0, 'timeline is removed');
  });

  it('caps cases at 100 per user and evidence at 20 files per case', async () => {
    const { db, utcNow } = await import('../server/db.ts');
    const { token, user } = await register('case-limits@example.test');
    const insert = db.prepare(
      `INSERT INTO cases (user_id, title, category, description, url, occurred_at, created_at)
       VALUES (?, 'bulk', 'Contact Details', 'd', '', NULL, ?)`
    );
    for (let i = 0; i < 99; i++) insert.run(user.id, utcNow());
    const hundredth = await createCase(token);
    assert.equal(hundredth.status, 201);
    const blocked = await createCase(token);
    assert.equal(blocked.status, 429);
    assert.match((blocked.data as { error: string }).error, /Case limit \(100\)/);

    const caseId = (hundredth.data as { caseItem: { id: number } }).caseItem.id;
    for (let i = 0; i < 20; i++) {
      assert.equal((await uploadEvidence(token, caseId, { name: `f${i}.txt`, mime: 'text/plain', dataBase64: 'eA==' })).status, 201);
    }
    const tooMany = await uploadEvidence(token, caseId, { name: 'f20.txt', mime: 'text/plain', dataBase64: 'eA==' });
    assert.equal(tooMany.status, 429);
    assert.match((tooMany.data as { error: string }).error, /20 files per case/);
  });

  it('exports findings as CSV in priority order, safe for spreadsheets, for the owner only', async () => {
    const a = await register('csv-a@example.test');
    const b = await register('csv-b@example.test');
    await insertFinding(a.user.id, 'Low priority, "quoted" listing', 'plain evidence', 0.2);
    await insertFinding(a.user.id, '=HYPERLINK("https://evil.example","click")', '+SUM(A1:A9)', 0.9);
    await insertFinding(a.user.id, 'Tab start', '\t=cmd|calc', 0.5);
    await insertFinding(b.user.id, 'Other user secret', 'x', 0.99);

    const res = await apiFetch(baseUrl, '/api/report.csv', { token: a.token });
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type') || '', /text\/csv/);
    assert.match(res.headers.get('content-disposition') || '', /attachment; filename="privacy_exposure_report.csv"/);
    const csv = Buffer.from(res.data as Buffer).toString('utf8');
    assert.ok(csv.startsWith('﻿Finding,Category,'), 'UTF-8 BOM and header row');
    const lines = csv.slice(1).split('\n');
    assert.equal(lines.length, 4);
    assert.ok(lines[1].startsWith(`"'=HYPERLINK(""https://evil.example"",""click"")"`), 'formula is neutralised and quotes doubled');
    assert.ok(lines[1].includes(`"'+SUM(A1:A9)"`));
    assert.ok(lines[2].includes(`"'\t=cmd|calc"`), 'a leading tab cannot hide a formula');
    assert.ok(lines[3].startsWith('"Low priority, ""quoted"" listing"'));
    assert.ok(!csv.includes('Other user secret'));
  });

  it('builds a valid case dossier PDF with special characters escaped', async () => {
    const { token } = await register('pdf-case@example.test', 'José (Test) Back\\slash');
    const caseId = ((await createCase(token, { title: 'Title with ) and ( and \\', description: 'Line one\nLine two' })).data as { caseItem: { id: number } }).caseItem.id;
    const res = await apiFetch(baseUrl, `/api/cases/${caseId}/report.pdf`, { token });
    assert.equal(res.status, 200);
    const pdf = Buffer.from(res.data as Buffer).toString('latin1');
    assert.ok(pdf.startsWith('%PDF-'));
    assert.ok(pdf.trimEnd().endsWith('%%EOF'));
    assert.ok(pdf.includes('Title with \\) and \\( and \\\\'), 'parentheses and backslashes are escaped');
  });
});
