import assert from 'node:assert/strict';
import { installEmailMock, getDeliveredOTP } from './emailMock.ts';
import { after, before, describe, it } from 'node:test';
import {
  apiFetch,
  cleanupTestInstance,
  makeValidPngDataUrl,
  markBiometricVerified,
  startIsolatedServer,
} from './helpers.ts';

let baseUrl = '';
let closeServer: (() => Promise<void>) | null = null;
let userToken = '';
let userId = 0;
let restoreEmailMock: (() => void) | null = null;

describe('OSINT Provider Coverage, Scheduled Worker & Live Free API Tests', () => {
  before(async () => {
    restoreEmailMock = installEmailMock();
    const srv = await startIsolatedServer(false);
    baseUrl = srv.baseUrl;
    closeServer = srv.close;

    // Register user + verify email + mark biometric verification as passed
    const reg = await apiFetch(baseUrl, '/api/auth/register', {
      method: 'POST',
      body: {
        fullName: 'Octocat Security',
        email: 'security-test@gmail.com',
        password: 'ScanUserPassword#2026!',
        biometricConsent: true,
        selfieDataUrl: makeValidPngDataUrl(),
      },
    });
    assert.equal(reg.status, 201);
    userToken = reg.data.token as string;
    userId = reg.data.user.id as number;

    const verify = await apiFetch(baseUrl, '/api/auth/verify-email/confirm', {
      method: 'POST',
      token: userToken,
      body: { token: getDeliveredOTP('security-test@gmail.com') },
    });
    assert.equal(verify.status, 200);

    await markBiometricVerified('security-test@gmail.com');
  });

  after(async () => {
    if (closeServer) await closeServer();
    restoreEmailMock?.();
    cleanupTestInstance();
  });

  it('computes due monitoring schedules cleanly via isMonitorDue()', async () => {
    const { isMonitorDue } = await import('../server/scheduler.ts');
    const now = Date.parse('2026-11-24T12:00:00Z');

    assert.equal(
      isMonitorDue(
        {
          enabled: 1,
          authorization_confirmed: 1,
          frequency: 'daily',
          last_scheduled_scan_at: null,
          email_verified_at: '2026-11-20T00:00:00Z',
          selfie_status: 'biometric_verified',
          full_name: 'Alice',
        },
        now
      ),
      true
    );

    assert.equal(
      isMonitorDue(
        {
          enabled: 1,
          authorization_confirmed: 1,
          frequency: 'daily',
          last_scheduled_scan_at: '2026-11-24T06:00:00Z', // 6h ago < 24h
          email_verified_at: '2026-11-20T00:00:00Z',
          selfie_status: 'biometric_verified',
          full_name: 'Alice',
        },
        now
      ),
      false
    );

    assert.equal(
      isMonitorDue(
        {
          enabled: 1,
          authorization_confirmed: 0,
          frequency: 'daily',
          last_scheduled_scan_at: null,
          email_verified_at: '2026-11-20T00:00:00Z',
          selfie_status: 'biometric_verified',
          full_name: 'Alice',
        },
        now
      ),
      false
    );
  });

  it('reports incomplete coverage when optional identifiers are omitted', async () => {
    const saveMon = await apiFetch(baseUrl, '/api/monitoring', {
      method: 'PUT',
      token: userToken,
      body: {
        full_name: 'Octocat Security',
        username: '',
        terms: 'openssl',
        domains: '',
        frequency: 'daily',
        enabled: 1,
        authorization_confirmed: 1,
      },
    });
    assert.equal(saveMon.status, 200);

    const scanRes = await apiFetch(baseUrl, '/api/scan', {
      method: 'POST',
      token: userToken,
      body: { authorized: true },
    });
    assert.equal(scanRes.status, 200);
    assert.equal(scanRes.data.ok, true);
    assert.equal(
      scanRes.data.coverageStatus,
      'partial',
      'Scan should report skipped checks when optional identifiers are omitted'
    );

    const dash = await apiFetch(baseUrl, '/api/dashboard', {
      token: userToken,
    });

    assert.equal(dash.status, 200);
    assert.equal(dash.data.lastScan.coverageStatus, 'partial');

    const findRes = await apiFetch(baseUrl, '/api/findings', {
      token: userToken,
    });

    assert.equal(findRes.status, 200);
    assert.equal(findRes.data.scans[0].coverageStatus, 'partial');
  });

  it('executes scheduled scan worker runDueScheduledScansOnce() and verifies live free OSINT APIs', async () => {
    // Configure full monitoring profile with handle + domain + keywords
    const saveFull = await apiFetch(baseUrl, '/api/monitoring', {
      method: 'PUT',
      token: userToken,
      body: {
        full_name: 'Octocat',
        username: 'octocat',
        terms: 'openssl',
        domains: 'example.com',
        frequency: 'daily',
        enabled: 1,
        authorization_confirmed: 1,
      },
    });
    assert.equal(saveFull.status, 200);

    const { runDueScheduledScansOnce, getSchedulerStatus } = await import('../server/scheduler.ts');
    const tickRes = await runDueScheduledScansOnce(Date.now());
    assert.equal(tickRes.processedUsers, 1);
    assert.equal(tickRes.errors, 0);

    const schedHttp = await apiFetch(baseUrl, '/api/scheduler/status', { token: userToken });
    assert.equal(schedHttp.status, 200);
    assert.ok(schedHttp.data.lastScheduledScanAt, 'Scheduled scan timestamp must be recorded');
    assert.ok(getSchedulerStatus(userId).nextDueAt);

    // Verify scheduled scan appears in scan history with mode = 'scheduled'
    const findRes = await apiFetch(baseUrl, '/api/findings', { token: userToken });
    assert.equal(findRes.status, 200);
    const latestScan = findRes.data.scans[0];
    assert.equal(latestScan.mode, 'scheduled');

    assert.equal(
      latestScan.providerSummary,
      undefined,
      'User-facing scan history must not expose provider-level telemetry'
    );
    assert.ok(
      ['complete', 'partial', 'some_checks_skipped', 'failed'].includes(latestScan.coverageStatus),
      'User-facing scan history should expose only a generic coverage state'
    );

    const { db } = await import('../server/db.ts');
    const internalScan = db.prepare(
      'SELECT provider_summary FROM scans WHERE id = ? AND user_id = ?'
    ).get(latestScan.id, userId) as { provider_summary: string } | undefined;
    assert.ok(internalScan, 'Provider telemetry must remain available internally');
    const internalSummary = JSON.parse(internalScan.provider_summary) as Array<{
      providerId: string;
      status: string;
      findingsCount: number;
      message: string;
    }>;
    const statusMap = new Map(
      internalSummary.map((provider) => [
        provider.providerId,
        {
          status: provider.status,
          findingsCount: provider.findingsCount,
          message: provider.message,
        },
      ])
    );

    const providerStatusApi = await apiFetch(baseUrl, '/api/providers/status', {
      token: userToken,
    });
    assert.equal(
      providerStatusApi.status,
      404,
      'Provider status endpoint must not be exposed to ordinary authenticated users'
    );

    const monitoringApi = await apiFetch(baseUrl, '/api/monitoring', {
      token: userToken,
    });
    assert.equal(monitoringApi.status, 200);
    assert.equal(
      Object.hasOwn(monitoringApi.data, 'providers'),
      false,
      'Monitoring setup API must not expose provider catalog or key status'
    );
    for (const id of ['github', 'gravatar', 'stopforumspam', 'rdap_dns', 'nvd_cve', 'cisa_kev', 'hn_algolia', 'wikipedia']) {
      assert.equal(statusMap.get(id)?.status, 'ok', `Expected live free provider ${id} to return status=ok, got ${JSON.stringify(statusMap.get(id))}`);
    }
    console.log('LIVE_PROVIDER_EVIDENCE:', JSON.stringify(Object.fromEntries(statusMap)));

    // Also test real HIBP Pwned Passwords k-anonymity range check against known breached password
    const pwRes = await apiFetch(baseUrl, '/api/security/check-password', {
      method: 'POST',
      token: userToken,
      body: { password: 'password123', label: 'Known Compromised Test', recordFinding: true },
    });
    assert.equal(pwRes.status, 200);
    assert.equal(pwRes.data.compromised, true);
    assert.ok(pwRes.data.pwnedCount > 1000);
    assert.ok(pwRes.data.recordedFindingId);
  });
});
