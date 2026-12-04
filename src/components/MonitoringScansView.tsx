import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  Download,
  ExternalLink,
  EyeOff,
  FolderPlus,
  Globe,
  KeyRound,
  Lock,
  Radar,
  Search,
  ShieldCheck,
  Sparkles,
  UserCheck,
  XCircle,
} from 'lucide-react';
import { getFindingPresentation, formatFindingPriority, formatFindingRisk } from '../utils/findingPresentation.ts';
import { apiRequest } from '../lib/api.ts';
import type {
  Finding,
  FindingReviewEvent,
  ResponseGuide,
  ScanRecord,
  SchedulerStatus,
  UserState,
} from '../lib/types.ts';

interface MonitoringScansViewProps {
  user: UserState;
  onRefreshDashboard: () => void;
  onCreateCaseFromFinding: (prefill: {
    title: string;
    category: string;
    description: string;
    url: string;
  }) => void;
}

interface AiFindingAssessment {
  suggestedCategory: string;
  suggestedRisk: string;
  plainExplanation: string;
  recommendedActions: string[];
  takedownDraft: string;
}

type ReviewStatus = 'Unverified' | 'Verified Match' | 'False Positive';
type StatusTab = ReviewStatus | 'All';

// What the scanner is doing, shown in turn while a scan runs.
const SCAN_STEPS = [
  'Checking known data breaches for your email…',
  'Looking for public profiles with your name and usernames…',
  'Searching public pages and mentions…',
  'Checking the websites and domains you own…',
  'Looking for leaked passwords and paste sites…',
  'Sorting and de-duplicating what we found…',
];

const STATUS_LABELS: Record<ReviewStatus, string> = {
  Unverified: 'Needs review',
  'Verified Match': 'This is me',
  'False Positive': 'Not me',
};

function timeAgo(iso: string | null | undefined): string {
  if (!iso) return '';
  const ms = Date.now() - Date.parse(iso);
  if (!Number.isFinite(ms)) return '';
  const future = ms < 0;
  const abs = Math.abs(ms);
  const units: Array<[number, string]> = [
    [86_400_000, 'day'],
    [3_600_000, 'hour'],
    [60_000, 'minute'],
  ];
  for (const [size, name] of units) {
    if (abs >= size) {
      const n = Math.floor(abs / size);
      const label = `${n} ${name}${n === 1 ? '' : 's'}`;
      return future ? `in ${label}` : `${label} ago`;
    }
  }
  return future ? 'in a moment' : 'just now';
}

function friendlyDate(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime())
    ? iso
    : d.toLocaleString(undefined, { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });
}

function hostOf(url: string): string {
  try {
    return new URL(url).hostname.replace(/^www\./, '');
  } catch {
    return url;
  }
}

const RISK_STYLES: Record<string, string> = {
  High: 'bg-red-100 text-red-800 dark:bg-red-950/60 dark:text-red-300',
  Medium: 'bg-amber-100 text-amber-800 dark:bg-amber-950/60 dark:text-amber-300',
  Low: 'bg-emerald-100 text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300',
};

export const MonitoringScansView: React.FC<MonitoringScansViewProps> = ({
  user,
  onRefreshDashboard,
  onCreateCaseFromFinding,
}) => {
  const [monitor, setMonitor] = useState({
    full_name: user.name,
    username: '',
    terms: '',
    domains: '',
    frequency: 'weekly',
    enabled: 1,
    authorization_confirmed: 0,
    authorization_at: null as string | null,
  });
  const [scheduler, setScheduler] = useState<SchedulerStatus | null>(null);
  const [savingMonitor, setSavingMonitor] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);

  const [findings, setFindings] = useState<Finding[]>([]);
  const [reviewHistory, setReviewHistory] = useState<FindingReviewEvent[]>([]);
  const [counts, setCounts] = useState<{ unverified: number; verifiedMatch: number; safeLibrary: number }>({
    unverified: 0,
    verifiedMatch: 0,
    safeLibrary: 0,
  });
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [categories, setCategories] = useState<string[]>([]);
  const [guides, setGuides] = useState<Record<string, ResponseGuide>>({});
  const [loaded, setLoaded] = useState(false);

  const [scanning, setScanning] = useState(false);
  const [scanStep, setScanStep] = useState(0);
  const [scanAuthorized, setScanAuthorized] = useState(false);
  const [scanResult, setScanResult] = useState<{ newFindings: number; incomplete: boolean; failed: boolean } | null>(null);

  // Have I Been Pwned password range check (only a hash prefix leaves the server)
  const [pwInput, setPwInput] = useState('');
  const [pwLabel, setPwLabel] = useState('My main password');
  const [pwRecordFinding, setPwRecordFinding] = useState(true);
  const [pwChecking, setPwChecking] = useState(false);
  const [pwResult, setPwResult] = useState<{
    compromised: boolean;
    pwnedCount: number;
    sha1Prefix: string;
    checkedAt: string;
    sourceName: string;
    sourceUrl: string;
    recordedFindingId: number | null;
  } | null>(null);

  const [statusTab, setStatusTab] = useState<StatusTab>('Unverified');
  const [searchQuery, setSearchQuery] = useState('');
  const [categoryFilter, setCategoryFilter] = useState('All');
  const [riskFilter, setRiskFilter] = useState('All');
  const [selectedIds, setSelectedIds] = useState<number[]>([]);
  const [bulkNote, setBulkNote] = useState('');
  const [noteDrafts, setNoteDrafts] = useState<Record<number, string>>({});
  const [detailsOpenId, setDetailsOpenId] = useState<number | null>(null);
  const [showHistory, setShowHistory] = useState(false);

  const [assessingId, setAssessingId] = useState<number | null>(null);
  const [expandedAdviceId, setExpandedAdviceId] = useState<number | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadAll = async () => {
    try {
      const [mRes, fRes] = await Promise.all([
        apiRequest<{
          monitor: typeof monitor;
          scheduler?: SchedulerStatus;
        }>('/api/monitoring'),
        apiRequest<{
          findings: Finding[];
          reviewHistory?: FindingReviewEvent[];
          counts?: { unverified: number; verifiedMatch: number; safeLibrary: number };
          scans: ScanRecord[];
          categories: string[];
          guides: Record<string, ResponseGuide>;
        }>('/api/findings'),
      ]);
      setMonitor(mRes.monitor);
      setScanAuthorized(Boolean(mRes.monitor.authorization_confirmed));
      setScheduler(mRes.scheduler ?? null);
      setFindings(fRes.findings);
      setReviewHistory(fRes.reviewHistory ?? []);
      if (fRes.counts) setCounts(fRes.counts);
      setScans(fRes.scans);
      setCategories(fRes.categories);
      setGuides(fRes.guides);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load monitoring data.');
    } finally {
      setLoaded(true);
    }
  };

  useEffect(() => {
    loadAll();
  }, []);

  // Open the profile editor for people who have not set it up yet.
  useEffect(() => {
    if (loaded && !monitor.authorization_confirmed && scans.length === 0) setProfileOpen(true);
  }, [loaded]);

  useEffect(() => {
    if (!scanning) return;
    setScanStep(0);
    const timer = window.setInterval(() => setScanStep((s) => (s + 1) % SCAN_STEPS.length), 1800);
    return () => window.clearInterval(timer);
  }, [scanning]);

  const handleSaveMonitor = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setStatusMsg(null);
    setSavingMonitor(true);
    try {
      await apiRequest('/api/monitoring', {
        method: 'PUT',
        body: JSON.stringify({
          ...monitor,
          authorization_confirmed: scanAuthorized ? 1 : 0,
        }),
      });
      setStatusMsg('Saved. Your next scan will use these details.');
      setProfileOpen(false);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not save your details.');
    } finally {
      setSavingMonitor(false);
    }
  };

  const handleRunRealScan = async () => {
    setError(null);
    setStatusMsg(null);
    setScanResult(null);
    setScanning(true);
    try {
      const res = await apiRequest<{
        newFindings: number;
        coverageStatus: 'complete' | 'partial' | 'some_checks_skipped' | 'failed';
      }>('/api/scan', {
        method: 'POST',
        body: JSON.stringify({ authorized: scanAuthorized }),
      });
      setScanResult({
        newFindings: res.newFindings,
        incomplete: res.coverageStatus === 'partial' || res.coverageStatus === 'some_checks_skipped',
        failed: res.coverageStatus === 'failed',
      });
      if (res.newFindings > 0) setStatusTab('Unverified');
      await loadAll();
      onRefreshDashboard();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The scan could not run.');
      await loadAll();
    } finally {
      setScanning(false);
    }
  };

  const handlePasswordCheck = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setPwResult(null);
    setPwChecking(true);
    try {
      const res = await apiRequest<NonNullable<typeof pwResult>>('/api/security/check-password', {
        method: 'POST',
        body: JSON.stringify({
          password: pwInput,
          label: pwLabel,
          recordFinding: pwRecordFinding,
        }),
      });
      setPwInput('');
      setPwResult(res);
      if (res.recordedFindingId) {
        await loadAll();
        onRefreshDashboard();
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Password check failed.');
    } finally {
      setPwChecking(false);
    }
  };

  const handleSetVerification = async (f: Finding, status: ReviewStatus, explicitNote?: string) => {
    try {
      const note = explicitNote !== undefined ? explicitNote : noteDrafts[f.id] ?? f.review_note ?? '';
      await apiRequest(`/api/findings/${f.id}/verify`, {
        method: 'POST',
        body: JSON.stringify({ verification_status: status, note }),
      });
      await loadAll();
      onRefreshDashboard();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not update this item.');
    }
  };

  const handleBulkVerify = async (status: ReviewStatus) => {
    if (selectedIds.length === 0) return;
    setError(null);
    setStatusMsg(null);
    try {
      const res = await apiRequest<{ ok: boolean; updatedCount: number }>('/api/findings/bulk-verify', {
        method: 'POST',
        body: JSON.stringify({
          findingIds: selectedIds,
          verification_status: status,
          note: bulkNote.trim(),
        }),
      });
      setSelectedIds([]);
      setBulkNote('');
      setStatusMsg(`Marked ${res.updatedCount} item(s) as "${STATUS_LABELS[status]}".`);
      await loadAll();
      onRefreshDashboard();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not update the selected items.');
    }
  };

  const toggleSelectFinding = (id: number) => {
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const handleAiAssess = async (f: Finding) => {
    setError(null);
    setAssessingId(f.id);
    try {
      const res = await apiRequest<{ assessment: AiFindingAssessment }>(
        `/api/findings/${f.id}/ai-assess`,
        { method: 'POST' }
      );
      setFindings((prev) =>
        prev.map((row) => (row.id === f.id ? { ...row, ai_advice: JSON.stringify(res.assessment) } : row))
      );
      setExpandedAdviceId(f.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'AI explanation failed.');
    } finally {
      setAssessingId(null);
    }
  };

  const download = async (path: string, filename: string) => {
    try {
      const blob = await apiRequest<Blob>(path);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Download failed.');
    }
  };

  const statusOf = (f: Finding): ReviewStatus =>
    f.verification_status || (f.user_verified ? 'Verified Match' : 'Unverified');

  const filteredFindings = useMemo(() => {
    return findings.filter((f) => {
      const status = statusOf(f);
      if (statusTab !== 'All' && status !== statusTab) return false;
      if (categoryFilter !== 'All' && f.category !== categoryFilter) return false;
      if (riskFilter !== 'All' && (status !== 'Verified Match' || f.risk !== riskFilter)) return false;
      if (searchQuery.trim()) {
        const q = searchQuery.trim().toLowerCase();
        return (
          f.title.toLowerCase().includes(q) ||
          f.source.toLowerCase().includes(q) ||
          (f.source_name || '').toLowerCase().includes(q) ||
          (f.evidence || '').toLowerCase().includes(q) ||
          f.explanation.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [findings, statusTab, categoryFilter, riskFilter, searchQuery]);

  const parseAdvice = (raw: string): AiFindingAssessment | null => {
    if (!raw) return null;
    try {
      return JSON.parse(raw) as AiFindingAssessment;
    } catch {
      return null;
    }
  };

  const latestScan = scans[0];
  const latestCoverageIncomplete =
    latestScan?.coverageStatus === 'partial' || latestScan?.coverageStatus === 'some_checks_skipped';
  const profileSaved = Boolean(monitor.authorization_confirmed);
  const readySteps = [
    { done: user.liveScanReady, label: 'Identity verified', hint: 'Verify your email and face on the Identity screen.' },
    { done: profileSaved, label: 'Details saved', hint: 'Tell us what to look for below.' },
    { done: scanAuthorized, label: 'Permission given', hint: 'Tick the permission box below.' },
  ];
  const canScan = user.liveScanReady && scanAuthorized && !scanning;
  const nextScanText = !monitor.enabled
    ? 'Automatic scans are off'
    : !profileSaved
    ? 'Automatic scans start once your details are saved'
    : scheduler?.nextDueAt
    ? `Next automatic scan ${timeAgo(scheduler.nextDueAt)}`
    : `Automatic ${monitor.frequency} scans are on`;

  const tiles: Array<{ key: StatusTab; label: string; count: number; icon: React.ReactNode; tone: string }> = [
    { key: 'Unverified', label: 'To review', count: counts.unverified, icon: <AlertTriangle className="w-4 h-4" />, tone: 'text-amber-600 dark:text-amber-400' },
    { key: 'Verified Match', label: 'Confirmed mine', count: counts.verifiedMatch, icon: <UserCheck className="w-4 h-4" />, tone: 'text-[#15395A] dark:text-sky-400' },
    { key: 'False Positive', label: 'Not me', count: counts.safeLibrary, icon: <EyeOff className="w-4 h-4" />, tone: 'text-slate-500' },
    { key: 'All', label: 'Everything', count: findings.length, icon: <Search className="w-4 h-4" />, tone: 'text-slate-700 dark:text-slate-300' },
  ];

  const inputClass =
    'w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-[#15395A]/40';

  return (
    <div className="space-y-6">
      {error && (
        <div role="alert" className="rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 px-4 py-3 text-sm text-red-800 dark:text-red-200">
          {error}
        </div>
      )}
      {statusMsg && (
        <div className="rounded-lg border border-emerald-200 dark:border-emerald-900/60 bg-emerald-50 dark:bg-emerald-950/30 px-4 py-3 text-sm text-emerald-800 dark:text-emerald-200">
          {statusMsg}
        </div>
      )}

      {/* Scan hero */}
      <section className="relative overflow-hidden rounded-2xl bg-gradient-to-br from-[#15395A] via-[#1c4a73] to-[#0f2a44] text-white p-6 sm:p-8">
        <div aria-hidden="true" className="pointer-events-none absolute -right-16 -top-16 h-64 w-64 rounded-full bg-sky-400/10" />
        <div aria-hidden="true" className="pointer-events-none absolute -right-4 -top-4 h-40 w-40 rounded-full bg-sky-400/10" />
        <div className="relative grid grid-cols-1 lg:grid-cols-12 gap-8 items-center">
          <div className="lg:col-span-7 space-y-4">
            <div className="inline-flex items-center gap-2 rounded-full bg-white/10 px-3 py-1 text-xs font-medium">
              <Radar className="w-3.5 h-3.5" /> Privacy scan
            </div>
            <h2 className="text-2xl sm:text-3xl font-display font-bold tracking-tight">
              {scanning
                ? 'Scanning the web for you…'
                : latestScan
                ? 'See what the internet knows about you'
                : 'Run your first privacy scan'}
            </h2>
            <p className="text-sm text-sky-100/90 max-w-xl leading-relaxed">
              We check data breaches, public profiles, mentions and your websites for your details, then show
              you only what we actually found. Nothing is made up.
            </p>

            {scanning ? (
              <div className="space-y-3 max-w-xl" aria-live="polite">
                <div className="h-2 rounded-full bg-white/15 overflow-hidden">
                  <div
                    className="h-full rounded-full bg-sky-300 transition-all duration-700"
                    style={{ width: `${Math.min(92, 12 + scanStep * 16)}%` }}
                  />
                </div>
                <p className="text-sm text-sky-100">{SCAN_STEPS[scanStep]}</p>
              </div>
            ) : (
              <ul className="flex flex-wrap gap-2">
                {readySteps.map((step) => (
                  <li
                    key={step.label}
                    title={step.done ? undefined : step.hint}
                    className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-medium ${
                      step.done ? 'bg-emerald-400/20 text-emerald-100' : 'bg-white/10 text-sky-100/80'
                    }`}
                  >
                    {step.done ? <CheckCircle2 className="w-3.5 h-3.5" /> : <Clock className="w-3.5 h-3.5" />}
                    {step.label}
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="lg:col-span-5 flex flex-col items-center gap-4">
            <button
              type="button"
              onClick={handleRunRealScan}
              disabled={!canScan}
              className="group relative h-40 w-40 rounded-full bg-white text-[#15395A] shadow-xl shadow-black/20 transition-transform enabled:hover:scale-105 disabled:opacity-60 disabled:cursor-not-allowed cursor-pointer"
            >
              {scanning && (
                <span aria-hidden="true" className="absolute inset-0 rounded-full border-4 border-sky-300/70 animate-ping" />
              )}
              <span className="relative flex flex-col items-center justify-center gap-1.5">
                <Radar className={`w-9 h-9 ${scanning ? 'animate-spin' : ''}`} style={scanning ? { animationDuration: '2.5s' } : undefined} />
                <span className="text-sm font-semibold">{scanning ? 'Scanning…' : 'Scan now'}</span>
              </span>
            </button>
            <div className="text-center text-xs text-sky-100/80 space-y-0.5">
              {latestScan ? (
                <p>
                  Last scan {timeAgo(latestScan.created_at)} · {latestScan.findings_count} new item
                  {latestScan.findings_count === 1 ? '' : 's'}
                </p>
              ) : (
                <p>No scans yet</p>
              )}
              <p>{nextScanText}</p>
              {!canScan && !scanning && (
                <p className="text-amber-200">
                  {readySteps.find((s) => !s.done)?.hint}
                </p>
              )}
            </div>
          </div>
        </div>
      </section>

      {/* Scan result */}
      {scanResult && !scanning && (
        <section
          className={`rounded-xl border p-5 flex flex-wrap items-center justify-between gap-4 ${
            scanResult.failed
              ? 'border-red-200 bg-red-50 dark:border-red-900/60 dark:bg-red-950/30'
              : scanResult.newFindings > 0
              ? 'border-amber-200 bg-amber-50 dark:border-amber-900/60 dark:bg-amber-950/30'
              : 'border-emerald-200 bg-emerald-50 dark:border-emerald-900/60 dark:bg-emerald-950/30'
          }`}
        >
          <div className="flex items-start gap-3">
            {scanResult.failed ? (
              <XCircle className="w-6 h-6 text-red-600 shrink-0" />
            ) : scanResult.newFindings > 0 ? (
              <AlertTriangle className="w-6 h-6 text-amber-600 shrink-0" />
            ) : (
              <ShieldCheck className="w-6 h-6 text-emerald-600 shrink-0" />
            )}
            <div>
              <p className="font-semibold text-slate-900 dark:text-slate-100">
                {scanResult.failed
                  ? 'The scan could not finish'
                  : scanResult.newFindings > 0
                  ? `We found ${scanResult.newFindings} new thing${scanResult.newFindings === 1 ? '' : 's'} to check`
                  : 'All clear: nothing new found'}
              </p>
              <p className="text-sm text-slate-600 dark:text-slate-300">
                {scanResult.failed
                  ? 'Please try again in a few minutes.'
                  : scanResult.newFindings > 0
                  ? 'Look at each one and tell us whether it is really you.'
                  : 'Nice. We will keep watching and let you know if anything new appears.'}
                {scanResult.incomplete && !scanResult.failed && ' Some sources did not answer, so this may not be complete.'}
              </p>
            </div>
          </div>
          {scanResult.newFindings > 0 && (
            <a href="#findings" className="rounded-lg bg-[#15395A] px-4 py-2 text-sm font-medium text-white hover:bg-[#102d47]">
              Review now
            </a>
          )}
        </section>
      )}

      {latestCoverageIncomplete && !scanResult && (
        <div role="status" className="rounded-lg border border-amber-200 dark:border-amber-900/60 bg-amber-50 dark:bg-amber-950/30 px-4 py-3 text-sm text-amber-800 dark:text-amber-200">
          Some sources did not answer during your last scan, so results may be incomplete.
        </div>
      )}

      {/* Summary tiles */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        {tiles.map((t) => (
          <button
            key={t.key}
            type="button"
            onClick={() => {
              setStatusTab(t.key);
              setSelectedIds([]);
              document.getElementById('findings')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
            }}
            className={`text-left rounded-xl border bg-white dark:bg-slate-900 p-4 transition-shadow hover:shadow-md cursor-pointer ${
              statusTab === t.key ? 'border-[#15395A] dark:border-sky-500 ring-1 ring-[#15395A]/30' : 'border-slate-200 dark:border-slate-800'
            }`}
          >
            <div className={`flex items-center gap-2 text-xs font-medium ${t.tone}`}>
              {t.icon}
              {t.label}
            </div>
            <div className="mt-1 text-2xl font-semibold tabular-nums text-slate-900 dark:text-slate-100">{t.count}</div>
          </button>
        ))}
      </div>

      {/* What we look for */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
        <button
          type="button"
          onClick={() => setProfileOpen((o) => !o)}
          className="w-full flex items-center justify-between gap-4 p-5 text-left cursor-pointer"
          aria-expanded={profileOpen}
        >
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">What we look for</h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              {[monitor.full_name, monitor.username, monitor.domains].filter(Boolean).join(' · ') || 'Add your name, usernames and websites'}
              {' · '}
              {monitor.enabled ? `scans ${monitor.frequency}` : 'automatic scans off'}
            </p>
          </div>
          {profileOpen ? <ChevronUp className="w-5 h-5 text-slate-400" /> : <ChevronDown className="w-5 h-5 text-slate-400" />}
        </button>

        {profileOpen && (
          <form onSubmit={handleSaveMonitor} className="border-t border-slate-100 dark:border-slate-800 p-5 space-y-5">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label htmlFor="mon-name" className="block text-sm font-medium mb-1">Your full name</label>
                <input id="mon-name" type="text" required value={monitor.full_name} onChange={(e) => setMonitor((m) => ({ ...m, full_name: e.target.value }))} className={inputClass} />
              </div>
              <div>
                <label htmlFor="mon-user" className="block text-sm font-medium mb-1">A username you use online</label>
                <input id="mon-user" type="text" value={monitor.username} onChange={(e) => setMonitor((m) => ({ ...m, username: e.target.value }))} placeholder="e.g. alex_r" className={inputClass} />
              </div>
              <div>
                <label htmlFor="mon-domains" className="block text-sm font-medium mb-1">Websites you own <span className="font-normal text-slate-400">(optional)</span></label>
                <input id="mon-domains" type="text" value={monitor.domains} onChange={(e) => setMonitor((m) => ({ ...m, domains: e.target.value }))} placeholder="e.g. myname.com" className={inputClass} />
              </div>
              <div>
                <label htmlFor="mon-terms" className="block text-sm font-medium mb-1">Other words to watch <span className="font-normal text-slate-400">(optional)</span></label>
                <input id="mon-terms" type="text" value={monitor.terms} onChange={(e) => setMonitor((m) => ({ ...m, terms: e.target.value }))} placeholder="e.g. your company, a nickname" className={inputClass} />
                <p className="mt-1 text-[11px] text-slate-500">Separate several with commas.</p>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-6">
              <div>
                <span className="block text-sm font-medium mb-1.5">Scan automatically</span>
                <div className="inline-flex rounded-lg bg-slate-100 dark:bg-slate-800 p-1">
                  {(['daily', 'weekly', 'monthly'] as const).map((freq) => (
                    <button
                      key={freq}
                      type="button"
                      onClick={() => setMonitor((m) => ({ ...m, frequency: freq, enabled: 1 }))}
                      className={`px-3 py-1.5 text-xs font-medium rounded-md capitalize cursor-pointer ${
                        monitor.enabled && monitor.frequency === freq
                          ? 'bg-white dark:bg-slate-900 shadow-sm text-slate-900 dark:text-white'
                          : 'text-slate-600 dark:text-slate-300'
                      }`}
                    >
                      {freq}
                    </button>
                  ))}
                  <button
                    type="button"
                    onClick={() => setMonitor((m) => ({ ...m, enabled: 0 }))}
                    className={`px-3 py-1.5 text-xs font-medium rounded-md cursor-pointer ${
                      !monitor.enabled ? 'bg-white dark:bg-slate-900 shadow-sm text-slate-900 dark:text-white' : 'text-slate-600 dark:text-slate-300'
                    }`}
                  >
                    Off
                  </button>
                </div>
              </div>
            </div>

            <label className="flex items-start gap-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 p-3 text-sm cursor-pointer">
              <input type="checkbox" checked={scanAuthorized} onChange={(e) => setScanAuthorized(e.target.checked)} className="mt-0.5 rounded border-slate-300" />
              <span>
                These details are mine, and I give Privacy Monitor permission to search public sources for them.
              </span>
            </label>

            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => setProfileOpen(false)} className="px-4 py-2 rounded-lg text-sm text-slate-600 dark:text-slate-300 cursor-pointer">
                Cancel
              </button>
              <button type="submit" disabled={savingMonitor} className="px-5 py-2 rounded-lg bg-[#15395A] hover:bg-[#102d47] text-white text-sm font-medium disabled:opacity-50 cursor-pointer">
                {savingMonitor ? 'Saving…' : 'Save'}
              </button>
            </div>
          </form>
        )}
      </section>

      {/* Findings */}
      <section id="findings" className="scroll-mt-6 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-4 mb-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">What we found</h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              {statusTab === 'Unverified'
                ? 'Tell us whether each item is really about you. Items marked "Not me" are hidden from future scans.'
                : statusTab === 'False Positive'
                ? 'Items you said are not about you. They stay hidden from future scans unless you move them back.'
                : statusTab === 'Verified Match'
                ? 'Items you confirmed are about you, with how serious each one is.'
                : 'Everything every scan has found.'}
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button type="button" onClick={() => download('/api/report.pdf', 'privacy_monitor_report.pdf')} className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 dark:border-slate-700 px-3 py-1.5 text-xs font-medium hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer">
              <Download className="w-3.5 h-3.5" /> PDF report
            </button>
            <button type="button" onClick={() => download('/api/report.csv', 'privacy_exposure_report.csv')} className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 dark:border-slate-700 px-3 py-1.5 text-xs font-medium hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer">
              <Download className="w-3.5 h-3.5" /> Spreadsheet
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 mb-4">
          <div className="relative flex-1 min-w-[200px]">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input type="text" value={searchQuery} onChange={(e) => setSearchQuery(e.target.value)} placeholder="Search what we found…" className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 pl-8 pr-3 py-1.5 text-sm" />
          </div>
          <select value={categoryFilter} onChange={(e) => setCategoryFilter(e.target.value)} aria-label="Filter by type" className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-sm">
            <option value="All">All types</option>
            {categories.map((c) => (
              <option key={c} value={c}>{c}</option>
            ))}
          </select>
          {statusTab === 'Verified Match' && (
            <select value={riskFilter} onChange={(e) => setRiskFilter(e.target.value)} aria-label="Filter by seriousness" className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-sm">
              <option value="All">Any seriousness</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
            </select>
          )}
        </div>

        {selectedIds.length > 0 && (
          <div className="mb-4 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950/70 p-3 flex flex-wrap items-center gap-2 text-sm">
            <span className="font-semibold tabular-nums">{selectedIds.length} selected</span>
            <input type="text" value={bulkNote} onChange={(e) => setBulkNote(e.target.value)} placeholder="Add a note (optional)" className="flex-1 min-w-[160px] rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1 text-sm" />
            <button type="button" onClick={() => handleBulkVerify('Verified Match')} className="rounded-lg bg-[#15395A] text-white px-3 py-1.5 text-xs font-medium cursor-pointer">This is me</button>
            <button type="button" onClick={() => handleBulkVerify('False Positive')} className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs font-medium cursor-pointer">Not me</button>
            <button type="button" onClick={() => handleBulkVerify('Unverified')} className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs font-medium cursor-pointer">Back to review</button>
            <button type="button" onClick={() => setSelectedIds([])} className="text-xs text-slate-500 underline cursor-pointer">Clear</button>
          </div>
        )}

        {filteredFindings.length === 0 ? (
          <div className="rounded-xl border border-dashed border-slate-200 dark:border-slate-800 p-10 text-center">
            <ShieldCheck className="w-10 h-10 mx-auto text-emerald-500" />
            <p className="mt-3 font-medium text-slate-800 dark:text-slate-200">
              {findings.length === 0
                ? latestScan
                  ? 'Nothing found yet. That is good news.'
                  : 'Run a scan to see what is out there.'
                : statusTab === 'Unverified'
                ? 'You are all caught up.'
                : 'Nothing here.'}
            </p>
            <p className="mt-1 text-sm text-slate-500">
              {findings.length === 0 ? 'We will show anything we find here.' : 'Try another tab or clear the search.'}
            </p>
          </div>
        ) : (
          <div className="space-y-3">
            {filteredFindings.map((f) => {
              const advice = parseAdvice(f.ai_advice);
              const guide = guides[f.category];
              const status = statusOf(f);
              const adviceOpen = expandedAdviceId === f.id;
              const detailsOpen = detailsOpenId === f.id;
              const itemHistory = reviewHistory.filter((ev) => ev.finding_id === f.id);
              const isLink = f.source.startsWith('http');

              return (
                <article
                  key={f.id}
                  className={`rounded-xl border p-4 transition-colors ${
                    status === 'False Positive'
                      ? 'border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40 opacity-75'
                      : status === 'Verified Match'
                      ? 'border-slate-200 dark:border-slate-800 border-l-4 border-l-[#15395A] dark:border-l-sky-500'
                      : 'border-slate-200 dark:border-slate-800 border-l-4 border-l-amber-400'
                  }`}
                >
                  <div className="flex items-start gap-3">
                    <input
                      type="checkbox"
                      aria-label={`Select ${f.title}`}
                      checked={selectedIds.includes(f.id)}
                      onChange={() => toggleSelectFinding(f.id)}
                      className="mt-1 rounded border-slate-300"
                    />
                    <div className="min-w-0 flex-1 space-y-2">
                      <div className="flex flex-wrap items-center gap-2 text-xs">
                        <span className="rounded-full bg-slate-100 dark:bg-slate-800 px-2.5 py-0.5 font-medium text-slate-700 dark:text-slate-300">{f.category}</span>
                        {status === 'Verified Match' && RISK_STYLES[f.risk] && (
                          <span className={`rounded-full px-2.5 py-0.5 font-semibold ${RISK_STYLES[f.risk]}`}>{f.risk} risk</span>
                        )}
                        {status === 'Unverified' && (
                          <span className="rounded-full bg-amber-100 dark:bg-amber-950/60 px-2.5 py-0.5 font-medium text-amber-800 dark:text-amber-300">Needs review</span>
                        )}
                        {status === 'False Positive' && (
                          <span className="rounded-full bg-slate-200 dark:bg-slate-800 px-2.5 py-0.5 font-medium text-slate-600 dark:text-slate-400">Not me</span>
                        )}
                        <span className="text-slate-400">· found {timeAgo(f.found_at)}</span>
                      </div>

                      <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">{f.title}</h3>
                      <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed">{f.explanation}</p>

                      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-500">
                        <span className="inline-flex items-center gap-1">
                          <Globe className="w-3.5 h-3.5" />
                          {f.source_name || 'Public source'}
                        </span>
                        {isLink && (
                          <a href={f.source} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-[#15395A] dark:text-sky-400 hover:underline">
                            Open {hostOf(f.source)} <ExternalLink className="w-3 h-3" />
                          </a>
                        )}
                      </div>

                      <div className="flex flex-wrap items-center gap-2 pt-1">
                        {status !== 'Verified Match' && (
                          <button type="button" onClick={() => handleSetVerification(f, 'Verified Match')} className="inline-flex items-center gap-1.5 rounded-lg bg-[#15395A] hover:bg-[#102d47] text-white px-3 py-1.5 text-xs font-medium cursor-pointer">
                            <UserCheck className="w-3.5 h-3.5" /> This is me
                          </button>
                        )}
                        {status !== 'False Positive' && (
                          <button type="button" onClick={() => handleSetVerification(f, 'False Positive')} className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 px-3 py-1.5 text-xs font-medium cursor-pointer">
                            <EyeOff className="w-3.5 h-3.5" /> Not me
                          </button>
                        )}
                        {status !== 'Unverified' && (
                          <button type="button" onClick={() => handleSetVerification(f, 'Unverified')} className="rounded-lg px-3 py-1.5 text-xs font-medium text-slate-500 hover:text-slate-800 dark:hover:text-slate-200 cursor-pointer">
                            Undo
                          </button>
                        )}
                        <span className="mx-1 h-4 w-px bg-slate-200 dark:bg-slate-700" aria-hidden="true" />
                        <button
                          type="button"
                          disabled={assessingId === f.id}
                          onClick={() => (advice && !adviceOpen ? setExpandedAdviceId(f.id) : advice && adviceOpen ? setExpandedAdviceId(null) : handleAiAssess(f))}
                          className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium text-violet-700 dark:text-violet-300 hover:bg-violet-50 dark:hover:bg-violet-950/40 disabled:opacity-50 cursor-pointer"
                        >
                          <Sparkles className="w-3.5 h-3.5" />
                          {assessingId === f.id ? 'Thinking…' : advice ? (adviceOpen ? 'Hide AI advice' : 'AI advice') : 'Explain with AI'}
                        </button>
                        {status === 'Verified Match' && (
                          <button
                            type="button"
                            onClick={() =>
                              onCreateCaseFromFinding({
                                title: f.title.slice(0, 140),
                                category: f.category,
                                description: `${f.explanation}\n\nSource: ${f.source_name || 'Public source'} (${f.found_at})\nEvidence: ${f.evidence || 'See source URL'}\nStatus: ${getFindingPresentation(status).label} | Risk: ${formatFindingRisk(f.risk, status)} | Priority: ${formatFindingPriority(f.priority, status)}`,
                                url: isLink ? f.source : '',
                              })
                            }
                            className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                          >
                            <FolderPlus className="w-3.5 h-3.5" /> Open a case
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => setDetailsOpenId((cur) => (cur === f.id ? null : f.id))}
                          className="ml-auto inline-flex items-center gap-1 rounded-lg px-2 py-1.5 text-xs text-slate-500 hover:text-slate-800 dark:hover:text-slate-200 cursor-pointer"
                          aria-expanded={detailsOpen}
                        >
                          Details {detailsOpen ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                        </button>
                      </div>

                      {advice && adviceOpen && (
                        <div className="rounded-lg border border-violet-200 dark:border-violet-900/60 bg-violet-50/60 dark:bg-violet-950/30 p-4 space-y-2.5 text-sm">
                          <p className="font-semibold text-violet-900 dark:text-violet-200 flex items-center gap-1.5">
                            <Sparkles className="w-4 h-4" /> What this means
                          </p>
                          <p className="text-slate-700 dark:text-slate-300 leading-relaxed">{advice.plainExplanation}</p>
                          {Array.isArray(advice.recommendedActions) && advice.recommendedActions.length > 0 && (
                            <div>
                              <p className="font-medium text-slate-800 dark:text-slate-200">What you can do</p>
                              <ol className="list-decimal pl-5 mt-1 space-y-1 text-slate-600 dark:text-slate-400">
                                {advice.recommendedActions.map((step, idx) => (
                                  <li key={idx}>{step}</li>
                                ))}
                              </ol>
                            </div>
                          )}
                          {advice.takedownDraft && (
                            <details className="pt-2 border-t border-violet-200/70 dark:border-violet-900/60">
                              <summary className="cursor-pointer font-medium text-slate-800 dark:text-slate-200">Message you could send to remove it</summary>
                              <p className="mt-2 text-slate-600 dark:text-slate-300 whitespace-pre-wrap">{advice.takedownDraft}</p>
                            </details>
                          )}
                          <p className="text-[11px] text-slate-500">AI suggestions are advice, not a final judgement.</p>
                        </div>
                      )}

                      {detailsOpen && (
                        <div className="rounded-lg bg-slate-50 dark:bg-slate-950/60 p-3 space-y-3 text-xs text-slate-600 dark:text-slate-300">
                          {f.evidence && (
                            <div>
                              <p className="font-medium text-slate-800 dark:text-slate-200">What the source shows</p>
                              <p className="mt-0.5 break-words">{f.evidence}</p>
                            </div>
                          )}
                          <div>
                            <p className="font-medium text-slate-800 dark:text-slate-200">Where and when</p>
                            <p className="mt-0.5 break-all">
                              {f.source} · {friendlyDate(f.found_at)}
                            </p>
                          </div>
                          {guide && (
                            <div>
                              <p className="font-medium text-slate-800 dark:text-slate-200">How to respond</p>
                              <p className="mt-0.5">
                                {guide.summary}{' '}
                                <a href={guide.resourceUrl} target="_blank" rel="noopener noreferrer" className="text-[#15395A] dark:text-sky-400 underline">
                                  {guide.resourceLabel}
                                </a>
                              </p>
                            </div>
                          )}
                          <div className="flex flex-wrap items-center gap-2">
                            <input
                              type="text"
                              value={noteDrafts[f.id] ?? f.review_note ?? ''}
                              onChange={(e) => setNoteDrafts((prev) => ({ ...prev, [f.id]: e.target.value }))}
                              placeholder="Private note, e.g. 'old profile, deleted it'"
                              className="flex-1 min-w-[200px] rounded border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-xs"
                            />
                            <button type="button" onClick={() => handleSetVerification(f, status, noteDrafts[f.id] ?? f.review_note ?? '')} className="rounded border border-slate-200 dark:border-slate-700 px-2.5 py-1.5 text-xs font-medium hover:bg-white dark:hover:bg-slate-800 cursor-pointer">
                              Save note
                            </button>
                          </div>
                          {itemHistory.length > 0 && (
                            <div>
                              <p className="font-medium text-slate-800 dark:text-slate-200">Your changes</p>
                              <ul className="mt-1 space-y-0.5">
                                {itemHistory.map((ev) => (
                                  <li key={ev.id}>
                                    {STATUS_LABELS[ev.previous_status as ReviewStatus] ?? ev.previous_status} → {STATUS_LABELS[ev.new_status as ReviewStatus] ?? ev.new_status}
                                    {ev.note ? ` · "${ev.note}"` : ''} · {friendlyDate(ev.reviewed_at)}
                                  </li>
                                ))}
                              </ul>
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </section>

      {/* Password check */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 sm:p-6">
        <div className="flex items-start gap-3">
          <div className="rounded-lg bg-[#15395A]/10 dark:bg-sky-500/10 p-2">
            <KeyRound className="w-5 h-5 text-[#15395A] dark:text-sky-400" />
          </div>
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">Has your password leaked?</h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 flex items-center gap-1">
              <Lock className="w-3 h-3" /> Your password never leaves this check and is never saved. Only a tiny scrambled piece of it is compared.
            </p>
          </div>
        </div>

        <form onSubmit={handlePasswordCheck} className="mt-4 flex flex-wrap items-end gap-3">
          <div className="flex-1 min-w-[220px]">
            <label htmlFor="pw-check" className="block text-sm font-medium mb-1">Password to check</label>
            <input id="pw-check" type="password" required value={pwInput} onChange={(e) => setPwInput(e.target.value)} placeholder="Type a password" autoComplete="off" className={inputClass} />
          </div>
          <button type="submit" disabled={pwChecking || !pwInput} className="px-5 py-2 rounded-lg bg-[#15395A] hover:bg-[#102d47] text-white text-sm font-medium disabled:opacity-50 cursor-pointer">
            {pwChecking ? 'Checking…' : 'Check'}
          </button>
        </form>
        <div className="mt-3 flex flex-wrap items-center gap-3 text-xs text-slate-600 dark:text-slate-300">
          <label className="flex items-center gap-2 cursor-pointer">
            <input type="checkbox" checked={pwRecordFinding} onChange={(e) => setPwRecordFinding(e.target.checked)} className="rounded border-slate-300" />
            If it has leaked, add it to what we found as
          </label>
          {pwRecordFinding && (
            <input type="text" value={pwLabel} onChange={(e) => setPwLabel(e.target.value)} aria-label="Name for this password" className="rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2 py-1 text-xs" />
          )}
        </div>

        {pwResult && (
          <div
            className={`mt-4 rounded-lg border p-4 flex items-start gap-3 ${
              pwResult.compromised
                ? 'border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30'
                : 'border-emerald-200 dark:border-emerald-900/60 bg-emerald-50 dark:bg-emerald-950/30'
            }`}
          >
            {pwResult.compromised ? <XCircle className="w-6 h-6 text-red-600 shrink-0" /> : <ShieldCheck className="w-6 h-6 text-emerald-600 shrink-0" />}
            <div className="text-sm">
              <p className={`font-semibold ${pwResult.compromised ? 'text-red-900 dark:text-red-200' : 'text-emerald-900 dark:text-emerald-200'}`}>
                {pwResult.compromised
                  ? `This password has leaked. It appears ${pwResult.pwnedCount.toLocaleString()} time${pwResult.pwnedCount === 1 ? '' : 's'} in known data breaches.`
                  : 'Good news: this password was not found in any known data breach.'}
              </p>
              <p className="mt-0.5 text-slate-600 dark:text-slate-300">
                {pwResult.compromised
                  ? 'Stop using it and change it everywhere you have used it. A password manager makes this easier.'
                  : 'Keep using a different password for every account.'}
                {pwResult.recordedFindingId ? ' Added to what we found.' : ''}
              </p>
            </div>
          </div>
        )}
      </section>

      {/* Scan history */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
        <button type="button" onClick={() => setShowHistory((s) => !s)} className="w-full flex items-center justify-between p-5 text-left cursor-pointer" aria-expanded={showHistory}>
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">Past scans</h2>
            <p className="text-xs text-slate-500">{scans.length ? `${scans.length} scan${scans.length === 1 ? '' : 's'} so far` : 'No scans yet'}</p>
          </div>
          {showHistory ? <ChevronUp className="w-5 h-5 text-slate-400" /> : <ChevronDown className="w-5 h-5 text-slate-400" />}
        </button>
        {showHistory && scans.length > 0 && (
          <ol className="border-t border-slate-100 dark:border-slate-800 px-5 py-3 space-y-3">
            {scans.map((s) => {
              const ok = s.coverageStatus !== 'failed';
              const partial = s.coverageStatus === 'partial' || s.coverageStatus === 'some_checks_skipped';
              return (
                <li key={s.id} className="flex items-center gap-3 text-sm">
                  <span className={`h-2.5 w-2.5 rounded-full shrink-0 ${!ok ? 'bg-red-500' : partial ? 'bg-amber-400' : 'bg-emerald-500'}`} aria-hidden="true" />
                  <span className="flex-1 text-slate-700 dark:text-slate-300">
                    {s.mode === 'scheduled' ? 'Automatic scan' : 'Scan you ran'}
                    <span className="text-slate-400"> · {friendlyDate(s.created_at)}</span>
                  </span>
                  <span className="text-xs text-slate-500 tabular-nums">
                    {!ok ? 'Did not finish' : `${s.findings_count} new${partial ? ' · some sources missing' : ''}`}
                  </span>
                </li>
              );
            })}
          </ol>
        )}
      </section>
    </div>
  );
};
