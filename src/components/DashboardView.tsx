import React, { useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Bell,
  Camera,
  CheckCircle2,
  ClipboardCheck,
  Download,
  FolderKanban,
  Radar,
  ShieldCheck,
  Sparkles,
  UserCheck,
} from 'lucide-react';
import { apiRequest } from '../lib/api.ts';
import type { DashboardData } from '../lib/types.ts';

interface DashboardViewProps {
  data: DashboardData;
  onRefresh: () => void;
  onNavigate: (tab: string) => void;
  onRunScan: () => Promise<void>;
  scanning: boolean;
}

function timeAgo(iso: string | null | undefined): string {
  if (!iso) return '';
  const ms = Date.now() - Date.parse(iso);
  if (!Number.isFinite(ms)) return '';
  const units: Array<[number, string]> = [
    [86_400_000, 'day'],
    [3_600_000, 'hour'],
    [60_000, 'minute'],
  ];
  for (const [size, name] of units) {
    if (Math.abs(ms) >= size) {
      const n = Math.floor(Math.abs(ms) / size);
      return `${n} ${name}${n === 1 ? '' : 's'} ago`;
    }
  }
  return 'just now';
}

function greeting(): string {
  const h = new Date().getHours();
  return h < 12 ? 'Good morning' : h < 18 ? 'Good afternoon' : 'Good evening';
}

const CATEGORY_COLORS = ['bg-sky-500', 'bg-violet-500', 'bg-amber-500', 'bg-emerald-500', 'bg-rose-500', 'bg-teal-500'];

export const DashboardView: React.FC<DashboardViewProps> = ({
  data,
  onNavigate,
  onRunScan,
  scanning,
}) => {
  const [scanError, setScanError] = useState<string | null>(null);
  const [aiOverview, setAiOverview] = useState<{
    executiveSummary: string;
    keyInferenceRisks: string[];
    priorityNextSteps: string[];
    advisoryDisclaimer: string;
  } | null>(null);
  const [aiLoading, setAiLoading] = useState(false);
  const [aiError, setAiError] = useState<string | null>(null);

  const handleGenerateOverview = async () => {
    setAiError(null);
    setAiLoading(true);
    try {
      const res = await apiRequest<{
        overview: {
          executiveSummary: string;
          keyInferenceRisks: string[];
          priorityNextSteps: string[];
          advisoryDisclaimer: string;
        };
      }>('/api/ai/overview', { method: 'POST' });
      setAiOverview(res.overview);
    } catch (err) {
      setAiError(err instanceof Error ? err.message : 'The AI summary could not be created.');
    } finally {
      setAiLoading(false);
    }
  };

  const handleQuickScan = async () => {
    setScanError(null);
    try {
      await onRunScan();
    } catch (err) {
      setScanError(err instanceof Error ? err.message : 'The scan could not run.');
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
      setScanError(err instanceof Error ? err.message : 'Download failed.');
    }
  };

  const firstName = (data.user.name || '').trim().split(/\s+/)[0] || 'there';
  const toReview = data.reviewCounts?.unverified ?? 0;
  const confirmed = data.reviewCounts?.verifiedMatch ?? 0;
  const score = data.exposureScore;

  // An honest progress measure: steps the person has actually completed.
  const steps = [
    { done: data.user.liveScanReady, label: 'Verify your identity', detail: 'A quick email and face check', tab: 'identity', icon: UserCheck },
    { done: Boolean(data.lastScan), label: 'Run your first scan', detail: 'See what is public about you', tab: 'monitoring', icon: Radar },
    { done: Boolean(data.lastScan) && toReview === 0, label: 'Review what we found', detail: toReview ? `${toReview} item${toReview === 1 ? '' : 's'} waiting` : 'Confirm or dismiss each item', tab: 'monitoring', icon: ShieldCheck },
    { done: score !== null, label: 'Take the 2-minute quiz', detail: 'Rate your privacy habits', tab: 'questionnaire', icon: ClipboardCheck },
    { done: data.photosCount > 0, label: 'Add a photo to watch', detail: 'Keep track of your pictures', tab: 'photos', icon: Camera },
  ];
  const doneCount = steps.filter((s) => s.done).length;
  const nextStep = steps.find((s) => !s.done);
  const pct = Math.round((doneCount / steps.length) * 100);
  const ring = 2 * Math.PI * 52;

  const hasIncompleteScanCoverage =
    data.lastScan?.coverageStatus === 'partial' || data.lastScan?.coverageStatus === 'some_checks_skipped';

  const categories = Object.entries(data.categoryCounts).sort((a, b) => b[1] - a[1]);
  const maxCategory = Math.max(1, ...categories.map(([, n]) => n));

  const scoreLabel =
    score === null ? 'Not taken yet' : score < 34 ? 'Low exposure' : score < 67 ? 'Some exposure' : 'High exposure';
  const scoreTone =
    score === null ? 'text-slate-500' : score < 34 ? 'text-emerald-600 dark:text-emerald-400' : score < 67 ? 'text-amber-600 dark:text-amber-400' : 'text-red-600 dark:text-red-400';

  return (
    <div className="space-y-6">
      {scanError && (
        <div role="alert" className="rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 px-4 py-3 text-sm text-red-800 dark:text-red-200">
          {scanError}
        </div>
      )}

      {/* Hero: greeting, checklist progress and the next step */}
      <section className="relative overflow-hidden rounded-2xl bg-gradient-to-br from-[#15395A] via-[#1c4a73] to-[#0f2a44] text-white p-6 sm:p-8">
        <div aria-hidden="true" className="pointer-events-none absolute -left-20 -bottom-24 h-72 w-72 rounded-full bg-sky-400/10" />
        <div className="relative grid grid-cols-1 lg:grid-cols-12 gap-8 items-center">
          <div className="lg:col-span-8 space-y-4">
            <p className="text-sm text-sky-200">{greeting()}, {firstName}</p>
            <h1 className="text-2xl sm:text-3xl font-display font-bold tracking-tight">
              {doneCount === steps.length
                ? 'You are on top of your privacy'
                : toReview > 0
                ? `${toReview} new thing${toReview === 1 ? '' : 's'} to look at`
                : 'Let us keep your details safe'}
            </h1>
            <p className="text-sm text-sky-100/90 max-w-xl leading-relaxed">
              {data.lastScan
                ? `Your last scan was ${timeAgo(data.lastScan.created_at)}${data.lastScan.findings_count ? ` and found ${data.lastScan.findings_count} new item${data.lastScan.findings_count === 1 ? '' : 's'}` : ' and found nothing new'}.`
                : 'Finish the steps below to see what the internet knows about you.'}
            </p>
            <div className="flex flex-wrap gap-3 pt-1">
              {nextStep ? (
                <button
                  type="button"
                  onClick={() => (nextStep.tab === 'monitoring' && data.user.liveScanReady && !data.lastScan ? handleQuickScan() : onNavigate(nextStep.tab))}
                  disabled={scanning}
                  className="inline-flex items-center gap-2 rounded-lg bg-white px-4 py-2.5 text-sm font-semibold text-[#15395A] hover:bg-sky-50 disabled:opacity-60 cursor-pointer"
                >
                  {scanning ? 'Scanning…' : nextStep.label}
                  <ArrowRight className="w-4 h-4" />
                </button>
              ) : (
                <button
                  type="button"
                  onClick={handleQuickScan}
                  disabled={scanning || !data.user.liveScanReady}
                  className="inline-flex items-center gap-2 rounded-lg bg-white px-4 py-2.5 text-sm font-semibold text-[#15395A] hover:bg-sky-50 disabled:opacity-60 cursor-pointer"
                >
                  <Radar className={`w-4 h-4 ${scanning ? 'animate-spin' : ''}`} />
                  {scanning ? 'Scanning…' : 'Scan again'}
                </button>
              )}
              {toReview > 0 && nextStep?.label !== 'Review what we found' && (
                <button type="button" onClick={() => onNavigate('monitoring')} className="inline-flex items-center gap-2 rounded-lg bg-white/10 px-4 py-2.5 text-sm font-medium hover:bg-white/20 cursor-pointer">
                  Review {toReview} item{toReview === 1 ? '' : 's'}
                </button>
              )}
            </div>
          </div>

          <div className="lg:col-span-4 flex justify-center">
            <div className="relative h-36 w-36">
              <svg viewBox="0 0 120 120" className="h-full w-full -rotate-90" aria-hidden="true">
                <circle cx="60" cy="60" r="52" fill="none" stroke="rgba(255,255,255,0.15)" strokeWidth="10" />
                <circle
                  cx="60" cy="60" r="52" fill="none" stroke="#7dd3fc" strokeWidth="10" strokeLinecap="round"
                  strokeDasharray={ring} strokeDashoffset={ring * (1 - pct / 100)}
                  style={{ transition: 'stroke-dashoffset 1s ease' }}
                />
              </svg>
              <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
                <span className="text-3xl font-bold tabular-nums">{doneCount}/{steps.length}</span>
                <span className="text-[11px] text-sky-200">steps done</span>
              </div>
            </div>
          </div>
        </div>
      </section>

      {!data.user.liveScanReady && (
        <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-amber-300 dark:border-amber-800 bg-amber-50/70 dark:bg-amber-950/30 px-5 py-4">
          <div className="flex items-start gap-3">
            <AlertTriangle className="w-5 h-5 text-amber-600 dark:text-amber-400 mt-0.5 shrink-0" />
            <p className="text-sm text-slate-700 dark:text-slate-300">
              <span className="font-semibold">Scans are locked until you verify your identity.</span>{' '}
              Email: {data.user.emailVerified ? 'verified' : 'not verified yet'} · Face check:{' '}
              {data.user.selfieStatus === 'biometric_verified' ? 'done' : 'not done yet'}.
            </p>
          </div>
          <button type="button" onClick={() => onNavigate('identity')} className="inline-flex items-center gap-1.5 rounded-lg bg-[#15395A] px-4 py-2 text-xs font-medium text-white hover:bg-[#102d47] cursor-pointer">
            Verify now <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {hasIncompleteScanCoverage && (
        <div className="rounded-xl border border-amber-300 dark:border-amber-800 bg-amber-50/70 dark:bg-amber-950/30 px-5 py-3 text-sm text-amber-900 dark:text-amber-200">
          Some sources did not answer during your last scan, so it may have missed something. Try scanning again later.
        </div>
      )}

      {/* Stat tiles */}
      <div className="grid grid-cols-2 xl:grid-cols-4 gap-4">
        <button type="button" onClick={() => onNavigate('monitoring')} className="group text-left rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 hover:shadow-md transition-shadow cursor-pointer">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500">To review</span>
            <span className="rounded-lg bg-amber-100 dark:bg-amber-950/60 p-1.5"><AlertTriangle className="w-4 h-4 text-amber-600" /></span>
          </div>
          <div className="mt-2 text-3xl font-semibold tabular-nums text-slate-900 dark:text-white">{toReview}</div>
          <div className="mt-1 text-xs text-slate-500 group-hover:text-[#15395A] dark:group-hover:text-sky-400">
            {toReview ? 'Is it you? Tell us →' : 'All caught up'}
          </div>
        </button>

        <button type="button" onClick={() => onNavigate('monitoring')} className="group text-left rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 hover:shadow-md transition-shadow cursor-pointer">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500">Confirmed mine</span>
            <span className="rounded-lg bg-sky-100 dark:bg-sky-950/60 p-1.5"><UserCheck className="w-4 h-4 text-sky-700 dark:text-sky-400" /></span>
          </div>
          <div className="mt-2 text-3xl font-semibold tabular-nums text-slate-900 dark:text-white">{confirmed}</div>
          <div className="mt-1 text-xs text-slate-500">{data.reviewCounts?.safeLibrary ?? 0} dismissed as not me</div>
        </button>

        <button type="button" onClick={() => onNavigate('questionnaire')} className="group text-left rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 hover:shadow-md transition-shadow cursor-pointer">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500">Habits score</span>
            <span className="rounded-lg bg-violet-100 dark:bg-violet-950/60 p-1.5"><ClipboardCheck className="w-4 h-4 text-violet-600 dark:text-violet-400" /></span>
          </div>
          <div className="mt-2 text-3xl font-semibold tabular-nums text-slate-900 dark:text-white">{score === null ? '—' : score}</div>
          {score !== null && (
            <div className="mt-2 h-1.5 rounded-full bg-gradient-to-r from-emerald-400 via-amber-400 to-red-500 relative">
              <span className="absolute -top-1 h-3.5 w-1 rounded bg-slate-900 dark:bg-white" style={{ left: `calc(${score}% - 2px)` }} />
            </div>
          )}
          <div className={`mt-1.5 text-xs font-medium ${scoreTone}`}>{score === null ? 'Take the quiz →' : scoreLabel}</div>
        </button>

        <button type="button" onClick={() => onNavigate('cases')} className="group text-left rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 hover:shadow-md transition-shadow cursor-pointer">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500">Open cases</span>
            <span className="rounded-lg bg-emerald-100 dark:bg-emerald-950/60 p-1.5"><FolderKanban className="w-4 h-4 text-emerald-600" /></span>
          </div>
          <div className="mt-2 text-3xl font-semibold tabular-nums text-slate-900 dark:text-white">{data.openCasesCount}</div>
          <div className="mt-1 text-xs text-slate-500">
            {typeof data.resolvedCasesCount === 'number' ? `${data.resolvedCasesCount} resolved · ` : ''}{data.photosCount} photo{data.photosCount === 1 ? '' : 's'} watched
          </div>
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Checklist */}
        <section className="lg:col-span-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6">
          <div className="flex items-center justify-between mb-1">
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">Your privacy checklist</h2>
            <span className="text-xs font-medium text-slate-500 tabular-nums">{pct}%</span>
          </div>
          <div className="h-1.5 rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden mb-4">
            <div className="h-full rounded-full bg-emerald-500 transition-all duration-700" style={{ width: `${pct}%` }} />
          </div>
          <ul className="space-y-1">
            {steps.map((step) => {
              const Icon = step.icon;
              return (
                <li key={step.label}>
                  <button
                    type="button"
                    onClick={() => onNavigate(step.tab)}
                    className="w-full flex items-center gap-3 rounded-lg p-2.5 text-left hover:bg-slate-50 dark:hover:bg-slate-800/60 cursor-pointer"
                  >
                    <span className={`flex h-8 w-8 items-center justify-center rounded-full shrink-0 ${step.done ? 'bg-emerald-100 dark:bg-emerald-950/60' : 'bg-slate-100 dark:bg-slate-800'}`}>
                      {step.done ? <CheckCircle2 className="w-4 h-4 text-emerald-600" /> : <Icon className="w-4 h-4 text-slate-500" />}
                    </span>
                    <span className="min-w-0 flex-1">
                      <span className={`block text-sm font-medium ${step.done ? 'text-slate-400 line-through' : 'text-slate-800 dark:text-slate-200'}`}>{step.label}</span>
                      {!step.done && <span className="block text-xs text-slate-500">{step.detail}</span>}
                    </span>
                    {!step.done && <ArrowRight className="w-4 h-4 text-slate-300" />}
                  </button>
                </li>
              );
            })}
          </ul>
        </section>

        {/* What we found, by type */}
        <section className="lg:col-span-7 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6">
          <div className="flex flex-wrap items-center justify-between gap-3 mb-5">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">What we found, by type</h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">{data.totalFindings} item{data.totalFindings === 1 ? '' : 's'} across all your scans</p>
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

          {data.totalFindings === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-200 dark:border-slate-800 p-8 text-center">
              <ShieldCheck className="w-10 h-10 mx-auto text-emerald-500" />
              <p className="mt-3 font-medium text-slate-800 dark:text-slate-200">
                {data.lastScan ? 'Nothing found so far. That is good news.' : 'No scans yet'}
              </p>
              <p className="mt-1 text-sm text-slate-500">
                {data.lastScan ? 'We will keep watching for you.' : 'Run a scan and your results will show up here.'}
              </p>
            </div>
          ) : (
            <ul className="space-y-4">
              {categories.map(([category, count], idx) => (
                <li key={category}>
                  <div className="flex items-center justify-between text-sm mb-1.5">
                    <span className="font-medium text-slate-800 dark:text-slate-200">{category}</span>
                    <span className="text-xs tabular-nums text-slate-500">{count}</span>
                  </div>
                  <div className="h-2.5 rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
                    <div
                      className={`h-full rounded-full ${CATEGORY_COLORS[idx % CATEGORY_COLORS.length]} transition-all duration-700`}
                      style={{ width: `${count === 0 ? 0 : Math.max(4, (count / maxCategory) * 100)}%` }}
                    />
                  </div>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* AI summary */}
        <section className="lg:col-span-7 rounded-xl border border-violet-200 dark:border-violet-900/60 bg-gradient-to-br from-violet-50 to-white dark:from-violet-950/30 dark:to-slate-900 p-6">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="flex items-start gap-3">
              <span className="rounded-lg bg-violet-100 dark:bg-violet-900/50 p-2"><Sparkles className="w-5 h-5 text-violet-600 dark:text-violet-300" /></span>
              <div>
                <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">Your AI privacy summary</h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">Plain-language advice from Google Gemini, based on your results. Advice only, not a final judgement.</p>
              </div>
            </div>
            <button type="button" disabled={aiLoading} onClick={handleGenerateOverview} className="inline-flex items-center gap-1.5 rounded-lg bg-violet-600 hover:bg-violet-700 px-3.5 py-2 text-xs font-medium text-white disabled:opacity-50 cursor-pointer">
              <Sparkles className={`w-3.5 h-3.5 ${aiLoading ? 'animate-pulse' : ''}`} />
              {aiLoading ? 'Thinking…' : aiOverview ? 'Refresh' : 'Create my summary'}
            </button>
          </div>

          {aiError && (
            <div className="mt-4 rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 p-3 text-xs text-red-700 dark:text-red-300">{aiError}</div>
          )}

          {aiOverview ? (
            <div className="mt-5 space-y-4 text-sm">
              <p className="text-slate-700 dark:text-slate-300 leading-relaxed">{aiOverview.executiveSummary}</p>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="rounded-lg bg-white/70 dark:bg-slate-900/60 p-4">
                  <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100 mb-2">What someone could piece together</h3>
                  <ul className="space-y-1.5 text-xs text-slate-600 dark:text-slate-400 list-disc pl-4">
                    {aiOverview.keyInferenceRisks.map((item, idx) => <li key={idx}>{item}</li>)}
                  </ul>
                </div>
                <div className="rounded-lg bg-white/70 dark:bg-slate-900/60 p-4">
                  <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100 mb-2">What to do next</h3>
                  <ol className="space-y-1.5 text-xs text-slate-600 dark:text-slate-400 list-decimal pl-4">
                    {aiOverview.priorityNextSteps.map((item, idx) => <li key={idx}>{item}</li>)}
                  </ol>
                </div>
              </div>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">{aiOverview.advisoryDisclaimer}</p>
            </div>
          ) : (
            <p className="mt-5 text-sm text-slate-500 dark:text-slate-400">
              Get a short summary of what your results mean and the three most useful things to do next.
            </p>
          )}
        </section>

        {/* Activity */}
        <section className="lg:col-span-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6">
          <div className="flex items-center gap-2 mb-4">
            <Bell className="w-4 h-4 text-slate-400" />
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">Recent activity</h2>
          </div>
          {data.notifications.length === 0 ? (
            <p className="text-sm text-slate-500 dark:text-slate-400">Nothing yet. Your scans and account changes will show up here.</p>
          ) : (
            <ol className="relative space-y-4 border-l border-slate-200 dark:border-slate-800 pl-5">
              {data.notifications.map((n, idx) => (
                <li key={n.id} className="relative">
                  <span
                    aria-hidden="true"
                    className={`absolute -left-[26px] top-1 h-2.5 w-2.5 rounded-full ring-4 ring-white dark:ring-slate-900 ${idx === 0 ? 'bg-sky-500' : 'bg-slate-300 dark:bg-slate-600'}`}
                  />
                  <p className="text-sm text-slate-700 dark:text-slate-300 leading-snug">{n.body}</p>
                  <span className="text-xs text-slate-400">{timeAgo(n.created_at)}</span>
                </li>
              ))}
            </ol>
          )}
        </section>
      </div>
    </div>
  );
};
