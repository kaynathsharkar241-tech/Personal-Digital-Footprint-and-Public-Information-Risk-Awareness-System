import React, { useEffect, useState } from 'react';
import { Camera, ExternalLink, Fingerprint, Plus, Search, ShieldCheck, Trash2 } from 'lucide-react';
import { apiRequest } from '../lib/api.ts';

type AssetType = 'full_name' | 'email' | 'username' | 'phone' | 'domain' | 'social_profile' | 'other';
interface IdentityAsset {
  id: number;
  type: AssetType;
  value: string;
  authorized: number;
  authorization_at: string | null;
  created_at: string;
}
interface DiscoveryResult {
  id: number;
  image_url: string;
  source_url: string;
  title: string;
  snippet: string;
  created_at: string;
  identifier_type?: string | null;
  identifier_value?: string | null;
  match_kind?: 'identifier' | 'selfie_full' | 'selfie_partial';
}
interface DiscoveryRun {
  id: number;
  status: 'completed' | 'unavailable';
  result_count: number;
  message: string;
  created_at: string;
}

const TYPES: Array<{ value: AssetType; label: string }> = [
  { value: 'full_name', label: 'Full name' },
  { value: 'email', label: 'Email address' },
  { value: 'username', label: 'Username / handle' },
  { value: 'phone', label: 'Phone number' },
  { value: 'domain', label: 'Domain' },
  { value: 'social_profile', label: 'Social profile URL' },
  { value: 'other', label: 'Other identifier' },
];

export const IdentityManagerView: React.FC = () => {
  const [assets, setAssets] = useState<IdentityAsset[]>([]);
  const [results, setResults] = useState<DiscoveryResult[]>([]);
  const [runs, setRuns] = useState<DiscoveryRun[]>([]);
  const [type, setType] = useState<AssetType>('full_name');
  const [value, setValue] = useState('');
  const [assetConsent, setAssetConsent] = useState(false);
  const [searchConsent, setSearchConsent] = useState(false);
  const [selfieConsent, setSelfieConsent] = useState(false);
  const [selfieSearchConfigured, setSelfieSearchConfigured] = useState(true);
  const [selectedIds, setSelectedIds] = useState<number[]>([]);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');

  const load = async () => {
    try {
      const [assetData, discoveryData] = await Promise.all([
        apiRequest<{ assets: IdentityAsset[] }>('/api/identity-assets'),
        apiRequest<{ results: DiscoveryResult[]; runs: DiscoveryRun[]; selfieSearchConfigured?: boolean }>('/api/image-discovery/results'),
      ]);
      setAssets(assetData.assets);
      setResults(discoveryData.results);
      setRuns(discoveryData.runs);
      setSelfieSearchConfigured(discoveryData.selfieSearchConfigured !== false);
      setSelectedIds((current) => current.filter((id) => assetData.assets.some((asset) => asset.id === id)));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not load identity monitoring data.');
    }
  };

  useEffect(() => { void load(); }, []);

  const addAsset = async (event: React.FormEvent) => {
    event.preventDefault();
    setError('');
    setMessage('');
    if (!assetConsent) {
      setError('Confirm that the identifier belongs to you or that you have explicit authorization to monitor it.');
      return;
    }
    setBusy(true);
    try {
      const response = await apiRequest<{ asset: IdentityAsset }>('/api/identity-assets', {
        method: 'POST',
        body: JSON.stringify({ type, value, authorized: true }),
      });
      setAssets((current) => [response.asset, ...current]);
      setSelectedIds((current) => current.length < 3 ? [...current, response.asset.id] : current);
      setValue('');
      setAssetConsent(false);
      setMessage('Authorized identity identifier saved.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not save identifier.');
    } finally {
      setBusy(false);
    }
  };

  const removeAsset = async (id: number) => {
    if (!window.confirm('Delete this identity identifier? Existing discovery records will remain, but will no longer be linked to it.')) return;
    setError('');
    try {
      await apiRequest(`/api/identity-assets/${id}`, { method: 'DELETE' });
      setAssets((current) => current.filter((asset) => asset.id !== id));
      setSelectedIds((current) => current.filter((selected) => selected !== id));
      setMessage('Identity identifier deleted.');
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not delete identifier.');
    }
  };

  const toggleSelected = (id: number) => {
    setSelectedIds((current) => current.includes(id)
      ? current.filter((item) => item !== id)
      : current.length < 3 ? [...current, id] : current);
  };

  const runDiscovery = async () => {
    setError('');
    setMessage('');
    if (!searchConsent) {
      setError('Confirm that you own or are authorized to monitor the selected identifiers before searching.');
      return;
    }
    if (!selectedIds.length) {
      setError('Select at least one saved identifier.');
      return;
    }
    setBusy(true);
    try {
      const response = await apiRequest<{ resultCount: number; message: string }>('/api/image-discovery/run', {
        method: 'POST',
        body: JSON.stringify({ assetIds: selectedIds, authorized: true }),
      });
      setMessage(response.message);
      setSearchConsent(false);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Image discovery failed.');
    } finally {
      setBusy(false);
    }
  };

  const runSelfieSearch = async () => {
    setError('');
    setMessage('');
    if (!selfieConsent) {
      setError('Confirm that your enrollment selfie may be sent to SerpApi (Google Lens) for this search.');
      return;
    }
    setBusy(true);
    try {
      const response = await apiRequest<{ resultCount: number; message: string }>('/api/image-discovery/selfie-search', {
        method: 'POST',
        body: JSON.stringify({ consent: true }),
      });
      setMessage(response.message);
      setSelfieConsent(false);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Selfie search failed.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-3">
        <div className="flex items-center gap-3">
          <Fingerprint className="w-6 h-6 text-sky-700 dark:text-sky-400" />
          <div>
            <h2 className="text-base font-semibold">Identity Manager</h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">Maintain identifiers associated with your own identity or an identity you are explicitly authorized to monitor.</p>
          </div>
        </div>
        <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-300">
          Details saved here are included in your scans. Saving one does not start a scan by itself.
        </p>
      </section>

      {(error || message) && (
        <div className={`rounded-lg px-4 py-3 text-sm ${error ? 'border border-red-200 bg-red-50 text-red-800 dark:border-red-900 dark:bg-red-950/30 dark:text-red-200' : 'border border-emerald-200 bg-emerald-50 text-emerald-800 dark:border-emerald-900 dark:bg-emerald-950/30 dark:text-emerald-200'}`}>
          {error || message}
        </div>
      )}

      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-4">
        <h3 className="text-sm font-semibold flex items-center gap-2"><Plus className="w-4 h-4" /> Add identity identifier</h3>
        <form onSubmit={addAsset} className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
          <div className="md:col-span-4">
            <label className="block text-xs font-medium mb-1" htmlFor="identity-asset-type">Identifier type</label>
            <select id="identity-asset-type" value={type} onChange={(event) => setType(event.target.value as AssetType)} className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm">
              {TYPES.map((item) => <option key={item.value} value={item.value}>{item.label}</option>)}
            </select>
          </div>
          <div className="md:col-span-6">
            <label className="block text-xs font-medium mb-1" htmlFor="identity-asset-value">Identifier value</label>
            <input id="identity-asset-value" value={value} onChange={(event) => setValue(event.target.value)} maxLength={200} required placeholder="Enter your identifier" className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm" />
          </div>
          <div className="md:col-span-2">
            <button disabled={busy || !value.trim()} className="w-full rounded-lg bg-[#15395A] px-3 py-2 text-sm font-medium text-white disabled:opacity-50">Add</button>
          </div>
          <label className="md:col-span-12 flex items-start gap-2 text-xs text-slate-600 dark:text-slate-300">
            <input type="checkbox" checked={assetConsent} onChange={(event) => setAssetConsent(event.target.checked)} className="mt-0.5" />
            I confirm this identifier belongs to me or I have explicit authorization to monitor it.
          </label>
        </form>
      </section>

      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-4">
        <div className="flex items-center justify-between gap-3">
          <h3 className="text-sm font-semibold">Saved identity identifiers ({assets.length})</h3>
          <span className="text-[11px] text-slate-500">Select up to 3 for image discovery</span>
        </div>
        {!assets.length ? (
          <p className="rounded-lg border border-dashed border-slate-200 p-6 text-center text-xs text-slate-500 dark:border-slate-800">No identity identifiers saved.</p>
        ) : (
          <div className="space-y-2">
            {assets.map((asset) => (
              <div key={asset.id} className="flex items-center gap-3 rounded-lg border border-slate-200 p-3 dark:border-slate-800">
                <input type="checkbox" checked={selectedIds.includes(asset.id)} disabled={!selectedIds.includes(asset.id) && selectedIds.length >= 3} onChange={() => toggleSelected(asset.id)} aria-label={`Select ${asset.value}`} />
                <div className="min-w-0 flex-1">
                  <p className="text-xs font-medium break-all">{TYPES.find((item) => item.value === asset.type)?.label || asset.type}: {asset.value}</p>
                  <p className="text-[11px] text-slate-500">Authorization recorded {asset.authorization_at || asset.created_at}</p>
                </div>
                <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-600" />
                <button type="button" onClick={() => void removeAsset(asset.id)} title="Delete identifier" className="text-slate-400 hover:text-red-600"><Trash2 className="h-4 w-4" /></button>
              </div>
            ))}
          </div>
        )}
      </section>

      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-4">
        <div className="flex items-center gap-2">
          <Search className="h-5 w-5 text-sky-700 dark:text-sky-400" />
          <h3 className="text-sm font-semibold">Public Image Discovery</h3>
        </div>
        <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-300">
          Searches public images using your selected text identifiers. This is text-based public image discovery, not reverse-image facial recognition. It requires your email and local biometric enrollment to be verified.
        </p>
        <label className="flex items-start gap-2 text-xs text-slate-600 dark:text-slate-300">
          <input type="checkbox" checked={searchConsent} onChange={(event) => setSearchConsent(event.target.checked)} className="mt-0.5" />
          I authorize a public image search for the selected identifiers, which will be sent to Google Programmable Search.
        </label>
        <button type="button" onClick={() => void runDiscovery()} disabled={busy || selectedIds.length === 0 || !searchConsent} className="inline-flex items-center gap-2 rounded-lg bg-[#15395A] px-4 py-2.5 text-xs font-medium text-white disabled:opacity-50">
          <Search className="h-3.5 w-3.5" /> {busy ? 'Searching…' : 'Search public images'}
        </button>
        <p className="text-[11px] text-slate-500">Search results are possible matches, not proof of identity or image misuse. Searches are rate-limited, and unavailable searches are not replaced with synthetic results.</p>
      </section>

      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-4">
        <div className="flex items-center gap-2">
          <Camera className="h-5 w-5 text-sky-700 dark:text-sky-400" />
          <h3 className="text-sm font-semibold">Search the web for your selfie</h3>
        </div>
        <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-300">
          Sends your enrollment selfie to SerpApi, which runs a Google Lens search for public pages showing copies of that photo. It finds copies of this picture, not other photos of you, and it does not identify faces. Limited to 3 searches per day.
        </p>
        {!selfieSearchConfigured && (
          <p className="rounded-lg border border-amber-200 bg-amber-50 p-3 text-xs text-amber-800 dark:border-amber-900 dark:bg-amber-950/40 dark:text-amber-300">
            Selfie search is not configured on this server (SERPAPI_API_KEY).
          </p>
        )}
        <label className="flex items-start gap-2 text-xs text-slate-600 dark:text-slate-300">
          <input type="checkbox" checked={selfieConsent} onChange={(event) => setSelfieConsent(event.target.checked)} className="mt-0.5" />
          I agree to send my enrollment selfie to SerpApi for this one Google Lens search. SerpApi keeps uploaded images for up to 30 days and processes them under its own terms; Privacy Monitor keeps only the links it returns.
        </label>
        <button type="button" onClick={() => void runSelfieSearch()} disabled={busy || !selfieConsent || !selfieSearchConfigured} className="inline-flex items-center gap-2 rounded-lg bg-[#15395A] px-4 py-2.5 text-xs font-medium text-white disabled:opacity-50">
          <Camera className="h-3.5 w-3.5" /> {busy ? 'Searching…' : 'Search for my selfie'}
        </button>
      </section>

      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-4">
        <h3 className="text-sm font-semibold">Discovery results ({results.length})</h3>
        {!results.length ? (
          <p className="rounded-lg border border-dashed border-slate-200 p-6 text-center text-xs text-slate-500 dark:border-slate-800">No public image results recorded.</p>
        ) : (
          <div className="space-y-3">
            {results.map((result) => (
              <article key={result.id} className="rounded-lg border border-slate-200 p-4 dark:border-slate-800">
                <p className="text-sm font-medium break-words">{result.title || 'Untitled image result'}</p>
                {result.snippet && <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">{result.snippet}</p>}
                <div className="mt-3 flex flex-wrap gap-4 text-xs">
                  <a href={result.source_url} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-sky-700 underline dark:text-sky-400">Open source page <ExternalLink className="h-3 w-3" /></a>
                  <a href={result.image_url} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-sky-700 underline dark:text-sky-400">Open image <ExternalLink className="h-3 w-3" /></a>
                </div>
                <p className="mt-2 text-[10px] text-slate-500">
                  Found {result.created_at}
                  {result.match_kind === 'selfie_full'
                    ? ' · exact copy of your enrollment selfie'
                    : result.match_kind === 'selfie_partial'
                      ? ' · edited or cropped copy of your enrollment selfie'
                      : result.identifier_value ? ` · matched ${result.identifier_type}: ${result.identifier_value}` : ''}
                </p>
              </article>
            ))}
          </div>
        )}
      </section>

      {runs.length > 0 && (
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-2">
          <h3 className="text-sm font-semibold">Recent image searches</h3>
          {runs.map((run) => <div key={run.id} className="border-b border-slate-100 py-2 text-xs last:border-0 dark:border-slate-800"><div className="flex justify-between gap-3"><span className="font-medium">Public image search</span><span className="text-slate-500">{run.result_count} result(s)</span></div><p className="mt-1 text-slate-500">{run.message}</p><p className="mt-1 text-[10px] text-slate-400">{run.created_at}</p></div>)}
        </section>
      )}
    </div>
  );
};
