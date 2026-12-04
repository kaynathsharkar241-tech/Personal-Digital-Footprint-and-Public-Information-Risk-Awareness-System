import React, { useEffect, useState } from 'react';
import { ExternalLink, ImagePlus, ScanFace, ShieldCheck, Trash2, Upload } from 'lucide-react';
import { apiRequest } from '../lib/api.ts';
import { photoFileToJpeg } from '../lib/image.ts';
import type { MonitoringPhoto, UserState } from '../lib/types.ts';
import { ProtectedImage } from './ProtectedImage.tsx';

interface PhotosViewProps {
  user: UserState;
  onUserUpdated: (user: UserState) => void;
  onRefreshDashboard: () => void;
}

export const PhotosView: React.FC<PhotosViewProps> = ({
  user,
  onUserUpdated,
  onRefreshDashboard,
}) => {
  const [photos, setPhotos] = useState<MonitoringPhoto[]>([]);
  const [faceSearchConfigured, setFaceSearchConfigured] = useState(true);
  const [label, setLabel] = useState('');
  const [previewDataUrl, setPreviewDataUrl] = useState('');
  const [uploading, setUploading] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadPhotos = async () => {
    try {
      const res = await apiRequest<{ photos: MonitoringPhoto[]; faceSearchConfigured?: boolean }>('/api/photos');
      setPhotos(res.photos);
      setFaceSearchConfigured(res.faceSearchConfigured !== false);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load monitoring photos.');
    }
  };

  useEffect(() => {
    loadPhotos();
  }, []);

  // While a face search is running in the background, refresh every few seconds.
  const searchInProgress = photos.some(
    (p) => p.face_search_status === 'pending' || p.face_search_status === 'searching'
  );
  useEffect(() => {
    if (!searchInProgress) return;
    const timer = window.setInterval(loadPhotos, 5000);
    return () => window.clearInterval(timer);
  }, [searchInProgress]);

  const handleToggleAiConsent = async (consent: boolean) => {
    setError(null);
    setMsg(null);
    try {
      const res = await apiRequest<{ ok: boolean; user: UserState }>('/api/identity/ai-consent', {
        method: 'PUT',
        body: JSON.stringify({ consent }),
      });
      onUserUpdated(res.user);
      setMsg(
        consent
          ? 'Opted in to third-party Google Gemini API 1:1 visual screening.'
          : 'Disabled third-party Google Gemini biometric screening; uploaded photos stay encrypted locally.'
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not update AI screening preference.');
    }
  };

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setError(null);
    try {
      const dataUrl = await photoFileToJpeg(file);
      setPreviewDataUrl(dataUrl);
      if (!label) setLabel(file.name.replace(/\.[^.]+$/, ''));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not read image.');
    }
  };

  const handleUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!previewDataUrl) {
      setError('Select an image file first.');
      return;
    }
    setError(null);
    setMsg(null);
    setUploading(true);
    try {
      const res = await apiRequest<{
        id: number;
        matchResult: string;
        matchReason: string;
        matchConfidence: number | null;
        faceSearchStatus?: string;
      }>('/api/photos', {
        method: 'POST',
        body: JSON.stringify({
          label: label.trim() || 'Monitoring Photo',
          imageDataUrl: previewDataUrl,
        }),
      });
      setPreviewDataUrl('');
      setLabel('');
      setMsg(
        `Encrypted photo uploaded. Automatic verification: ${res.matchResult} — ${res.matchReason}` +
          (res.faceSearchStatus === 'pending'
            ? ' Searching the web for your face now; results will appear on the photo.'
            : '')
      );
      await loadPhotos();
      onRefreshDashboard();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Upload failed.');
    } finally {
      setUploading(false);
    }
  };

  const handleDelete = async (id: number) => {
    setError(null);
    try {
      await apiRequest(`/api/photos/${id}`, { method: 'DELETE' });
      setPhotos((prev) => prev.filter((p) => p.id !== id));
      onRefreshDashboard();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not delete photo.');
    }
  };

  return (
    <div className="space-y-6">
      {error && (
        <div className="rounded-lg border border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/30 px-4 py-3 text-sm text-red-800 dark:text-red-200">
          {error}
        </div>
      )}
      {msg && (
        <div className="rounded-lg border border-emerald-200 dark:border-emerald-900 bg-emerald-50 dark:bg-emerald-950/30 px-4 py-3 text-sm text-emerald-800 dark:text-emerald-200">
          {msg}
        </div>
      )}

      {/* Upload & Optional 1:1 Screening Form */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-4">
        <div>
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Encrypted Monitoring Photo Vault (1:1 Face Screening)
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 leading-relaxed">
            Upload monitoring photographs to your encrypted vault. When your biometric enrollment is verified, the application can compare a photograph with your enrolled reference using local YuNet and SFace processing. Optional Google Gemini screening requires separate consent. A facial similarity result is not proof of identity or image misuse.
          </p>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1.5 leading-relaxed flex items-start gap-1.5">
            <ScanFace className="w-3.5 h-3.5 mt-0.5 shrink-0" />
            <span>
              <strong>Face search:</strong> each new photo verified as your face is searched for online. The app looks up public photos for your monitored name and username, then compares the faces in them with the face in your photo on this server. Your photo and face data never leave the server; only your name and username are sent to the search provider.
              {!faceSearchConfigured && ' Face search is not set up on this server yet (no image search API key).'}
            </span>
          </p>
        </div>

        <label className="flex items-start gap-2.5 text-xs text-slate-600 dark:text-slate-300 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 p-3 cursor-pointer">
          <input
            type="checkbox"
            checked={user.aiBiometricConsent}
            onChange={(e) => handleToggleAiConsent(e.target.checked)}
            className="mt-0.5 rounded border-slate-300"
          />
          <span>
            <strong>Optional Third-Party Processing Disclosure:</strong> Enable sending uploaded photos and your enrollment selfie to the external Google Gemini API for 1:1 visual similarity screening. Leave unchecked to avoid optional third-party Gemini processing. Local SFace screening does not require Gemini consent.
          </span>
        </label>

        <form onSubmit={handleUpload} className="grid grid-cols-1 md:grid-cols-12 gap-4 items-end">
          <div className="md:col-span-5">
            <label className="block text-xs font-medium mb-1">Photo Label</label>
            <input
              type="text"
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              placeholder="e.g. LinkedIn Avatar or Public Event Photo"
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
            />
          </div>

          <div className="md:col-span-4">
            <label className="block text-xs font-medium mb-1">Select Image (JPEG / PNG / WebP)</label>
            <label className="flex items-center justify-center gap-2 rounded-lg border border-dashed border-slate-300 dark:border-slate-700 px-3 py-2 text-xs font-medium hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer">
              <Upload className="w-3.5 h-3.5" />
              <span>{previewDataUrl ? 'Change Selected Photo' : 'Choose Image File'}</span>
              <input
                type="file"
                accept="image/jpeg,image/png,image/webp,image/heic,image/heif"
                onChange={handleFileChange}
                className="sr-only"
              />
            </label>
          </div>

          <div className="md:col-span-3">
            <button
              type="submit"
              disabled={uploading || !previewDataUrl}
              className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-[#15395A] hover:bg-[#102d47] text-white py-2.5 px-4 text-xs font-medium disabled:opacity-50 cursor-pointer"
            >
              <ImagePlus className="w-3.5 h-3.5" />
              {uploading
                ? 'Encrypting...'
                : user.aiBiometricConsent
                ? 'Encrypt & Screen Photo'
                : 'Encrypt & Process Photo'}
            </button>
          </div>
        </form>

        {previewDataUrl && (
          <div className="flex items-center gap-3 pt-2">
            <img
              src={previewDataUrl}
              alt="Upload preview"
              className="w-16 h-16 rounded-lg object-cover border border-slate-200 dark:border-slate-700"
            />
            <span className="text-xs text-slate-600 dark:text-slate-400">
              {user.aiBiometricConsent
                ? 'Ready to encrypt and compare against your enrolled selfie.'
                : 'Ready for encrypted storage and available local biometric processing.'}
            </span>
          </div>
        )}
      </section>

      {/* Vault Grid */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6">
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Stored Monitoring Photos ({photos.length} / 20)
          </h2>
          <span className="text-xs text-slate-500 flex items-center gap-1">
            <ShieldCheck className="w-3.5 h-3.5" />
            AES-256-GCM Encrypted
          </span>
        </div>

        {photos.length === 0 ? (
          <div className="rounded-lg border border-dashed border-slate-200 dark:border-slate-800 p-8 text-center text-xs text-slate-500">
            No monitoring photos stored yet.
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
            {photos.map((p) => (
              <article
                key={p.id}
                className="rounded-lg border border-slate-200 dark:border-slate-800 overflow-hidden flex flex-col"
              >
                <ProtectedImage
                  src={`/api/photos/${p.id}/image`}
                  alt={p.label}
                  className="w-full h-44 object-cover bg-slate-100 dark:bg-slate-950"
                />
                <div className="p-4 flex-1 flex flex-col justify-between space-y-3 text-xs">
                  <div className="space-y-1.5">
                    <div className="flex items-start justify-between gap-2">
                      <h3 className="font-semibold text-slate-900 dark:text-slate-100 text-sm">
                        {p.label}
                      </h3>
                      <button
                        type="button"
                        onClick={() => handleDelete(p.id)}
                        title="Delete photo"
                        className="text-slate-400 hover:text-red-600 cursor-pointer shrink-0"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5 text-slate-600 dark:text-slate-400">
                      <span
                        className={`font-semibold ${
                          p.match_result === 'match'
                            ? 'text-emerald-700 dark:text-emerald-400'
                            : p.match_result === 'no_match'
                            ? 'text-red-600 dark:text-red-400'
                            : 'text-amber-600 dark:text-amber-400'
                        }`}
                      >
                        1:1 Screening: {p.match_result}
                      </span>
                      {p.match_confidence !== null && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span
                            className="font-mono tabular-nums"
                            title="Model similarity score, not an identity probability"
                          >
                            Similarity: {p.match_confidence.toFixed(3)}
                          </span>
                        </>
                      )}
                      <span aria-hidden="true">·</span>
                      <span>
                        Verification: {p.status === 'verified'
                          ? 'Verified automatically'
                          : p.status === 'rejected'
                          ? 'Rejected (does not match your verified face)'
                          : 'Inconclusive (will retry automatically)'}
                      </span>
                    </div>

                    {p.match_reason && (
                      <p className="text-slate-600 dark:text-slate-300 leading-relaxed">
                        {p.match_reason}
                      </p>
                    )}
                  </div>
                  <FaceSearchSummary photo={p} />
                  <div className="font-mono text-[11px] text-slate-400 tabular-nums pt-2 border-t border-slate-100 dark:border-slate-800">
                    Uploaded {p.created_at.slice(0, 16).replace('T', ' ')}
                  </div>
                </div>
              </article>
            ))}
          </div>
        )}
      </section>
    </div>
  );
};

const FACE_SEARCH_LABELS: Record<MonitoringPhoto['face_search_status'], string> = {
  not_searched: 'Not searched (uploaded before face search was added)',
  skipped: 'Not searched',
  pending: 'Waiting to search…',
  searching: 'Searching online…',
  done: 'Search complete',
  error: 'Search failed',
  unavailable: 'Not available',
  needs_authorization: 'Needs your monitoring profile',
};

/** Face-search status and matches for one vault photo. */
const FaceSearchSummary: React.FC<{ photo: MonitoringPhoto }> = ({ photo }) => {
  const status = photo.face_search_status ?? 'not_searched';
  const matches = photo.face_matches ?? [];
  const busy = status === 'pending' || status === 'searching';
  return (
    <div className="rounded-md border border-slate-100 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/50 p-2.5 space-y-1.5">
      <div className="flex items-center gap-1.5 font-semibold text-slate-700 dark:text-slate-200">
        <ScanFace className={`w-3.5 h-3.5 ${busy ? 'animate-pulse' : ''}`} />
        <span>Face search: {FACE_SEARCH_LABELS[status] ?? status}</span>
        {status === 'done' && (
          <span
            className={`ml-auto rounded px-1.5 py-0.5 text-[11px] ${
              matches.length
                ? 'bg-amber-100 text-amber-800 dark:bg-amber-900/40 dark:text-amber-200'
                : 'bg-emerald-100 text-emerald-800 dark:bg-emerald-900/40 dark:text-emerald-200'
            }`}
          >
            {matches.length ? `${matches.length} found` : 'None found'}
          </span>
        )}
      </div>
      {photo.face_search_message && (
        <p className="text-slate-600 dark:text-slate-400 leading-relaxed">{photo.face_search_message}</p>
      )}
      {matches.length > 0 && (
        <ul className="space-y-1">
          {matches.map((m) => {
            let host = m.source;
            try {
              host = host || new URL(m.page_url).hostname;
            } catch {
              /* keep the provider's source label */
            }
            return (
              <li key={m.image_url} className="flex items-start gap-1.5">
                <ExternalLink className="w-3 h-3 mt-0.5 shrink-0 text-slate-400" />
                <a
                  href={m.page_url}
                  target="_blank"
                  rel="noopener noreferrer nofollow"
                  className="text-[#15395A] dark:text-sky-300 hover:underline break-all"
                  title={m.title || m.page_url}
                >
                  {m.title || host}
                </a>
                <span className="ml-auto shrink-0 font-mono tabular-nums text-slate-500" title="Face similarity score, not an identity probability">
                  {m.similarity.toFixed(2)}
                </span>
              </li>
            );
          })}
        </ul>
      )}
      {matches.length > 0 && (
        <p className="text-[11px] text-slate-500">
          A face match can be a lookalike. Open each page to check it before treating it as a real exposure.
        </p>
      )}
    </div>
  );
};
