import React, { useCallback, useRef, useState } from 'react';
import { LockKeyhole } from 'lucide-react';

interface PendingConfirm {
  title: string;
  resolve: (password: string | null) => void;
}

/**
 * Asks for the current password before a security-sensitive change.
 * `confirm(title)` resolves to the entered password, or null if cancelled.
 * Render `dialog` somewhere in the component tree.
 */
export function usePasswordConfirm() {
  const [pending, setPending] = useState<PendingConfirm | null>(null);
  const [value, setValue] = useState('');
  const pendingRef = useRef<PendingConfirm | null>(null);

  const finish = useCallback((result: string | null) => {
    pendingRef.current?.resolve(result);
    pendingRef.current = null;
    setPending(null);
    setValue('');
  }, []);

  const confirm = useCallback(
    (title: string) =>
      new Promise<string | null>((resolve) => {
        pendingRef.current?.resolve(null);
        const next = { title, resolve };
        pendingRef.current = next;
        setValue('');
        setPending(next);
      }),
    []
  );

  const dialog = pending ? (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="pm-password-confirm-title"
      onKeyDown={(e) => {
        if (e.key === 'Escape') finish(null);
      }}
    >
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (value) finish(value);
        }}
        className="w-full max-w-sm rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-4 shadow-xl"
      >
        <div className="flex items-start gap-2.5">
          <LockKeyhole className="w-5 h-5 text-slate-500 shrink-0 mt-0.5" />
          <div>
            <h2 id="pm-password-confirm-title" className="text-base font-semibold">
              {pending.title}
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Enter your current password to confirm this security change.
            </p>
          </div>
        </div>
        <input
          type="password"
          autoFocus
          required
          autoComplete="current-password"
          value={value}
          onChange={(e) => setValue(e.target.value)}
          placeholder="Current password"
          className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
        />
        <div className="flex justify-end gap-2">
          <button
            type="button"
            onClick={() => finish(null)}
            className="px-4 py-2 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-medium cursor-pointer"
          >
            Cancel
          </button>
          <button
            type="submit"
            className="px-4 py-2 rounded-lg bg-[#15395A] text-white text-xs font-medium cursor-pointer"
          >
            Confirm
          </button>
        </div>
      </form>
    </div>
  ) : null;

  return { confirm, dialog };
}
