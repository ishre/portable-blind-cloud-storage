"use client";

import type { ReactElement } from "react";
import { X } from "lucide-react";

export type CloudBackupPhase = "presign" | "upload" | "success" | "error";

export interface CloudBackupToastProps {
  open: boolean;
  fileLabel: string;
  progress: number;
  phase: CloudBackupPhase;
  errorText?: string;
  onDismiss: () => void;
}

/**
 * Fixed toast with progress bar for GCS backup uploads.
 */
export function CloudBackupToast(props: CloudBackupToastProps): ReactElement | null {
  if (!props.open) {
    return null;
  }

  const { fileLabel, progress, phase, errorText, onDismiss } = props;

  const clamped: number = Math.min(100, Math.max(0, progress));

  let title: string;
  if (phase === "error") {
    title = "Cloud backup failed";
  } else if (phase === "success") {
    title = "Uploaded to cloud";
  } else if (phase === "presign") {
    title = "Preparing cloud upload…";
  } else {
    title = "Uploading to cloud…";
  }

  return (
    <div
      className="fixed bottom-6 right-6 z-[100] w-[min(100vw-2rem,22rem)] rounded-lg border border-slate-200 bg-white p-4 shadow-lg ring-1 ring-slate-900/5"
      role="status"
      aria-live="polite"
    >
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0 flex-1">
          <p
            className="truncate text-xs font-semibold uppercase tracking-wide text-slate-500"
          >
            Cloud backup
          </p>
          <p className="mt-1 truncate text-sm font-medium text-slate-900" title={fileLabel}>
            {fileLabel}
          </p>
          <p className="mt-0.5 text-xs text-slate-600">{title}</p>
          {phase === "error" && errorText ? (
            <p className="mt-2 break-words text-xs text-red-600">{errorText}</p>
          ) : null}
        </div>
        <button
          type="button"
          onClick={onDismiss}
          className="shrink-0 rounded-md p-1 text-slate-500 transition-colors hover:bg-slate-100 hover:text-slate-800"
          aria-label="Dismiss"
        >
          <X className="h-4 w-4" strokeWidth={2} />
        </button>
      </div>

      {phase !== "error" && phase !== "success" ? (
        <div className="mt-3 h-1.5 w-full overflow-hidden rounded-full bg-slate-100">
          <div
            className="h-full rounded-full bg-slate-700 transition-[width] duration-150 ease-out"
            style={{ width: `${clamped}%` }}
          />
        </div>
      ) : null}

      {phase === "success" ? (
        <div className="mt-3 h-1.5 w-full overflow-hidden rounded-full bg-slate-100">
          <div className="h-full w-full rounded-full bg-emerald-600" />
        </div>
      ) : null}

      <p className="mt-2 text-[10px] tabular-nums text-slate-400">
        {phase === "success"
          ? "Complete — object stored remotely"
          : phase === "error"
            ? "Local copy retained"
            : `${Math.round(clamped)}%`}
      </p>
    </div>
  );
}
