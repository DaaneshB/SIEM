import { useEffect } from "react";
import { X } from "lucide-react";
import { api } from "@/lib/api";
import { usePoll } from "@/lib/usePoll";
import { State } from "@/components/ui";

/**
 * The full OCSF record for one event.
 *
 * Lived inside the event explorer, which meant the normalised record -- the
 * entire point of mapping three sensors onto one schema -- was reachable
 * from exactly one of nine views. An alert in the live feed or the
 * detections table could be seen but not inspected.
 *
 * Shared so every view that lists real events opens the same drawer. Views
 * listing *aggregates* (a source IP across many events) deliberately do not
 * use this: there is no single record behind such a row, and inventing one
 * would misrepresent what the reader is looking at.
 */
export function EventDrawer({ uid, onClose }: { uid: string; onClose: () => void }) {
  const { data, error, loading } = usePoll(() => api.event(uid), 0, [uid]);

  // On a phone the drawer covers the page, so there is nothing to click beside it.
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => { if (event.key === "Escape") onClose(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  return (
    <div
      className="fixed inset-0 z-40 flex justify-end bg-black/30"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="OCSF record"
    >
      <div
        className="w-full max-w-xl h-full bg-surface border-l border-line overflow-y-auto"
        onClick={(event) => event.stopPropagation()}
      >
        <header className="sticky top-0 bg-surface border-b border-line px-5 py-3 flex items-center justify-between">
          <div className="min-w-0">
            <h3 className="text-[13px] font-medium">OCSF record</h3>
            <p className="font-mono text-xxs text-faint truncate">{uid}</p>
          </div>
          <button
            onClick={onClose}
            aria-label="Close"
            className="grid place-items-center w-11 h-11 md:w-8 md:h-8 rounded-lg text-faint hover:bg-raised hover:text-ink"
          >
            <X size={15} />
          </button>
        </header>
        <div className="p-5">
          <State loading={loading} error={error}>
            <pre className="text-xxs font-mono whitespace-pre-wrap break-all text-muted">
              {JSON.stringify(data, null, 2)}
            </pre>
          </State>
        </div>
      </div>
    </div>
  );
}
