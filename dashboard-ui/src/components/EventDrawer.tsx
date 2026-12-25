import { Fragment, useEffect, useRef } from "react";
import { X } from "lucide-react";
import { api } from "@/lib/api";
import { usePoll } from "@/lib/usePoll";
import { SEVERITY, dateTimeOf, severityTone } from "@/lib/format";
import { sensorLabel, sensorStyle } from "@/lib/sensors";
import { Address } from "@/components/Address";
import { Pill, State } from "@/components/ui";

/**
 * One event: what happened in words, then the full OCSF record.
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

  // A modal <dialog>: the browser keeps the focus inside it and closes it on
  // Escape, neither of which a <div> does.
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    if (!dialog.current?.open) dialog.current?.showModal();
  }, []);

  return (
    <dialog
      ref={dialog}
      onClose={onClose}
      onClick={onClose}
      aria-label="Event"
      className="flex justify-end w-full h-full max-w-none max-h-none m-0 p-0 border-0 bg-black/30 text-ink"
    >
      <div
        className="w-full max-w-xl h-full bg-surface border-l border-line overflow-y-auto"
        onClick={(event) => event.stopPropagation()}
      >
        <header className="sticky top-0 bg-surface border-b border-line px-5 py-3 flex items-center justify-between">
          <div className="min-w-0">
            <h3 className="text-[13px] font-medium">Event</h3>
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
            {data && (
              <>
                <h4 className="text-[15px] font-medium break-words">{data.summary.headline}</h4>
                <div className="flex flex-wrap items-center gap-2 mt-2">
                  <Pill tone={severityTone(data.event.severity_id)}>
                    {SEVERITY[data.event.severity_id]?.label ?? "Unknown"}
                  </Pill>
                  <span className={`pill ${sensorStyle(data.event.metadata.log_provider).pill}`}>
                    {sensorLabel(data.event.metadata.log_provider)}
                  </span>
                  <span className="text-xxs text-faint">{dateTimeOf(data.event.time)}</span>
                </div>
                <dl className="grid grid-cols-[96px_1fr] gap-x-4 gap-y-2.5 mt-5 text-[13px]">
                  {data.summary.facts.map((fact) => (
                    <Fragment key={fact.label}>
                      <dt className="text-faint">{fact.label}</dt>
                      <dd className="min-w-0 break-words whitespace-pre-wrap">
                        {fact.address && <><Address ip={fact.address} onOpen={onClose} />{" "}</>}
                        {fact.value}
                        {fact.time_ms != null && ` ${dateTimeOf(fact.time_ms)}`}
                      </dd>
                    </Fragment>
                  ))}
                </dl>
                <h4 className="label mt-7 mb-2">OCSF record</h4>
                <pre className="text-xxs font-mono whitespace-pre-wrap break-all text-muted">
                  {JSON.stringify(data.event, null, 2)}
                </pre>
              </>
            )}
          </State>
        </div>
      </div>
    </dialog>
  );
}
