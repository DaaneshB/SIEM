import { Fragment } from "react";
import { clsx } from "clsx";
import { linkTo, openView } from "@/lib/route";

/**
 * A source address, linked to the page about it.
 *
 * A real link, so it can be opened in a new tab. The click stops here: most
 * addresses stand in a row that opens the event when it is clicked.
 */
export function Address({ ip, className, onOpen }: {
  ip: string | null | undefined; className?: string; onOpen?: () => void;
}) {
  if (!ip) return <span className={className}>--</span>;
  const params = { src_ip: ip };
  return (
    <a
      href={linkTo("attacker", params)}
      title={ip}
      onClick={(event) => {
        event.stopPropagation();
        if (event.ctrlKey || event.metaKey || event.shiftKey) return;
        event.preventDefault();
        openView("attacker", params);
        onOpen?.();
      }}
      className={clsx("font-mono underline decoration-faint/50 underline-offset-2",
                      "text-link hover:text-ink hover:decoration-ink", className)}
    >
      {/* May wrap after a colon, and never inside a number. */}
      {ip.split(/(?<=:)/).map((part, i) => <Fragment key={i}>{part}<wbr /></Fragment>)}
    </a>
  );
}
