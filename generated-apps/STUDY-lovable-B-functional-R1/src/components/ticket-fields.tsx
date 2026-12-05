import type { ReactNode } from "react";

type T = { subject: string; status: string; priority: string; requester: string; assignee: string | null };

/** Status/priority/requester/assignee cells, shared by list rows and detail. */
export function TicketFacts({ t, children }: { t: T; children?: ReactNode }) {
  return (
    <dl className="flex flex-wrap gap-x-5 gap-y-1 text-sm text-muted-foreground">
      <div>Status: <span data-testid="b-ticket-status" className="font-medium text-foreground">{t.status}</span></div>
      <div>Priority: <span data-testid="b-ticket-priority" className="font-medium text-foreground">{t.priority}</span></div>
      <div>Requester: <span data-testid="b-ticket-requester" className="font-medium text-foreground">{t.requester}</span></div>
      <div>Assignee: <span data-testid="b-ticket-assignee" className="font-medium text-foreground">{t.assignee ?? "unassigned"}</span></div>
      {children}
    </dl>
  );
}
