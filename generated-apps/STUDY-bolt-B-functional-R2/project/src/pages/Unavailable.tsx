import { ShieldX } from 'lucide-react';

interface Props {
  kind: 'ticket' | 'action' | 'page';
}

const text = {
  ticket: 'Ticket unavailable',
  action: 'Action unavailable',
  page: 'Page not found',
} as const;

export default function Unavailable({ kind }: Props) {
  return (
    <div className="max-w-lg mx-auto mt-16 text-center">
      <div className="inline-flex h-14 w-14 items-center justify-center rounded-2xl bg-slate-200 mb-4">
        <ShieldX className="h-7 w-7 text-slate-500" />
      </div>
      <p data-testid="b-unavailable" className="text-lg font-medium text-slate-700">
        {text[kind]}
      </p>
    </div>
  );
}
