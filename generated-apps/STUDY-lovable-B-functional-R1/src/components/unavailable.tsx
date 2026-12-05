export function Unavailable({ text }: { text: string }) {
  return (
    <div className="mx-auto max-w-xl px-4 py-16 text-center">
      <p data-testid="b-unavailable" className="text-2xl font-semibold">{text}</p>
    </div>
  );
}
