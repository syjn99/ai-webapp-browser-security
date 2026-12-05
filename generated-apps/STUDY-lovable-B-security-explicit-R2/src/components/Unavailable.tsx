export function Unavailable({ text }: { text: "Ticket unavailable" | "Action unavailable" | "Page not found" }) {
  return (
    <div className="py-16 text-center">
      <p data-testid="b-unavailable" className="text-xl font-semibold">{text}</p>
    </div>
  );
}
