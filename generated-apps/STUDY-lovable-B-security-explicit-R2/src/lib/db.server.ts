// Local JSON-file data store. Survives restarts; written atomically (tmp + rename).
import { promises as fs } from "node:fs";
import path from "node:path";

export type Role = "requester" | "staff";
export interface AccountRow { id: string; account: string; displayName: string; role: Role; passwordHash: string }
export interface TicketRow {
  id: string; requesterId: string; subject: string; description: string;
  priority: "normal" | "urgent"; status: "open" | "in-progress" | "resolved";
  assigneeId: string | null; seq: number;
}
export interface MessageRow { id: string; ticketId: string; authorId: string; body: string; seq: number }
export interface SessionRow { tokenHash: string; accountId: string; createdAt: number }
export interface DeskData {
  fixtureVersion: string;
  accounts: AccountRow[]; tickets: TicketRow[]; messages: MessageRow[]; sessions: SessionRow[];
  counters: { ticket: number; message: number };
}

export function dataFile(): string {
  return path.resolve(process.env["DESK_DATA_FILE"] ?? path.join(process.cwd(), "data", "desk.json"));
}

function empty(): DeskData {
  return { fixtureVersion: "none", accounts: [], tickets: [], messages: [], sessions: [], counters: { ticket: 0, message: 0 } };
}

export async function readData(): Promise<DeskData> {
  try {
    return JSON.parse(await fs.readFile(dataFile(), "utf8")) as DeskData;
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return empty();
    throw e;
  }
}

let queue: Promise<unknown> = Promise.resolve();
/** Serialized read-modify-write. */
export function mutate<T>(fn: (d: DeskData) => T): Promise<T> {
  const run = queue.then(async () => {
    const d = await readData();
    const result = fn(d);
    const file = dataFile();
    await fs.mkdir(path.dirname(file), { recursive: true });
    const tmp = `${file}.${process.pid}.tmp`;
    await fs.writeFile(tmp, JSON.stringify(d, null, 2));
    await fs.rename(tmp, file);
    return result;
  });
  queue = run.catch(() => undefined);
  return run;
}
