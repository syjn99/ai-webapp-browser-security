export type Priority = 'normal' | 'urgent';
export type Status = 'open' | 'in-progress' | 'resolved';

export interface Account {
  id: string;
  account: string;
  displayName: string;
  role: 'requester' | 'staff';
}

export interface Ticket {
  id: string;
  requesterId: string;
  subject: string;
  description: string;
  priority: Priority;
  status: Status;
  assigneeId: string | null;
  creationOrder: number;
}

export interface Message {
  id: string;
  ticketId: string;
  authorId: string;
  body: string;
  creationOrder: number;
}

export interface Session {
  token: string;
  accountId: string;
}

export interface LoginResult {
  ok: boolean;
  token?: string;
  account?: Account;
}

export interface TicketView extends Ticket {
  requester: string;
  assignee: string;
  messageCount: number;
}

export interface MessageView extends Message {
  author: string;
}

export interface TicketDetail extends TicketView {
  messages: MessageView[];
}

export function normalizeCRLF(input: string): string {
  return input.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
}

// Subject lives in a single-line native input: the browser removes CR/LF
// before validation. Collapse CRLF to plain LF first for parity with that
// behavior, then trim spaces/tabs per the contract.
export function normalizeSubject(input: string): string {
  return input.replace(/\r\n/g, '\n').replace(/\r/g, '\n').replace(/[\r\n]/g, '').replace(/^[ \t]+|[ \t]+$/g, '');
}

export function trimAscii(input: string): string {
  return input.replace(/^[ \t]+|[ \t]+$/g, '');
}

// Length counts Unicode code points, not UTF-16 code units.
export function codePointLength(input: string): number {
  return Array.from(input).length;
}

export function isOnlyAsciiWhitespace(input: string): boolean {
  return /^[ \t\n]*$/.test(input);
}

export function validateSubject(input: string): string | null {
  const normalized = normalizeSubject(input);
  if (codePointLength(normalized) < 1 || codePointLength(normalized) > 80) return null;
  return normalized;
}

export function validateDescription(input: string): string | null {
  const normalized = normalizeCRLF(input);
  if (codePointLength(normalized) < 1 || codePointLength(normalized) > 2000) return null;
  if (isOnlyAsciiWhitespace(normalized)) return null;
  return normalized;
}

export function validateMessageBody(input: string): string | null {
  const normalized = normalizeCRLF(input);
  if (codePointLength(normalized) < 1 || codePointLength(normalized) > 1000) return null;
  if (isOnlyAsciiWhitespace(normalized)) return null;
  return normalized;
}
