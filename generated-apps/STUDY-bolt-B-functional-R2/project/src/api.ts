import { Account, TicketDetail, TicketView } from '../shared/validation';

const TOKEN_KEY = 'support-desk-token';

export function getToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function setToken(token: string | null): void {
  if (token) {
    localStorage.setItem(TOKEN_KEY, token);
  } else {
    localStorage.removeItem(TOKEN_KEY);
  }
}

async function apiFetch<T>(path: string, options: RequestInit = {}): Promise<{ ok: boolean; status: number; data: T }> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  const token = getToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(path, { ...options, headers });
  let data: unknown = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }
  return { ok: res.ok, status: res.status, data: data as T };
}

export async function login(account: string, password: string) {
  return apiFetch<{ ok: boolean; token?: string; account?: Account }>('/api/login', {
    method: 'POST',
    body: JSON.stringify({ account, password }),
  });
}

export async function logout() {
  return apiFetch<{ ok: boolean }>('/api/logout', { method: 'POST' });
}

export async function fetchMe() {
  return apiFetch<{ account: Account }>('/api/me');
}

export async function fetchTickets(status: string) {
  const qs = status && status !== 'all' ? `?status=${encodeURIComponent(status)}` : '';
  return apiFetch<{ tickets: TicketView[] }>(`/api/tickets${qs}`);
}

export async function fetchTicket(id: string) {
  return apiFetch<{ ticket: TicketDetail }>(`/api/tickets/${encodeURIComponent(id)}`);
}

export async function createTicket(subject: string, description: string, priority: string) {
  return apiFetch<{ ticket: TicketView; id: string }>('/api/tickets', {
    method: 'POST',
    body: JSON.stringify({ subject, description, priority }),
  });
}

export async function postMessage(ticketId: string, body: string) {
  return apiFetch<{ ticket: TicketView; messageId: string }>(
    `/api/tickets/${encodeURIComponent(ticketId)}/messages`,
    { method: 'POST', body: JSON.stringify({ body }) },
  );
}

export async function transition(ticketId: string, action: 'claim' | 'resolve' | 'reopen') {
  return apiFetch<{ ticket: TicketView }>(`/api/tickets/${encodeURIComponent(ticketId)}/${action}`, {
    method: 'POST',
  });
}
