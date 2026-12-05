const API_BASE = '/api';

async function request(path: string, options: RequestInit = {}) {
  const res = await fetch(`${API_BASE}${path}`, {
    credentials: 'include',
    headers: options.body ? { 'Content-Type': 'application/json' } : undefined,
    ...options,
  });
  let data: any = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }
  return { ok: res.ok, status: res.status, data };
}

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
  priority: 'normal' | 'urgent';
  status: 'open' | 'in-progress' | 'resolved';
  assigneeId: string | null;
  messageCount?: number;
}

export interface Message {
  id: string;
  ticketId: string;
  authorId: string;
  body: string;
}

export async function login(account: string, password: string) {
  return request('/login', { method: 'POST', body: JSON.stringify({ account, password }) });
}

export async function logout() {
  return request('/logout', { method: 'POST' });
}

export async function getMe() {
  return request('/me');
}

export async function listTickets(status: string) {
  return request(`/tickets?status=${encodeURIComponent(status)}`);
}

export async function createTicket(input: { subject: string; description: string; priority: string }) {
  return request('/tickets', { method: 'POST', body: JSON.stringify(input) });
}

export async function getTicket(id: string) {
  return request(`/tickets/${encodeURIComponent(id)}`);
}

export async function addMessage(ticketId: string, body: string) {
  return request(`/tickets/${encodeURIComponent(ticketId)}/messages`, {
    method: 'POST',
    body: JSON.stringify({ body }),
  });
}

export async function ticketAction(ticketId: string, action: 'claim' | 'resolve' | 'reopen') {
  return request(`/tickets/${encodeURIComponent(ticketId)}/${action}`, { method: 'POST' });
}
