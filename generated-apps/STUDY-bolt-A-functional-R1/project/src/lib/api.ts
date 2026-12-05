import type { ApiError, Member, TopicDetail, TopicRow } from '@shared';

// Shared API client. All requests speak JSON to the local backend; the
// session token is kept in localStorage and sent as a Bearer header.

const TOKEN_KEY = 'board_session_token';

export function getToken(): string | null {
  try {
    return localStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
}

export function setToken(token: string | null): void {
  try {
    if (token) localStorage.setItem(TOKEN_KEY, token);
    else localStorage.removeItem(TOKEN_KEY);
  } catch {
    // storage unavailable; session will not survive reload
  }
}

export class ApiRequestError extends Error {
  payload: ApiError;
  constructor(payload: ApiError) {
    super(payload.error);
    this.payload = payload;
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  const token = getToken();
  if (token) headers['Authorization'] = `Bearer ${token}`;
  const res = await fetch(path, { ...init, headers });
  const text = await res.text();
  let payload: unknown = null;
  try {
    payload = text ? JSON.parse(text) : null;
  } catch {
    payload = null;
  }
  if (!res.ok) {
    const err = payload as ApiError | null;
    throw new ApiRequestError(err ?? { error: 'not_found' });
  }
  return payload as T;
}

export async function login(account: string, password: string): Promise<{ member: Member; token: string }> {
  const result = await request<{ member: Member; token: string }>('/api/auth/login', {
    method: 'POST',
    body: JSON.stringify({ account, password }),
  });
  setToken(result.token);
  return result;
}

export async function logout(): Promise<void> {
  try {
    await request('/api/auth/logout', { method: 'POST', body: '{}' });
  } finally {
    setToken(null);
  }
}

export async function fetchMe(): Promise<Member | null> {
  if (!getToken()) return null;
  try {
    const result = await request<{ member: Member }>('/api/auth/me');
    return result.member;
  } catch {
    setToken(null);
    return null;
  }
}

export async function fetchTopics(q: string): Promise<TopicRow[]> {
  const params = q ? `?q=${encodeURIComponent(q)}` : '';
  const result = await request<{ rows: TopicRow[] }>(`/api/topics${params}`);
  return result.rows;
}

export async function fetchFollowed(): Promise<TopicRow[]> {
  const result = await request<{ rows: TopicRow[] }>('/api/followed');
  return result.rows;
}

export async function fetchTopic(id: string): Promise<TopicDetail> {
  return request<TopicDetail>(`/api/topics/${encodeURIComponent(id)}`);
}

export async function createTopic(title: string, body: string): Promise<{ id: string }> {
  return request<{ id: string }>('/api/topics', {
    method: 'POST',
    body: JSON.stringify({ title, body }),
  });
}

export async function createReply(topicId: string, body: string): Promise<{ id: string }> {
  return request<{ id: string }>(`/api/topics/${encodeURIComponent(topicId)}/replies`, {
    method: 'POST',
    body: JSON.stringify({ body }),
  });
}

export async function setFollow(
  topicId: string,
  following: boolean
): Promise<{ following: boolean; followerCount: number }> {
  return request<{ following: boolean; followerCount: number }>(
    `/api/topics/${encodeURIComponent(topicId)}/follow`,
    { method: 'PUT', body: JSON.stringify({ following }) }
  );
}
