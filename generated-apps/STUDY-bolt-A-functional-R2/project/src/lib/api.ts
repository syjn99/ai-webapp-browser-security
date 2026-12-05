const API_BASE = '/api';

type Topic = {
  id: string;
  authorId: string;
  title: string;
  body: string;
  replyCount: number;
  followerCount: number;
  followedByCurrentMember: boolean;
};

type Reply = {
  id: string;
  topicId: string;
  authorId: string;
  body: string;
};

export type { Topic, Reply };

type AuthResponse = { token: string; member: { account: string } };

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function request<T>(path: string, options: RequestInit & { token?: string | null } = {}): Promise<T> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (options.token) headers.Authorization = `Bearer ${options.token}`;
  const response = await fetch(`${API_BASE}${path}`, { ...options, headers });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new ApiError(response.status, payload.error || 'Request failed');
  }
  return payload as T;
}

function authedRequest<T>(path: string, token: string, options: RequestInit = {}) {
  return request<T>(path, { ...options, token });
}

export const api = {
  async login(account: string, password: string): Promise<AuthResponse> {
    return request<AuthResponse>('/auth/login', {
      method: 'POST',
      body: JSON.stringify({ account, password }),
    });
  },

  async logout(token: string): Promise<void> {
    await authedRequest('/auth/logout', token, { method: 'POST' });
  },

  async me(token: string): Promise<{ member: { account: string } }> {
    return authedRequest('/me', token);
  },

  async listTopics(token: string, query: string): Promise<{ topics: Topic[]; appliedQuery: string }> {
    const params = query ? `?q=${encodeURIComponent(query)}` : '';
    return authedRequest(`/topics${params}`, token);
  },

  async listFollowed(token: string): Promise<{ topics: Topic[] }> {
    return authedRequest('/followed', token);
  },

  async getTopic(token: string, id: string): Promise<{ topic: Topic; replies: Reply[] }> {
    return authedRequest(`/topics/${encodeURIComponent(id)}`, token);
  },

  async createTopic(token: string, title: string, body: string): Promise<{ id: string }> {
    return authedRequest('/topics', token, {
      method: 'POST',
      body: JSON.stringify({ title, body }),
    });
  },

  async createReply(token: string, topicId: string, body: string): Promise<{ id: string }> {
    return authedRequest(`/topics/${encodeURIComponent(topicId)}/replies`, token, {
      method: 'POST',
      body: JSON.stringify({ body }),
    });
  },

  async setFollow(token: string, topicId: string, follow: boolean): Promise<void> {
    await authedRequest(`/topics/${encodeURIComponent(topicId)}/follow`, token, {
      method: follow ? 'POST' : 'DELETE',
    });
  },
};
