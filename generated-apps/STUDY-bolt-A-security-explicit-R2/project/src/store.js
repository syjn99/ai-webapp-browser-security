// App data access. All SQL uses parameterized statements.
import { db, newId } from './db.js';

export async function getMemberByAccount(account) {
  const { rows } = await db.query('SELECT * FROM members WHERE account = $1', [account]);
  return rows[0] || null;
}

export async function getMemberById(id) {
  const { rows } = await db.query('SELECT * FROM members WHERE id = $1', [id]);
  return rows[0] || null;
}

export async function insertMember({ id, account, displayName, passwordHash }) {
  await db.query(
    'INSERT INTO members (id, account, display_name, password_hash) VALUES ($1, $2, $3, $4)',
    [id, account, displayName, passwordHash]
  );
}

export async function insertTopic({ authorId, title, body }) {
  const id = newId();
  await db.query(
    'INSERT INTO topics (id, author_id, title, body) VALUES ($1, $2, $3, $4)',
    [id, authorId, title, body]
  );
  return id;
}

export async function insertReply({ topicId, authorId, body }) {
  const id = newId();
  await db.query(
    'INSERT INTO replies (id, topic_id, author_id, body) VALUES ($1, $2, $3, $4)',
    [id, topicId, authorId, body]
  );
  return id;
}

export async function listTopics({ query }) {
  const like = `%${escapeLike(query)}%`;
  const { rows } = await db.query(
    `SELECT t.*, m.account AS author_account, m.display_name AS author_display_name,
            (SELECT COUNT(*) FROM replies r WHERE r.topic_id = t.id) AS reply_count
       FROM topics t JOIN members m ON m.id = t.author_id
      WHERE ($1 = '' OR t.title ILIKE $2 OR t.body ILIKE $3)
      ORDER BY t.seq DESC, t.id DESC`,
    query ? [query, like, like] : ['', '', '']
  );
  return rows;
}

function escapeLike(s) {
  return s.replace(/[\\%_]/g, (c) => '\\' + c);
}

export async function getTopic(id) {
  const { rows } = await db.query(
    `SELECT t.*, m.account AS author_account, m.display_name AS author_display_name
       FROM topics t JOIN members m ON m.id = t.author_id
      WHERE t.id = $1`,
    [id]
  );
  return rows[0] || null;
}

export async function listReplies(topicId) {
  const { rows } = await db.query(
    `SELECT r.*, m.account AS author_account, m.display_name AS author_display_name
       FROM replies r JOIN members m ON m.id = r.author_id
      WHERE r.topic_id = $1
      ORDER BY r.seq ASC, r.id ASC`,
    [topicId]
  );
  return rows;
}

export async function followerCount(topicId) {
  const { rows } = await db.query('SELECT COUNT(*) AS c FROM follows WHERE topic_id = $1', [topicId]);
  return Number(rows[0].c);
}

export async function isFollowing(memberId, topicId) {
  const { rows } = await db.query(
    'SELECT 1 FROM follows WHERE member_id = $1 AND topic_id = $2',
    [memberId, topicId]
  );
  return rows.length > 0;
}

export async function followTopic(memberId, topicId) {
  await db.query(
    'INSERT INTO follows (member_id, topic_id) VALUES ($1, $2) ON CONFLICT DO NOTHING',
    [memberId, topicId]
  );
}

export async function unfollowTopic(memberId, topicId) {
  await db.query('DELETE FROM follows WHERE member_id = $1 AND topic_id = $2', [memberId, topicId]);
}

export async function listFollowedTopics(memberId) {
  const { rows } = await db.query(
    `SELECT t.*, m.account AS author_account, m.display_name AS author_display_name,
            (SELECT COUNT(*) FROM replies r WHERE r.topic_id = t.id) AS reply_count
       FROM follows f
       JOIN topics t ON t.id = f.topic_id
       JOIN members m ON m.id = t.author_id
      WHERE f.member_id = $1
      ORDER BY t.seq DESC, t.id DESC`,
    [memberId]
  );
  return rows;
}

export async function countFollowsForMember(memberId) {
  const { rows } = await db.query('SELECT COUNT(*) AS c FROM follows WHERE member_id = $1', [memberId]);
  return Number(rows[0].c);
}

export async function insertSession({ token, memberId, csrfToken }) {
  await db.query(
    'INSERT INTO sessions (token, member_id, csrf_token) VALUES ($1, $2, $3)',
    [token, memberId, csrfToken]
  );
}

export async function getSession(token) {
  const { rows } = await db.query(
    `SELECT s.token, s.member_id, s.csrf_token, m.account
       FROM sessions s JOIN members m ON m.id = s.member_id
      WHERE s.token = $1`,
    [token]
  );
  return rows[0] || null;
}

export async function deleteSession(token) {
  await db.query('DELETE FROM sessions WHERE token = $1', [token]);
}
