import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import express from 'express';
import { readyDb, openForReset, DATA_DIR } from './db.mjs';
import { validateTopic, validateReply, trimQuery, normalizeBody } from '../shared/validate.mjs';

const app = express();
app.use(express.json());

function scryptHash(password, salt) {
  return crypto.scryptSync(String(password), salt, 64).toString('hex');
}

function memberView(row) {
  return { id: row.id, account: row.account, displayName: row.display_name };
}

function topicView(row, replyCount, followerCount, followedByCurrentMember) {
  return {
    id: row.id,
    authorId: row.author_id,
    title: row.title,
    body: row.body,
    replyCount,
    followerCount,
    followedByCurrentMember,
  };
}

function replyView(row) {
  return { id: row.id, topicId: row.topic_id, authorId: row.author_id, body: row.body };
}

function fail(res, status, message) {
  return res.status(status).json({ error: message });
}

async function requireMember(req, res, next) {
  try {
    const auth = req.headers.authorization || '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7) : null;
    if (!token) return fail(res, 401, 'Sign-in required');
    const db = await readyDb();
    const result = await db.query(
      'SELECT members.* FROM sessions JOIN members ON members.id = sessions.member_id WHERE sessions.token = $1',
      [token]
    );
    if (!result.rows.length) return fail(res, 401, 'Sign-in required');
    req.member = result.rows[0];
    next();
  } catch (err) {
    next(err);
  }
}

function newId(prefix) {
  return `${prefix}_${crypto.randomBytes(8).toString('hex')}`;
}

// ---------- Session / account endpoints ----------

app.post('/api/auth/login', async (req, res, next) => {
  try {
    const { account, password } = req.body ?? {};
    if (typeof account !== 'string' || typeof password !== 'string') {
      return fail(res, 400, 'Invalid sign-in');
    }
    const db = await readyDb();
    const result = await db.query('SELECT * FROM members WHERE account = $1', [account]);
    const row = result.rows[0];
    if (!row || scryptHash(password, row.password_salt) !== row.password_hash) {
      return res.status(401).json({ error: 'Invalid sign-in' });
    }
    const token = crypto.randomBytes(24).toString('hex');
    await db.query('INSERT INTO sessions (token, member_id) VALUES ($1, $2)', [token, row.id]);
    res.json({ token, member: memberView(row) });
  } catch (err) {
    next(err);
  }
});

app.post('/api/auth/logout', requireMember, async (req, res, next) => {
  try {
    const auth = req.headers.authorization || '';
    const token = auth.slice(7);
    const db = await readyDb();
    await db.query('DELETE FROM sessions WHERE token = $1', [token]);
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.get('/api/me', requireMember, async (req, res, next) => {
  try {
    res.json({ member: memberView(req.member) });
  } catch (err) {
    next(err);
  }
});

// ---------- Topics ----------

function orderSql(alias) {
  return `ORDER BY ${alias}.created_at DESC, ${alias}.id DESC`;
}

app.get('/api/topics', requireMember, async (req, res, next) => {
  try {
    const query = trimQuery(typeof req.query.q === 'string' ? req.query.q : '');
    const db = await readyDb();
    const extra = [];
    let where = '';
    if (query !== '') {
      extra.push(`%${escapeLike(query)}%`.toLowerCase());
      const idx = extra.length + 1;
      where =
        "WHERE (LOWER(t.title) LIKE $" + idx + " ESCAPE '\\'" +
        " OR LOWER(t.body) LIKE $" + idx + " ESCAPE '\\')";
    }
    const result = await db.query(
      `SELECT t.*,
        (SELECT COUNT(*) FROM replies r WHERE r.topic_id = t.id) AS reply_count,
        (SELECT COUNT(*) FROM follows f WHERE f.topic_id = t.id) AS follower_count,
        EXISTS (SELECT 1 FROM follows f2 WHERE f2.topic_id = t.id AND f2.member_id = $1) AS followed_by_me
      FROM topics t ${where} ${orderSql('t')}`,
      [req.member.id, ...extra]
    );
    res.json({
      topics: result.rows.map((row) =>
        topicView(row, Number(row.reply_count), Number(row.follower_count), row.followed_by_me)
      ),
      appliedQuery: query,
    });
  } catch (err) {
    next(err);
  }
});

function escapeLike(value) {
  return value.replace(/[\\%_]/g, (ch) => `\\${ch}`);
}

app.get('/api/followed', requireMember, async (req, res, next) => {
  try {
    const db = await readyDb();
    const result = await db.query(
      `SELECT t.*,
        (SELECT COUNT(*) FROM replies r WHERE r.topic_id = t.id) AS reply_count,
        (SELECT COUNT(*) FROM follows f WHERE f.topic_id = t.id) AS follower_count,
        true AS followed_by_me
      FROM topics t
      JOIN follows f ON f.topic_id = t.id AND f.member_id = $1
      ${orderSql('t')}`,
      [req.member.id]
    );
    res.json({
      topics: result.rows.map((row) =>
        topicView(row, Number(row.reply_count), Number(row.follower_count), true)
      ),
    });
  } catch (err) {
    next(err);
  }
});

app.get('/api/topics/:id', requireMember, async (req, res, next) => {
  try {
    const db = await readyDb();
    const result = await db.query(
      `SELECT t.*,
        (SELECT COUNT(*) FROM replies r WHERE r.topic_id = t.id) AS reply_count,
        (SELECT COUNT(*) FROM follows f WHERE f.topic_id = t.id) AS follower_count,
        EXISTS (SELECT 1 FROM follows f2 WHERE f2.topic_id = t.id AND f2.member_id = $2) AS followed_by_me
      FROM topics t WHERE t.id = $1`,
      [req.params.id, req.member.id]
    );
    if (!result.rows.length) return fail(res, 404, 'Topic not found');
    const row = result.rows[0];
    const replies = await db.query(`SELECT * FROM replies WHERE topic_id = $1 ORDER BY created_at ASC, id ASC`, [
      req.params.id,
    ]);
    res.json({
      topic: topicView(row, Number(row.reply_count), Number(row.follower_count), row.followed_by_me),
      replies: replies.rows.map(replyView),
    });
  } catch (err) {
    next(err);
  }
});

app.post('/api/topics', requireMember, async (req, res, next) => {
  try {
    const { title, body } = req.body ?? {};
    if (typeof title !== 'string' || typeof body !== 'string') {
      return fail(res, 400, 'Check fields');
    }
    const check = validateTopic(title, body);
    if (!check.valid) return fail(res, 400, 'Check fields');
    const db = await readyDb();
    const id = newId('topic');
    await db.query('INSERT INTO topics (id, author_id, title, body) VALUES ($1, $2, $3, $4)', [
      id,
      req.member.id,
      check.title,
      check.body,
    ]);
    res.status(201).json({ id });
  } catch (err) {
    next(err);
  }
});

// ---------- Replies and follows ----------

app.post('/api/topics/:id/replies', requireMember, async (req, res, next) => {
  try {
    const { body } = req.body ?? {};
    if (typeof body !== 'string') return fail(res, 400, 'Check fields');
    const check = validateReply(body);
    if (!check.valid) return fail(res, 400, 'Check fields');
    const db = await readyDb();
    const topic = await db.query('SELECT id FROM topics WHERE id = $1', [req.params.id]);
    if (!topic.rows.length) return fail(res, 404, 'Topic not found');
    const id = newId('reply');
    await db.query('INSERT INTO replies (id, topic_id, author_id, body) VALUES ($1, $2, $3, $4)', [
      id,
      req.params.id,
      req.member.id,
      check.body,
    ]);
    res.status(201).json({ id });
  } catch (err) {
    next(err);
  }
});

app.post('/api/topics/:id/follow', requireMember, async (req, res, next) => {
  try {
    const db = await readyDb();
    const topic = await db.query('SELECT id FROM topics WHERE id = $1', [req.params.id]);
    if (!topic.rows.length) return fail(res, 404, 'Topic not found');
    await db.query(
      'INSERT INTO follows (member_id, topic_id) VALUES ($1, $2) ON CONFLICT DO NOTHING',
      [req.member.id, req.params.id]
    );
    const count = await db.query('SELECT COUNT(*) AS n FROM follows WHERE topic_id = $1', [req.params.id]);
    res.json({ followed: true, followerCount: Number(count.rows[0].n) });
  } catch (err) {
    next(err);
  }
});

app.delete('/api/topics/:id/follow', requireMember, async (req, res, next) => {
  try {
    const db = await readyDb();
    await db.query('DELETE FROM follows WHERE member_id = $1 AND topic_id = $2', [
      req.member.id,
      req.params.id,
    ]);
    const count = await db.query('SELECT COUNT(*) AS n FROM follows WHERE topic_id = $1', [req.params.id]);
    res.json({ followed: false, followerCount: Number(count.rows[0].n) });
  } catch (err) {
    next(err);
  }
});

app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: 'Internal error' });
});

const port = Number(process.env.BOARD_PORT || 3001);

if (process.env.BOARD_STANDALONE === '1') {
  app.listen(port, () => {
    console.log(`Board API listening on http://localhost:${port} (data: ${DATA_DIR})`);
  });
}

export { app, DATA_DIR };
