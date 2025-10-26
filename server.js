const express = require('express');
const path = require('path');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;
const SESSION_SECRET = process.env.SESSION_SECRET || 'dev_session_secret_change_me';

app.set('trust proxy', true); // respect X-Forwarded-For when behind proxy
app.use(express.json());

// 静的ファイルを配信（index.html を同じディレクトリに置いた場合）
app.use(express.static(path.join(__dirname), {
  setHeaders: (res, filePath) => {
    if (filePath.endsWith('.html')) {
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
    }
  }
}));

// 簡易インメモリ DB（再起動で消える）
let threads = [];
let users = []; // { id, name, passwordHash, salt }
let nextId = 1;

function getClientIp(req) {
  return req.ip || req.headers['x-forwarded-for']?.split(',')[0].trim() || req.connection.remoteAddress || '';
}

function parseCookies(req) {
  const header = req.headers && req.headers.cookie;
  const result = {};
  if (!header) return result;
  header.split(';').forEach(cookie => {
    const parts = cookie.split '=');
    const key = parts.shift().trim();
    const val = parts.join('=').trim();
    if (!key) return;
    result[key] = decodeURIComponent(val);
  });
  return result;
}

function makePosterId(ip) {
  const salt = process.env.POSTER_SALT || 'dev_salt_change_me';
  return 'anon-' + crypto.createHash('sha256').update(ip + salt).digest('hex').slice(0, 8);
}

function hashPassword(password, salt = null) {
  salt = salt || crypto.randomBytes(16).toString('hex');
  const hash = crypto.pbkdf2Sync(password, salt, 100000, 64, 'sha512').toString('hex');
  return { salt, hash };
}

function verifyPassword(password, salt, hash) {
  const h = crypto.pbkdf2Sync(password, salt, 100000, 64, 'sha512').toString('hex');
  return crypto.timingSafeEqual(Buffer.from(h, 'hex'), Buffer.from(hash, 'hex'));
}

function signSession(userId) {
  const h = crypto.createHmac('sha256', SESSION_SECRET).update(userId).digest('hex');
  return `${userId}.${h}`;
}

function verifySession(val) {
  if (!val) return null;
  const parts = val.split('.');
  if (parts.length !== 2) return null;
  const [userId, sig] = parts;
  const expected = crypto.createHmac('sha256', SESSION_SECRET).update(userId).digest('hex');
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  return userId;
}

// middleware: populate req.user if session cookie present
app.use((req, res, next) => {
  const cookies = parseCookies(req);
  if (cookies.session) {
    const uid = verifySession(cookies.session);
    if (uid) {
      const user = users.find(u => u.id === uid);
      if (user) req.user = { id: user.id, name: user.name };
    }
  }
  next();
});

function setSessionCookie(res, userId) {
  const val = signSession(userId);
  const cookieStr = `session=${encodeURIComponent(val)}; Path=/; Max-Age=${60 * 60 * 24 * 30}; HttpOnly; SameSite=Lax`;
  const prev = res.getHeader('Set-Cookie');
  if (!prev) res.setHeader('Set-Cookie', cookieStr);
  else if (Array.isArray(prev)) res.setHeader('Set-Cookie', [...prev, cookieStr]);
  else res.setHeader('Set-Cookie', [prev, cookieStr]);
}

// GET /api/threads - スレッド一覧（降順：新しい順）
app.get('/api/threads', (req, res) => {
  const sorted = [...threads].sort((a, b) => b.createdAt - a.createdAt);
  // include creatorId (and creatorName if present) when listing threads
  const list = sorted.map(t => ({ id: t.id, title: t.title, body: t.body, createdAt: t.createdAt, postsCount: t.postsCount, creatorId: t.creatorId, creatorName: t.creatorName }));
  res.json(list);
});

// GET /api/threads/:id - スレッド詳細
app.get('/api/threads/:id', (req, res) => {
  const id = Number(req.params.id);
  const thread = threads.find(t => t.id === id);
  if (!thread) return res.status(404).send('Not found');
  // Return thread with posts but avoid exposing raw IP addresses
  const safePosts = thread.posts.map(p => ({ id: p.id, body: p.body, createdAt: p.createdAt, posterId: p.posterId, posterName: p.posterName }));
  res.json({ id: thread.id, title: thread.title, body: thread.body, createdAt: thread.createdAt, creatorId: thread.creatorId, creatorName: thread.creatorName, posts: safePosts });
});

// POST /api/register - 新規登録
app.post('/api/register', (req, res) => {
  const { name, id, password } = req.body || {};
  if (!name || !id || !password) return res.status(400).send('name, id, password required');
  if (!/^[A-Za-z0-9]+$/.test(id)) return res.status(400).send('id must be alphanumeric');
  if (id.length > 15) return res.status(400).send('id must be 15 chars or less');
  if (!/^[A-Za-z0-9]+$/.test(password)) return res.status(400).send('password must be alphanumeric');
  if (users.find(u => u.id === id)) return res.status(409).send('id already exists');
  const { salt, hash } = hashPassword(password);
  users.push({ id, name: String(name), passwordHash: hash, salt });
  // set session cookie
  setSessionCookie(res, id);
  res.status(201).json({ id, name });
});

// POST /api/login
app.post('/api/login', (req, res) => {
  const { id, password } = req.body || {};
  if (!id || !password) return res.status(400).send('id and password required');
  const user = users.find(u => u.id === id);
  if (!user) return res.status(401).send('invalid credentials');
  try {
    if (!verifyPassword(password, user.salt, user.passwordHash)) return res.status(401).send('invalid credentials');
  } catch (e) {
    return res.status(401).send('invalid credentials');
  }
  setSessionCookie(res, user.id);
  res.json({ id: user.id, name: user.name });
});

// POST /api/threads - 新規スレッド作成
app.post('/api/threads', (req, res) => {
  const { title, body } = req.body || {};
  if (!title || !body) {
    return res.status(400).send('title and body are required');
  }
  // determine creator posterId and name
  let creatorId = null;
  let creatorName = null;
  if (req.user) {
    creatorId = req.user.id;
    creatorName = req.user.name;
  } else {
    const ip = getClientIp(req);
    creatorId = makePosterId(ip);
    creatorName = null;
    // also set anon cookie if not present
    const cookies = parseCookies(req);
    if (!cookies.posterId) {
      const cookieStr = `posterId=${encodeURIComponent(creatorId)}; Path=/; Max-Age=${60 * 60 * 24 * 365}; HttpOnly; SameSite=Lax`;
      const prev = res.getHeader('Set-Cookie');
      if (!prev) res.setHeader('Set-Cookie', cookieStr);
      else if (Array.isArray(prev)) res.setHeader('Set-Cookie', [...prev, cookieStr]);
      else res.setHeader('Set-Cookie', [prev, cookieStr]);
    }
  }

  const thread = {
    id: nextId++,
    title: String(title).slice(0, 200),
    body: String(body),
    createdAt: Date.now(),
    postsCount: 0,
    posts: [],
    creatorId,
    creatorName,
    _creatorIp: req.ip
  };
  threads.push(thread);
  res.status(201).json({ id: thread.id, title: thread.title, body: thread.body, createdAt: thread.createdAt, postsCount: thread.postsCount, creatorId: thread.creatorId, creatorName: thread.creatorName });
});

// POST /api/threads/:id/posts - 投稿を追加
app.post('/api/threads/:id/posts', (req, res) => {
  const id = Number(req.params.id);
  const thread = threads.find(t => t.id === id);
  if (!thread) return res.status(404).send('Thread not found');
  const { body } = req.body || {};
  if (!body) return res.status(400).send('body is required');

  const ip = getClientIp(req);
  const cookies = parseCookies(req);

  let posterId = null;
  let posterName = null;
  if (req.user) {
    posterId = req.user.id;
    posterName = req.user.name;
  } else if (cookies.posterId) {
    posterId = cookies.posterId;
  } else {
    posterId = makePosterId(ip);
    // set cookie
    const cookieStr = `posterId=${encodeURIComponent(posterId)}; Path=/; Max-Age=${60 * 60 * 24 * 365}; HttpOnly; SameSite=Lax`;
    const prev = res.getHeader('Set-Cookie');
    if (!prev) res.setHeader('Set-Cookie', cookieStr);
    else if (Array.isArray(prev)) res.setHeader('Set-Cookie', [...prev, cookieStr]);
    else res.setHeader('Set-Cookie', [prev, cookieStr]);
  }

  const post = { id: Date.now(), body: String(body), createdAt: Date.now(), posterId: posterId, posterName: posterName };
  thread.posts.push(post);
  thread.postsCount = thread.posts.length;
  // Return created post but avoid sending raw IP; include posterId and posterName
  res.status(201).json({ id: post.id, body: post.body, createdAt: post.createdAt, posterId: post.posterId, posterName: post.posterName });
});

// POST /api/logout - セッション削除
app.post('/api/logout', (req, res) => {
  // clear session cookie by setting Max-Age=0
  const cookieStr = `session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax`;
  const prev = res.getHeader('Set-Cookie');
  if (!prev) res.setHeader('Set-Cookie', cookieStr);
  else if (Array.isArray(prev)) res.setHeader('Set-Cookie', [...prev, cookieStr]);
  else res.setHeader('Set-Cookie', [prev, cookieStr]);

  res.json({ message: 'ログアウトしました' });
});

// GET /api/me - current user
app.get('/api/me', (req, res) => {
 if (req.user) return res.json({ id: req.user.id, name: req.user.name });
 return res.json(null);
});

// 開発用: サーバ起動
app.listen(PORT, () => {
  console.log(`Server listening at http://localhost:${PORT}`);
});