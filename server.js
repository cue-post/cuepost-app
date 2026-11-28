const express = require('express');
const multer = require('multer');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const { TIKTOK_CLIENT_KEY, TIKTOK_CLIENT_SECRET, REDIRECT_URI } = process.env;
const PORT = process.env.PORT || 3000;
const TT = 'https://open.tiktokapis.com';
const MAX_BYTES = 64 * 1024 * 1024; // single-chunk upload limit

const DATA_FILE = path.join(__dirname, 'data.json');
const UPLOADS = path.join(__dirname, 'uploads');
fs.mkdirSync(UPLOADS, { recursive: true });

// Tiny JSON "database" (resets when the free server restarts; fine for testing)
let db = { users: {}, posts: [], nextId: 1 };
try { db = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')); } catch (e) {}
const save = () => fs.writeFileSync(DATA_FILE, JSON.stringify(db));

const upload = multer({ dest: UPLOADS, limits: { fileSize: MAX_BYTES } });
const app = express();
app.set('trust proxy', 1);
app.use(express.json());

function getCookie(req, name) {
  const m = (req.headers.cookie || '').match(new RegExp('(?:^|; )' + name + '=([^;]*)'));
  return m ? decodeURIComponent(m[1]) : null;
}
function auth(req, res, next) {
  const sid = getCookie(req, 'sid');
  if (!sid || !db.users[sid]) return res.status(401).json({ error: 'not logged in' });
  req.sid = sid;
  next();
}
const cookieOpts = { httpOnly: true, secure: true, sameSite: 'lax' };

// ---------- Pages ----------
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));
app.get('/health', (req, res) => res.send('ok'));

// ---------- TikTok login ----------
app.get('/auth/tiktok', (req, res) => {
  const state = crypto.randomBytes(16).toString('hex');
  res.cookie('state', state, { ...cookieOpts, maxAge: 10 * 60 * 1000 });
  const q = new URLSearchParams({
    client_key: TIKTOK_CLIENT_KEY,
    scope: 'user.info.basic,video.upload',
    response_type: 'code',
    redirect_uri: REDIRECT_URI,
    state,
  });
  res.redirect('https://www.tiktok.com/v2/auth/authorize/?' + q);
});

app.get('/auth/callback', async (req, res) => {
  try {
    const { code, state, error } = req.query;
    if (error) return res.status(400).send('Login cancelled: ' + error);
    if (!code || !state || state !== getCookie(req, 'state')) {
      return res.status(400).send('Invalid login state. Please try again.');
    }
    const r = await fetch(TT + '/v2/oauth/token/', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_key: TIKTOK_CLIENT_KEY,
        client_secret: TIKTOK_CLIENT_SECRET,
        code,
        grant_type: 'authorization_code',
        redirect_uri: REDIRECT_URI,
      }),
    });
    const t = await r.json();
    if (!t.access_token) return res.status(400).send('TikTok login failed: ' + JSON.stringify(t));
    const sid = crypto.randomBytes(24).toString('hex');
    db.users[sid] = {
      open_id: t.open_id,
      access: t.access_token,
      refresh: t.refresh_token,
      expires_at: Date.now() + t.expires_in * 1000,
    };
    save();
    res.cookie('sid', sid, { ...cookieOpts, maxAge: 30 * 24 * 3600 * 1000 });
    res.redirect('/');
  } catch (e) {
    res.status(500).send('Login error: ' + e.message);
  }
});

// ---------- API ----------
app.get('/api/me', (req, res) => {
  const sid = getCookie(req, 'sid');
  res.json({ loggedIn: !!(sid && db.users[sid]) });
});

app.post('/api/logout', (req, res) => {
  const sid = getCookie(req, 'sid');
  if (sid) {
    db.posts.filter(p => p.sid === sid && p.status === 'pending').forEach(p => fs.unlink(p.file, () => {}));
    db.posts = db.posts.filter(p => !(p.sid === sid && p.status === 'pending'));
    delete db.users[sid];
    save();
  }
  res.clearCookie('sid', cookieOpts);
  res.json({ ok: true });
});

// Called only after the user confirms in the page. One call per video.
app.post('/api/posts', auth, upload.single('video'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'video required' });
  const post = {
    id: db.nextId++,
    sid: req.sid,
    file: req.file.path,
    name: (req.body.name || req.file.originalname || 'video').slice(0, 120),
    position: Number(req.body.position) || 0,
    scheduled_at: Number(req.body.scheduled_at) || Date.now(),
    status: 'pending',
    error: '',
  };
  db.posts.push(post);
  save();
  res.json({ id: post.id });
});

app.get('/api/posts', auth, (req, res) => {
  const list = db.posts
    .filter(p => p.sid === req.sid)
    .sort((a, b) => a.scheduled_at - b.scheduled_at || a.position - b.position)
    .map(({ id, name, position, scheduled_at, status, error }) => ({ id, name, position, scheduled_at, status, error }));
  res.json(list);
});

app.delete('/api/posts/:id', auth, (req, res) => {
  const p = db.posts.find(x => x.id === Number(req.params.id) && x.sid === req.sid && x.status === 'pending');
  if (p) {
    fs.unlink(p.file, () => {});
    db.posts = db.posts.filter(x => x !== p);
    save();
  }
  res.json({ ok: !!p });
});

// "Post all now": make every pending item due immediately
app.post('/api/post-now', auth, (req, res) => {
  const now = Date.now();
  db.posts.filter(p => p.sid === req.sid && p.status === 'pending').forEach(p => { p.scheduled_at = now; });
  save();
  res.json({ ok: true });
});

// ---------- TikTok upload (drafts / inbox, no audit needed) ----------
async function freshToken(sid) {
  const u = db.users[sid];
  if (u.expires_at > Date.now() + 60000) return u.access;
  const r = await fetch(TT + '/v2/oauth/token/', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      client_key: TIKTOK_CLIENT_KEY,
      client_secret: TIKTOK_CLIENT_SECRET,
      grant_type: 'refresh_token',
      refresh_token: u.refresh,
    }),
  });
  const t = await r.json();
  if (!t.access_token) throw new Error('Token refresh failed. Please log in again.');
  u.access = t.access_token;
  u.refresh = t.refresh_token;
  u.expires_at = Date.now() + t.expires_in * 1000;
  save();
  return u.access;
}

async function sendToTikTok(post) {
  if (!db.users[post.sid]) throw new Error('Logged out');
  const token = await freshToken(post.sid);
  const video = fs.readFileSync(post.file);
  const size = video.length;

  const init = await fetch(TT + '/v2/post/publish/inbox/video/init/', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json; charset=UTF-8' },
    body: JSON.stringify({
      source_info: { source: 'FILE_UPLOAD', video_size: size, chunk_size: size, total_chunk_count: 1 },
    }),
  }).then(r => r.json());
  if (!init.data || !init.data.upload_url) throw new Error(JSON.stringify(init.error || init));

  const put = await fetch(init.data.upload_url, {
    method: 'PUT',
    headers: {
      'Content-Type': 'video/mp4',
      'Content-Length': String(size),
      'Content-Range': 'bytes 0-' + (size - 1) + '/' + size,
    },
    body: video,
  });
  if (!put.ok) throw new Error('Upload failed (' + put.status + ')');
}

// ---------- Scheduler ----------
let running = false;
setInterval(async () => {
  if (running) return;
  running = true;
  try {
    const due = db.posts
      .filter(p => p.status === 'pending' && p.scheduled_at <= Date.now())
      .sort((a, b) => a.scheduled_at - b.scheduled_at || a.position - b.position);
    for (const p of due) {
      p.status = 'sending';
      save();
      try {
        await sendToTikTok(p);
        p.status = 'sent';
        fs.unlink(p.file, () => {});
      } catch (e) {
        p.status = 'failed';
        p.error = String(e.message).slice(0, 300);
      }
      save();
    }
  } finally { running = false; }
}, 15000);

app.listen(PORT, () => console.log('Cuepost running on port ' + PORT));
// Serves TikTok's URL-verification file, e.g. /tiktokAbC123.txt
app.get(/^\/(tiktok[A-Za-z0-9]+\.txt)$/, (req, res) => {
  const f = path.join(__dirname, req.params[0]);
  if (!fs.existsSync(f)) return res.status(404).send('not found');
  res.type('text/plain').sendFile(f);
});
