require("dotenv").config();
const express = require("express");
const cors = require("cors");
const crypto = require("crypto");
const { promisify } = require("util");
const { MongoClient } = require("mongodb");

const scrypt = promisify(crypto.scrypt);

/* =====================================================================
   CONFIG  (everything secret comes from environment variables)
===================================================================== */
const PORT = process.env.PORT || 3000;
const MONGODB_URI = process.env.MONGODB_URI;
const DB_NAME = process.env.DB_NAME || "response_console";
const COLLECTION_NAME = process.env.COLLECTION_NAME || "console_data";
const HISTORY_COLLECTION = "response_history";
const DOC_ID = "main";

const JWT_SECRET = process.env.JWT_SECRET || "";
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || "").trim().toLowerCase();
const ADMIN_INITIAL_PASSWORD = process.env.ADMIN_INITIAL_PASSWORD || "";
const ADMIN_RESET_PASSWORD = process.env.ADMIN_RESET_PASSWORD || "";

const FRONTEND_ORIGINS = (process.env.FRONTEND_ORIGIN || "https://response-consoler.vercel.app")
  .split(",").map((s) => s.trim().replace(/\/$/, "")).filter(Boolean);

const IS_PROD = process.env.NODE_ENV === "production";
const COOKIE_SECURE = process.env.COOKIE_SECURE ? process.env.COOKIE_SECURE === "true" : IS_PROD;
const COOKIE_SAMESITE = (process.env.COOKIE_SAMESITE || "lax").toLowerCase();

// Access token: 1 hour. Refresh token (the "stay signed in" cookie): 9 hours.
// The two overrides below exist only so the automated tests don't have to wait hours.
const ACCESS_TTL_SEC = Number(process.env.ACCESS_TTL_SEC || 3600);
const REFRESH_TTL_SEC = Number(process.env.REFRESH_TTL_SEC || 9 * 3600);

const GEO_URL = process.env.GEO_URL || "https://ipwho.is/{ip}";
const STATS_TZ_OFFSET_MIN = Number(process.env.STATS_TZ_OFFSET_MIN || 330); // IST: the "day" for daily counts

const REFRESH_COOKIE = "rc_refresh";
const DAY_MS = 86400000;

if (!MONGODB_URI) {
  console.error("Missing MONGODB_URI. Copy .env.example to .env and fill it in.");
  process.exit(1);
}
if (JWT_SECRET.length < 32) {
  console.error("JWT_SECRET is missing or too short. Set it to a random string of at least 32 characters.");
  process.exit(1);
}

const client = new MongoClient(MONGODB_URI);
let collection, historyCollection, users, sessions, stats, geoCache;

/* =====================================================================
   SMALL HELPERS
===================================================================== */
const b64url = (buf) => Buffer.from(buf).toString("base64url");
const sha256 = (s) => crypto.createHash("sha256").update(s).digest("hex");

function signJwt(payload, ttlSec) {
  const now = Math.floor(Date.now() / 1000);
  const head = b64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const body = b64url(JSON.stringify({ ...payload, iat: now, exp: now + ttlSec }));
  const sig = crypto.createHmac("sha256", JWT_SECRET).update(head + "." + body).digest("base64url");
  return head + "." + body + "." + sig;
}

function verifyJwt(token) {
  const parts = String(token).split(".");
  if (parts.length !== 3) throw Object.assign(new Error("bad token"), { code: "TOKEN_INVALID" });
  const expected = crypto.createHmac("sha256", JWT_SECRET).update(parts[0] + "." + parts[1]).digest();
  let given;
  try { given = Buffer.from(parts[2], "base64url"); } catch (e) { given = Buffer.alloc(0); }
  if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) {
    throw Object.assign(new Error("bad signature"), { code: "TOKEN_INVALID" });
  }
  let payload;
  try { payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8")); }
  catch (e) { throw Object.assign(new Error("bad payload"), { code: "TOKEN_INVALID" }); }
  if (!payload.exp || payload.exp * 1000 <= Date.now()) {
    throw Object.assign(new Error("expired"), { code: "TOKEN_EXPIRED" });
  }
  return payload;
}

async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const key = await scrypt(password, salt, 64);
  return "s1$" + salt.toString("hex") + "$" + key.toString("hex");
}

async function verifyPassword(password, stored) {
  const parts = String(stored || "").split("$");
  if (parts.length !== 3 || parts[0] !== "s1") return false;
  const salt = Buffer.from(parts[1], "hex");
  const want = Buffer.from(parts[2], "hex");
  const got = await scrypt(password, salt, want.length);
  return got.length === want.length && crypto.timingSafeEqual(got, want);
}

let DUMMY_HASH = null; // used so "no such email" takes as long as "wrong password"

function parseCookies(req) {
  const out = {};
  String(req.headers.cookie || "").split(";").forEach((part) => {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  });
  return out;
}

function clientIp(req) {
  const xff = String(req.headers["x-forwarded-for"] || "").split(",")[0].trim();
  let ip = xff || (req.socket && req.socket.remoteAddress) || "";
  if (ip.startsWith("::ffff:")) ip = ip.slice(7);
  return ip;
}

function isPrivateIp(ip) {
  return !ip || ip === "::1" || /^(127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|fc|fd|fe80)/i.test(ip);
}

const dayKey = (ms) => new Date(ms + STATS_TZ_OFFSET_MIN * 60000).toISOString().slice(0, 10);
const startOfDayMs = (key) => Date.parse(key + "T00:00:00Z") - STATS_TZ_OFFSET_MIN * 60000;

const cleanEmail = (v) => String(v || "").trim().toLowerCase();
const cleanName = (v) => String(v || "").replace(/\s+/g, " ").trim();
const validEmail = (e) => e.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);
const validPassword = (p) => typeof p === "string" && p.length >= 8 && p.length <= 200;

function tempPassword() {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
  let out = "";
  for (let i = 0; i < 10; i++) out += chars[crypto.randomInt(chars.length)];
  return out;
}

const placeLabel = (loc) =>
  loc ? ([loc.city, loc.region].filter(Boolean).join(", ") || loc.country || "Unknown") : "Unknown";

const userPublic = (u) => ({
  id: u._id, name: u.name, email: u.email, role: u.role, mustChangePassword: !!u.mustChangePassword
});

function deny(res, status, code, message) {
  return res.status(status).json({ ok: false, code, error: message || code });
}

/* simple in-memory attempt limiter */
function makeLimiter(max, windowMs) {
  const m = new Map();
  return {
    blocked(k) { const e = m.get(k); return !!e && e.resetAt > Date.now() && e.count >= max; },
    hit(k) {
      const now = Date.now(); let e = m.get(k);
      if (!e || e.resetAt <= now) { e = { count: 0, resetAt: now + windowMs }; m.set(k, e); }
      e.count++;
    },
    reset(k) { m.delete(k); },
    sweep() { const now = Date.now(); for (const [k, e] of m) if (e.resetAt <= now) m.delete(k); }
  };
}
const loginLimiter = makeLimiter(8, 15 * 60000);
const signupLimiter = makeLimiter(10, 60 * 60000);

/* =====================================================================
   SHARED DATA CACHE (the response list; read a lot, edited rarely)
===================================================================== */
let dataState = null; // { data, updatedAt }

async function getDataState() {
  if (dataState) return dataState;
  const doc = await collection.findOne({ _id: DOC_ID });
  dataState = { data: doc ? doc.data : null, updatedAt: doc ? doc.updatedAt : null };
  return dataState;
}

async function saveDataState(data) {
  const updatedAt = new Date().toISOString();
  await collection.updateOne({ _id: DOC_ID }, { $set: { data, updatedAt } }, { upsert: true });
  dataState = { data, updatedAt };
  return updatedAt;
}

/* =====================================================================
   SESSIONS
   One active session per person: signing in anywhere else revokes the
   old one. Sessions are checked on every request, so the old device is
   signed out straight away (not up to an hour later).
===================================================================== */
const REVOKE_CODES = {
  replaced: "SESSION_REPLACED",
  password_reset: "PASSWORD_RESET",
  admin_signout: "ADMIN_SIGNOUT",
  logout: "SESSION_REVOKED"
};

const sessionCache = new Map(); // sid -> { doc, checkedAt }
const SESSION_CACHE_MS = 5000;

async function getSession(sid) {
  const c = sessionCache.get(sid);
  if (c && Date.now() - c.checkedAt < SESSION_CACHE_MS) return c.doc;
  const doc = await sessions.findOne({ _id: sid });
  if (doc) {
    if (sessionCache.size > 2000) sessionCache.clear();
    sessionCache.set(sid, { doc, checkedAt: Date.now() });
  } else {
    sessionCache.delete(sid);
  }
  return doc;
}

function dropCachedSessions(userId) {
  for (const [sid, c] of sessionCache) if (c.doc.userId === userId) sessionCache.delete(sid);
}

async function revokeUserSessions(userId, reason) {
  await sessions.updateMany(
    { userId, revokedAt: null },
    { $set: { revokedAt: Date.now(), revokedReason: reason } }
  );
  dropCachedSessions(userId);
}

async function createSession(user, req) {
  const now = Date.now();
  const sid = crypto.randomUUID();
  const refresh = crypto.randomBytes(32).toString("base64url");
  await sessions.insertOne({
    _id: sid, userId: user._id, refreshHash: sha256(refresh),
    createdAt: now, expiresAt: now + REFRESH_TTL_SEC * 1000,
    revokedAt: null, revokedReason: null,
    ip: clientIp(req), ua: String(req.headers["user-agent"] || "").slice(0, 200)
  });
  return { sid, refresh };
}

function setRefreshCookie(res, token) {
  res.cookie(REFRESH_COOKIE, token, {
    httpOnly: true, secure: COOKIE_SECURE, sameSite: COOKIE_SAMESITE,
    path: "/api/auth", maxAge: REFRESH_TTL_SEC * 1000
  });
}
function clearRefreshCookie(res) {
  res.clearCookie(REFRESH_COOKIE, { httpOnly: true, secure: COOKIE_SECURE, sameSite: COOKIE_SAMESITE, path: "/api/auth" });
}

const issueAccess = (user, sid) =>
  signJwt({ sub: user._id, sid, role: user.role, mcp: !!user.mustChangePassword }, ACCESS_TTL_SEC);

/* =====================================================================
   LOCATION  (approximate, from the visitor's IP address)
===================================================================== */
async function lookupGeo(ip) {
  if (isPrivateIp(ip)) return null;
  try {
    const cached = await geoCache.findOne({ _id: ip });
    if (cached && Date.now() - cached.cachedAt < 7 * DAY_MS) return cached.loc;
  } catch (e) { /* fall through to a fresh lookup */ }
  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 3000);
    const r = await fetch(GEO_URL.replace("{ip}", encodeURIComponent(ip)), { signal: ctrl.signal });
    clearTimeout(timer);
    const j = await r.json();
    if (!j || j.success === false || j.status === "fail") return null;
    const loc = { city: j.city || "", region: j.region || j.regionName || "", country: j.country || "" };
    if (!loc.city && !loc.country) return null;
    await geoCache.updateOne({ _id: ip }, { $set: { loc, cachedAt: Date.now() } }, { upsert: true });
    return loc;
  } catch (e) {
    return null;
  }
}

async function updateLocation(userId, ip) {
  const loc = await lookupGeo(ip);
  if (loc) await users.updateOne({ _id: userId }, { $set: { lastLocation: loc } });
}

/* =====================================================================
   REQUEST COUNTING  (batched so the database isn't hit on every request)
===================================================================== */
let pending = new Map(); // dayKey -> { total, users: Map<userId, n> }

function recordRequest(userId) {
  const day = dayKey(Date.now());
  let d = pending.get(day);
  if (!d) { d = { total: 0, users: new Map() }; pending.set(day, d); }
  d.total++;
  d.users.set(userId, (d.users.get(userId) || 0) + 1);
}

async function flushStats() {
  if (!pending.size) return;
  const snap = pending;
  pending = new Map();
  for (const [day, d] of snap) {
    const inc = { total: d.total };
    for (const [u, n] of d.users) inc["users." + u] = n;
    try {
      await stats.updateOne({ _id: day }, { $inc: inc }, { upsert: true });
    } catch (e) {
      // put the counts back so they are retried on the next flush
      let back = pending.get(day);
      if (!back) { back = { total: 0, users: new Map() }; pending.set(day, back); }
      back.total += d.total;
      for (const [u, n] of d.users) back.users.set(u, (back.users.get(u) || 0) + n);
      console.error("Could not save request counts:", e.message);
    }
  }
}

const lastTouch = new Map();
function touchSeen(userId, req) {
  const now = Date.now();
  if (now - (lastTouch.get(userId) || 0) < 5 * 60000) return;
  lastTouch.set(userId, now);
  const ip = clientIp(req);
  users.updateOne({ _id: userId }, { $set: { lastSeenAt: now, lastIp: ip } }).catch(() => {});
  updateLocation(userId, ip).catch(() => {});
}

/* =====================================================================
   APP + MIDDLEWARE
===================================================================== */
const app = express();

app.use(cors({
  origin: (origin, cb) => cb(null, !origin || FRONTEND_ORIGINS.includes(origin)),
  credentials: true
}));
app.use((req, res, next) => {
  res.set("X-Content-Type-Options", "nosniff");
  res.set("Referrer-Policy", "no-referrer");
  if (req.path.startsWith("/api/auth") || req.path.startsWith("/api/admin")) res.set("Cache-Control", "no-store");
  next();
});
app.use("/api/auth", express.json({ limit: "10kb" }));
app.use("/api/admin", express.json({ limit: "10kb" }));
app.use(express.json({ limit: "5mb" }));

// Cookie-based calls must come from our own site and carry a custom header.
function guardCookieCalls(req, res, next) {
  const origin = req.headers.origin;
  if (origin && !FRONTEND_ORIGINS.includes(origin)) return deny(res, 403, "BAD_ORIGIN", "Request not allowed");
  if (req.method === "POST" && req.headers["x-rc-client"] !== "1") return deny(res, 403, "BAD_REQUEST", "Request not allowed");
  next();
}

function authenticate(opts = {}) {
  return async (req, res, next) => {
    try {
      const m = /^Bearer (.+)$/.exec(req.headers.authorization || "");
      if (!m) return deny(res, 401, "NO_TOKEN", "Please sign in");
      let p;
      try { p = verifyJwt(m[1]); }
      catch (e) { return deny(res, 401, e.code || "TOKEN_INVALID", "Please sign in again"); }

      const s = await getSession(p.sid);
      if (!s || s.userId !== p.sub) return deny(res, 401, "SESSION_REVOKED", "Please sign in again");
      if (s.revokedAt) return deny(res, 401, REVOKE_CODES[s.revokedReason] || "SESSION_REVOKED", "Please sign in again");
      if (s.expiresAt <= Date.now()) return deny(res, 401, "SESSION_EXPIRED", "Your session ended");

      if (p.mcp && !opts.allowMustChange) return deny(res, 403, "PASSWORD_CHANGE_REQUIRED", "Choose a new password first");
      if (opts.admin && p.role !== "admin") return deny(res, 403, "FORBIDDEN", "Admins only");

      req.user = { id: p.sub, role: p.role, sid: p.sid };
      if (!opts.noCount) recordRequest(p.sub);
      touchSeen(p.sub, req);
      next();
    } catch (err) { next(err); }
  };
}
const requireUser = authenticate();
const requireAdmin = authenticate({ admin: true, noCount: true });

/* =====================================================================
   AUTH ROUTES
===================================================================== */
async function startSession(req, res, user, status) {
  await revokeUserSessions(user._id, "replaced"); // one device at a time
  const { sid, refresh } = await createSession(user, req);
  const now = Date.now(), ip = clientIp(req);
  await users.updateOne({ _id: user._id }, { $set: { lastLoginAt: now, lastSeenAt: now, lastIp: ip } });
  lastTouch.set(user._id, now);
  updateLocation(user._id, ip).catch(() => {});
  setRefreshCookie(res, refresh);
  res.status(status || 200).json({
    ok: true, accessToken: issueAccess(user, sid), expiresIn: ACCESS_TTL_SEC, user: userPublic(user)
  });
}

app.get("/api/health", (req, res) => res.json({ ok: true }));

app.post("/api/auth/signup", guardCookieCalls, async (req, res, next) => {
  try {
    const ip = clientIp(req);
    if (signupLimiter.blocked(ip)) return deny(res, 429, "TOO_MANY", "Too many sign-ups from here. Try again later.");
    signupLimiter.hit(ip);

    const name = cleanName(req.body && req.body.name);
    const email = cleanEmail(req.body && req.body.email);
    const password = req.body && req.body.password;
    if (!name || name.length > 80) return deny(res, 400, "INVALID_NAME", "Please enter your name.");
    if (!validEmail(email)) return deny(res, 400, "INVALID_EMAIL", "Please enter a valid email.");
    if (!validPassword(password)) return deny(res, 400, "WEAK_PASSWORD", "Use at least 8 characters for the password.");
    if (email === ADMIN_EMAIL) return deny(res, 409, "EMAIL_EXISTS", "This email already has an account.");

    const user = {
      _id: crypto.randomUUID(), name, email, passwordHash: await hashPassword(password),
      role: "user", mustChangePassword: false, disabled: false,
      createdAt: Date.now(), lastLoginAt: null, lastSeenAt: null, lastIp: null, lastLocation: null
    };
    try { await users.insertOne(user); }
    catch (e) {
      if (e && e.code === 11000) return deny(res, 409, "EMAIL_EXISTS", "This email already has an account.");
      throw e;
    }
    await startSession(req, res, user, 201);
  } catch (err) { next(err); }
});

app.post("/api/auth/login", guardCookieCalls, async (req, res, next) => {
  try {
    const email = cleanEmail(req.body && req.body.email);
    const password = req.body && req.body.password;
    const key = clientIp(req) + "|" + email;
    if (loginLimiter.blocked(key)) return deny(res, 429, "TOO_MANY", "Too many attempts. Wait a few minutes and try again.");
    if (!email || typeof password !== "string" || !password) return deny(res, 400, "MISSING", "Enter your email and password.");

    const user = await users.findOne({ email });
    const ok = await verifyPassword(password, user ? user.passwordHash : DUMMY_HASH);
    if (!user || !ok) {
      loginLimiter.hit(key);
      return deny(res, 401, "INVALID_CREDENTIALS", "Email or password is incorrect.");
    }
    if (user.disabled) return deny(res, 403, "DISABLED", "This account has been turned off.");
    loginLimiter.reset(key);
    await startSession(req, res, user);
  } catch (err) { next(err); }
});

app.post("/api/auth/refresh", guardCookieCalls, async (req, res, next) => {
  try {
    const token = parseCookies(req)[REFRESH_COOKIE];
    if (!token) return deny(res, 401, "NO_SESSION", "Please sign in");
    const s = await sessions.findOne({ refreshHash: sha256(token) });
    if (!s) { clearRefreshCookie(res); return deny(res, 401, "NO_SESSION", "Please sign in"); }
    if (s.revokedAt) { clearRefreshCookie(res); return deny(res, 401, REVOKE_CODES[s.revokedReason] || "SESSION_REVOKED", "Please sign in again"); }
    if (s.expiresAt <= Date.now()) { clearRefreshCookie(res); return deny(res, 401, "SESSION_EXPIRED", "Your session ended"); }
    const user = await users.findOne({ _id: s.userId });
    if (!user || user.disabled) { clearRefreshCookie(res); return deny(res, 401, "NO_SESSION", "Please sign in"); }

    res.json({ ok: true, accessToken: issueAccess(user, s._id), expiresIn: ACCESS_TTL_SEC, user: userPublic(user) });
    touchSeen(user._id, req);
  } catch (err) { next(err); }
});

app.post("/api/auth/logout", guardCookieCalls, async (req, res, next) => {
  try {
    const token = parseCookies(req)[REFRESH_COOKIE];
    if (token) {
      const s = await sessions.findOne({ refreshHash: sha256(token) });
      if (s && !s.revokedAt) await revokeUserSessions(s.userId, "logout");
    }
    clearRefreshCookie(res);
    res.json({ ok: true });
  } catch (err) { next(err); }
});

app.get("/api/auth/me", authenticate({ allowMustChange: true, noCount: true }), async (req, res, next) => {
  try {
    const user = await users.findOne({ _id: req.user.id });
    if (!user) return deny(res, 401, "SESSION_REVOKED", "Please sign in again");
    res.json({ ok: true, user: userPublic(user) });
  } catch (err) { next(err); }
});

app.post("/api/auth/change-password", guardCookieCalls, authenticate({ allowMustChange: true, noCount: true }), async (req, res, next) => {
  try {
    const { currentPassword, newPassword } = req.body || {};
    if (!validPassword(newPassword)) return deny(res, 400, "WEAK_PASSWORD", "Use at least 8 characters for the new password.");
    const user = await users.findOne({ _id: req.user.id });
    if (!user) return deny(res, 401, "SESSION_REVOKED", "Please sign in again");

    if (!user.mustChangePassword) {
      if (typeof currentPassword !== "string" || !(await verifyPassword(currentPassword, user.passwordHash))) {
        return deny(res, 401, "INVALID_CREDENTIALS", "Your current password is incorrect.");
      }
    }
    if (await verifyPassword(newPassword, user.passwordHash)) {
      return deny(res, 400, "SAME_PASSWORD", "Choose a password you haven't used just now.");
    }
    await users.updateOne(
      { _id: user._id },
      { $set: { passwordHash: await hashPassword(newPassword), mustChangePassword: false, passwordChangedAt: Date.now() } }
    );
    const fresh = await users.findOne({ _id: user._id });
    res.json({ ok: true, accessToken: issueAccess(fresh, req.user.sid), expiresIn: ACCESS_TTL_SEC, user: userPublic(fresh) });
  } catch (err) { next(err); }
});

/* =====================================================================
   SHARED RESPONSE DATA
   Everyone signed in can read it; only admins can change it.
===================================================================== */
app.get("/api/data", requireUser, async (req, res, next) => {
  try {
    const state = await getDataState();
    if (req.query.since && state.updatedAt && req.query.since === state.updatedAt) {
      return res.json({ ok: true, notModified: true, updatedAt: state.updatedAt });
    }
    res.set("Cache-Control", "no-cache");
    res.json({ ok: true, data: state.data, updatedAt: state.updatedAt });
  } catch (err) { next(err); }
});

app.post("/api/data", requireUser, (req, res, next) => (req.user.role === "admin" ? next() : deny(res, 403, "FORBIDDEN", "Only admins can edit responses")), async (req, res, next) => {
  try {
    const { data } = req.body;
    if (data === undefined) return deny(res, 400, "MISSING", "Request body must include a 'data' field");
    const updatedAt = await saveDataState(data);
    res.json({ ok: true, updatedAt });
  } catch (err) { next(err); }
});

app.get("/api/disposition/:responseId", requireUser, async (req, res, next) => {
  try {
    const state = await getDataState();
    let found = null;
    for (const cat of state.data || []) {
      for (const resp of cat.responses || []) {
        if (resp.id === req.params.responseId) { found = resp.disposition || null; }
      }
    }
    res.json({ ok: true, disposition: found });
  } catch (err) { next(err); }
});

app.post("/api/disposition/:responseId", requireUser, (req, res, next) => (req.user.role === "admin" ? next() : deny(res, 403, "FORBIDDEN", "Only admins can change dispositions")), async (req, res, next) => {
  try {
    const state = await getDataState();
    if (!state.data) return deny(res, 404, "NOT_FOUND", "No data found");
    const disposition = String((req.body && req.body.disposition) || "").slice(0, 200);
    const data = JSON.parse(JSON.stringify(state.data)); // copy: the cache only changes once the save succeeds
    let found = false;
    for (const cat of data) {
      for (const resp of cat.responses || []) {
        if (resp.id === req.params.responseId) { resp.disposition = disposition; found = true; }
      }
    }
    if (!found) return deny(res, 404, "NOT_FOUND", "Response not found");
    const updatedAt = await saveDataState(data);
    res.json({ ok: true, disposition, updatedAt });
  } catch (err) { next(err); }
});

/* =====================================================================
   HISTORY  (each person only ever sees their own)
===================================================================== */
const clip = (v, n) => String(v == null ? "" : v).slice(0, n);
function safeFields(v) {
  try {
    const text = JSON.stringify(v && typeof v === "object" ? v : {});
    return text.length <= 5000 ? JSON.parse(text) : {};
  } catch (e) { return {}; }
}

app.post("/api/history", requireUser, async (req, res, next) => {
  try {
    const b = req.body || {};
    const entry = {
      _id: crypto.randomUUID(),
      userId: req.user.id,
      responseId: clip(b.responseId, 100),
      title: clip(b.title, 300),
      category: clip(b.category, 100),
      categoryCode: clip(b.categoryCode, 20),
      template: clip(b.template, 20000),
      fields: safeFields(b.fields),
      language: b.language === "hi" ? "hi" : "en",
      status: b.status === "reopen" ? "reopen" : "fresh",
      disposition: b.disposition ? clip(b.disposition, 200) : null,
      createdAt: new Date().toISOString()
    };
    await historyCollection.insertOne(entry);
    res.json({ ok: true, id: entry._id });
  } catch (err) { next(err); }
});

app.get("/api/history", requireUser, async (req, res, next) => {
  try {
    const limit = Math.min(Math.max(parseInt(req.query.limit) || 50, 1), 200);
    const skip = Math.max(parseInt(req.query.skip) || 0, 0);
    const history = await historyCollection.find({ userId: req.user.id }).sort({ createdAt: -1 }).skip(skip).limit(limit).toArray();
    const total = await historyCollection.countDocuments({ userId: req.user.id });
    res.json({ ok: true, history, total, limit, skip });
  } catch (err) { next(err); }
});

app.delete("/api/history/:id", requireUser, async (req, res, next) => {
  try {
    const r = await historyCollection.deleteOne({ _id: req.params.id, userId: req.user.id });
    if (!r.deletedCount) return deny(res, 404, "NOT_FOUND", "History entry not found");
    res.json({ ok: true });
  } catch (err) { next(err); }
});

app.delete("/api/history", requireUser, async (req, res, next) => {
  try {
    const r = await historyCollection.deleteMany({ userId: req.user.id });
    res.json({ ok: true, deletedCount: r.deletedCount });
  } catch (err) { next(err); }
});

/* =====================================================================
   ADMIN
===================================================================== */
async function activeSessionUserIds() {
  const rows = await sessions.find({ revokedAt: null, expiresAt: { $gt: Date.now() } }).toArray();
  return new Set(rows.map((r) => r.userId));
}

app.get("/api/admin/overview", requireAdmin, async (req, res, next) => {
  try {
    const now = Date.now();
    const keys = [];
    for (let i = 29; i >= 0; i--) keys.push(dayKey(now - i * DAY_MS));
    const docs = await stats.find({ _id: { $in: keys } }).toArray();
    const byDay = {};
    docs.forEach((d) => { byDay[d._id] = d; });
    const daily = keys.map((k) => ({
      date: k, n: ((byDay[k] && byDay[k].total) || 0) + ((pending.get(k) && pending.get(k).total) || 0)
    }));

    const today = keys[keys.length - 1];
    const [totalUsers, newThisWeek, newToday, signedIn, recent] = await Promise.all([
      users.countDocuments({}),
      users.countDocuments({ createdAt: { $gte: now - 7 * DAY_MS } }),
      users.countDocuments({ createdAt: { $gte: startOfDayMs(today) } }),
      activeSessionUserIds(),
      users.find({ lastSeenAt: { $gte: now - 7 * DAY_MS } }).toArray()
    ]);

    const counts = new Map();
    recent.forEach((u) => { const p = placeLabel(u.lastLocation); counts.set(p, (counts.get(p) || 0) + 1); });
    const places = [...counts.entries()].map(([place, count]) => ({ place, count }))
      .sort((a, b) => (a.place === "Unknown") - (b.place === "Unknown") || b.count - a.count).slice(0, 8);

    res.json({
      ok: true,
      kpis: {
        requestsToday: daily[29].n, requestsYesterday: daily[28].n,
        signedInNow: signedIn.size, totalUsers, newThisWeek, newToday
      },
      daily, places
    });
  } catch (err) { next(err); }
});

app.get("/api/admin/users", requireAdmin, async (req, res, next) => {
  try {
    const q = String(req.query.q || "").trim().toLowerCase();
    const onlyOn = req.query.filter === "on";
    const limit = Math.min(Math.max(parseInt(req.query.limit) || 25, 1), 100);
    const offset = Math.max(parseInt(req.query.offset) || 0, 0);

    const today = dayKey(Date.now());
    const [all, signedIn, todayDoc] = await Promise.all([
      users.find({}).toArray(), activeSessionUserIds(), stats.findOne({ _id: today })
    ]);
    const perUser = (todayDoc && todayDoc.users) || {};
    const pend = pending.get(today);

    let rows = all.map((u) => ({
      id: u._id, name: u.name, email: u.email, role: u.role, disabled: !!u.disabled,
      signedIn: signedIn.has(u._id), mustChangePassword: !!u.mustChangePassword,
      createdAt: u.createdAt, lastLoginAt: u.lastLoginAt, lastSeenAt: u.lastSeenAt,
      place: placeLabel(u.lastLocation),
      requestsToday: (perUser[u._id] || 0) + ((pend && pend.users.get(u._id)) || 0)
    }));
    if (q) rows = rows.filter((r) => r.name.toLowerCase().includes(q) || r.email.includes(q));
    if (onlyOn) rows = rows.filter((r) => r.signedIn);
    rows.sort((a, b) => (b.signedIn - a.signedIn) || ((b.lastSeenAt || 0) - (a.lastSeenAt || 0)));

    res.json({ ok: true, total: rows.length, offset, users: rows.slice(offset, offset + limit) });
  } catch (err) { next(err); }
});

app.post("/api/admin/users/:id/reset-password", requireAdmin, async (req, res, next) => {
  try {
    const user = await users.findOne({ _id: req.params.id });
    if (!user) return deny(res, 404, "NOT_FOUND", "Person not found");
    if (user.role === "admin") return deny(res, 400, "ADMIN_ACCOUNT", "Admin passwords are reset from the server settings.");
    const temp = tempPassword();
    await users.updateOne({ _id: user._id }, { $set: { passwordHash: await hashPassword(temp), mustChangePassword: true } });
    await revokeUserSessions(user._id, "password_reset");
    res.json({ ok: true, tempPassword: temp });
  } catch (err) { next(err); }
});

app.post("/api/admin/users/:id/signout", requireAdmin, async (req, res, next) => {
  try {
    const user = await users.findOne({ _id: req.params.id });
    if (!user) return deny(res, 404, "NOT_FOUND", "Person not found");
    if (user._id === req.user.id) return deny(res, 400, "SELF", "Use Sign out to end your own session.");
    await revokeUserSessions(user._id, "admin_signout");
    res.json({ ok: true });
  } catch (err) { next(err); }
});

/* ===================================================================== */
app.use("/api", (req, res) => deny(res, 404, "NOT_FOUND", "Not found"));

app.use((err, req, res, next) => {
  if (err && err.type === "entity.parse.failed") return deny(res, 400, "BAD_JSON", "Invalid request");
  if (err && err.type === "entity.too.large") return deny(res, 413, "TOO_LARGE", "Request too large");
  console.error("Unhandled error:", err);
  deny(res, 500, "SERVER_ERROR", "Something went wrong");
});

/* =====================================================================
   START-UP
===================================================================== */
async function ensureAdmin() {
  if (!ADMIN_EMAIL) { console.warn("ADMIN_EMAIL is not set, so there will be no admin account."); return; }
  const admin = await users.findOne({ email: ADMIN_EMAIL });

  if (!admin) {
    if (!ADMIN_INITIAL_PASSWORD) {
      console.warn("No admin account exists yet. Set ADMIN_INITIAL_PASSWORD once to create it.");
      return;
    }
    await users.insertOne({
      _id: crypto.randomUUID(), name: "Admin", email: ADMIN_EMAIL,
      passwordHash: await hashPassword(ADMIN_INITIAL_PASSWORD), role: "admin",
      mustChangePassword: true, disabled: false,
      createdAt: Date.now(), lastLoginAt: null, lastSeenAt: null, lastIp: null, lastLocation: null
    });
    console.log("Admin account created for", ADMIN_EMAIL, "- sign in and choose a new password, then remove ADMIN_INITIAL_PASSWORD.");
    return;
  }

  if (ADMIN_RESET_PASSWORD) {
    await users.updateOne({ _id: admin._id }, {
      $set: { passwordHash: await hashPassword(ADMIN_RESET_PASSWORD), mustChangePassword: true, role: "admin", disabled: false }
    });
    await revokeUserSessions(admin._id, "password_reset");
    console.log("Admin password was reset from ADMIN_RESET_PASSWORD. Remove that variable now.");
  } else if (admin.role !== "admin") {
    console.warn("An ordinary account already uses ADMIN_EMAIL. It was NOT promoted. Set ADMIN_RESET_PASSWORD once to take it over.");
  }
}

async function start() {
  DUMMY_HASH = await hashPassword("not-a-real-password");
  await client.connect();
  const db = client.db(DB_NAME);
  collection = db.collection(COLLECTION_NAME);
  historyCollection = db.collection(HISTORY_COLLECTION);
  users = db.collection("users");
  sessions = db.collection("sessions");
  stats = db.collection("daily_stats");
  geoCache = db.collection("geo_cache");

  await users.createIndex({ email: 1 }, { unique: true });
  await sessions.createIndex({ refreshHash: 1 });
  await sessions.createIndex({ userId: 1 });
  await historyCollection.createIndex({ userId: 1, createdAt: -1 });
  await ensureAdmin();

  setInterval(() => flushStats().catch(() => {}), 15000).unref();
  setInterval(() => {
    loginLimiter.sweep(); signupLimiter.sweep();
    sessions.deleteMany({ expiresAt: { $lt: Date.now() - DAY_MS } }).catch(() => {});
  }, 10 * 60000).unref();

  const shutdown = async () => { try { await flushStats(); } finally { process.exit(0); } };
  process.on("SIGTERM", shutdown);
  process.on("SIGINT", shutdown);

  console.log("Connected to MongoDB:", DB_NAME);
  app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
}

start().catch((err) => {
  console.error("Failed to start server:", err);
  process.exit(1);
});