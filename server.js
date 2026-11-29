'use strict';

const http = require('http');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { WebSocketServer, WebSocket } = require('ws');
const Database = require('better-sqlite3');
const nodemailer = require('nodemailer');

/* ───────────────────────── Config ───────────────────────── */

const PORT = parseInt(process.env.PORT || '8000', 10);
const PROXY_PASSWORD = process.env.PROXY_PASSWORD;
const DEVICE_SECRET = process.env.DEVICE_SECRET;

if (!PROXY_PASSWORD || !DEVICE_SECRET) {
    console.error('PROXY_PASSWORD aur DEVICE_SECRET environment variables set karna zaroori hai.');
    process.exit(1);
}

const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const FCM_SERVICE_ACCOUNT_PATH = process.env.FCM_SERVICE_ACCOUNT_PATH || './firebase-service-account.json';

const MAX_TUNNELS_PER_DEVICE = 200;
const DAILY_QUOTA_BYTES = parseInt(process.env.DAILY_QUOTA_BYTES || String(100 * 1024 * 1024), 10);
const MAX_REQUEST_BODY = 10 * 1024 * 1024;
const MAX_WS_PAYLOAD = 16 * 1024 * 1024;
const HTTP_TIMEOUT_MS = 60_000;
const CONNECT_TIMEOUT_MS = 30_000;
const TUNNEL_IDLE_MS = 10 * 60_000;
const WS_HIGH_WATER = 1024 * 1024;
const WS_LOW_WATER = 256 * 1024;
const AUTH_FAIL_LIMIT = 20;
const AUTH_FAIL_WINDOW_MS = 10 * 60_000;
const DEVICE_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
const HOST_PORT_RE = /^(?:\[[0-9a-fA-F:.]+\]|[A-Za-z0-9._-]+):\d{1,5}$/;
const UPI_RE = /^[\w.\-]{2,100}@[A-Za-z][\w]{1,30}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

// Email OTP ka apna, alag secret (DEVICE_SECRET se derive hota hai, koi nayi env variable zaroori nahi)
const EMAIL_OTP_SECRET = process.env.EMAIL_OTP_SECRET
    || crypto.createHash('sha256').update(DEVICE_SECRET + ':email_otp').digest('hex');
const EMAIL_OTP_TTL_MS = 5 * 60_000;       // code 5 minute valid
const EMAIL_TICKET_TTL_MS = 10 * 60_000;   // verify hone ke baad 10 minute tak registration/login allowed
const EMAIL_OTP_MAX_ATTEMPTS = 5;
const EMAIL_OTP_RESEND_GAP_MS = 45_000;    // ek email ko itni der mein ek hi OTP

const HOP_BY_HOP = new Set([
    'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
    'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade', 'host',
]);

/* ───────────────────────── State & Database ───────────────────────── */

const db = new Database('rewards.db');
db.exec(`
  CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    uuid TEXT UNIQUE NOT NULL,
    android_id TEXT UNIQUE NOT NULL,
    email TEXT UNIQUE NOT NULL,
    upi_id TEXT DEFAULT '',
    registered_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    reward_claimed INTEGER DEFAULT 0
  );

  CREATE TABLE IF NOT EXISTS payments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_uuid TEXT NOT NULL,
    upi_id TEXT NOT NULL,
    amount REAL DEFAULT 40.0,
    status TEXT DEFAULT 'pending',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    paid_at DATETIME
  );
`);

const nodes = new Map();
const tunnels = new Map();
const authFailures = new Map();
const usage = new Map();
const fcmTokens = new Map();
// email -> { code, expiresAt, attempts, lastSentAt }
const emailOtps = new Map();

let fcmMessaging = null;
if (ADMIN_PASSWORD) {
    try {
        const { initializeApp, cert } = require('firebase-admin/app');
        const { getMessaging } = require('firebase-admin/messaging');
        const serviceAccount = process.env.FIREBASE_SERVICE_ACCOUNT_JSON
        ? JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT_JSON)
        : require(path.resolve(FCM_SERVICE_ACCOUNT_PATH));
        const fbApp = initializeApp({ credential: cert(serviceAccount) });
        fcmMessaging = getMessaging(fbApp);
        console.log('Firebase Admin ready: push control (/admin) enabled.');
    } catch (e) {
        console.warn(`Firebase Admin load nahi hua (${e.message}). /admin page bina push control ke chalega.`);
    }
} else {
    console.warn('ADMIN_PASSWORD set nahi hai: admin panel aur push control band hain.');
}

// Email OTP bhejne ke liye SMTP (Gmail App Password se bhi chal jaata hai, bilkul free).
let mailer = null;
if (process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASS) {
    mailer = nodemailer.createTransport({
        host: process.env.SMTP_HOST,
        port: parseInt(process.env.SMTP_PORT || '465', 10),
        secure: process.env.SMTP_SECURE !== 'false',
        auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS },
    });
    console.log('Email OTP ready: SMTP configured.');
} else {
    console.warn('SMTP_HOST/SMTP_USER/SMTP_PASS set nahi hain: email OTP bhejna kaam nahi karega.');
}
const SMTP_FROM = process.env.SMTP_FROM || process.env.SMTP_USER || 'no-reply@example.com';

/* ───────────────────────── Helpers ───────────────────────── */

function sha256(s) { return crypto.createHash('sha256').update(s).digest(); }
function safeEqual(a, b) { return crypto.timingSafeEqual(sha256(String(a)), sha256(String(b))); }
function deviceToken(deviceId) { return crypto.createHmac('sha256', DEVICE_SECRET).update(deviceId).digest('hex'); }
function clientIp(req) { return req.socket.remoteAddress || 'unknown'; }

function isBlocked(ip) {
    const e = authFailures.get(ip);
    if (!e) return false;
    if (Date.now() > e.resetAt) { authFailures.delete(ip); return false; }
    return e.count >= AUTH_FAIL_LIMIT;
}

function recordFailure(ip) {
    const now = Date.now();
    const e = authFailures.get(ip);
    if (!e || now > e.resetAt) authFailures.set(ip, { count: 1, resetAt: now + AUTH_FAIL_WINDOW_MS });
    else e.count++;
}

setInterval(() => {
    const now = Date.now();
    for (const [ip, e] of authFailures) if (now > e.resetAt) authFailures.delete(ip);
}, 60_000).unref();

function todayIST() {
    const IST_OFFSET_MS = 5.5 * 60 * 60 * 1000;
    return new Date(Date.now() + IST_OFFSET_MS).toISOString().slice(0, 10);
}

function getUsage(deviceId) {
    const d = todayIST();
    let u = usage.get(deviceId);
    if (!u || u.date !== d) { u = { date: d, bytes: 0 }; usage.set(deviceId, u); }
    return u;
}

function quotaExceeded(deviceId) { return getUsage(deviceId).bytes >= DAILY_QUOTA_BYTES; }

function addUsage(deviceId, bytes) {
    if (!bytes) return !quotaExceeded(deviceId);
    const u = getUsage(deviceId);
    u.bytes += bytes;
    return u.bytes < DAILY_QUOTA_BYTES;
}

setInterval(() => {
    const d = todayIST();
    for (const [id, u] of usage) if (u.date !== d) usage.delete(id);
}, 60 * 60_000).unref();

function authenticateProxy(req) {
    const header = req.headers['proxy-authorization'];
    if (!header || !header.startsWith('Basic ')) return { error: 'missing' };
    try {
        const creds = Buffer.from(header.slice(6), 'base64').toString('utf8');
        const idx = creds.indexOf(':');
        if (idx < 1) return { error: 'invalid' };
        const deviceId = creds.slice(0, idx);
        const password = creds.slice(idx + 1);
        if (!DEVICE_ID_RE.test(deviceId) || !safeEqual(password, PROXY_PASSWORD)) return { error: 'invalid' };
        return { deviceId };
    } catch {
        return { error: 'invalid' };
    }
}

function wsSend(ws, obj) {
    if (ws.readyState !== WebSocket.OPEN) return false;
    try { ws.send(JSON.stringify(obj)); return true; } catch { return false; }
}

function wsSendFrame(ws, tunnelId, chunk) {
    if (ws.readyState !== WebSocket.OPEN) return false;
    try {
        const idBytes = Buffer.from(tunnelId, 'utf8');
        const packet = Buffer.allocUnsafe(4 + idBytes.length + chunk.length);
        packet.writeUInt32BE(idBytes.length, 0);
        idBytes.copy(packet, 4);
        chunk.copy(packet, 4 + idBytes.length);
        ws.send(packet);
        return true;
    } catch { return false; }
}

function cleanRequestHeaders(headers) {
    const out = {};
    for (const [k, v] of Object.entries(headers)) {
        const lk = k.toLowerCase();
        if (HOP_BY_HOP.has(lk) || lk === 'content-length') continue;
        out[lk] = v;
    }
    return out;
}

function proxyAuthRequired(res) {
    res.writeHead(407, { 'Proxy-Authenticate': 'Basic realm="Device ID as username"', 'Content-Length': 0 });
    res.end();
}

function registerTunnel(node, tunnel) {
    tunnels.set(tunnel.id, tunnel);
    node.tunnels.add(tunnel.id);
}

function closeTunnel(id, { notify = false, graceful = false } = {}) {
    const t = tunnels.get(id);
    if (!t) return;
    tunnels.delete(id);
    t.node.tunnels.delete(id);
    clearTimeout(t.timer);
    clearTimeout(t.drainTimer);
    if (notify) wsSend(t.ws, { type: 'CLOSE', tunnelId: id });

    if (t.kind === 'connect') {
        if (graceful) t.socket.end(); else t.socket.destroy();
    } else if (t.res && !t.res.headersSent && !t.res.writableEnded) {
        try { t.res.writeHead(502); t.res.end('Bad Gateway'); } catch { /* ignore */ }
    }
}

function applyPause(t) {
    if (t.socket.destroyed) return;
    if (t.phonePaused || t.wsBusy || !t.established) t.socket.pause();
    else t.socket.resume();
}

function pollDrain(t) {
    t.drainTimer = setTimeout(() => {
        if (!tunnels.has(t.id)) return;
        if (t.ws.bufferedAmount > WS_LOW_WATER) return pollDrain(t);
        t.wsBusy = false;
        applyPause(t);
    }, 25);
}

/* ───────────────────────── 1. Plain HTTP proxy ───────────────────────── */

const server = http.createServer();

server.on('clientError', (err, socket) => {
    if (socket.writable) socket.end('HTTP/1.1 400 Bad Request\r\n\r\n');
});

server.on('request', (req, res) => {
    const ip = clientIp(req);
    if (isBlocked(ip)) { res.writeHead(429); res.end('Too Many Requests'); return; }

    if (req.url.startsWith('/')) { handleControlRequest(req, res, ip); return; }

    const auth = authenticateProxy(req);
    if (!auth.deviceId) {
        if (auth.error === 'invalid') recordFailure(ip);
        return proxyAuthRequired(res);
    }

    const node = nodes.get(auth.deviceId);
    if (!node) { res.writeHead(503); res.end('Device offline'); return; }
    if (node.tunnels.size >= MAX_TUNNELS_PER_DEVICE) { res.writeHead(503); res.end('Too many tunnels'); return; }
    if (!/^https?:\/\//i.test(req.url)) { res.writeHead(400); res.end('Absolute URL required'); return; }
    if (quotaExceeded(auth.deviceId)) {
        res.writeHead(403, { 'X-Proxy-Error': 'DAILY_QUOTA_EXCEEDED' });
        res.end('Daily data quota exceeded for this device');
        return;
    }

    const chunks = [];
    let size = 0;
    let rejected = false;

    req.on('data', (c) => {
        if (rejected) return;
        size += c.length;
        if (size > MAX_REQUEST_BODY) {
            rejected = true;
            res.writeHead(413); res.end('Payload Too Large');
            req.destroy();
            return;
        }
        chunks.push(c);
    });

    req.on('end', () => {
        if (rejected || res.writableEnded) return;

        const id = crypto.randomUUID();
        const t = { kind: 'http', id, node, ws: node.ws, res, method: req.method, deviceId: auth.deviceId };
        registerTunnel(node, t);
        addUsage(auth.deviceId, size);

        t.timer = setTimeout(() => {
            if (!res.headersSent) { res.writeHead(504); res.end('Gateway Timeout'); }
            closeTunnel(id, { notify: true });
        }, HTTP_TIMEOUT_MS);

        res.on('close', () => closeTunnel(id, { notify: true }));

        const msg = {
            type: 'HTTP', tunnelId: id, method: req.method, url: req.url,
            headers: cleanRequestHeaders(req.headers),
        };
        if (chunks.length) msg.body = Buffer.concat(chunks).toString('base64');

        if (!wsSend(node.ws, msg)) {
            if (!res.headersSent) { res.writeHead(502); res.end('Device unavailable'); }
            closeTunnel(id);
        }
    });
});

function handleHttpResponse(t, msg) {
    const res = t.res;
    if (!res || res.headersSent || res.writableEnded) return;

    const status = Number.isInteger(msg.statusCode) && msg.statusCode >= 200 && msg.statusCode <= 599
        ? msg.statusCode : 502;
    const body = msg.body ? Buffer.from(msg.body, 'base64') : Buffer.alloc(0);
    addUsage(t.deviceId, body.length);

    const headers = {};
    let originLength;
    for (const [k, v] of Object.entries(msg.headers || {})) {
        const lk = k.toLowerCase();
        if (lk === 'content-length') { originLength = Array.isArray(v) ? v[0] : v; continue; }
        if (HOP_BY_HOP.has(lk)) continue;
        headers[lk] = v;
    }

    const noBody = t.method === 'HEAD' || status === 204 || status === 304;
    if (t.method === 'HEAD' || status === 304) {
        if (originLength !== undefined) headers['content-length'] = String(originLength);
    } else if (status !== 204) {
        headers['content-length'] = String(body.length);
    }

    try {
        res.writeHead(status, headers);
        res.end(noBody ? undefined : body);
    } catch {
        try { res.writeHead(502); res.end('Invalid upstream response'); } catch { /* ignore */ }
    }
    closeTunnel(t.id);
}

function readJsonBody(req, maxBytes = 64 * 1024) {
    return new Promise((resolve, reject) => {
        let size = 0;
        const chunks = [];
        req.on('data', (c) => {
            size += c.length;
            if (size > maxBytes) { reject(new Error('Body too large')); req.destroy(); return; }
            chunks.push(c);
        });
        req.on('end', () => {
            try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}); }
            catch (e) { reject(e); }
        });
        req.on('error', reject);
    });
}

function isAdmin(req) {
    return !!ADMIN_PASSWORD && safeEqual(req.headers['x-admin-password'] || '', ADMIN_PASSWORD);
}

/**
 * Email verify hone ke baad server ek "ticket" deta hai (signed, 10 min valid). Registration/
 * login mein yahi ticket dobara verify hota hai - isse proof milta hai ki OTP SACH MEIN is
 * server ne verify kiya tha, sirf app ka kehna kaafi nahi (client kabhi trust nahi karte).
 */
function issueEmailTicket(email) {
    const expiresAt = Date.now() + EMAIL_TICKET_TTL_MS;
    const sig = crypto.createHmac('sha256', EMAIL_OTP_SECRET).update(`${email}|${expiresAt}`).digest('hex');
    return Buffer.from(`${email}|${expiresAt}|${sig}`).toString('base64url');
}

function verifyEmailTicket(email, ticket) {
    try {
        const [ticketEmail, expiresAtStr, sig] = Buffer.from(ticket, 'base64url').toString('utf8').split('|');
        if (ticketEmail !== email) return false;
        const expiresAt = parseInt(expiresAtStr, 10);
        if (!expiresAt || Date.now() > expiresAt) return false;
        const expectedSig = crypto.createHmac('sha256', EMAIL_OTP_SECRET).update(`${email}|${expiresAt}`).digest('hex');
        return safeEqual(sig, expectedSig);
    } catch {
        return false;
    }
}

function sendOtpEmail(email, code) {
    if (!mailer) return Promise.reject(new Error('Email sending server par set up nahi hai'));
    return mailer.sendMail({
        from: SMTP_FROM,
        to: email,
        subject: 'Aapka verification code',
        text: `Aapka code hai: ${code}\nYe 5 minute ke liye valid hai. Kisi se share mat karna.`,
    }).then((info) => {
        // Ethereal (test SMTP) use kar rahe ho to ye line OTP dekhne ka link print karegi.
        // Real Gmail/SMTP ke saath ye line kuch print nahi karti (harmless hai).
        const previewUrl = nodemailer.getTestMessageUrl(info);
        if (previewUrl) console.log(`[DEMO] OTP email preview: ${previewUrl}`);
        return info;
    });
}

function sendJson(res, status, obj) {
    res.writeHead(status, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(obj));
}

/** /admin panel, phone ka token registration, reward system aur push-control API - sab yahan handle hota hai. */
async function handleControlRequest(req, res, ip) {
    let u;
    try { u = new URL(req.url, 'http://localhost'); } catch { res.writeHead(400); res.end('Bad Request'); return; }

    if (req.method === 'GET' && u.pathname === '/admin') {
        fs.readFile(path.join(__dirname, 'admin.html'), (err, data) => {
            if (err) { res.writeHead(500); res.end('admin.html nahi mili'); return; }
            res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
            res.end(data);
        });
        return;
    }

    if (req.method === 'POST' && u.pathname === '/api/register-token') {
        const deviceId = req.headers['x-device-id'];
        const authToken = req.headers['x-device-token'];
        if (!deviceId || !DEVICE_ID_RE.test(deviceId) || !authToken || !safeEqual(authToken, deviceToken(deviceId))) {
            recordFailure(ip);
            res.writeHead(401); res.end('Unauthorized');
            return;
        }
        try {
            const body = await readJsonBody(req);
            if (!body.fcmToken || typeof body.fcmToken !== 'string') { res.writeHead(400); res.end('fcmToken required'); return; }
            fcmTokens.set(deviceId, body.fcmToken);
            res.writeHead(200); res.end('OK');
        } catch {
            res.writeHead(400); res.end('Bad JSON');
        }
        return;
    }

    /* ───────────────────────── EMAIL OTP (apna, Firebase se independent) ───────────────────────── */

    if (req.method === 'POST' && u.pathname === '/api/send-email-otp') {
        try {
            const body = await readJsonBody(req);
            const email = String(body.email || '').trim().toLowerCase();
            if (!EMAIL_RE.test(email)) { sendJson(res, 400, { error: 'Sahi email daalo' }); return; }
            if (!mailer) { sendJson(res, 503, { error: 'Email server par set up nahi hai' }); return; }

            const existing = emailOtps.get(email);
            if (existing && Date.now() - existing.lastSentAt < EMAIL_OTP_RESEND_GAP_MS) {
                sendJson(res, 429, { error: 'Thoda ruko, dobara OTP bhejne se pehle' });
                return;
            }

            const code = String(crypto.randomInt(100000, 1000000));
            emailOtps.set(email, { code, expiresAt: Date.now() + EMAIL_OTP_TTL_MS, attempts: 0, lastSentAt: Date.now() });

            await sendOtpEmail(email, code);
            sendJson(res, 200, { success: true, message: 'OTP bhej diya gaya hai' });
        } catch (e) {
            sendJson(res, 500, { error: 'OTP bhejne mein dikkat: ' + e.message });
        }
        return;
    }

    if (req.method === 'POST' && u.pathname === '/api/verify-email-otp') {
        try {
            const body = await readJsonBody(req);
            const email = String(body.email || '').trim().toLowerCase();
            const code = String(body.code || '').trim();
            if (!email || !code) { sendJson(res, 400, { error: 'email aur code zaroori hain' }); return; }

            const rec = emailOtps.get(email);
            if (!rec) { sendJson(res, 400, { error: 'Pehle OTP bhejo' }); return; }
            if (Date.now() > rec.expiresAt) { emailOtps.delete(email); sendJson(res, 400, { error: 'OTP expire ho gaya, dobara bhejo' }); return; }
            if (rec.attempts >= EMAIL_OTP_MAX_ATTEMPTS) { emailOtps.delete(email); sendJson(res, 429, { error: 'Bahut attempts ho gaye, dobara OTP bhejo' }); return; }

            rec.attempts++;
            if (!safeEqual(code, rec.code)) { sendJson(res, 400, { error: 'Galat OTP' }); return; }

            emailOtps.delete(email); // ek baar use hone ke baad khatam
            const ticket = issueEmailTicket(email);
            sendJson(res, 200, { success: true, ticket });
        } catch (e) {
            sendJson(res, 400, { error: 'Bad request' });
        }
        return;
    }

    /* ───────────────────────── REWARD SYSTEM ENDPOINTS ───────────────────────── */

    // 1. Device Check (OTP bhejne se PEHLE: ye device/number pehle se registered hai kya)
    if (req.method === 'POST' && u.pathname === '/api/check-device') {
        try {
            const body = await readJsonBody(req);
            const { uuid, android_id } = body;
            if (!uuid || !android_id) { res.writeHead(400); res.end('uuid and android_id required'); return; }

            const device = db.prepare('SELECT * FROM devices WHERE uuid = ? OR android_id = ?').get(uuid, android_id);
            sendJson(res, 200, device
                ? { registered: true, message: 'Is device par pehle se ek account bana hua hai.' }
                : { registered: false });
        } catch (e) {
            res.writeHead(400); res.end('Bad JSON');
        }
        return;
    }

    // 2. Registration (naya account). "ticket" /api/verify-email-otp se mila hona chahiye -
    //    matlab server ne KHUD OTP verify kiya hai, sirf app ka kehna kaafi nahi hai.
    if (req.method === 'POST' && u.pathname === '/api/register-with-otp') {
        try {
            const body = await readJsonBody(req);
            const { uuid, android_id, email, ticket } = body;
            if (!uuid || !android_id || !email || !ticket) {
                sendJson(res, 400, { error: 'uuid, android_id, email aur ticket zaroori hain' }); return;
            }
            const cleanEmail = String(email).trim().toLowerCase();
            if (!EMAIL_RE.test(cleanEmail)) { sendJson(res, 400, { error: 'Email sahi format mein nahi hai' }); return; }
            if (!verifyEmailTicket(cleanEmail, ticket)) {
                sendJson(res, 403, { error: 'Email verify nahi hua ya ticket expire ho gaya. OTP dobara bhejo.' });
                return;
            }

            // Ek device par ek hi account: android_id (hardware) ya uuid, dono check
            const existingDevice = db.prepare('SELECT * FROM devices WHERE uuid = ? OR android_id = ?').get(uuid, android_id);
            if (existingDevice) {
                sendJson(res, 409, { error: 'Is device par pehle se ek account registered hai. Dusra account nahi ban sakta.' });
                return;
            }

            const existingEmail = db.prepare('SELECT * FROM devices WHERE email = ?').get(cleanEmail);
            if (existingEmail) {
                sendJson(res, 409, { error: 'Ye email pehle se registered hai. Login karo.' });
                return;
            }

            db.prepare(`
                INSERT INTO devices (uuid, android_id, email, upi_id, registered_at)
                VALUES (?, ?, ?, '', CURRENT_TIMESTAMP)
            `).run(uuid, android_id, cleanEmail);

            sendJson(res, 200, { success: true, message: 'Registration successful!' });
        } catch (e) {
            sendJson(res, 500, { error: e.message });
        }
        return;
    }

    // 3. Login (purana account). Yahan bhi fresh OTP ticket zaroori hai - sirf email+android_id
    //    kaafi nahi, warna koi bhi dusra, email jaante hue, bina OTP ke login kar sakta tha.
    if (req.method === 'POST' && u.pathname === '/api/login') {
        try {
            const body = await readJsonBody(req);
            const { email, android_id, ticket } = body;
            if (!email || !ticket) { sendJson(res, 400, { error: 'email aur ticket zaroori hain' }); return; }
            const cleanEmail = String(email).trim().toLowerCase();
            if (!verifyEmailTicket(cleanEmail, ticket)) {
                sendJson(res, 403, { error: 'Email verify nahi hua ya ticket expire ho gaya. OTP dobara bhejo.' });
                return;
            }

            const device = db.prepare('SELECT * FROM devices WHERE email = ?').get(cleanEmail);
            if (!device) {
                sendJson(res, 404, { error: 'Ye email registered nahi hai. Pehle Register karo.' });
                return;
            }
            // Agar ye account kisi DUSRE device (alag android_id) se bana tha, to is device par login allow na karo
            if (android_id && device.android_id !== android_id) {
                sendJson(res, 403, { error: 'Ye account kisi aur device par registered hai.' });
                return;
            }

            sendJson(res, 200, {
                success: true,
                uuid: device.uuid,
                android_id: device.android_id,
                email: device.email,
                upi_id: device.upi_id,
            });
        } catch (e) {
            sendJson(res, 500, { error: e.message });
        }
        return;
    }

    // 4. UPI add/update (Home page se, login/register ke baad kabhi bhi)
    if (req.method === 'POST' && u.pathname === '/api/update-upi') {
        try {
            const body = await readJsonBody(req);
            const { uuid, android_id, upi_id } = body;
            if (!uuid || !android_id || !upi_id) {
                sendJson(res, 400, { error: 'uuid, android_id aur upi_id zaroori hain' }); return;
            }
            if (!UPI_RE.test(upi_id)) {
                sendJson(res, 400, { error: 'UPI ID sahi format mein nahi hai (jaise name@bank)' }); return;
            }

            const device = db.prepare('SELECT * FROM devices WHERE uuid = ?').get(uuid);
            if (!device) { sendJson(res, 404, { error: 'Account nahi mila' }); return; }
            if (device.android_id !== android_id) {
                sendJson(res, 403, { error: 'Ye account is device ka nahi hai' }); return;
            }

            db.prepare('UPDATE devices SET upi_id = ? WHERE uuid = ?').run(upi_id, uuid);
            sendJson(res, 200, { success: true, message: 'UPI ID save ho gayi' });
        } catch (e) {
            sendJson(res, 500, { error: e.message });
        }
        return;
    }

    // 5. Reward Status Check (30 din poore hue ya nahi)
    if (req.method === 'GET' && u.pathname === '/api/check-reward') {
        const uuid = u.searchParams.get('uuid');
        if (!uuid) { res.writeHead(400); res.end('uuid required'); return; }

        const device = db.prepare('SELECT * FROM devices WHERE uuid = ?').get(uuid);
        if (!device) { sendJson(res, 404, { error: 'Device not found' }); return; }

        const registeredAt = new Date(device.registered_at);
        const now = new Date();
        const daysDiff = Math.floor((now - registeredAt) / (1000 * 60 * 60 * 24));
        const rewardReady = daysDiff >= 30 && device.reward_claimed === 0;

        sendJson(res, 200, {
            days_completed: daysDiff,
            reward_ready: rewardReady,
            upi_id: device.upi_id,
            uuid: device.uuid,
        });
        return;
    }

    // 6. Admin: Pending Withdrawals dekho
    if (req.method === 'GET' && u.pathname === '/api/admin/pending') {
        if (!isAdmin(req)) { recordFailure(ip); res.writeHead(401); res.end('Unauthorized'); return; }
        const pending = db.prepare(`
            SELECT uuid, upi_id, registered_at,
                   (julianday('now') - julianday(registered_at)) as days
            FROM devices
            WHERE (julianday('now') - julianday(registered_at)) >= 30
            AND reward_claimed = 0
        `).all();
        sendJson(res, 200, pending);
        return;
    }

    // 7. Admin: Payment ko "Paid" mark karo
    if (req.method === 'POST' && u.pathname === '/api/admin/mark-paid') {
        if (!isAdmin(req)) { recordFailure(ip); res.writeHead(401); res.end('Unauthorized'); return; }
        try {
            const body = await readJsonBody(req);
            const { uuid } = body;
            if (!uuid) { res.writeHead(400); res.end('uuid required'); return; }

            const device = db.prepare('SELECT upi_id FROM devices WHERE uuid = ?').get(uuid);
            if (!device) { res.writeHead(404); res.end('Device not found'); return; }

            db.prepare('UPDATE devices SET reward_claimed = 1 WHERE uuid = ?').run(uuid);
            db.prepare(`INSERT INTO payments (device_uuid, upi_id, status, paid_at) VALUES (?, ?, 'paid', CURRENT_TIMESTAMP)`)
                .run(uuid, device.upi_id);

            sendJson(res, 200, { success: true, message: 'Payment marked as done!' });
        } catch (e) {
            res.writeHead(500); res.end(e.message);
        }
        return;
    }

    // 8. Admin: Saare users ki list dekho
    if (req.method === 'GET' && u.pathname === '/api/admin/users') {
        if (!isAdmin(req)) { recordFailure(ip); res.writeHead(401); res.end('Unauthorized'); return; }
        const users = db.prepare('SELECT uuid, android_id, email, upi_id, registered_at, reward_claimed FROM devices ORDER BY registered_at DESC').all();
        sendJson(res, 200, users);
        return;
    }

    // Admin: poora user record ek saath - email, device, kitne din hue, app abhi online hai
    // ya nahi (tunnel se connected), UPI, reward status. Alag "Users" tab isi se bharta hai.
    if (req.method === 'GET' && u.pathname === '/api/admin/overview') {
        if (!isAdmin(req)) { recordFailure(ip); res.writeHead(401); res.end('Unauthorized'); return; }
        const rows = db.prepare('SELECT * FROM devices ORDER BY registered_at DESC').all();
        const now = Date.now();
        const list = rows.map((d) => {
            const days = Math.floor((now - new Date(d.registered_at).getTime()) / (1000 * 60 * 60 * 24));
            const u2 = getUsage(d.android_id);
            return {
                email: d.email,
                androidId: d.android_id,
                uuid: d.uuid,
                registeredAt: d.registered_at,
                daysCompleted: days,
                rewardReady: days >= 30 && d.reward_claimed === 0,
                rewardClaimed: !!d.reward_claimed,
                upiId: d.upi_id,
                online: nodes.has(d.android_id),         // abhi proxy tunnel se connected hai
                pushRegistered: fcmTokens.has(d.android_id), // app install hai aur token register ho chuka
                usageMB: +(u2.bytes / (1024 * 1024)).toFixed(1),
            };
        });
        sendJson(res, 200, list);
        return;
    }

    /* ───────────────────────── Proxy admin endpoints (Type 3) ───────────────────────── */

    if (u.pathname === '/api/devices' || u.pathname === '/api/control') {
        if (!isAdmin(req)) {
            recordFailure(ip);
            res.writeHead(401); res.end('Unauthorized');
            return;
        }

        if (req.method === 'GET' && u.pathname === '/api/devices') {
            const ids = new Set([...nodes.keys(), ...fcmTokens.keys()]);
            const list = [...ids].map((id) => {
                const u2 = getUsage(id);
                return {
                    deviceId: id,
                    online: nodes.has(id),
                    pushRegistered: fcmTokens.has(id),
                    usageMB: +(u2.bytes / (1024 * 1024)).toFixed(1),
                    quotaMB: +(DAILY_QUOTA_BYTES / (1024 * 1024)).toFixed(1),
                };
            });
            sendJson(res, 200, list);
            return;
        }

        if (req.method === 'POST' && u.pathname === '/api/control') {
            try {
                const body = await readJsonBody(req);
                const { deviceId, action } = body;
                if (!deviceId || !['start', 'stop'].includes(action)) {
                    res.writeHead(400); res.end('deviceId aur action (start|stop) chahiye'); return;
                }
                if (!fcmMessaging) { res.writeHead(503); res.end('Firebase push server par set up nahi hai'); return; }
                const token = fcmTokens.get(deviceId);
                if (!token) { res.writeHead(404); res.end('Is device ne abhi tak push token register nahi kiya'); return; }

                await fcmMessaging.send({
                    token,
                    data: { type: action === 'start' ? 'start_proxy' : 'stop_proxy' },
                    android: { priority: 'high' },
                });
                res.writeHead(200); res.end('Sent');
            } catch (e) {
                console.error('Push send failed:', e.message);
                res.writeHead(502); res.end('Push send failed: ' + e.message);
            }
            return;
        }
    }

    res.writeHead(404); res.end('Not Found');
}

/* ───────────────────────── 2. HTTPS CONNECT tunnel ───────────────────────── */

server.on('connect', (req, clientSocket, head) => {
    clientSocket.on('error', () => {});

    const ip = clientIp(req);
    const reject = (line, extra = '') => {
        clientSocket.write(`HTTP/1.1 ${line}\r\n${extra}Connection: close\r\n\r\n`);
        clientSocket.end();
    };

    if (isBlocked(ip)) return reject('429 Too Many Requests');

    const auth = authenticateProxy(req);
    if (!auth.deviceId) {
        if (auth.error === 'invalid') recordFailure(ip);
        return reject('407 Proxy Authentication Required', 'Proxy-Authenticate: Basic realm="Device ID as username"\r\n');
    }

    const node = nodes.get(auth.deviceId);
    if (!node) return reject('503 Device Offline');
    if (node.tunnels.size >= MAX_TUNNELS_PER_DEVICE) return reject('503 Too Many Tunnels');
    if (!HOST_PORT_RE.test(req.url)) return reject('400 Bad Request');
    if (quotaExceeded(auth.deviceId)) return reject('403 Forbidden', 'X-Proxy-Error: DAILY_QUOTA_EXCEEDED\r\n');

    const id = crypto.randomUUID();
    const t = {
        kind: 'connect', id, node, ws: node.ws, socket: clientSocket, deviceId: auth.deviceId,
        established: false, phonePaused: false, wsBusy: false, pausedByUs: false,
        head: head && head.length ? head : null,
    };
    registerTunnel(node, t);

    clientSocket.pause();
    clientSocket.setTimeout(TUNNEL_IDLE_MS, () => clientSocket.destroy());

    t.timer = setTimeout(() => {
        if (!t.established && tunnels.has(id)) {
            clientSocket.write('HTTP/1.1 504 Gateway Timeout\r\n\r\n');
            closeTunnel(id, { notify: true, graceful: true });
        }
    }, CONNECT_TIMEOUT_MS);

    clientSocket.on('data', (chunk) => {
        if (!t.established) return;
        if (!wsSendFrame(t.ws, id, chunk)) return closeTunnel(id, { notify: true });
        if (!addUsage(t.deviceId, chunk.length)) return closeTunnel(id, { notify: true, graceful: true });
        if (t.ws.bufferedAmount > WS_HIGH_WATER && !t.wsBusy) {
            t.wsBusy = true;
            applyPause(t);
            pollDrain(t);
        }
    });

    clientSocket.on('close', () => closeTunnel(id, { notify: true }));

    if (!wsSend(node.ws, { type: 'CONNECT', tunnelId: id, host: req.url })) {
        reject('502 Bad Gateway');
        closeTunnel(id);
    }
});

function handleConnectAck(t, msg) {
    if (t.established) return;
    clearTimeout(t.timer);

    if (msg.success) {
        t.established = true;
        t.socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        if (t.head) { wsSendFrame(t.ws, t.id, t.head); t.head = null; }
        applyPause(t);
    } else {
        const code = String(msg.error || 'UPSTREAM_ERROR').replace(/[^A-Z_]/g, '');
        const status = code === 'TIMEOUT' ? '504 Gateway Timeout'
            : code === 'TARGET_BLOCKED' || code === 'PORT_BLOCKED' ? '403 Forbidden'
            : '502 Bad Gateway';
        t.socket.write(`HTTP/1.1 ${status}\r\nX-Proxy-Error: ${code}\r\n\r\n`);
        closeTunnel(t.id, { graceful: true });
    }
}

/* ───────────────────────── 3. WebSocket (phone) side ───────────────────────── */

const wss = new WebSocketServer({ noServer: true, maxPayload: MAX_WS_PAYLOAD, perMessageDeflate: false });

server.on('upgrade', (req, socket, head) => {
    socket.on('error', () => {});
    const ip = clientIp(req);
    const deny = (line) => { socket.write(`HTTP/1.1 ${line}\r\nConnection: close\r\n\r\n`); socket.destroy(); };

    if (isBlocked(ip)) return deny('429 Too Many Requests');

    let u;
    try { u = new URL(req.url, 'http://localhost'); } catch { return deny('400 Bad Request'); }
    if (u.pathname !== '/ws') return deny('404 Not Found');

    const deviceId = u.searchParams.get('device_id') || '';
    const token = req.headers['x-device-token'] || '';
    if (!DEVICE_ID_RE.test(deviceId) || !safeEqual(token, deviceToken(deviceId))) {
        recordFailure(ip);
        return deny('401 Unauthorized');
    }

    wss.handleUpgrade(req, socket, head, (ws) => wss.emit('connection', ws, req, deviceId));
});

wss.on('connection', (ws, req, deviceId) => {
    const old = nodes.get(deviceId);
    if (old) {
        for (const id of [...old.tunnels]) closeTunnel(id);
        old.ws.close(4000, 'Replaced by new connection');
    }

    const node = { ws, tunnels: new Set(), deviceId };
    nodes.set(deviceId, node);
    ws.isAlive = true;
    ws.on('pong', () => { ws.isAlive = true; });
    ws.on('error', () => {});
    console.log(`[+] Phone connected: ${deviceId}`);

    ws.on('message', (message, isBinary) => {
        if (isBinary) onPhoneBinary(ws, Buffer.from(message));
        else onPhoneText(ws, message.toString());
    });

    ws.on('close', () => {
        if (nodes.get(deviceId) === node) nodes.delete(deviceId);
        for (const id of [...node.tunnels]) closeTunnel(id);
        console.log(`[-] Phone disconnected: ${deviceId}`);
    });
});

function onPhoneBinary(ws, data) {
    if (data.length < 4) return;
    const idLen = data.readUInt32BE(0);
    if (idLen === 0 || idLen > 128 || data.length < 4 + idLen) return;

    const id = data.toString('utf8', 4, 4 + idLen);
    const t = tunnels.get(id);
    if (!t || t.ws !== ws || t.kind !== 'connect' || !t.established || t.socket.destroyed) return;

    const payload = data.subarray(4 + idLen);
    if (!addUsage(t.deviceId, payload.length)) { closeTunnel(id, { notify: true, graceful: true }); return; }

    const ok = t.socket.write(payload);
    if (!ok && !t.pausedByUs) {
        t.pausedByUs = true;
        wsSend(ws, { type: 'PAUSE', tunnelId: id });
        t.socket.once('drain', () => {
            t.pausedByUs = false;
            wsSend(ws, { type: 'RESUME', tunnelId: id });
        });
    }
}

function onPhoneText(ws, text) {
    let msg;
    try { msg = JSON.parse(text); } catch { return; }
    const t = tunnels.get(msg.tunnelId);
    if (!t || t.ws !== ws) return;

    switch (msg.type) {
        case 'CONNECT_ACK': if (t.kind === 'connect') handleConnectAck(t, msg); break;
        case 'HTTP_RES': if (t.kind === 'http') handleHttpResponse(t, msg); break;
        case 'PAUSE': if (t.kind === 'connect') { t.phonePaused = true; applyPause(t); } break;
        case 'RESUME': if (t.kind === 'connect') { t.phonePaused = false; applyPause(t); } break;
        case 'CLOSED': closeTunnel(t.id, { graceful: true }); break;
        default: break;
    }
}

setInterval(() => {
    for (const ws of wss.clients) {
        if (!ws.isAlive) { ws.terminate(); continue; }
        ws.isAlive = false;
        try { ws.ping(); } catch { /* ignore */ }
    }
}, 30_000).unref();

/* ───────────────────────── Start / shutdown ───────────────────────── */

server.listen(PORT, () => console.log(`Mobile proxy gateway listening on :${PORT}`));

function shutdown() {
    console.log('Shutting down...');
    for (const id of [...tunnels.keys()]) closeTunnel(id);
    for (const ws of wss.clients) ws.close(1001, 'Server restarting');
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 5000).unref();
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
process.on('unhandledRejection', (e) => console.error('unhandledRejection', e));
process.on('uncaughtException', (e) => console.error('uncaughtException', e));
