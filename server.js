// ============================================================
// NOVENT Server V23 — Production Ready
// ✅ Baileys 6.x + MongoDB Auth State (survives restarts)
// ✅ Env-only secrets + rate limiting + graceful shutdown
// ============================================================
require('dotenv').config();
const express = require('express');
const cors = require('cors');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const QRCode = require('qrcode');
const pino = require('pino');
const fs = require('fs');
const path = require('path');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const {
  default: makeWASocket,
  useMultiFileAuthState,   // kept for fallback
  initAuthCreds,
  DisconnectReason,
  makeCacheableSignalKeyStore,
  fetchLatestBaileysVersion,
  downloadMediaMessage,
  proto,
} = require('@whiskeysockets/baileys');
const { Boom } = require('@hapi/boom');

// ============ ENV VALIDATION ============
const PORT        = process.env.PORT || 3000;
const JWT_SECRET  = process.env.JWT_SECRET;
const MONGO_URI   = process.env.MONGO_URI;
const ADMIN_USER  = process.env.ADMIN_USER || 'admin';
const ADMIN_PASS  = process.env.ADMIN_PASS;
const DATA_DIR    = process.env.DATA_DIR || __dirname;
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || '*').split(',').map(s => s.trim());

const REQUIRED = ['JWT_SECRET', 'MONGO_URI', 'ADMIN_PASS'];
const missing = REQUIRED.filter(k => !process.env[k]);
if (missing.length) { console.error('❌ Missing env:', missing.join(', ')); process.exit(1); }
if (JWT_SECRET.length < 32) { console.error('❌ JWT_SECRET must be 32+ chars'); process.exit(1); }

const MEDIA_DIR = path.join(DATA_DIR, 'novent_media');
if (!fs.existsSync(MEDIA_DIR)) fs.mkdirSync(MEDIA_DIR, { recursive: true });

// ============ APP ============
const app = express();
app.set('trust proxy', 1); // for rate-limit behind Render proxy
app.use(helmet({ contentSecurityPolicy: false, crossOriginEmbedderPolicy: false }));
app.use(cors({
  origin: ALLOWED_ORIGINS.includes('*') ? '*' : ALLOWED_ORIGINS,
}));
app.use(express.json({ limit: '10mb' }));
app.use(express.static(path.join(__dirname, 'public')));

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, limit: 10,
  standardHeaders: 'draft-7', legacyHeaders: false,
  message: { message: 'عدد محاولات كثيرة، حاول بعد 15 دقيقة' },
});
const apiLimiter = rateLimit({
  windowMs: 60 * 1000, limit: 180,
  standardHeaders: 'draft-7', legacyHeaders: false,
});
app.use('/api/', apiLimiter);

// ============ DB ============
mongoose.connect(MONGO_URI)
  .then(() => console.log('✅ MongoDB connected'))
  .catch(err => { console.error('❌ MongoDB error:', err.message); process.exit(1); });

const userSchema = new mongoose.Schema({
  name: { type: String, required: true },
  phone: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  role: { type: String, default: 'user', enum: ['user', 'admin'] },
  subscriptionEndDate: { type: Date, default: null },
  linkedPhone: { type: String, default: null },
  createdAt: { type: Date, default: Date.now },
});
userSchema.index({ role: 1, subscriptionEndDate: 1 });
const User = mongoose.model('User', userSchema);

// Baileys auth state persistence
const baileysAuthSchema = new mongoose.Schema(
  { _id: String, data: mongoose.Schema.Types.Mixed },
  { timestamps: true }
);
const BaileysAuth = mongoose.model('BaileysAuth', baileysAuthSchema);

// ============ HELPERS ============
const formatDate = d => d.toISOString().split('T')[0];
const formatTime = d => d.toLocaleTimeString('ar-EG', { hour: '2-digit', minute: '2-digit', hour12: true });
const storeKey = (jid, id) => `${jid}:${id}`;

function extractText(m) {
  if (!m) return null;
  return m.conversation || m.extendedTextMessage?.text
    || m.imageMessage?.caption || m.videoMessage?.caption
    || m.documentMessage?.caption || null;
}
function getSenderInfo(msg) {
  const remoteJid = msg.key.remoteJid || '';
  const isGroup = remoteJid.endsWith('@g.us');
  const senderJid = isGroup ? msg.key.participant : remoteJid;
  const phone = (senderJid || '').split('@')[0].split(':')[0] || 'unknown';
  const name = msg.pushName || (isGroup ? `عضو (${phone})` : phone);
  return { jid: senderJid, phone, name, isGroup, remoteJid };
}

// ============ AUTH MIDDLEWARE ============
function authMiddleware(requiredRole) {
  return (req, res, next) => {
    const h = req.headers.authorization;
    if (!h || !h.startsWith('Bearer ')) return res.status(401).json({ message: 'غير مصرح' });
    try {
      const d = jwt.verify(h.slice(7), JWT_SECRET);
      if (requiredRole && d.role !== requiredRole) return res.status(403).json({ message: 'صلاحيات غير كافية' });
      req.user = d;
      next();
    } catch { res.status(401).json({ message: 'توكن غير صالح' }); }
  };
}
const isUser  = authMiddleware(null);
const isAdmin = authMiddleware('admin');

// ============ AUTH ROUTES ============
app.post('/api/auth/register', loginLimiter, async (req, res) => {
  try {
    const { name, phone, password } = req.body;
    if (!name || !phone || !password || String(password).length < 6) {
      return res.status(400).json({ message: 'بيانات غير صالحة (كلمة المرور 6 أحرف على الأقل)' });
    }
    if (await User.findOne({ phone })) return res.status(400).json({ message: 'رقم الهاتف مستخدم بالفعل' });
    const hashed = await bcrypt.hash(password, 10);
    const user = await User.create({ name, phone, password: hashed });
    const token = jwt.sign({ id: String(user._id), role: user.role }, JWT_SECRET, { expiresIn: '30d' });
    res.status(201).json({ message: 'تم إنشاء الحساب', token, user: { id: user._id, name: user.name, phone: user.phone } });
  } catch (err) { res.status(500).json({ message: 'خطأ', error: err.message }); }
});

app.post('/api/auth/login', loginLimiter, async (req, res) => {
  try {
    const { phone, password } = req.body;
    const user = await User.findOne({ phone });
    if (!user || !(await bcrypt.compare(password, user.password))) {
      return res.status(400).json({ message: 'رقم الهاتف أو كلمة المرور غير صحيحة' });
    }
    const token = jwt.sign({ id: String(user._id), role: user.role }, JWT_SECRET, { expiresIn: '30d' });
    res.json({ message: 'تم تسجيل الدخول', token, user: { id: user._id, name: user.name, phone: user.phone } });
  } catch (err) { res.status(500).json({ message: 'خطأ', error: err.message }); }
});

// ============ SESSION MANAGER ============
const userSessions = new Map();

class UserSession {
  constructor(userId) {
    this.userId = userId;
    this.sock = null;
    this.qr = null;
    this.status = 'disconnected';
    this.linkedPhone = null;
    this.alerts = [];
    this.messageStore = new Map();
    this.isConnecting = false;
  }
  addAlert(a) { this.alerts.unshift(a); if (this.alerts.length > 100) this.alerts.pop(); }
}
const getUserSession = (id) => {
  let s = userSessions.get(id);
  if (!s) { s = new UserSession(id); userSessions.set(id, s); }
  return s;
};

// ============ MONGO AUTH STATE (survives restarts) ============
async function useMongoAuthState(userId) {
  const readData  = async (k) => (await BaileysAuth.findById(`${userId}:${k}`).lean())?.data;
  const writeData = async (k, v) => BaileysAuth.findByIdAndUpdate(
    `${userId}:${k}`, { data: v }, { upsert: true }
  );
  const removeData = async (k) => BaileysAuth.deleteOne({ _id: `${userId}:${k}` });

  const creds = (await readData('creds')) || initAuthCreds();
  const keys = {
    get: async (type, ids) => {
      const out = {};
      await Promise.all(ids.map(async (id) => {
        let v = await readData(`${type}-${id}`);
        if (type === 'app-state-sync-key' && v) {
          v = proto.Message.AppStateSyncKeyData.fromObject(v);
        }
        out[id] = v;
      }));
      return out;
    },
    set: async (data) => {
      const tasks = [];
      for (const cat of Object.keys(data)) {
        for (const id of Object.keys(data[cat])) {
          const v = data[cat][id];
          const k = `${cat}-${id}`;
          tasks.push(v ? writeData(k, v) : removeData(k));
        }
      }
      await Promise.all(tasks);
    },
  };

  return { state: { creds, keys }, saveCreds: () => writeData('creds', creds) };
}

// ============ WHATSAPP CONNECT ============
async function connectUserWhatsApp(userId) {
  const session = getUserSession(userId);
  if (session.isConnecting || session.status === 'connected') return;
  session.isConnecting = true;
  session.status = 'connecting';

  try {
    const { state, saveCreds } = await useMongoAuthState(userId);
    const { version } = await fetchLatestBaileysVersion();

    session.sock = makeWASocket({
      version,
      auth: {
        creds: state.creds,
        keys: makeCacheableSignalKeyStore(state.keys, pino({ level: 'silent' })),
      },
      printQRInTerminal: false,
      logger: pino({ level: 'silent' }),
      browser: ['NOVENT', 'Chrome', '1.0.0'],
      syncFullHistory: false,
      getMessage: async (key) => {
        const s = session.messageStore.get(storeKey(key.remoteJid, key.id));
        return s?.rawMessage || { conversation: s?.text || '' };
      },
    });

    session.sock.ev.on('creds.update', saveCreds);

    session.sock.ev.on('connection.update', (upd) => {
      const { connection, lastDisconnect, qr } = upd;
      if (qr) { session.qr = qr; session.status = 'awaiting_scan'; }
      if (connection === 'open') {
        session.status = 'connected';
        session.qr = null;
        session.isConnecting = false;
        session.linkedPhone = (session.sock.user?.id || '').split(':')[0].split('@')[0] || null;
        console.log(`✅ [${userId}] connected: ${session.linkedPhone}`);
      }
      if (connection === 'close') {
        const code = new Boom(lastDisconnect?.error)?.output?.statusCode;
        session.isConnecting = false;
        session.qr = null;
        if (code === DisconnectReason.loggedOut) {
          session.status = 'needs_reauth';
          // wipe mongo auth for this user
          BaileysAuth.deleteMany({ _id: { $regex: `^${userId}:` } }).catch(() => {});
        } else {
          session.status = 'disconnected';
          setTimeout(() => connectUserWhatsApp(userId).catch(console.error), 5000);
        }
      }
    });

    // ==========================================
    // Upsert: receive messages + encrypted edits
    // ==========================================
    session.sock.ev.on('messages.upsert', async ({ messages, type }) => {
      if (type !== 'notify') return;
      for (const msg of messages) {
        try {
          // 1. New encrypted edit (WhatsApp 2025)
          if (msg.message?.secretEncryptedMessage?.secretEncType ===
              proto.Message.SecretEncryptedMessage.SecretEncType.MESSAGE_EDIT) {
            const tk = msg.message.secretEncryptedMessage.targetMessageKey;
            if (!tk?.id) continue;
            const stored = session.messageStore.get(storeKey(tk.remoteJid, tk.id));
            if (!stored || !stored.messageSecret) {
              console.warn(`[${userId}] ⚠️ edit missing secret: ${tk.id}`);
              continue;
            }
            const newText = extractText(msg.message.secretEncryptedMessage.editedMessage?.message);
            if (!newText) continue;

            const now = new Date();
            session.addAlert({
              id: `${tk.id}_edit_${Date.now()}`, type: 'EDITED',
              sender: `${stored.senderName} • ${stored.senderPhone}`,
              messageText: `من: ${stored.text}\nإلى: ${newText}`,
              timeText: formatTime(now), remoteJid: tk.remoteJid, timestamp: Date.now(),
            });
            const reply = `🚫 *تم تعديل رسالة من المحادثة*\n\n📱 *المرسل:* ${stored.senderPhone}\n👤 *الاسم:* ${stored.senderName}\n✉ *قبل التعديل:* ${stored.text}\n📝 *بعد التعديل:* ${newText}\n🕒 *${formatDate(now)} — ${formatTime(now)}*\n\n⚠ *لا يمكنك تعديل الرسائل بعد إرسالها*`;
            await session.sock.sendMessage(tk.remoteJid, {
              text: reply, mentions: stored.senderJid ? [stored.senderJid] : [],
            });
            stored.text = newText;
            session.messageStore.set(storeKey(tk.remoteJid, tk.id), stored);
            continue;
          }

          // 2. Legacy edit
          if (msg.message?.protocolMessage?.type === proto.Message.ProtocolMessage.Type.MESSAGE_EDIT) {
            const p = msg.message.protocolMessage;
            const rid = p.key?.remoteJid || msg.key.remoteJid;
            const stored = session.messageStore.get(storeKey(rid, p.key?.id));
            const newText = extractText(p.editedMessage?.message);
            if (newText && stored) {
              const now = new Date();
              session.addAlert({
                id: `${p.key.id}_edit_${Date.now()}`, type: 'EDITED',
                sender: `${stored.senderName} • ${stored.senderPhone}`,
                messageText: `من: ${stored.text}\nإلى: ${newText}`,
                timeText: formatTime(now), remoteJid: rid, timestamp: Date.now(),
              });
              await session.sock.sendMessage(rid, {
                text: `🚫 *تم تعديل رسالة*\n\n📱 ${stored.senderPhone}\n✉ قبل: ${stored.text}\n📝 بعد: ${newText}\n🕒 ${formatDate(now)} — ${formatTime(now)}`,
                mentions: stored.senderJid ? [stored.senderJid] : [],
              });
              stored.text = newText;
              session.messageStore.set(storeKey(rid, p.key.id), stored);
            }
            continue;
          }

          // 3. Regular message
          if (msg.key.fromMe || !msg.message) continue;
          const text = extractText(msg.message);
          const isImage = !!msg.message.imageMessage;
          const isVideo = !!msg.message.videoMessage;
          const isAudio = !!msg.message.audioMessage;
          if (!text && !isImage && !isVideo && !isAudio) continue;

          const { jid, phone, name, isGroup, remoteJid } = getSenderInfo(msg);
          let mediaPath = null, mediaType = '';

          if (isImage || isVideo || isAudio) {
            try {
              const buf = await downloadMediaMessage(msg, 'buffer', {}, {
                logger: pino({ level: 'silent' }),
                reuploadRequest: session.sock.updateMediaMessage,
              });
              const mime = msg.message.imageMessage?.mimetype
                || msg.message.videoMessage?.mimetype
                || msg.message.audioMessage?.mimetype
                || 'application/octet-stream';
              let ext = '.bin';
              if (mime.includes('jpeg')) ext = '.jpg';
              else if (mime.includes('png')) ext = '.png';
              else if (mime.includes('mp4')) ext = '.mp4';
              else if (mime.includes('ogg')) ext = '.ogg';
              mediaType = isImage ? 'image' : isVideo ? 'video' : 'audio';
              mediaPath = path.join(MEDIA_DIR, `${userId}_${msg.key.id}${ext}`);
              fs.writeFileSync(mediaPath, buf);
            } catch {}
          }

          session.messageStore.set(storeKey(remoteJid, msg.key.id), {
            text: text || (isImage ? 'صورة' : isVideo ? 'فيديو' : isAudio ? 'تسجيل صوتي' : 'ملف'),
            mediaType, mediaPath,
            senderJid: jid, senderPhone: phone, senderName: name, isGroup, remoteJid,
            timestamp: (msg.messageTimestamp || Date.now() / 1000) * 1000,
            rawMessage: msg.message,
            messageSecret: msg.message.messageContextInfo?.messageSecret || null,
          });
        } catch (e) { console.error(`[${userId}] upsert:`, e.message); }
      }
    });

    // ==========================================
    // Update: deletes + legacy edits
    // ==========================================
    session.sock.ev.on('messages.update', async (updates) => {
      for (const { key, update } of updates) {
        if (!key || !update) continue;
        const { remoteJid, id } = key;
        const stored = session.messageStore.get(storeKey(remoteJid, id));

        // Delete
        const isRevoke = update.messageStubType === proto.WebMessageInfo.StubType.REVOKE
          || (update.message?.protocolMessage?.type === proto.Message.ProtocolMessage.Type.REVOKE);
        if (isRevoke) {
          const now = new Date();
          let label = stored?.text || '(غير متوفر)';
          if (stored?.mediaType === 'image') label = '📷 صورة (مرفقة)';
          else if (stored?.mediaType === 'video') label = '🎥 فيديو (مرفق)';
          else if (stored?.mediaType === 'audio') label = '🎙️ صوتية (مرفقة)';

          session.addAlert({
            id, type: 'DELETED',
            sender: `${stored?.senderName || 'غير معروف'} • ${stored?.senderPhone || ''}`,
            messageText: label, timeText: formatTime(now), remoteJid, timestamp: Date.now(),
          });
          try {
            const reply = `❌ *تم حذف رسالة*\n\n📱 ${stored?.senderPhone || ''}\n👤 ${stored?.senderName || ''}\n✉ قبل الحذف: ${label}\n🕒 ${formatDate(now)} — ${formatTime(now)}\n\n⚠ *يرجى عدم حذف أي رسالة*`;
            const mentions = stored?.senderJid ? [stored.senderJid] : [];
            if (stored?.mediaPath && fs.existsSync(stored.mediaPath)) {
              if (stored.mediaType === 'image') await session.sock.sendMessage(remoteJid, { image: { url: stored.mediaPath }, caption: reply, mentions });
              else if (stored.mediaType === 'video') await session.sock.sendMessage(remoteJid, { video: { url: stored.mediaPath }, caption: reply, mentions });
              else if (stored.mediaType === 'audio') {
                await session.sock.sendMessage(remoteJid, { text: reply, mentions });
                await session.sock.sendMessage(remoteJid, { audio: { url: stored.mediaPath }, mimetype: 'audio/ogg; codecs=opus', ptt: true });
              } else await session.sock.sendMessage(remoteJid, { text: reply, mentions });
            } else await session.sock.sendMessage(remoteJid, { text: reply, mentions });
          } catch (e) { console.error('delete reply:', e.message); }

          if (stored?.mediaPath && fs.existsSync(stored.mediaPath)) { try { fs.unlinkSync(stored.mediaPath); } catch {} }
          session.messageStore.delete(storeKey(remoteJid, id));
          continue;
        }

        // Legacy edit
        let newText = null;
        if (update.message?.protocolMessage?.type === proto.Message.ProtocolMessage.Type.MESSAGE_EDIT) {
          newText = extractText(update.message.protocolMessage.editedMessage?.message);
        } else if (update.message?.editedMessage) {
          newText = extractText(update.message.editedMessage.message) || extractText(update.message.editedMessage);
        }
        if (newText) {
          const now = new Date();
          const oldText = stored?.text || '(غير متوفر)';
          session.addAlert({
            id: `${id}_edit_${Date.now()}`, type: 'EDITED',
            sender: `${stored?.senderName || 'غير معروف'} • ${stored?.senderPhone || ''}`,
            messageText: `من: ${oldText}\nإلى: ${newText}`,
            timeText: formatTime(now), remoteJid, timestamp: Date.now(),
          });
          try {
            await session.sock.sendMessage(remoteJid, {
              text: `🚫 *تم تعديل رسالة*\n\n📱 ${stored?.senderPhone || ''}\n✉ قبل: ${oldText}\n📝 بعد: ${newText}\n🕒 ${formatDate(now)} — ${formatTime(now)}`,
              mentions: stored?.senderJid ? [stored.senderJid] : [],
            });
          } catch (e) { console.error('edit reply:', e.message); }
          if (stored) { stored.text = newText; session.messageStore.set(storeKey(remoteJid, id), stored); }
        }
      }
    });

  } catch (err) {
    session.isConnecting = false;
    session.status = 'disconnected';
    console.error(`[${userId}] connect:`, err.message);
    setTimeout(() => connectUserWhatsApp(userId).catch(console.error), 5000);
  }
}

// ============ USER ROUTES ============
app.post('/api/user/connect', isUser, (req, res) => {
  const s = getUserSession(req.user.id);
  if (s.status === 'connected') return res.json({ success: true, status: 'connected', linkedPhone: s.linkedPhone });
  connectUserWhatsApp(req.user.id).catch(console.error);
  res.json({ success: true, status: 'connecting' });
});

app.get('/api/user/dashboard', isUser, (req, res) => {
  const s = getUserSession(req.user.id);
  res.json({
    status: s.status === 'connected' ? 'متصل' : s.status === 'awaiting_scan' ? 'بانتظار المسح' : 'غير متصل',
    connectionStatus: s.status,
    linkedPhone: s.linkedPhone,
    deletedCount: s.alerts.filter(a => a.type === 'DELETED').length,
    editedCount: s.alerts.filter(a => a.type === 'EDITED').length,
    alerts: s.alerts.slice(0, 50),
  });
});

app.post('/api/user/logout', isUser, async (req, res) => {
  const s = getUserSession(req.user.id);
  try {
    if (s.sock && s.status === 'connected') await s.sock.logout().catch(() => {});
    s.status = 'disconnected'; s.qr = null; s.linkedPhone = null;
    s.alerts = []; s.messageStore.clear();
    await BaileysAuth.deleteMany({ _id: { $regex: `^${req.user.id}:` } });
    res.json({ success: true, message: 'تم فصل الجهاز' });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ============ QR ============
app.get('/qr', async (req, res) => {
  const token = req.query.token;
  if (!token) return res.send('<h2 style="text-align:center;font-family:sans-serif;margin-top:50px;">افتح الباركود من التطبيق.</h2>');
  try {
    const d = jwt.verify(token, JWT_SECRET);
    const s = getUserSession(d.id);
    if (s.status === 'connected') return res.send(`<html dir="rtl"><body style="text-align:center;padding:40px;background:#121A25;color:#00E5FF;font-family:sans-serif"><h2>✅ متصل</h2></body></html>`);
    if (!s.qr) {
      if (s.status !== 'connecting') connectUserWhatsApp(d.id).catch(console.error);
      return res.send(`<html dir="rtl"><head><meta http-equiv="refresh" content="3"></head><body style="text-align:center;padding:40px;background:#121A25;color:#00E5FF;font-family:sans-serif"><h2>⏳ جاري التهيئة...</h2></body></html>`);
    }
    const img = await QRCode.toDataURL(s.qr, { width: 320, margin: 2 });
    res.send(`<html dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head><body style="font-family:sans-serif;text-align:center;padding:10px;background:#121A25;margin:0;color:#00E5FF"><h2 style="letter-spacing:2px;font-size:16px;">SCAN_TO_LINK</h2><img src="${img}" style="border:4px solid #00E5FF;border-radius:12px;box-shadow:0 0 20px rgba(0,229,255,0.4);max-width:90%"/><script>setTimeout(()=>location.reload(),15000)</script></body></html>`);
  } catch { res.status(401).send('توكن غير صالح'); }
});

// ============ ADMIN ROUTES ============
app.post('/api/admin/login', loginLimiter, (req, res) => {
  const { username, password } = req.body || {};
  if (username === ADMIN_USER && password === ADMIN_PASS) {
    const token = jwt.sign({ role: 'admin', username }, JWT_SECRET, { expiresIn: '7d' });
    return res.json({ success: true, token });
  }
  return res.status(401).json({ message: 'بيانات الدخول غير صحيحة' });
});

app.get('/api/admin/stats', isAdmin, async (req, res) => {
  try {
    const now = new Date();
    const soon = new Date(now.getTime() + 7 * 24 * 60 * 60 * 1000);
    const [totalUsers, activeUsers, expired, soonCount] = await Promise.all([
      User.countDocuments({ role: 'user' }),
      User.countDocuments({ role: 'user', subscriptionEndDate: { $gt: now } }),
      User.countDocuments({ role: 'user', $or: [{ subscriptionEndDate: null }, { subscriptionEndDate: { $lte: now } }] }),
      User.countDocuments({ role: 'user', subscriptionEndDate: { $gt: now, $lte: soon } }),
    ]);
    res.json({ totalUsers, activeUsers, expired, soon: soonCount });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/api/admin/users', isAdmin, async (req, res) => {
  const users = await User.find({ role: 'user' }, '-password').sort({ createdAt: -1 }).lean();
  res.json(users);
});

app.post('/api/admin/renew', isAdmin, async (req, res) => {
  try {
    const { phone, days } = req.body;
    const n = parseInt(days, 10);
    if (!phone || !n || n < 1) return res.status(400).json({ message: 'بيانات غير صالحة' });
    const user = await User.findOne({ phone });
    if (!user) return res.status(404).json({ message: 'المستخدم غير موجود' });
    const base = user.subscriptionEndDate && user.subscriptionEndDate > new Date()
      ? new Date(user.subscriptionEndDate) : new Date();
    base.setDate(base.getDate() + n);
    user.subscriptionEndDate = base;
    await user.save();

    const s = getUserSession(String(user._id));
    if (s.sock && s.status === 'connected') {
      s.sock.sendMessage(`${user.phone}@s.whatsapp.net`, {
        text: `🎉 *تم تجديد اشتراكك*\n\nتمت إضافة *${n}* يوماً.\nتاريخ الانتهاء الجديد: *${formatDate(base)}*`,
      }).catch(() => {});
    }
    res.json({ success: true, message: `تم تجديد ${n} يوم`, newDate: base });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/admin/reset-password', isAdmin, async (req, res) => {
  try {
    const { phone, newPassword } = req.body;
    if (!phone || !newPassword || newPassword.length < 6) {
      return res.status(400).json({ message: 'كلمة المرور 6 أحرف على الأقل' });
    }
    const user = await User.findOne({ phone });
    if (!user) return res.status(404).json({ message: 'المستخدم غير موجود' });
    user.password = await bcrypt.hash(newPassword, 10);
    await user.save();
    res.json({ success: true, message: 'تم تحديث كلمة المرور' });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ============ HEALTH ============
app.get('/api/health', (req, res) => {
  res.json({
    ok: true,
    uptime: Math.floor(process.uptime()),
    mongo: mongoose.connection.readyState === 1,
    sessions: userSessions.size,
  });
});

// ============ ERRORS + SHUTDOWN ============
app.use((err, req, res, next) => {
  console.error('Unhandled:', err);
  res.status(500).json({ message: 'خطأ داخلي' });
});

let shuttingDown = false;
async function shutdown(sig) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`\n${sig} received, closing...`);
  for (const s of userSessions.values()) { try { await s.sock?.end(undefined); } catch {} }
  try { await mongoose.disconnect(); } catch {}
  process.exit(0);
}
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('unhandledRejection', (e) => console.error('Unhandled rejection:', e));

// ============ START ============
app.listen(PORT, () => {
  console.log(`🚀 NOVENT V23 on :${PORT}`);
  console.log(`   DATA_DIR: ${DATA_DIR}`);
  console.log(`   MEDIA:    ${MEDIA_DIR}`);
});
