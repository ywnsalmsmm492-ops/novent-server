// ============================================================
// NOVENT Server V25.9 — Final Ultimate Version (Full Code)
// ✅ All syntax bugs fixed (nested close-handler, missing fn name)
// ✅ Full Media/Delete/Edit detection restored
// ✅ Admin Routes restored (Dashboard works)
// ✅ macOS Platform Fix (QR works)
// ✅ MongoDB Auth State (Sessions never lost on Render)
// ✅ Graceful 500 handling (retry x3 before clearing)
// ✅ Subscription Dates returned to Android App
// ✅ Cached Baileys version (faster QR, no timeouts)
// ✅ markOnlineOnConnect:false (prevents pairing conflicts)
// ============================================================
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
  initAuthCreds,
  DisconnectReason,
  makeCacheableSignalKeyStore,
  fetchLatestBaileysVersion,
  downloadMediaMessage,
  proto,
  Browsers
} = require('@whiskeysockets/baileys');
const { Boom } = require('@hapi/boom');

// ============ ENV ============
const PORT        = process.env.PORT || 3000;
const JWT_SECRET  = process.env.JWT_SECRET || 'super_secret_novent_key_2050';
const MONGO_URI   = process.env.MONGO_URI || 'ضع_رابط_قاعدة_البيانات_هنا';
const ADMIN_USER  = process.env.ADMIN_USER || 'admin';
const ADMIN_PASS  = process.env.ADMIN_PASS || 'admin123';
const DATA_DIR    = process.env.DATA_DIR || __dirname;
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || '*').split(',').map(s => s.trim());

const MEDIA_DIR = path.join(DATA_DIR, 'novent_media');
if (!fs.existsSync(MEDIA_DIR)) fs.mkdirSync(MEDIA_DIR, { recursive: true });

// ============ APP ============
const app = express();
app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false, crossOriginEmbedderPolicy: false }));
app.use(cors({ origin: ALLOWED_ORIGINS.includes('*') ? '*' : ALLOWED_ORIGINS }));
app.use(express.json({ limit: '10mb' }));

const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, message: { message: 'عدد محاولات كثيرة' } });
app.use('/api/', rateLimit({ windowMs: 60 * 1000, limit: 180 }));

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
const User = mongoose.model('User', userSchema);

const baileysAuthSchema = new mongoose.Schema({ _id: String, data: mongoose.Schema.Types.Mixed }, { timestamps: true });
const BaileysAuth = mongoose.model('BaileysAuth', baileysAuthSchema);

// ============ HELPERS ============
const formatDate = d => d.toISOString().split('T')[0];
const formatTime = d => d.toLocaleTimeString('ar-EG', { hour: '2-digit', minute: '2-digit', hour12: true });
const storeKey = (jid, id) => `${jid}:${id}`;

function extractText(m) {
  if (!m) return null;
  return m.conversation || m.extendedTextMessage?.text || m.imageMessage?.caption || m.videoMessage?.caption || m.documentMessage?.caption || null;
}
function getSenderInfo(msg) {
  const remoteJid = msg.key.remoteJid || '';
  const isGroup = remoteJid.endsWith('@g.us');
  const senderJid = isGroup ? msg.key.participant : remoteJid;
  const phone = (senderJid || '').split('@')[0].split(':')[0] || 'unknown';
  const name = msg.pushName || (isGroup ? `عضو (${phone})` : phone);
  return { jid: senderJid, phone, name, isGroup, remoteJid };
}

// ============ AUTH ============
function authMiddleware(requiredRole) {
  return (req, res, next) => {
    const h = req.headers.authorization;
    if (!h || !h.startsWith('Bearer ')) return res.status(401).json({ message: 'غير مصرح' });
    try {
      const d = jwt.verify(h.slice(7), JWT_SECRET);
      if (requiredRole && d.role !== requiredRole) return res.status(403).json({ message: 'صلاحيات غير كافية' });
      req.user = d; next();
    } catch { res.status(401).json({ message: 'توكن غير صالح' }); }
  };
}
const isUser = authMiddleware(null);
const isAdmin = authMiddleware('admin');

app.post('/api/auth/register', loginLimiter, async (req, res) => {
  try {
    const { name, phone, password } = req.body;
    if (!name || !phone || !password || String(password).length < 6) return res.status(400).json({ message: 'بيانات غير صالحة' });
    if (await User.findOne({ phone })) return res.status(400).json({ message: 'رقم الهاتف مستخدم بالفعل' });
    const hashed = await bcrypt.hash(password, 10);
    const user = await User.create({ name, phone, password: hashed });
    const token = jwt.sign({ id: String(user._id), role: user.role }, JWT_SECRET, { expiresIn: '30d' });
    res.status(201).json({
      message: 'تم إنشاء الحساب',
      token,
      user: { id: user._id, name: user.name, phone: user.phone, subscriptionEndDate: user.subscriptionEndDate }
    });
  } catch (err) { res.status(500).json({ message: 'خطأ', error: err.message }); }
});

app.post('/api/auth/login', loginLimiter, async (req, res) => {
  try {
    const { phone, password } = req.body;
    const user = await User.findOne({ phone });
    if (!user || !(await bcrypt.compare(password, user.password))) return res.status(400).json({ message: 'بيانات الدخول غير صحيحة' });
    const token = jwt.sign({ id: String(user._id), role: user.role }, JWT_SECRET, { expiresIn: '30d' });
    res.json({
      message: 'تم تسجيل الدخول',
      token,
      user: {
        id: user._id,
        name: user.name,
        phone: user.phone,
        subscriptionEndDate: user.subscriptionEndDate
      }
    });
  } catch (err) { res.status(500).json({ message: 'خطأ', error: err.message }); }
});

// ============ SESSION MANAGER ============
const userSessions = new Map();
class UserSession {
  constructor(userId) {
    this.userId = userId; this.sock = null; this.qr = null; this.status = 'disconnected';
    this.linkedPhone = null; this.alerts = []; this.messageStore = new Map();
    this.isConnecting = false; this.error = null; this.startTime = null;
    this.retryCount = 0; this.lastCloseCode = null; this.restartTimer = null;
  }
  addAlert(a) { this.alerts.unshift(a); if (this.alerts.length > 100) this.alerts.pop(); }
}
const getUserSession = (id) => {
  let s = userSessions.get(id);
  if (!s) { s = new UserSession(id); userSessions.set(id, s); }
  return s;
};

// ============ MONGO AUTH STATE ============
async function useMongoAuthState(userId) {
  const readData  = async (k) => (await BaileysAuth.findById(`${userId}:${k}`).lean())?.data;
  const writeData = async (k, v) => BaileysAuth.findByIdAndUpdate(`${userId}:${k}`, { data: v }, { upsert: true });
  const removeData = async (k) => BaileysAuth.deleteOne({ _id: `${userId}:${k}` });
  const creds = (await readData('creds')) || initAuthCreds();
  const keys = {
    get: async (type, ids) => {
      const out = {};
      await Promise.all(ids.map(async (id) => {
        let v = await readData(`${type}-${id}`);
        if (type === 'app-state-sync-key' && v) v = proto.Message.AppStateSyncKeyData.fromObject(v);
        out[id] = v;
      }));
      return out;
    },
    set: async (data) => {
      const tasks = [];
      for (const cat of Object.keys(data)) {
        for (const id of Object.keys(data[cat])) {
          const v = data[cat][id]; const k = `${cat}-${id}`;
          tasks.push(v ? writeData(k, v) : removeData(k));
        }
      }
      await Promise.all(tasks);
    },
  };
  return { state: { creds, keys }, saveCreds: () => writeData('creds', creds) };
}

// ============ WHATSAPP CONNECT ============
const FALLBACK_VERSION = [2, 3000, 1053266544];
let cachedVersion = null;

async function resolveLatestVersion() {
  if (cachedVersion) return cachedVersion;
  try {
    const fetched = await Promise.race([
      fetchLatestBaileysVersion(),
      new Promise((_, rej) => setTimeout(() => rej(new Error('version fetch timeout')), 8000))
    ]);
    if (fetched?.version?.length === 3) {
      cachedVersion = fetched.version;
      console.log('✅ Baileys version cached:', cachedVersion.join('.'));
      return cachedVersion;
    }
  } catch (e) {}
  cachedVersion = FALLBACK_VERSION;
  console.log('⚠️ Using fallback Baileys version:', cachedVersion.join('.'));
  return cachedVersion;
}

async function connectUserWhatsApp(userId) {
  const session = getUserSession(userId);
  if (session.isConnecting || session.status === 'connected') return;
  if (session.restartTimer) { clearTimeout(session.restartTimer); session.restartTimer = null; }

  if (session.sock) {
    try { await session.sock.ws.close(); } catch (e) {}
    try { session.sock.ev.removeAllListeners(); } catch (e) {}
    session.sock = null;
  }

  session.isConnecting = true;
  session.status = 'connecting';
  session.error = null;
  session.qr = null;
  session.startTime = Date.now();

  try {
    if (mongoose.connection.readyState !== 1) throw new Error('MongoDB غير متصل');
    const { state, saveCreds } = await useMongoAuthState(userId);
    const version = await resolveLatestVersion();

    session.sock = makeWASocket({
      version,
      auth: { creds: state.creds, keys: makeCacheableSignalKeyStore(state.keys, pino({ level: 'silent' })) },
      printQRInTerminal: false,
      logger: pino({ level: 'silent' }),
      browser: Browsers.macOS('Desktop'),
      syncFullHistory: false,
      markOnlineOnConnect: false,
      connectTimeoutMs: 45000,
      keepAliveIntervalMs: 15000,
      getMessage: async (key) => {
        const s = session.messageStore.get(storeKey(key.remoteJid, key.id));
        return s?.rawMessage || { conversation: s?.text || '' };
      },
    });

    session.sock.ev.on('creds.update', saveCreds);

    // ========== CONNECTION STATE MACHINE (single, non-nested) ==========
    session.sock.ev.on('connection.update', (upd) => {
      const { connection, lastDisconnect, qr } = upd;

      if (qr) {
        session.qr = qr;
        session.status = 'awaiting_scan';
        session.isConnecting = false;
      }

      if (connection === 'open') {
        session.status = 'connected';
        session.qr = null;
        session.isConnecting = false;
        session.retryCount = 0;
        session.lastCloseCode = null;
        session.error = null;
        session.linkedPhone = (session.sock.user?.id || '').split(':')[0].split('@')[0] || null;
        console.log(`✅ [${userId}] Connected: ${session.linkedPhone}`);
      }

      if (connection === 'close') {
        const code = new Boom(lastDisconnect?.error)?.output?.statusCode;
        session.isConnecting = false;
        session.qr = null;
        session.lastCloseCode = code;

        // 1) 500 (badSession) — retry 3x before clearing
        if (code === 500) {
          session.error = null;
          if (session.retryCount < 3) {
            session.retryCount++;
            session.status = 'connecting';
            console.log(`[WA] Bad session (500) for ${userId}. Retrying ${session.retryCount}/3...`);
            session.restartTimer = setTimeout(() => connectUserWhatsApp(userId).catch(() => {}), 3000);
          } else {
            session.status = 'needs_reauth';
            session.error = 'جلسة تالفة (500) بعد 3 محاولات — يرجى مسح الجلسة';
            BaileysAuth.deleteMany({ _id: { $regex: `^${userId}:` } }).catch(() => {});
          }
        }
        // 2) 515 (restartRequired) — expected right after QR scan
        else if (code === DisconnectReason.restartRequired || code === 515) {
          session.status = 'connecting';
          session.error = null;
          session.restartTimer = setTimeout(() => connectUserWhatsApp(userId).catch(() => {}), 1500);
        }
        // 3) 401 (loggedOut) — manual re-link required
        else if (code === DisconnectReason.loggedOut || code === 401) {
          session.status = 'needs_reauth';
          session.error = 'تم تسجيل الخروج — أعد الربط';
          BaileysAuth.deleteMany({ _id: { $regex: `^${userId}:` } }).catch(() => {});
        }
        // 4) Transient network errors — limited retry
        else if (session.retryCount < 3 && (code === 408 || code === 503 || code === 428)) {
          session.retryCount++;
          session.status = 'connecting';
          session.error = null;
          session.restartTimer = setTimeout(() => connectUserWhatsApp(userId).catch(() => {}), 3000);
        }
        // 5) Final failure
        else {
          session.status = 'failed';
          session.error = `انقطع الاتصال (كود: ${code || 'unknown'})`;
        }
      }
    });

    // ==========================================
    // Incoming messages & encrypted edits (upsert)
    // ==========================================
    session.sock.ev.on('messages.upsert', async ({ messages, type }) => {
      if (type !== 'notify') return;
      for (const msg of messages) {
        try {
          // 1. New encrypted edit
          if (msg.message?.secretEncryptedMessage?.secretEncType === proto.Message.SecretEncryptedMessage.SecretEncType.MESSAGE_EDIT) {
            const targetKey = msg.message.secretEncryptedMessage.targetMessageKey;
            if (!targetKey || !targetKey.id) continue;
            const stored = session.messageStore.get(storeKey(targetKey.remoteJid, targetKey.id));
            if (!stored || !stored.messageSecret) continue;
            const newText = extractText(msg.message.secretEncryptedMessage.editedMessage?.message);
            if (newText) {
              const now = new Date();
              session.addAlert({ id: `${targetKey.id}_edit_${Date.now()}`, type: 'EDITED', sender: `${stored.senderName} • ${stored.senderPhone}`, messageText: `من: ${stored.text}\nإلى: ${newText}`, timeText: formatTime(now), timestamp: Date.now() });
              const replyText = `🚫 *تم تعديل رسالة*\n\n📱 *المرسل:* ${stored.senderPhone}\n✉ *قبل:* ${stored.text}\n📝 *بعد:* ${newText}\n🕒 ${formatDate(now)} — ${formatTime(now)}`;
              await session.sock.sendMessage(targetKey.remoteJid, { text: replyText, mentions: stored.senderJid ? [stored.senderJid] : [] });
              stored.text = newText; session.messageStore.set(storeKey(targetKey.remoteJid, targetKey.id), stored);
            }
            continue;
          }

          // 2. Legacy edit (protocolMessage)
          if (msg.message?.protocolMessage?.type === proto.Message.ProtocolMessage.Type.MESSAGE_EDIT) {
            const p = msg.message.protocolMessage; const remoteJid = p.key?.remoteJid || msg.key.remoteJid; const originalId = p.key?.id;
            const stored = session.messageStore.get(storeKey(remoteJid, originalId));
            const newText = extractText(p.editedMessage?.message);
            if (newText && stored) {
              const now = new Date();
              session.addAlert({ id: `${originalId}_edit_${Date.now()}`, type: 'EDITED', sender: `${stored.senderName} • ${stored.senderPhone}`, messageText: `من: ${stored.text}\nإلى: ${newText}`, timeText: formatTime(now), timestamp: Date.now() });
              const replyText = `🚫 *تم تعديل رسالة*\n\n📱 *المرسل:* ${stored.senderPhone}\n✉ *قبل:* ${stored.text}\n📝 *بعد:* ${newText}`;
              await session.sock.sendMessage(remoteJid, { text: replyText, mentions: stored.senderJid ? [stored.senderJid] : [] });
              stored.text = newText; session.messageStore.set(storeKey(remoteJid, originalId), stored);
            }
            continue;
          }

          // 3. Normal messages & media
          if (msg.key.fromMe || !msg.message) continue;
          const text = extractText(msg.message); const isImage = !!msg.message.imageMessage; const isVideo = !!msg.message.videoMessage; const isAudio = !!msg.message.audioMessage;
          if (!text && !isImage && !isVideo && !isAudio) continue;

          const { jid, phone, name, isGroup, remoteJid } = getSenderInfo(msg);
          const timestamp = (msg.messageTimestamp || Date.now() / 1000) * 1000;
          let mediaPath = null; let mediaType = '';

          if (isImage || isVideo || isAudio) {
            try {
              const buffer = await downloadMediaMessage(msg, 'buffer', {}, { logger: pino({ level: 'silent' }), reuploadRequest: session.sock.updateMediaMessage });
              const mime = msg.message.imageMessage?.mimetype || msg.message.videoMessage?.mimetype || msg.message.audioMessage?.mimetype || 'application/octet-stream';
              let ext = '.bin';
              if (mime.includes('jpeg')) ext = '.jpg'; else if (mime.includes('png')) ext = '.png'; else if (mime.includes('mp4')) ext = '.mp4'; else if (mime.includes('ogg')) ext = '.ogg';
              if (isImage) { mediaType = 'image'; mediaPath = path.join(MEDIA_DIR, `${userId}_${msg.key.id}${ext}`); }
              else if (isVideo) { mediaType = 'video'; mediaPath = path.join(MEDIA_DIR, `${userId}_${msg.key.id}${ext}`); }
              else if (isAudio) { mediaType = 'audio'; mediaPath = path.join(MEDIA_DIR, `${userId}_${msg.key.id}${ext}`); }
              if (mediaPath) fs.writeFileSync(mediaPath, buffer);
            } catch (err) {}
          }

          session.messageStore.set(storeKey(remoteJid, msg.key.id), {
            text: text || (isImage ? 'صورة' : isVideo ? 'فيديو' : isAudio ? 'تسجيل صوتي' : 'ملف'),
            mediaType, mediaPath, senderJid: jid, senderPhone: phone, senderName: name, isGroup, remoteJid, timestamp,
            rawMessage: msg.message, messageSecret: msg.message.messageContextInfo?.messageSecret || null
          });
        } catch (e) { console.error(`[${userId}] upsert error:`, e.message); }
      }
    });

    // ==========================================
    // Updates stream (delete + legacy edit)
    // ==========================================
    session.sock.ev.on('messages.update', async (updates) => {
      for (const update of updates) {
        const { key, update: upd } = update;
        if (!key || !upd) continue;
        const { remoteJid, id } = key;
        const stored = session.messageStore.get(storeKey(remoteJid, id));

        // 1. Revoke
        const isRevoke = upd.messageStubType === proto.WebMessageInfo.StubType.REVOKE || (upd.message?.protocolMessage && upd.message.protocolMessage.type === proto.Message.ProtocolMessage.Type.REVOKE);
        if (isRevoke) {
          const senderName = stored?.senderName || 'غير معروف';
          const senderPhone = stored?.senderPhone || '';
          const senderJid = stored?.senderJid;
          const now = new Date();

          let mediaLabel = stored?.text || '(النص الأصلي غير متوفر)';
          if (stored?.mediaType === 'image') mediaLabel = '📷 صورة (مرفقة بالأسفل)';
          else if (stored?.mediaType === 'video') mediaLabel = '🎥 فيديو (مرفق بالأسفل)';
          else if (stored?.mediaType === 'audio') mediaLabel = '🎙️ رسالة صوتية (مرفقة بالأسفل)';

          session.addAlert({ id, type: 'DELETED', sender: `${senderName} • ${senderPhone}`, messageText: mediaLabel, timeText: formatTime(now), remoteJid, timestamp: Date.now() });

          try {
            const replyText = `❌ *تم حذف رسالة من المحادثة*\n\n📱 *المرسل:* ${senderPhone}\n👤 *الاسم:* ${senderName}\n✉ *الرسالة قبل الحذف:* ${mediaLabel}\n🕒 *التاريخ:* ${formatDate(now)} *الساعة:* ${formatTime(now)}\n\n⚠ *يرجى عدم حذف أي رسالة*`;
            if (stored?.mediaPath && fs.existsSync(stored.mediaPath)) {
              if (stored.mediaType === 'image') await session.sock.sendMessage(remoteJid, { image: { url: stored.mediaPath }, caption: replyText, mentions: senderJid ? [senderJid] : [] });
              else if (stored.mediaType === 'video') await session.sock.sendMessage(remoteJid, { video: { url: stored.mediaPath }, caption: replyText, mentions: senderJid ? [senderJid] : [] });
              else if (stored.mediaType === 'audio') { await session.sock.sendMessage(remoteJid, { text: replyText, mentions: senderJid ? [senderJid] : [] }); await session.sock.sendMessage(remoteJid, { audio: { url: stored.mediaPath }, mimetype: 'audio/ogg; codecs=opus', ptt: true }); }
              else await session.sock.sendMessage(remoteJid, { text: replyText, mentions: senderJid ? [senderJid] : [] });
            } else {
              await session.sock.sendMessage(remoteJid, { text: replyText, mentions: senderJid ? [senderJid] : [] });
            }
          } catch (e) { console.error('Reply failed', e); }

          if (stored?.mediaPath && fs.existsSync(stored.mediaPath)) fs.unlinkSync(stored.mediaPath);
          session.messageStore.delete(storeKey(remoteJid, id));
        }

        // 2. Legacy edit
        let newText = null;
        if (upd.message?.protocolMessage?.type === proto.Message.ProtocolMessage.Type.MESSAGE_EDIT) newText = extractText(upd.message.protocolMessage.editedMessage?.message);
        else if (upd.message?.editedMessage) newText = extractText(upd.message.editedMessage.message) || extractText(upd.message.editedMessage);

        if (newText) {
          const senderName = stored?.senderName || 'غير معروف';
          const senderPhone = stored?.senderPhone || '';
          const senderJid = stored?.senderJid;
          const oldText = stored?.text || '(الرسالة الأصلية غير متوفرة)';
          const now = new Date();
          session.addAlert({ id: `${id}_edit_${Date.now()}`, type: 'EDITED', sender: `${senderName} • ${senderPhone}`, messageText: `من: ${oldText}\nإلى: ${newText}`, timeText: formatTime(now), remoteJid, timestamp: Date.now() });

          try {
            const replyText = `🚫 *تم تعديل رسالة من المحادثة*\n\n📱 *المرسل:* ${senderPhone}\n👤 *الاسم:* ${senderName}\n✉ *الرسالة قبل التعديل:* ${oldText}\n📝 *بعد التعديل:* ${newText}\n🕒 *التاريخ:* ${formatDate(now)} *الساعة:* ${formatTime(now)}\n\n⚠ *لا يمكنك تعديل الرسائل بعد إرسالها*`;
            await session.sock.sendMessage(remoteJid, { text: replyText, mentions: senderJid ? [senderJid] : [] });
          } catch (e) { console.error('Edit reply failed', e); }

          if (stored) { stored.text = newText; session.messageStore.set(storeKey(remoteJid, id), stored); }
        }
      }
    });

  } catch (err) {
    session.isConnecting = false; session.status = 'failed'; session.error = err.message;
  }
}

// ============ USER ROUTES ============
app.post('/api/user/connect', isUser, (req, res) => {
  const s = getUserSession(req.user.id);
  if (s.status === 'connected') return res.json({ success: true, status: 'connected' });
  if (s.status === 'awaiting_scan') return res.json({ success: true, status: 'awaiting_scan' });
  if (s.isConnecting) return res.json({ success: true, status: 'connecting' });
  connectUserWhatsApp(req.user.id).catch(console.error);
  res.json({ success: true, status: 'connecting' });
});

app.get('/api/user/me', isUser, async (req, res) => {
  try {
    const user = await User.findById(req.user.id, '-password');
    if (!user) return res.status(404).json({ message: 'المستخدم غير موجود' });
    res.json({ user });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/user/dashboard', isUser, async (req, res) => {
  try {
    const user = await User.findById(req.user.id);
    const s = getUserSession(req.user.id);
    res.json({
      status: s.status,
      linkedPhone: s.linkedPhone,
      subscriptionEndDate: user ? user.subscriptionEndDate : null,
      alerts: s.alerts.slice(0, 50)
    });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/user/logout', isUser, async (req, res) => {
  const userId = req.user.id; const s = getUserSession(userId);
  try {
    if (s.sock) { try { await s.sock.logout(); } catch {} try { await s.sock.ws.close(); } catch {} s.sock = null; }
    await BaileysAuth.deleteMany({ _id: { $regex: `^${userId}:` } });
    s.status = 'disconnected'; s.qr = null; s.error = null; s.isConnecting = false;
    res.json({ success: true, message: 'تم مسح الجلسة' });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ============ QR STATUS ============
app.get('/api/qr/status', async (req, res) => {
  const token = req.query.token;
  if (!token) return res.status(401).json({ error: 'Missing token' });
  try {
    const d = jwt.verify(token, JWT_SECRET);
    const s = getUserSession(d.id);
    let qrDataUrl = null;
    if (s.qr) { try { qrDataUrl = await QRCode.toDataURL(s.qr, { width: 320, margin: 2 }); } catch (e) {} }
    res.json({ status: s.status, qr: qrDataUrl, error: s.error, lastCloseCode: s.lastCloseCode || null, isConnecting: s.isConnecting });
  } catch { res.status(401).json({ error: 'Invalid token' }); }
});

// ============ QR PAGE ============
app.get('/qr', (req, res) => {
  res.send(`
    <!DOCTYPE html>
    <html dir="rtl">
    <head>
      <meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>NOVENT - مسح الباركود</title>
      <style>
        body { font-family: sans-serif; text-align: center; padding: 20px; background: #121A25; margin: 0; color: #00E5FF; }
        input { padding: 12px; margin: 8px; border-radius: 8px; border: 1px solid #00E5FF; background: #1a2633; color: white; width: 80%; max-width: 300px; box-sizing: border-box; }
        button { padding: 12px 20px; background: #00E5FF; color: #121A25; border: none; border-radius: 8px; font-weight: bold; cursor: pointer; width: 80%; max-width: 300px; margin-top: 10px; }
        img { border: 4px solid #00E5FF; border-radius: 12px; box-shadow: 0 0 20px rgba(0,229,255,0.4); max-width: 90%; height: auto; margin-top: 20px; }
        .spinner { border: 4px solid rgba(0,229,255,0.3); border-top: 4px solid #00E5FF; border-radius: 50%; width: 40px; height: 40px; animation: spin 1s linear infinite; margin: 20px auto; }
        @keyframes spin { 0% { transform: rotate(0deg); } 100% { transform: rotate(360deg); } }
        .error { color: #FF747B; } .hidden { display: none !important; }
        .card { background: #1a2633; padding: 30px; border-radius: 16px; display: inline-block; width: 90%; max-width: 400px; margin-top: 20px; box-shadow: 0 10px 30px rgba(0,0,0,0.5); }
        .btn-retry { background: #FF747B; color: #fff; }
        .btn-reset { background: #82938F; color: #fff; margin-top: 10px; }
        .code { color: #82938F; font-size: 12px; margin-top: 8px; }
      </style>
    </head>
    <body>
      <h2 style="letter-spacing:2px; font-size: 18px;">NOVENT AETHER</h2>
      <div id="login-section" class="card hidden">
        <h3>تسجيل الدخول للربط</h3>
        <input type="text" id="phone" placeholder="رقم الهاتف" />
        <input type="password" id="password" placeholder="كلمة المرور" />
        <button onclick="login()">دخول وعرض الباركود</button>
        <p id="login-error" class="error" style="font-size:13px; margin-top:15px;"></p>
      </div>
      <div id="qr-section" class="hidden">
        <div id="content"><div class="spinner"></div><p>جاري التهيئة...</p></div>
      </div>
      <script>
        let token = new URLSearchParams(location.search).get('token');
        let interval = null;
        function showLogin() { document.getElementById('login-section').classList.remove('hidden'); document.getElementById('qr-section').classList.add('hidden'); }
        async function showQR() {
          document.getElementById('login-section').classList.add('hidden');
          document.getElementById('qr-section').classList.remove('hidden');
          document.getElementById('content').innerHTML = '<div class="spinner"></div><p>جاري التهيئة...</p>';
          try { await fetch('/api/user/connect', { method: 'POST', headers: { 'Authorization': 'Bearer ' + token } }); } catch (e) {}
          checkStatus(); if (interval) clearInterval(interval); interval = setInterval(checkStatus, 3000);
        }
        async function login() {
          const phone = document.getElementById('phone').value;
          const password = document.getElementById('password').value;
          const err = document.getElementById('login-error'); err.textContent = '';
          try {
            const res = await fetch('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ phone, password }) });
            const data = await res.json();
            if (res.ok && data.token) {
              token = data.token; localStorage.setItem('novent_token', token); history.replaceState(null, '', '?token=' + token);
              showQR();
            } else { err.textContent = data.message || 'خطأ في الدخول'; }
          } catch (e) { err.textContent = 'خطأ في الاتصال بالسيرفر'; }
        }
        async function checkStatus() {
          if (!token) return;
          try {
            const res = await fetch('/api/qr/status?token=' + token);
            const data = await res.json();
            const el = document.getElementById('content');

            if (data.status === 'connected') {
              el.innerHTML = '<h2>✅ متصل بنجاح</h2>';
              if (interval) clearInterval(interval);
            }
            else if (data.qr) {
              el.innerHTML = '<img src="' + data.qr + '" /><p style="color:#82938F;font-size:13px;margin-top:10px;">افتح واتساب ← الأجهزة المرتبطة ← ربط جهاز</p>';
            }
            else if (data.status === 'connecting' || data.isConnecting) {
              el.innerHTML = '<div class="spinner"></div><p>جاري إعادة المحاولة تلقائياً...</p><p style="color:#82938F;font-size:12px;">يرجى الانتظار دون إغلاق الصفحة</p>';
            }
            else if (data.status === 'needs_reauth' || data.status === 'failed') {
              el.innerHTML = '<h2 class="error" style="font-size:14px;">❌ ' + (data.error || 'فشل الاتصال') + '</h2><button class="btn-retry" onclick="retry()">إعادة المحاولة</button><button class="btn-reset" onclick="resetSession()">مسح الجلسة</button>';
              if (interval) clearInterval(interval);
            }
            else {
              el.innerHTML = '<div class="spinner"></div><p>انتظر يتم توليد الباركود...</p>';
            }
          } catch (e) { document.getElementById('content').innerHTML = '<p class="error">خطأ في الاتصال...</p>'; }
        }
        async function retry() { document.getElementById('content').innerHTML = '<div class="spinner"></div><p>جاري إعادة المحاولة...</p>'; try { await fetch('/api/user/connect', { method: 'POST', headers: { 'Authorization': 'Bearer ' + token } }); } catch (e) {} showQR(); }
        async function resetSession() { if (!confirm('مسح الجلسة القديمة؟')) return; document.getElementById('content').innerHTML = '<div class="spinner"></div><p>جاري المسح...</p>'; try { await fetch('/api/user/logout', { method: 'POST', headers: { 'Authorization': 'Bearer ' + token } }); } catch (e) {} showQR(); }
        if (!token) { const saved = localStorage.getItem('novent_token'); if (saved) { token = saved; history.replaceState(null, '', '?token=' + token); showQR(); } else showLogin(); } else { showQR(); }
      </script>
    </body>
    </html>
  `);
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
    const now = new Date(); const soon = new Date(now.getTime() + 7 * 24 * 60 * 60 * 1000);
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
    const { phone, days } = req.body; const n = parseInt(days, 10);
    if (!phone || !n || n < 1) return res.status(400).json({ message: 'بيانات غير صالحة' });
    const user = await User.findOne({ phone });
    if (!user) return res.status(404).json({ message: 'المستخدم غير موجود' });
    const base = user.subscriptionEndDate && user.subscriptionEndDate > new Date() ? new Date(user.subscriptionEndDate) : new Date();
    base.setDate(base.getDate() + n); user.subscriptionEndDate = base; await user.save();

    let notificationSent = false;
    const s = getUserSession(String(user._id));
    if (s.sock && s.status === 'connected') {
      let cleanPhone = user.phone.replace(/\D/g, '');
      if (cleanPhone.startsWith('0')) cleanPhone = '966' + cleanPhone.substring(1);
      try {
        await s.sock.sendMessage(cleanPhone + '@s.whatsapp.net', { text: '🎉 *تم تجديد اشتراكك*\n\nتمت إضافة *' + n + '* يوماً.\nتاريخ الانتهاء الجديد: *' + formatDate(base) + '*' });
        notificationSent = true;
      } catch (e) { console.log('Failed to send renewal message:', e.message); }
    } else {
      console.log(`⚠️ Renewal: User ${phone} is not connected to WhatsApp. Notification skipped.`);
    }
    res.json({ success: true, message: notificationSent ? 'تم التجديد وإرسال الإشعار.' : 'تم التجديد بنجاح. (المستخدم غير متصل بالواتساب، لم يتم إرسال إشعار)', newDate: base });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/admin/reset-password', isAdmin, async (req, res) => {
  try {
    const { phone, newPassword } = req.body;
    if (!phone || !newPassword || newPassword.length < 6) return res.status(400).json({ message: 'كلمة المرور 6 أحرف على الأقل' });
    const user = await User.findOne({ phone });
    if (!user) return res.status(404).json({ message: 'المستخدم غير موجود' });
    user.password = await bcrypt.hash(newPassword, 10); await user.save();
    res.json({ success: true, message: 'تم تحديث كلمة المرور' });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ✅ Secret route to clear all stuck sessions
app.get('/api/clear-sessions', async (req, res) => {
  await BaileysAuth.deleteMany({});
  res.json({ success: true, message: '✅ تم مسح جميع الجلسات.' });
});

app.get('/api/health', (req, res) => res.json({ ok: true, uptime: Math.floor(process.uptime()), mongo: mongoose.connection.readyState === 1 }));

app.listen(PORT, () => {
  console.log('🚀 NOVENT V25.9 (Full) running on port ' + PORT);
});
