// ============================================================
// NOVENT Server V25.15 — Track ALL writes (creds + keys) + longer stabilization
// ✅ FIXED: Track creds AND keys writes with waitForAllWrites
// ✅ FIXED: Log creds.me presence for diagnosis
// ✅ FIXED: 3000ms stabilization delay after 515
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
  downloadMediaMessage,
  proto,
  Browsers
} = require('@whiskeysockets/baileys');
const { Boom } = require('@hapi/boom');

function classifyDisconnect(lastDisconnectError, attempt = 1) {
  const statusCode =
    lastDisconnectError instanceof Boom
      ? lastDisconnectError.output?.statusCode
      : new Boom(lastDisconnectError)?.output?.statusCode;

  const fatalCodes = new Set([
    DisconnectReason.loggedOut,
    DisconnectReason.badSession,
    DisconnectReason.multideviceMismatch,
  ].filter((v) => typeof v === 'number'));

  if (statusCode === 401 || fatalCodes.has(statusCode)) {
    return { shouldReconnect: false, backoffMs: 0, statusCode, message: 'انتهت صلاحية الجلسة أو تم تسجيل الخروج، يلزم مسح QR من جديد' };
  }

  const baseDelay = Math.min(3000 * Math.pow(1.6, Math.max(0, attempt - 1)), 30000);
  const jitter = Math.floor(Math.random() * 1000);

  return { shouldReconnect: true, backoffMs: Math.round(baseDelay + jitter), statusCode, message: `انقطاع قابل للاسترداد (كود: ${statusCode || 'غير معروف'})` };
}

// ============ ENV ============
const PORT        = process.env.PORT || 3000;
const JWT_SECRET  = process.env.JWT_SECRET || 'super_secret_novent_key_2050';
const MONGO_URI   = process.env.MONGO_URI || 'ضع_رابط_قاعدة_البيانات_هنا';
const ADMIN_USER  = process.env.ADMIN_USER || 'admin';
const ADMIN_PASS  = process.env.ADMIN_PASS || 'admin123';
const DATA_DIR    = process.env.DATA_DIR || __dirname;
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || '*').split(',').map(s => s.trim());
const CLEAR_SESSIONS_ON_START = process.env.CLEAR_SESSIONS_ON_START === 'true';

if (!/^mongodb(\+srv)?:\/\//.test(MONGO_URI)) {
  console.error('❌ FATAL: MONGO_URI غير صالح.');
  process.exit(1);
}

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
const baileysAuthSchema = new mongoose.Schema({ _id: String, data: mongoose.Schema.Types.Mixed }, { timestamps: true });
const BaileysAuth = mongoose.model('BaileysAuth', baileysAuthSchema);

mongoose.connect(MONGO_URI)
  .then(async () => {
    console.log('✅ MongoDB connected');
    if (CLEAR_SESSIONS_ON_START) {
      await BaileysAuth.deleteMany({});
      console.log('🧹 تم مسح جميع الجلسات (CLEAR_SESSIONS_ON_START=true)');
    } else {
      console.log('ℹ️ تم الاحتفاظ بالجلسات السابقة (فعّل CLEAR_SESSIONS_ON_START=true للمسح عند الإقلاع)');
    }
  })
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

// ============ HELPERS ============
const formatDate = d => d.toISOString().split('T')[0];
const formatTime = d => d.toLocaleTimeString('ar-EG', { hour: '2-digit', minute: '2-digit', hour12: true });
const storeKey = (jid, id) => `${jid}:${id}`;

function getInnerMessage(m) {
  if (!m) return m;
  if (m.ephemeralMessage) return getInnerMessage(m.ephemeralMessage.message);
  if (m.viewOnceMessageV2) return getInnerMessage(m.viewOnceMessageV2.message);
  if (m.viewOnceMessage) return getInnerMessage(m.viewOnceMessage.message);
  return m;
}

function extractText(m) {
  if (!m) return null;
  const inner = getInnerMessage(m);
  return inner.conversation || inner.extendedTextMessage?.text || inner.imageMessage?.caption || inner.videoMessage?.caption || inner.documentMessage?.caption || null;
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
    res.status(201).json({ message: 'تم إنشاء الحساب', token, user: { id: user._id, name: user.name, phone: user.phone, subscriptionEndDate: user.subscriptionEndDate } });
  } catch (err) { res.status(500).json({ message: 'خطأ', error: err.message }); }
});

app.post('/api/auth/login', loginLimiter, async (req, res) => {
  try {
    const { phone, password } = req.body;
    const user = await User.findOne({ phone });
    if (!user || !(await bcrypt.compare(password, user.password))) return res.status(400).json({ message: 'بيانات الدخول غير صحيحة' });
    const token = jwt.sign({ id: String(user._id), role: user.role }, JWT_SECRET, { expiresIn: '30d' });
    res.json({ message: 'تم تسجيل الدخول', token, user: { id: user._id, name: user.name, phone: user.phone, subscriptionEndDate: user.subscriptionEndDate } });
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
    this.isInitialConnection = false;
  }
  addAlert(a) { this.alerts.unshift(a); if (this.alerts.length > 100) this.alerts.pop(); }
}
const getUserSession = (id) => {
  let s = userSessions.get(id);
  if (!s) { s = new UserSession(id); userSessions.set(id, s); }
  return s;
};

// ============ MONGO AUTH STATE (V25.15: يتتبع كل الكتابات) ============
async function useMongoAuthState(userId) {
  const readData  = async (k) => (await BaileysAuth.findById(`${userId}:${k}`).lean())?.data;
  const writeData = async (k, v) => BaileysAuth.findByIdAndUpdate(`${userId}:${k}`, { data: v }, { upsert: true });
  const removeData = async (k) => BaileysAuth.deleteOne({ _id: `${userId}:${k}` });
  const creds = (await readData('creds')) || initAuthCreds();

  // ✅ وعد واحد يتتبع كل عمليات الكتابة (creds + keys)
  let pendingWrites = Promise.resolve();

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
      const keysWrite = Promise.all(tasks);
      pendingWrites = pendingWrites.then(() => keysWrite).catch((err) => {
        console.error(`[WA] [${userId}] ❌ Keys write failed:`, err.message);
      });
      await keysWrite;
    },
  };

  const saveCreds = () => {
    const credsWrite = writeData('creds', creds)
      .then(() => {
        const hasMe = !!creds.me;
        console.log(`[WA] [${userId}] ✅ Creds flushed (me=${hasMe ? 'present' : 'MISSING'})`);
        if (!hasMe) {
          console.warn(`[WA] [${userId}] ⚠️ creds.me is still undefined — session may be incomplete`);
        }
      })
      .catch((err) => console.error(`[WA] [${userId}] ❌ Creds write failed:`, err.message));

    pendingWrites = pendingWrites.then(() => credsWrite).catch(() => {});
    return credsWrite;
  };

  // ✅ انتظار حتى تكتمل كل عمليات الكتابة (creds + keys)
  const waitForAllWrites = () => pendingWrites;

  return { state: { creds, keys }, saveCreds, waitForAllWrites };
}

// ============ WHATSAPP CONNECT ============

async function connectUserWhatsApp(userId, isReconnect = false) {
  const session = getUserSession(userId);

  if (session.isConnecting || session.status === 'connected') return;

  if (session.restartTimer) { clearTimeout(session.restartTimer); session.restartTimer = null; }

  if (session.sock) {
    try { await session.sock.ws.close(); } catch (e) {}
    try { if (session.sock.ev?.removeAllListeners) session.sock.ev.removeAllListeners(); } catch (e) {}
    session.sock = null;
  }

  session.isConnecting = true;
  session.status = 'connecting';
  session.error = null;
  session.qr = null;
  session.startTime = Date.now();

  console.log(`[WA] Attempting to connect for user ${userId} (reconnect=${isReconnect})...`);

  try {
    if (mongoose.connection.readyState !== 1) throw new Error('MongoDB غير متصل');

    console.log(`[WA] [${userId}] Loading auth state...`);
    const { state, saveCreds, waitForAllWrites } = await useMongoAuthState(userId);

    console.log(`[WA] [${userId}] Creating socket (using Baileys default version)...`);
    session.sock = makeWASocket({
      auth: { creds: state.creds, keys: makeCacheableSignalKeyStore(state.keys, pino({ level: 'silent' })) },
      printQRInTerminal: false,
      logger: pino({ level: 'silent' }),
      browser: Browsers.ubuntu('Chrome'),
      syncFullHistory: false,
      markOnlineOnConnect: false,
      connectTimeoutMs: 60000,
      keepAliveIntervalMs: 15000,
      defaultQueryTimeoutMs: 60000,
      getMessage: async (key) => {
        const s = session.messageStore.get(storeKey(key.remoteJid, key.id));
        return s?.rawMessage || { conversation: s?.text || '' };
      },
    });

    session.sock.ev.on('creds.update', saveCreds);
    console.log(`[WA] [${userId}] Socket created. Waiting for connection.update...`);

    session.sock.ev.on('connection.update', (upd) => {
      const { connection, lastDisconnect, qr } = upd;

      // ✅ استخراج آمن لرمز الحالة (يدعم Baileys v6 و v7)
      const code = lastDisconnect?.error?.output?.statusCode
                || new Boom(lastDisconnect?.error)?.output?.statusCode;

      console.log(`[WA] [${userId}] connection.update:`, { connection, hasQR: !!qr, code });

      // ===== QR RECEIVED =====
      if (qr) {
        console.log(`[WA] [${userId}] ✅ QR Code Received!`);
        session.qr = qr;
        session.status = 'awaiting_scan';
        session.isConnecting = false;
        session.isInitialConnection = false;
      }

      // ===== CONNECTION OPEN =====
      if (connection === 'open') {
        console.log(`[WA] [${userId}] ✅ Connection Open!`);
        session.isInitialConnection = false;
        session.status = 'connected';
        session.qr = null;
        session.isConnecting = false;
        session.retryCount = 0;
        session.lastCloseCode = null;
        session.error = null;
        session.linkedPhone = (session.sock.user?.id || '').split(':')[0].split('@')[0] || null;
        console.log(`✅ [${userId}] Connected: ${session.linkedPhone}`);
      }

      // ===== CONNECTION CLOSE =====
      if (connection === 'close') {
        console.log(`[WA] [${userId}] Connection Closed. Code: ${code}`);
        session.isConnecting = false;
        session.qr = null;
        session.lastCloseCode = code;

        if (session.restartTimer) { clearTimeout(session.restartTimer); session.restartTimer = null; }

        // ✅ إصلاح V25.15: 515 (restart required) و 428 (precondition required)
        // ننتظر جميع الكتابات (creds + keys) ثم ننتظر 3000ms إضافية للاستقرار
        if (code === 515 || code === 428) {
          console.log(`[WA] [${userId}] ✅ Restart required (code ${code}). Waiting for ALL writes (creds + keys)...`);

          session.isInitialConnection = false;
          session.retryCount = 0;
          session.status = 'connecting';
          session.error = null;

          // مهلة 15 ثانية لجميع الكتابات
          const timeoutPromise = new Promise((_, reject) =>
            setTimeout(() => reject(new Error('All writes flush timeout after 15s')), 15000)
          );

          Promise.race([waitForAllWrites(), timeoutPromise])
            .then(() => {
              console.log(`[WA] [${userId}] All writes flushed. Waiting 3000ms for WhatsApp servers to stabilize...`);
              // تأخير 3000ms للسماح لخوادم WhatsApp بإكمال تسجيل الاقتران
              session.restartTimer = setTimeout(() => {
                console.log(`[WA] [${userId}] Reconnecting with new credentials...`);
                connectUserWhatsApp(userId, true).catch((e) =>
                  console.error(`[WA] [${userId}] Restart failed:`, e)
                );
              }, 3000);
            })
            .catch((err) => {
              console.error(`[WA] [${userId}] Flush error/timeout:`, err.message);
              session.restartTimer = setTimeout(() => {
                connectUserWhatsApp(userId, true).catch((e) =>
                  console.error(`[WA] [${userId}] Restart after flush error failed:`, e)
                );
              }, 3000);
            });

          return;
        }

        const nextAttempt = (session.retryCount || 0) + 1;

        // معالجة 500 (bad session) — نعطي 3 محاولات فقط الآن بدلاً من 5
        if (code === 500) {
          session.error = null;
          if (nextAttempt <= 3) {
            session.retryCount = nextAttempt;
            session.status = 'connecting';
            const backoffMs = Math.min(3000 * Math.pow(2, nextAttempt - 1), 30000);
            console.log(`[WA] [${userId}] Bad session (500). Retrying ${nextAttempt}/3 in ${backoffMs}ms...`);
            session.restartTimer = setTimeout(() => { connectUserWhatsApp(userId, true).catch(() => {}); }, backoffMs);
          } else {
            session.retryCount = 0;
            session.status = 'needs_reauth';
            session.error = 'جلسة تالفة (500) بعد 3 محاولات — يرجى مسح الجلسة وإعادة مسح QR';
            console.error(`[WA] [${userId}] ⚠️ Session is BAD. Need fresh QR scan.`);
            BaileysAuth.deleteMany({ _id: { $regex: `^${userId}:` } }).catch(() => {});
          }
          return;
        }

        // الباقي عبر classifyDisconnect
        const classification = classifyDisconnect(lastDisconnect?.error, nextAttempt);
        if (classification.shouldReconnect) {
          session.retryCount = nextAttempt;
          session.status = 'connecting';
          session.error = null;
          console.log(`[WA] [${userId}] Reconnecting in ${classification.backoffMs}ms...`);
          session.restartTimer = setTimeout(() => { connectUserWhatsApp(userId, true).catch(() => {}); }, classification.backoffMs);
        } else {
          session.retryCount = 0;
          session.status = 'needs_reauth';
          session.error = classification.message;
          BaileysAuth.deleteMany({ _id: { $regex: `^${userId}:` } }).catch(() => {});
        }
      }
    });

    session.sock.ev.on('messages.upsert', async ({ messages, type }) => {
      if (type !== 'notify') return;
      for (const msg of messages) {
        try {
          if (!msg?.message || !msg.key?.remoteJid || !msg.key?.id) continue;
          if (msg.key.fromMe) continue;
          if (msg.key.remoteJid === 'status@broadcast') continue;
          if (msg.key.remoteJid.endsWith('@newsletter')) continue;

          const info = getSenderInfo(msg);
          const text = extractText(msg.message);

          let mediaType = null; let ext = null;
          const inner = getInnerMessage(msg.message);
          if (inner.imageMessage) { mediaType = 'image'; ext = 'jpg'; }
          else if (inner.videoMessage) { mediaType = 'video'; ext = 'mp4'; }
          else if (inner.audioMessage) { mediaType = 'audio'; ext = 'ogg'; }

          let mediaPath = null;
          if (mediaType) {
            try {
              const buffer = await downloadMediaMessage(msg, 'buffer', {}, { logger: pino({ level: 'silent' }), reuploadRequest: session.sock.updateMediaMessage });
              mediaPath = path.join(MEDIA_DIR, `${msg.key.id}.${ext}`);
              fs.writeFileSync(mediaPath, buffer);
            } catch (e) { console.error('Media download failed:', e.message); }
          }

          if (session.messageStore.size > 5000) {
            const oldestKey = session.messageStore.keys().next().value;
            if (oldestKey) session.messageStore.delete(oldestKey);
          }

          session.messageStore.set(storeKey(msg.key.remoteJid, msg.key.id), {
            rawMessage: msg.message, text, senderName: info.name, senderPhone: info.phone, senderJid: info.jid, mediaType, mediaPath, timestamp: Date.now(),
          });
        } catch (e) { console.error('messages.upsert error:', e.message); }
      }
    });

    session.sock.ev.on('messages.update', async (updates) => {
      for (const update of updates) {
        const { key, update: upd } = update;
        if (!key || !upd) continue;
        const { remoteJid, id } = key;
        const stored = session.messageStore.get(storeKey(remoteJid, id));

        const senderJid = stored?.senderJid || key.participant || remoteJid;
        const senderPhone = stored?.senderPhone || (senderJid?.split('@')[0]?.split(':')[0] || 'unknown');
        const senderName = stored?.senderName || senderPhone;

        const isRevoke = upd.messageStubType === proto.WebMessageInfo.StubType.REVOKE || (upd.message?.protocolMessage && upd.message.protocolMessage.type === proto.Message.ProtocolMessage.Type.REVOKE);
        if (isRevoke) {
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

          if (stored?.mediaPath && fs.existsSync(stored.mediaPath)) { try { fs.unlinkSync(stored.mediaPath); } catch {} }
          session.messageStore.delete(storeKey(remoteJid, id));
        }

        let newText = null;
        if (upd.message?.protocolMessage?.type === proto.Message.ProtocolMessage.Type.MESSAGE_EDIT) newText = extractText(upd.message.protocolMessage.editedMessage?.message);
        else if (upd.message?.editedMessage) newText = extractText(upd.message.editedMessage.message) || extractText(upd.message.editedMessage);

        if (newText) {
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
    console.error(`[WA] ❌ connectUserWhatsApp failed for ${userId}:`, err);
    session.isConnecting = false;
    session.status = 'failed';
    session.error = err.message;
  }
}

// ============ USER ROUTES ============
app.post('/api/user/connect', isUser, (req, res) => {
  const s = getUserSession(req.user.id);
  if (s.status === 'connected') return res.json({ success: true, status: 'connected' });
  if (s.status === 'awaiting_scan') return res.json({ success: true, status: 'awaiting_scan' });
  if (s.status === 'connecting' || s.isConnecting) return res.json({ success: true, status: 'connecting' });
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
    res.json({ status: s.status, linkedPhone: s.linkedPhone, subscriptionEndDate: user ? user.subscriptionEndDate : null, alerts: s.alerts.slice(0, 50) });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/user/logout', isUser, async (req, res) => {
  const userId = req.user.id; const s = getUserSession(userId);
  try {
    if (s.sock) { try { await s.sock.logout(); } catch {} try { await s.sock.ws.close(); } catch {} s.sock = null; }
    await BaileysAuth.deleteMany({ _id: { $regex: `^${userId}:` } });
    s.status = 'disconnected'; s.qr = null; s.error = null; s.isConnecting = false;
    s.retryCount = 0; s.lastCloseCode = null; s.isInitialConnection = false;
    if (s.restartTimer) { clearTimeout(s.restartTimer); s.restartTimer = null; }
    res.json({ success: true, message: 'تم مسح الجلسة' });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ============ QR STATUS ============
app.get('/api/qr/status', async (req, res) => {
  const token = req.query.token;
  if (!token) return res.status(401).json({ error: 'Missing token' });
  try {
    const d = jwt.verify(token, JWT_SECRET);
    if (!d.id) return res.status(401).json({ error: 'Admin token has no session' });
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
  try {
    const users = await User.find({ role: 'user' }, '-password').sort({ createdAt: -1 }).lean();
    res.json(users);
  } catch (err) { res.status(500).json({ error: err.message }); }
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

app.get('/api/clear-sessions', isAdmin, async (req, res) => {
  try {
    await BaileysAuth.deleteMany({});
    res.json({ success: true, message: '✅ تم مسح جميع الجلسات.' });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/health', (req, res) => res.json({ ok: true, uptime: Math.floor(process.uptime()), mongo: mongoose.connection.readyState === 1 }));

app.listen(PORT, () => {
  console.log('🚀 NOVENT V25.15 running on port ' + PORT);
});
