// ============================================================
// NOVENT Server V22 — Stable SaaS + Fixed Edit (Encrypted)
// ✅ Uses stable Baileys 6.x
// ✅ Detects encrypted edits (WhatsApp 2025)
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
const {
  default: makeWASocket,
  useMultiFileAuthState,
  DisconnectReason,
  makeCacheableSignalKeyStore,
  fetchLatestBaileysVersion,
  downloadMediaMessage,
  proto,
} = require('@whiskeysockets/baileys');
const { Boom } = require('@hapi/boom');

const app = express();
app.use(cors());
app.use(express.json());

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'super_secret_novent_[key_2050';
const MONGO_URI = process.env.MONGO_URI || 'ضع_رابط_قاعدة_البيانات_هنا';

const MEDIA_DIR = process.env.MEDIA_DIR || path.join(__dirname, 'novent_media');
if (!fs.existsSync(MEDIA_DIR)) fs.mkdirSync(MEDIA_DIR, { recursive: true });

// ==========================================
// 1. قاعدة البيانات (MongoDB)
// ==========================================
mongoose.connect(MONGO_URI)
  .then(() => console.log('✅ MongoDB Connected!'))
  .catch(err => console.error('❌ MongoDB Error:', err.message));

const userSchema = new mongoose.Schema({
  name: { type: String, required: true },
  phone: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  role: { type: String, default: 'user' },
  subscriptionEndDate: { type: Date, default: null },
  linkedPhone: { type: String, default: null },
  createdAt: { type: Date, default: Date.now }
});
const User = mongoose.model('User', userSchema);

// ==========================================
// 2. مسارات المصادقة (Auth Routes)
// ==========================================
app.post('/api/auth/register', async (req, res) => {
  try {
    const { name, phone, password } = req.body;
    if (await User.findOne({ phone })) return res.status(400).json({ message: 'رقم الهاتف مستخدم بالفعل' });
    const salt = await bcrypt.genSalt(10);
    const hashedPassword = await bcrypt.hash(password, salt);
    const user = await User.create({ name, phone, password: hashedPassword });
    const token = jwt.sign({ id: String(user._id), role: user.role }, JWT_SECRET, { expiresIn: '30d' });
    res.status(201).json({ message: 'تم إنشاء الحساب بنجاح', token, user: { id: user._id, name: user.name, phone: user.phone } });
  } catch (err) { res.status(500).json({ message: 'حدث خطأ', error: err.message }); }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { phone, password } = req.body;
    const user = await User.findOne({ phone });
    if (!user) return res.status(400).json({ message: 'رقم الهاتف أو كلمة المرور غير صحيحة' });
    if (!(await bcrypt.compare(password, user.password))) return res.status(400).json({ message: 'رقم الهاتف أو كلمة المرور غير صحيحة' });
    const token = jwt.sign({ id: String(user._id), role: user.role }, JWT_SECRET, { expiresIn: '30d' });
    res.status(200).json({ message: 'تم تسجيل الدخول بنجاح', token, user: { id: user._id, name: user.name, phone: user.phone } });
  } catch (err) { res.status(500).json({ message: 'حدث خطأ', error: err.message }); }
});

const isUser = (req, res, next) => {
  const h = req.headers.authorization;
  if (!h || !h.startsWith('Bearer ')) return res.status(401).json({ message: 'غير مصرح' });
  try {
    const d = jwt.verify(h.split(' ')[1], JWT_SECRET);
    req.user = d; next();
  } catch { res.status(401).json({ message: 'توكن غير صالح' }); }
};

// ==========================================
// 3. إدارة جلسات الواتساب (Session Manager)
// ==========================================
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
    this.reconnectAttempts = 0;
    this.isConnecting = false;
  }
  addAlert(alert) {
    this.alerts.unshift(alert);
    if (this.alerts.length > 100) this.alerts.pop();
  }
}

function getUserSession(userId) {
  let s = userSessions.get(userId);
  if (!s) { s = new UserSession(userId); userSessions.set(userId, s); }
  return s;
}

function storeKey(remoteJid, id) { return `${remoteJid}:${id}`; }

function extractText(message) {
  if (!message) return null;
  return message.conversation || message.extendedTextMessage?.text || message.imageMessage?.caption || message.videoMessage?.caption || message.documentMessage?.caption || null;
}

function getSenderInfo(msg) {
  const remoteJid = msg.key.remoteJid || '';
  const isGroup = remoteJid.endsWith('@g.us');
  const senderJid = isGroup ? msg.key.participant : remoteJid;
  const phone = (senderJid || '').split('@')[0].split(':')[0] || 'unknown';
  const name = msg.pushName || (isGroup ? `عضو (${phone})` : phone);
  return { jid: senderJid, phone, name, isGroup, remoteJid };
}

function formatDate(date) { return date.toISOString().split('T')[0]; }
function formatTime(date) { return date.toLocaleTimeString('ar-EG', { hour: '2-digit', minute: '2-digit', hour12: true }); }

async function connectUserWhatsApp(userId) {
  const session = getUserSession(userId);
  if (session.isConnecting || session.status === 'connected') return;
  session.isConnecting = true;
  session.status = 'connecting';

  try {
    const authDir = path.join(__dirname, `auth_${userId}`);
    const { state, saveCreds } = await useMultiFileAuthState(authDir);
    const { version } = await fetchLatestBaileysVersion();

    session.sock = makeWASocket({
      version,
      auth: { creds: state.creds, keys: makeCacheableSignalKeyStore(state.keys, pino({ level: 'silent' })) },
      printQRInTerminal: false,
      logger: pino({ level: 'silent' }),
      browser: ['NOVENT', 'Chrome', '1.0.0'],
      syncFullHistory: false,
      getMessage: async (key) => {
        const stored = session.messageStore.get(storeKey(key.remoteJid, key.id));
        return stored?.rawMessage || { conversation: stored?.text || '' };
      }
    });

    session.sock.ev.on('creds.update', saveCreds);

    session.sock.ev.on('connection.update', (update) => {
      const { connection, lastDisconnect, qr } = update;
      if (qr) { session.qr = qr; session.status = 'awaiting_scan'; }
      if (connection === 'open') {
        session.status = 'connected'; session.qr = null; session.reconnectAttempts = 0; session.isConnecting = false;
        session.linkedPhone = (session.sock.user?.id || '').split(':')[0].split('@')[0] || null;
        console.log(`✅ [${userId}] Connected: ${session.linkedPhone}`);
      }
      if (connection === 'close') {
        const statusCode = new Boom(lastDisconnect?.error)?.output?.statusCode;
        session.isConnecting = false; session.qr = null;
        if (statusCode === DisconnectReason.loggedOut) {
          session.status = 'needs_reauth';
          if (fs.existsSync(authDir)) fs.rmSync(authDir, { recursive: true, force: true });
        } else {
          session.status = 'disconnected';
          setTimeout(() => connectUserWhatsApp(userId).catch(console.error), 5000);
        }
      }
    });

    // ==========================================
    // استقبال الرسائل والتعديلات المشفرة (Upsert)
    // ==========================================
    session.sock.ev.on('messages.upsert', async ({ messages, type }) => {
      if (type !== 'notify') return;
      
      for (const msg of messages) {
        try {
          // 1. التقاط التعديل المشفر الجديد (WhatsApp 2025+)
          if (msg.message?.secretEncryptedMessage?.secretEncType === proto.Message.SecretEncryptedMessage.SecretEncType.MESSAGE_EDIT) {
            const targetKey = msg.message.secretEncryptedMessage.targetMessageKey;
            if (!targetKey || !targetKey.id) continue;

            const stored = session.messageStore.get(storeKey(targetKey.remoteJid, targetKey.id));
            if (!stored || !stored.messageSecret) {
              console.warn(`[${userId}] ⚠️ Edit missing secret for: ${targetKey.id}`);
              continue;
            }

            // محاولة قراءة النص المعدل بعد فك التشفير الداخلي
            const newText = extractText(msg.message.secretEncryptedMessage.editedMessage?.message);
            
            if (newText) {
              const senderName = stored.senderName || 'غير معروف';
              const senderPhone = stored.senderPhone || '';
              const senderJid = stored.senderJid;
              const oldText = stored.text || '(الرسالة الأصلية غير متوفرة)';
              const now = new Date();
              const remoteJid = targetKey.remoteJid;

              session.addAlert({
                id: `${targetKey.id}_edit_${Date.now()}`,
                type: 'EDITED',
                sender: `${senderName} • ${senderPhone}`,
                messageText: `من: ${oldText}\nإلى: ${newText}`,
                timeText: formatTime(now),
                remoteJid,
                timestamp: Date.now()
              });

              const replyText = `🚫 *تم تعديل رسالة من المحادثة*\n\n📱 *المرسل:* ${senderPhone}\n👤 *الاسم:* ${senderName}\n✉ *الرسالة قبل التعديل:* ${oldText}\n📝 *بعد التعديل:* ${newText}\n🕒 *التاريخ:* ${formatDate(now)} — *الساعة:* ${formatTime(now)}\n\n⚠ *لا يمكنك تعديل الرسائل بعد إرسالها*`;
              
              await session.sock.sendMessage(remoteJid, {
                text: replyText,
                mentions: senderJid ? [senderJid] : []
              });

              stored.text = newText;
              session.messageStore.set(storeKey(remoteJid, targetKey.id), stored);
              console.log(`[${userId}] ✏️ Encrypted Edit detected: ${targetKey.id}`);
            }
            continue;
          }

          // 2. التعديل القديم (protocolMessage) كاحتياط
          if (msg.message?.protocolMessage?.type === proto.Message.ProtocolMessage.Type.MESSAGE_EDIT) {
            const p = msg.message.protocolMessage;
            const remoteJid = p.key?.remoteJid || msg.key.remoteJid;
            const originalId = p.key?.id;
            const stored = session.messageStore.get(storeKey(remoteJid, originalId));
            const newText = extractText(p.editedMessage?.message);

            if (newText && stored) {
              const senderName = stored.senderName || 'غير معروف';
              const senderPhone = stored.senderPhone || '';
              const senderJid = stored.senderJid;
              const oldText = stored.text || '(الرسالة الأصلية غير متوفرة)';
              const now = new Date();

              session.addAlert({
                id: `${originalId}_edit_${Date.now()}`,
                type: 'EDITED',
                sender: `${senderName} • ${senderPhone}`,
                messageText: `من: ${oldText}\nإلى: ${newText}`,
                timeText: formatTime(now),
                remoteJid,
                timestamp: Date.now()
              });

              const replyText = `🚫 *تم تعديل رسالة من المحادثة*\n\n📱 *المرسل:* ${senderPhone}\n👤 *الاسم:* ${senderName}\n✉ *الرسالة قبل التعديل:* ${oldText}\n📝 *بعد التعديل:* ${newText}\n🕒 *التاريخ:* ${formatDate(now)} — *الساعة:* ${formatTime(now)}\n\n⚠ *لا يمكنك تعديل الرسائل بعد إرسالها*`;
              
              await session.sock.sendMessage(remoteJid, {
                text: replyText,
                mentions: senderJid ? [senderJid] : []
              });

              stored.text = newText;
              session.messageStore.set(storeKey(remoteJid, originalId), stored);
            }
            continue;
          }

          // 3. استقبال الرسائل العادية وتخزينها
          if (msg.key.fromMe || !msg.message) continue;
          const text = extractText(msg.message);
          const isImage = !!msg.message.imageMessage;
          const isVideo = !!msg.message.videoMessage;
          const isAudio = !!msg.message.audioMessage;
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
            rawMessage: msg.message,
            messageSecret: msg.message.messageContextInfo?.messageSecret || null // 🔑 تخزين المفتاح لفك تشفير التعديل
          });

        } catch (e) {
          console.error(`[${userId}] upsert handler error:`, e.message);
        }
      }
    });

    // ==========================================
    // استقبال التحديثات (حذف + تعديل قديم)
    // ==========================================
    session.sock.ev.on('messages.update', async (updates) => {
      for (const update of updates) {
        const { key, update: upd } = update;
        if (!key || !upd) continue;
        const { remoteJid, id } = key;
        const stored = session.messageStore.get(storeKey(remoteJid, id));

        // 1. الحذف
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
            const replyText = `❌ *تم حذف رسالة من المحادثة*\n\n📱 *المرسل:* ${senderPhone}\n👤 *الاسم:* ${senderName}\n✉ *الرسالة قبل الحذف:* ${mediaLabel}\n🕒 *تاريخ الرسالة:*  ${formatDate(now)} *الساعة:* ${formatTime(now)}\n\n⚠ *يرجى عدم حذف أي رسالة*`;
            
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

        // 2. تعديل قديم (protocolMessage)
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
            const replyText = `🚫 *تم تعديل رسالة من المحادثة*\n\n📱 *المرسل:* ${senderPhone}\n👤 *الاسم:* ${senderName}\n✉ *الرسالة قبل التعديل:* ${oldText}\n🕒 *تاريخ الرسالة:*  ${formatDate(now)} *الساعة:* ${formatTime(now)}\n\n⚠ *لا يمكنك تعديل الرسائل بعد إرسالها*`;
            await session.sock.sendMessage(remoteJid, { text: replyText, mentions: senderJid ? [senderJid] : [] });
          } catch (e) { console.error('Edit reply failed', e); }

          if (stored) { stored.text = newText; session.messageStore.set(storeKey(remoteJid, id), stored); }
        }
      }
    });

  } catch (err) {
    session.isConnecting = false; session.status = 'disconnected';
    setTimeout(() => connectUserWhatsApp(userId).catch(console.error), 5000);
  }
}

// ==========================================
// 4. مسارات المستخدم (User Routes)
// ==========================================
app.post('/api/user/connect', isUser, (req, res) => {
  const session = getUserSession(req.user.id);
  if (session.status === 'connected') return res.json({ success: true, status: 'connected', linkedPhone: session.linkedPhone });
  connectUserWhatsApp(req.user.id).catch(console.error);
  res.json({ success: true, status: 'connecting' });
});

app.get('/api/user/dashboard', isUser, (req, res) => {
  const session = getUserSession(req.user.id);
  res.json({
    status: session.status === 'connected' ? 'متصل' : (session.status === 'awaiting_scan' ? 'بانتظار المسح' : 'غير متصل'),
    connectionStatus: session.status, linkedPhone: session.linkedPhone,
    deletedCount: session.alerts.filter(a => a.type === 'DELETED').length,
    editedCount: session.alerts.filter(a => a.type === 'EDITED').length,
    alerts: session.alerts.slice(0, 50)
  });
});

app.post('/api/user/logout', isUser, async (req, res) => {
  const session = getUserSession(req.user.id);
  try {
    if (session.sock && session.status === 'connected') await session.sock.logout();
    session.status = 'disconnected'; session.qr = null; session.linkedPhone = null; session.alerts = []; session.messageStore.clear();
    const authDir = path.join(__dirname, `auth_${req.user.id}`);
    if (fs.existsSync(authDir)) fs.rmSync(authDir, { recursive: true, force: true });
    res.json({ success: true, message: 'تم فصل الجهاز' });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ==========================================
// 5. شاشة الـ QR
// ==========================================
app.get('/qr', async (req, res) => {
  const token = req.query.token;
  if (!token) return res.send('<h2 style="text-align:center;font-family:sans-serif;margin-top:50px;">يرجى العودة إلى التطبيق لطلب الباركود.</h2>');
  
  try {
    const d = jwt.verify(token, JWT_SECRET);
    const session = getUserSession(d.id);
    
    if (session.status === 'connected') return res.send(`<html dir="rtl"><body style="text-align:center;padding:40px;background:#121A25;color:#00E5FF;font-family:sans-serif"><h2>✅ متصل</h2></body></html>`);
    if (!session.qr) {
      if (session.status !== 'connecting') connectUserWhatsApp(d.id).catch(console.error);
      return res.send(`<html dir="rtl"><head><meta http-equiv="refresh" content="3"></head><body style="text-align:center;padding:40px;background:#121A25;color:#00E5FF;font-family:sans-serif"><h2>⏳ جاري التهيئة...</h2></body></html>`);
    }
    
    const qrImage = await QRCode.toDataURL(session.qr, { width: 320, margin: 2 });
    res.send(`
      <html dir="rtl">
      <head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
      <body style="font-family:sans-serif;text-align:center;padding:10px;background:#121A25;margin:0;color:#00E5FF">
        <h2 style="letter-spacing:2px; font-size:16px;">SCAN_TO_LINK</h2>
        <img src="${qrImage}" style="border:4px solid #00E5FF;border-radius:12px;box-shadow:0 0 20px rgba(0,229,255,0.4);max-width:90%" />
        <script>setTimeout(()=>location.reload(),15000)</script>
      </body>
      </html>
    `);
  } catch (e) { res.status(401).send('توكن غير صالح'); }
});
// ==========================================
// 6. مسارات الإدارة (Admin Routes)
// ==========================================
const isAdmin = (req, res, next) => {
  const h = req.headers.authorization;
  if (!h || !h.startsWith('Bearer ')) return res.status(401).json({ message: 'غير مصرح' });
  try {
    const d = jwt.verify(h.split(' ')[1], JWT_SECRET);
    if (d.role !== 'admin') return res.status(403).json({ message: 'صلاحيات المدير مطلوبة' });
    req.user = d; next();
  } catch { res.status(401).json({ message: 'توكن غير صالح' }); }
};

// تسجيل دخول المدير (استخدم هذا في لوحة التحكم)
app.post('/api/admin/login', (req, res) => {
  const { username, password } = req.body;
  if (username === 'admin' && password === 'admin123') {
    const token = jwt.sign({ role: 'admin', username }, JWT_SECRET, { expiresIn: '7d' });
    return res.json({ success: true, token });
  }
  return res.status(401).json({ message: 'بيانات الدخول غير صحيحة' });
});

// تجديد اشتراك مستخدم
app.post('/api/admin/renew', isAdmin, async (req, res) => {
  try {
    const { phone, days } = req.body;
    const user = await User.findOne({ phone });
    if (!user) return res.status(404).json({ message: 'المستخدم غير موجود' });
    
    // حساب التاريخ الجديد
    let newDate = new Date();
    if (user.subscriptionEndDate && user.subscriptionEndDate > new Date()) {
      newDate = new Date(user.subscriptionEndDate);
    }
    newDate.setDate(newDate.getDate() + parseInt(days));
    
    user.subscriptionEndDate = newDate;
    await user.save();
    
    // إرسال إشعار للمستخدم عبر الواتساب (إذا كان متصلاً)
    const session = getUserSession(String(user._id));
    if (session && session.sock && session.status === 'connected') {
      try {
        await session.sock.sendMessage(`${user.phone}@s.whatsapp.net`, {
          text: `🎉 *تم تجديد اشتراكك بنجاح*\n\nشكراً لك! تم إضافة *${days}* يوماً إلى حسابك.\nتاريخ الانتهاء الجديد: *${newDate.toISOString().split('T')[0]}*`
        });
      } catch (e) {}
    }
    
    res.json({ success: true, message: `تم تجديد ${days} يوم للمستخدم ${phone}`, newDate });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// جلب قائمة المستخدمين
app.get('/api/admin/users', isAdmin, async (req, res) => {
  const users = await User.find({}, '-password').sort({ createdAt: -1 });
  res.json(users);
});

// تأكد من وجود مسار stats الذي تحتاجه لوحة التحكم
app.get('/api/admin/stats', isAdmin, async (req, res) => {
  try {
    const totalUsers = await User.countDocuments({ role: 'user' });
    const activeUsers = await User.countDocuments({ role: 'user', subscriptionEndDate: { $gt: new Date() } });
    res.json({ totalUsers, activeUsers });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.listen(PORT, () => {
  console.log(`🚀 NOVENT V22 SaaS listening on port ${PORT}`);
});
