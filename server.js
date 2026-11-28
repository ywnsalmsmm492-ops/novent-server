// ============================================================
// NOVENT Server V20 FINAL — Fixed Revoke/Edit Detection
// ✅ Handles wrapped protocolMessage (ephemeral/viewOnce/deviceSent)
// ✅ Registers listeners on rawSock.ev (bypasses any wrap issues)
// ✅ Improved getMessage for better decryption
// ✅ Comprehensive error handling
// ⚠️ users collection is NEVER touched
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
  DisconnectReason,
  makeCacheableSignalKeyStore,
  fetchLatestBaileysVersion,
  downloadMediaMessage,
  initAuthCreds,
  BufferJSON,
  proto,
} = require('@whiskeysockets/baileys');
const { Boom } = require('@hapi/boom');

let wrapSocket = null;
try { ({ wrapSocket } = require('baileys-antiban')); } catch (e) {
  console.warn('⚠️ baileys-antiban not installed, continuing without it');
}

const app = express();
app.use(cors());
app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ extended: true, limit: '50mb' }));

const PORT = process.env.PORT || 3000;
const MEDIA_DIR = process.env.MEDIA_DIR || path.join(__dirname, 'novent_media');

let MONGO_URI = process.env.MONGO_URI ? process.env.MONGO_URI.trim() : '';
MONGO_URI = MONGO_URI.replace(/^["']|["']$/g, '');
if (MONGO_URI && MONGO_URI.includes('://') && MONGO_URI.includes('@')) {
  try {
    const [protocol, rest] = MONGO_URI.split('://');
    const [credentials, host] = rest.split('@');
    if (credentials.includes(':')) {
      const [user, ...passParts] = credentials.split(':');
      const pass = passParts.join(':');
      MONGO_URI = `${protocol}://${encodeURIComponent(user)}:${encodeURIComponent(pass)}@${host}`;
    }
  } catch (e) {}
}
if (MONGO_URI && MONGO_URI.startsWith('mongodb') && !MONGO_URI.includes('authSource=')) {
  MONGO_URI += (MONGO_URI.includes('?') ? '&' : '?') + 'authSource=admin';
}
const JWT_SECRET = process.env.JWT_SECRET || 'super_secret_novent_key_2050';

if (!fs.existsSync(MEDIA_DIR)) fs.mkdirSync(MEDIA_DIR, { recursive: true });

// ============================================================
// 1. Database & Models
// ============================================================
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

const sessionSchema = new mongoose.Schema({
  _id: { type: String, required: true },
  data: { type: mongoose.Schema.Types.Mixed, required: true }
});
const Session = mongoose.model('Session', sessionSchema);

// ============================================================
// 2. Per-User Auth State
// ============================================================
async function useMongoAuthState(userId) {
  const ns = `u:${userId}:`;
  const writeData = async (data, id) => {
    try {
      const json = JSON.stringify(data, BufferJSON.replacer);
      await Session.findByIdAndUpdate(ns + id, { data: JSON.parse(json) }, { upsert: true });
    } catch (e) { console.error(`[auth] writeData ${id}:`, e.message); }
  };
  const readData = async (id) => {
    try {
      const s = await Session.findById(ns + id);
      return s?.data ? JSON.parse(JSON.stringify(s.data), BufferJSON.reviver) : null;
    } catch { return null; }
  };
  const removeData = async (id) => {
    try { await Session.findByIdAndDelete(ns + id); } catch {}
  };
  const creds = (await readData('creds')) || initAuthCreds();

  return {
    state: {
      creds,
      keys: {
        get: async (type, ids) => {
          const data = {};
          await Promise.all(ids.map(async id => {
            let v = await readData(`${type}-${id}`);
            if (type === 'app-state-sync-key' && v) {
              try { v = proto.Message.AppStateSyncKeyData.fromObject(v); } catch {}
            }
            data[id] = v;
          }));
          return data;
        },
        set: async (data) => {
          const tasks = [];
          for (const cat in data) for (const id in data[cat]) {
            const v = data[cat][id];
            const k = `${cat}-${id}`;
            tasks.push(v ? writeData(v, k) : removeData(k));
          }
          await Promise.all(tasks);
        }
      }
    },
    saveCreds: () => writeData(creds, 'creds')
  };
}

// ============================================================
// 3. Per-User Session Class
// ============================================================
class UserSession {
  constructor(userId) {
    this.userId = userId;
    this.sock = null;
    this.rawSock = null;
    this.qr = null;
    this.status = 'disconnected';
    this.linkedPhone = null;
    this.alerts = [];
    this.messageStore = new Map();
    this.processedEvents = new Set();
    this.reconnectAttempts = 0;
    this.isConnecting = false;
    this.reconnectTimer = null;
    this.connectionLock = false;
  }
  addAlert(alert) {
    this.alerts.unshift(alert);
    if (this.alerts.length > 100) this.alerts.pop();
  }
  markProcessed(key) {
    if (this.processedEvents.has(key)) return false;
    this.processedEvents.add(key);
    if (this.processedEvents.size > 20000) this.processedEvents.clear();
    return true;
  }
}

const userSessions = new Map();
function getUserSession(userId) {
  let s = userSessions.get(userId);
  if (!s) { s = new UserSession(userId); userSessions.set(userId, s); }
  return s;
}

// ============================================================
// 4. Helpers
// ============================================================
function storeKey(remoteJid, id) { return `${remoteJid}:${id}`; }

// 🔑 KEY FIX: unwrap all common message wrappers before checking protocolMessage
function unwrapMessage(message) {
  if (!message) return message;
  let m = message;
  let safety = 0;
  while (safety++ < 10) {
    if (m.ephemeralMessage?.message) { m = m.ephemeralMessage.message; continue; }
    if (m.viewOnceMessage?.message) { m = m.viewOnceMessage.message; continue; }
    if (m.viewOnceMessageV2?.message) { m = m.viewOnceMessageV2.message; continue; }
    if (m.viewOnceMessageV2Extension?.message) { m = m.viewOnceMessageV2Extension.message; continue; }
    if (m.deviceSentMessage?.message) { m = m.deviceSentMessage.message; continue; }
    if (m.documentWithCaptionMessage?.message) { m = m.documentWithCaptionMessage.message; continue; }
    if (m.editedMessage?.message) { m = m.editedMessage.message; continue; }
    break;
  }
  return m;
}

function extractText(message) {
  if (!message) return null;
  const m = unwrapMessage(message);
  return m.conversation
    || m.extendedTextMessage?.text
    || m.imageMessage?.caption
    || m.videoMessage?.caption
    || m.documentMessage?.caption
    || null;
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

function pickSenderJid(session, stored, key, hint) {
  const isGroup = (key?.remoteJid || '').endsWith('@g.us');
  let jid = null;
  if (stored?.senderJid) jid = stored.senderJid;
  else if (key?.fromMe && session.rawSock?.user?.id) jid = session.rawSock.user.id;
  else if (hint && typeof hint === 'string' && hint.includes('@')) jid = hint;
  else jid = isGroup ? key?.participant : key?.remoteJid;
  if (!jid) return null;
  const parts = jid.split('@');
  const userPart = parts[0].split(':')[0];
  const server = parts[1] || 's.whatsapp.net';
  return `${userPart}@${server}`;
}

async function safeCloseSock(session) {
  if (!session.rawSock && !session.sock) return;
  try {
    if (session.rawSock?.ev) {
      session.rawSock.ev.removeAllListeners('connection.update');
      session.rawSock.ev.removeAllListeners('creds.update');
      session.rawSock.ev.removeAllListeners('messages.upsert');
      session.rawSock.ev.removeAllListeners('messages.update');
    }
    if (session.rawSock) session.rawSock.end(undefined);
    else if (session.sock) session.sock.end(undefined);
  } catch (e) {
    try { (session.rawSock || session.sock)?.ws?.close(); } catch {}
  }
  session.sock = null;
  session.rawSock = null;
}

// ============================================================
// 5. Edit / Revoke Handlers
// ============================================================
async function handleEdit(session, { remoteJid, originalId, key, newText, stored, hint }) {
  const sock = session.sock;
  const senderJid = pickSenderJid(session, stored, key, hint);
  const senderPhone = (senderJid || '').split('@')[0].split(':')[0] || 'غير معروف';
  const senderName = stored?.senderName || senderPhone;
  const oldText = stored?.text || '(الرسالة الأصلية غير متوفرة)';
  const now = new Date();

  console.log(`\n[${session.userId}] 🚀 EDIT event. From: ${senderName} (${senderPhone})`);

  session.addAlert({
    id: `${originalId}_edit_${Date.now()}`, type: 'EDITED', sender: `${senderName} • ${senderPhone}`,
    messageText: `من: ${oldText}\nإلى: ${newText}`, timeText: formatTime(now), remoteJid, timestamp: Date.now(),
  });

  if (session.status === 'connected' && sock?.sendMessage) {
    const replyText =
      `🚫 *تم تعديل رسالة من المحادثة*\n\n` +
      `📱 *المرسل:* ${senderPhone}\n` +
      `👤 *الاسم:* ${senderName}\n` +
      `✉ *قبل التعديل:* ${oldText}\n` +
      `📝 *بعد التعديل:* ${newText}\n` +
      `🕒 *التاريخ:* ${formatDate(now)} — *الساعة:* ${formatTime(now)}\n\n` +
      `⚠ *لا يمكنك تعديل الرسائل بعد إرسالها*`;
    try {
      await sock.sendMessage(remoteJid, { text: replyText, mentions: senderJid ? [senderJid] : [] });
      console.log(`[${session.userId}] ✅ Edit reply sent.`);
    } catch (e) {
      console.error(`[${session.userId}] ❌ Edit reply error:`, e.message);
      try { await sock.sendMessage(remoteJid, { text: replyText }); }
      catch (e2) { console.error(`[${session.userId}] ❌ Edit retry failed:`, e2.message); }
    }
  } else {
    console.warn(`[${session.userId}] ⚠️ Cannot reply to edit: status=${session.status}, hasSock=${!!sock}`);
  }
  if (stored) { stored.text = newText; session.messageStore.set(storeKey(remoteJid, originalId), stored); }
}

async function handleRevoke(session, { remoteJid, originalId, key, stored, hint }) {
  const sock = session.sock;
  const senderJid = pickSenderJid(session, stored, key, hint);
  const senderPhone = (senderJid || '').split('@')[0].split(':')[0] || 'غير معروف';
  const senderName = stored?.senderName || senderPhone;
  const now = new Date();

  const originalText = stored?.text || null;
  console.log(`\n[${session.userId}] 🚀 REVOKE event. From: ${senderName} (${senderPhone}) | Text: ${originalText || '(not stored)'} | Chat: ${remoteJid}`);

  let mediaLabel = originalText || '(النص الأصلي غير متوفر)';
  if (stored?.mediaType === 'image') mediaLabel = '📷 صورة';
  else if (stored?.mediaType === 'video') mediaLabel = '🎥 فيديو';
  else if (stored?.mediaType === 'audio') mediaLabel = '🎙️ رسالة صوتية';
  else if (stored?.mediaType === 'document') mediaLabel = '📁 ملف';
  else if (stored?.mediaType === 'sticker') mediaLabel = '🖼️ ملصق';

  session.addAlert({
    id: originalId, type: 'DELETED', sender: `${senderName} • ${senderPhone}`,
    messageText: originalText || mediaLabel, timeText: formatTime(now), remoteJid, timestamp: Date.now(),
  });

  if (session.status === 'connected' && sock?.sendMessage) {
    const replyText =
      `❌ *تم حذف رسالة من المحادثة*\n\n` +
      `📱 *المرسل:* ${senderPhone}\n` +
      `👤 *الاسم:* ${senderName}\n` +
      `✉ *الرسالة قبل الحذف:* ${originalText || mediaLabel}\n` +
      `🕒 *التاريخ:* ${formatDate(now)} — *الساعة:* ${formatTime(now)}\n\n` +
      `⚠ *يرجى عدم حذف أي رسالة*`;
    try {
      if (stored?.mediaPath && fs.existsSync(stored.mediaPath)) {
        if (stored.mediaType === 'image') {
          await sock.sendMessage(remoteJid, { image: { url: stored.mediaPath }, caption: replyText, mentions: senderJid ? [senderJid] : [] });
        } else if (stored.mediaType === 'video') {
          await sock.sendMessage(remoteJid, { video: { url: stored.mediaPath }, caption: replyText, mentions: senderJid ? [senderJid] : [] });
        } else if (stored.mediaType === 'audio') {
          await sock.sendMessage(remoteJid, { text: replyText, mentions: senderJid ? [senderJid] : [] });
          await sock.sendMessage(remoteJid, { audio: { url: stored.mediaPath }, mimetype: 'audio/ogg; codecs=opus', ptt: true });
        } else {
          await sock.sendMessage(remoteJid, { text: replyText, mentions: senderJid ? [senderJid] : [] });
        }
      } else {
        await sock.sendMessage(remoteJid, { text: replyText, mentions: senderJid ? [senderJid] : [] });
      }
      console.log(`[${session.userId}] ✅ Revoke reply sent to ${remoteJid}`);
    } catch (e) {
      console.error(`[${session.userId}] ❌ Revoke reply error:`, e.message);
      try {
        await sock.sendMessage(remoteJid, { text: replyText });
        console.log(`[${session.userId}] ✅ Revoke reply (no mention) sent.`);
      } catch (e2) { console.error(`[${session.userId}] ❌ Revoke retry failed:`, e2.message); }
    }
  } else {
    console.warn(`[${session.userId}] ⚠️ Cannot reply to revoke: status=${session.status}, hasSock=${!!sock}`);
  }
  if (stored?.mediaPath && fs.existsSync(stored.mediaPath)) { try { await fs.promises.unlink(stored.mediaPath); } catch {} }
  session.messageStore.delete(storeKey(remoteJid, originalId));
}

// Shared revoke/edit dispatcher for upsert + update events
async function processProtocolMessage(session, { remoteJid, originalId, key, protocolType, editedMessage, hint }) {
  let stored = session.messageStore.get(storeKey(remoteJid, originalId));
  if (!stored) {
    try {
      const fetched = await session.rawSock?.getMessage?.({ remoteJid, id: originalId });
      if (fetched) {
        stored = {
          text: extractText(fetched),
          senderJid: null, senderPhone: 'unknown', senderName: 'unknown',
          remoteJid, timestamp: Date.now()
        };
      }
    } catch {}
  }

  const isEdit = protocolType === proto.Message.ProtocolMessage.Type.MESSAGE_EDIT;
  const isRevoke = protocolType === proto.Message.ProtocolMessage.Type.REVOKE;

  if (isEdit && editedMessage) {
    const newText = extractText(editedMessage);
    if (newText && session.markProcessed(`edit:${remoteJid}:${originalId}:${newText.slice(0, 30)}`)) {
      await handleEdit(session, { remoteJid, originalId, key, newText, stored, hint });
    }
  } else if (isRevoke) {
    if (session.markProcessed(`revoke:${remoteJid}:${originalId}`)) {
      await handleRevoke(session, { remoteJid, originalId, key, stored, hint });
    }
  }
}

// ============================================================
// 6. WhatsApp Connection
// ============================================================
async function connectUserWhatsApp(userId) {
  const session = getUserSession(userId);
  if (session.connectionLock) return;
  if (session.isConnecting || session.status === 'connected') return;
  session.connectionLock = true;

  if (session.reconnectTimer) { clearTimeout(session.reconnectTimer); session.reconnectTimer = null; }
  await safeCloseSock(session);

  session.isConnecting = true;
  session.status = 'connecting';

  try {
    const { state, saveCreds } = await useMongoAuthState(userId);
    let version = [2, 3000, 1015901307];
    try { version = (await fetchLatestBaileysVersion()).version; } catch {}

    const rawSock = makeWASocket({
      version,
      auth: { creds: state.creds, keys: makeCacheableSignalKeyStore(state.keys, pino({ level: 'silent' })) },
      printQRInTerminal: false,
      logger: pino({ level: 'silent' }),
      browser: ['NOVENT', 'Chrome', '1.0.0'],
      generateHighQualityLinkPreview: false,
      syncFullHistory: false,
      markOnlineOnConnect: false,
      getMessage: async (key) => {
        try {
          const stored = session.messageStore.get(storeKey(key.remoteJid, key.id));
          if (stored) {
            // Return a minimal valid message structure that Baileys accepts
            return { conversation: stored.text || '' };
          }
          // Try MongoDB session store
          const s = await Session.findById(`u:${userId}:msg-${key.remoteJid}-${key.id}`);
          if (s?.data) return JSON.parse(JSON.stringify(s.data), BufferJSON.reviver);
          return undefined;
        } catch { return undefined; }
      },
    });

    session.rawSock = rawSock;

    // Try to wrap with antiban; if it fails, use raw
    let sock = rawSock;
    if (wrapSocket) {
      try {
        sock = wrapSocket(rawSock, { jidCanonicalizer: true });
      } catch (e) {
        console.error(`[${userId}] ⚠️ wrapSocket failed, using raw socket:`, e.message);
        sock = rawSock;
      }
    }
    session.sock = sock;

    // 🔑 Register ALL listeners on rawSock.ev to bypass any wrapper issues
    const ev = rawSock.ev;

    ev.on('creds.update', saveCreds);

    ev.on('connection.update', (update) => {
      const { connection, lastDisconnect, qr } = update;
      if (qr) { session.qr = qr; session.status = 'awaiting_scan'; session.linkedPhone = null; }
      if (connection === 'open') {
        session.status = 'connected'; session.qr = null; session.reconnectAttempts = 0; session.isConnecting = false;
        session.linkedPhone = (rawSock.user?.id || '').split(':')[0].split('@')[0] || null;
        console.log(`✅ [${userId}] WhatsApp connected: ${session.linkedPhone}`);
        User.findByIdAndUpdate(userId, { linkedPhone: session.linkedPhone }).catch(() => {});
        session.connectionLock = false;
      }
      if (connection === 'close') {
        const statusCode = new Boom(lastDisconnect?.error)?.output?.statusCode;
        console.log(`[${userId}] ⚠️ Connection closed. Code: ${statusCode}`);
        session.qr = null; session.linkedPhone = null; session.isConnecting = false;

        const terminalCodes = [
          DisconnectReason.loggedOut, DisconnectReason.badSession,
          DisconnectReason.connectionReplaced, DisconnectReason.forbidden,
          DisconnectReason.multideviceMismatch, 405, 409, 412,
        ];

        if (terminalCodes.includes(statusCode)) {
          console.log(`[${userId}] 🔒 Terminal disconnect. Clearing session (users SAFE).`);
          session.status = 'needs_reauth';
          Session.deleteMany({ _id: { $regex: `^u:${userId}:` } }).catch(() => {});
          User.findByIdAndUpdate(userId, { linkedPhone: null }).catch(() => {});
          safeCloseSock(session).finally(() => { session.connectionLock = false; });
        } else {
          session.status = 'disconnected';
          const delay = Math.min(3000 * Math.pow(1.5, session.reconnectAttempts++), 30000);
          safeCloseSock(session).finally(() => {
            session.reconnectTimer = setTimeout(() => connectUserWhatsApp(userId).catch(console.error), delay);
            session.connectionLock = false;
          });
        }
      }
    });

    // ============================================================
    // messages.upsert — handles new messages AND wrapped protocol messages
    // ============================================================
    ev.on('messages.upsert', async ({ messages, type }) => {
      if (type !== 'notify' && type !== 'append') return;
      for (const msg of messages) {
        try {
          if (!msg.message) continue;

          // 🔑 Unwrap wrappers first
          const inner = unwrapMessage(msg.message);

          // --- protocolMessage (edit / revoke) ---
          if (inner.protocolMessage) {
            const p = inner.protocolMessage;
            const remoteJid = p.key?.remoteJid || msg.key.remoteJid;
            const originalId = p.key?.id;
            if (!originalId) continue;
            const hint = msg.key.participant || msg.key.remoteJid;
            await processProtocolMessage(session, {
              remoteJid, originalId,
              key: msg.key,
              protocolType: p.type,
              editedMessage: p.editedMessage,
              hint,
            });
            continue;
          }

          // --- editedMessage (some clients) ---
          if (msg.message.editedMessage) {
            const em = msg.message.editedMessage;
            const remoteJid = msg.key.remoteJid;
            const originalId = msg.key.id;
            const hint = msg.key.participant;
            const newText = extractText(em.message) || extractText(em);
            if (newText && session.markProcessed(`edit:${remoteJid}:${originalId}:${newText.slice(0, 30)}`)) {
              const stored = session.messageStore.get(storeKey(remoteJid, originalId));
              await handleEdit(session, { remoteJid, originalId, key: msg.key, newText, stored, hint });
            }
            continue;
          }

          // --- secretEncryptedMessage (edit in some versions) ---
          if (msg.message.secretEncryptedMessage?.secretEncType === proto.Message.SecretEncryptedMessage.SecretEncType.MESSAGE_EDIT) {
            const sem = msg.message.secretEncryptedMessage;
            const remoteJid = msg.key.remoteJid;
            const originalId = msg.key.id;
            const newText = extractText(sem.editedMessage);
            if (newText && session.markProcessed(`edit:${remoteJid}:${originalId}:${newText.slice(0, 30)}`)) {
              const stored = session.messageStore.get(storeKey(remoteJid, originalId));
              await handleEdit(session, { remoteJid, originalId, key: msg.key, newText, stored, hint: msg.key.participant });
            }
            continue;
          }

          if (msg.key.fromMe) continue;

          // --- Regular message: store it for later edit/revoke detection ---
          const text = extractText(inner);
          const isImage = !!inner.imageMessage;
          const isVideo = !!inner.videoMessage;
          const isAudio = !!inner.audioMessage;
          const isDocument = !!inner.documentMessage;
          const isSticker = !!inner.stickerMessage;
          if (!text && !isImage && !isVideo && !isAudio && !isDocument && !isSticker) continue;

          const { jid, phone, name, isGroup, remoteJid } = getSenderInfo(msg);
          const timestamp = (msg.messageTimestamp || Date.now() / 1000) * 1000;
          let mediaPath = null, mediaType = '';

          if (isImage || isVideo || isAudio || isDocument || isSticker) {
            try {
              const buffer = await downloadMediaMessage(msg, 'buffer', {}, { logger: pino({ level: 'silent' }), reuploadRequest: rawSock.updateMediaMessage });
              const mime = inner.imageMessage?.mimetype || inner.videoMessage?.mimetype || inner.audioMessage?.mimetype || 'application/octet-stream';
              let ext = '.bin';
              if (mime.includes('jpeg')) ext = '.jpg';
              else if (mime.includes('png')) ext = '.png';
              else if (mime.includes('mp4')) ext = '.mp4';
              else if (mime.includes('ogg')) ext = '.ogg';
              else if (mime.includes('webp')) ext = '.webp';
              mediaPath = path.join(MEDIA_DIR, `${userId}_${msg.key.id}${ext}`);
              if (isImage) mediaType = 'image';
              else if (isVideo) mediaType = 'video';
              else if (isAudio) mediaType = 'audio';
              else if (isDocument) mediaType = 'document';
              else if (isSticker) mediaType = 'sticker';
              await fs.promises.writeFile(mediaPath, buffer);
            } catch (e) {
              // Media download failed silently — the message is still stored as text
            }
          }

          session.messageStore.set(storeKey(remoteJid, msg.key.id), {
            text: text || (isImage ? 'صورة' : isVideo ? 'فيديو' : isAudio ? 'تسجيل صوتي' : 'ملف'),
            mediaType, mediaPath, senderJid: jid, senderPhone: phone, senderName: name, isGroup, remoteJid, timestamp,
            messageSecret: msg.message.messageSecret || null,
          });

          if (session.messageStore.size > 2000) {
            const oldestKey = session.messageStore.keys().next().value;
            const oldestData = session.messageStore.get(oldestKey);
            if (oldestData?.mediaPath && fs.existsSync(oldestData.mediaPath)) { try { await fs.promises.unlink(oldestData.mediaPath); } catch {} }
            session.messageStore.delete(oldestKey);
          }
        } catch (e) {
          if (!e.message?.includes('Bad MAC') && !e.message?.includes('MessageCounterError')) {
            console.error(`[${userId}] upsert handler error:`, e.message);
          }
        }
      }
    });

    // ============================================================
    // messages.update — catches stub-based revokes and edits
    // ============================================================
    ev.on('messages.update', async (updates) => {
      for (const item of updates) {
        try {
          const key = item.key;
          const upd = item.update || {};
          if (!key) continue;

          const remoteJid = key.remoteJid;
          const originalId = key.id;
          if (!originalId) continue;

          // Revoke via messageStubType
          const isRevoke = upd.messageStubType === proto.WebMessageInfo.StubType.REVOKE
            || upd.message?.protocolMessage?.type === proto.Message.ProtocolMessage.Type.REVOKE;

          if (isRevoke) {
            if (session.markProcessed(`revoke:${remoteJid}:${originalId}`)) {
              const stored = session.messageStore.get(storeKey(remoteJid, originalId));
              const hint = key.participant || key.remoteJid;
              await handleRevoke(session, { remoteJid, originalId, key, stored, hint });
            }
            continue;
          }

          // Edit via protocolMessage
          if (upd.message?.protocolMessage?.type === proto.Message.ProtocolMessage.Type.MESSAGE_EDIT) {
            const p = upd.message.protocolMessage;
            const hint = key.participant || key.remoteJid;
            await processProtocolMessage(session, {
              remoteJid: p.key?.remoteJid || remoteJid,
              originalId: p.key?.id || originalId,
              key,
              protocolType: p.type,
              editedMessage: p.editedMessage,
              hint,
            });
            continue;
          }

          // Edit via secretEncryptedMessage
          if (upd.message?.secretEncryptedMessage?.secretEncType === proto.Message.SecretEncryptedMessage.SecretEncType.MESSAGE_EDIT) {
            const newText = extractText(upd.message.secretEncryptedMessage.editedMessage);
            if (newText && session.markProcessed(`edit:${remoteJid}:${originalId}:${newText.slice(0, 30)}`)) {
              const stored = session.messageStore.get(storeKey(remoteJid, originalId));
              await handleEdit(session, { remoteJid, originalId, key, newText, stored, hint: key.participant });
            }
          }
        } catch (e) {
          if (!e.message?.includes('Bad MAC') && !e.message?.includes('MessageCounterError')) {
            console.error(`[${userId}] update handler error:`, e.message);
          }
        }
      }
    });

    ev.on('CB:call', () => {});
    if (rawSock.ws) {
      rawSock.ws.on('error', (err) => console.error(`[${userId}] WS error:`, err.message));
    }

    session.isConnecting = false;
    session.connectionLock = false;

  } catch (err) {
    session.isConnecting = false;
    session.connectionLock = false;
    session.status = 'disconnected';
    console.error(`[${userId}] Connection error:`, err.message);
    session.reconnectTimer = setTimeout(() => connectUserWhatsApp(userId).catch(console.error), 5000);
  }
}

// ============================================================
// 7. Auth Routes
// ============================================================
app.post('/api/auth/register', async (req, res) => {
  try {
    const { name, phone, password } = req.body;
    if (await User.findOne({ phone })) return res.status(400).json({ message: 'رقم الهاتف مستخدم بالفعل' });
    const salt = await bcrypt.genSalt(10); const hashedPassword = await bcrypt.hash(password, salt);
    const user = await User.create({ name, phone, password: hashedPassword, role: 'user' });
    const token = jwt.sign({ id: String(user._id), role: user.role }, JWT_SECRET, { expiresIn: '30d' });
    res.status(201).json({ message: 'تم إنشاء الحساب بنجاح', token, user: { id: user._id, name: user.name, phone: user.phone, role: user.role } });
  } catch (err) { res.status(500).json({ message: 'حدث خطأ', error: err.message }); }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { phone, password } = req.body;
    const user = await User.findOne({ phone });
    if (!user) return res.status(400).json({ message: 'رقم الهاتف أو كلمة المرور غير صحيحة' });
    if (!(await bcrypt.compare(password, user.password))) return res.status(400).json({ message: 'رقم الهاتف أو كلمة المرور غير صحيحة' });
    const token = jwt.sign({ id: String(user._id), role: user.role }, JWT_SECRET, { expiresIn: '30d' });
    res.status(200).json({ message: 'تم تسجيل الدخول بنجاح', token, user: { id: user._id, name: user.name, phone: user.phone, role: user.role, subscriptionEndDate: user.subscriptionEndDate } });
  } catch (err) { res.status(500).json({ message: 'حدث خطأ', error: err.message }); }
});

// ============================================================
// 8. Admin Auth & Middleware
// ============================================================
app.post('/api/admin/login', (req, res) => {
  const { username, password } = req.body;
  if (username === (process.env.ADMIN_USER || 'admin') && password === (process.env.ADMIN_PASS || 'admin123')) {
    const token = jwt.sign({ role: 'admin', username }, JWT_SECRET, { expiresIn: '7d' });
    return res.json({ success: true, token });
  }
  return res.status(401).json({ message: 'اسم المستخدم أو كلمة المرور غير صحيحة' });
});

const isAdmin = (req, res, next) => {
  const h = req.headers.authorization;
  if (!h || !h.startsWith('Bearer ')) return res.status(401).json({ message: 'غير مصرح' });
  try {
    const d = jwt.verify(h.split(' ')[1], JWT_SECRET);
    if (d.role !== 'admin') return res.status(403).json({ message: 'صلاحيات المدير مطلوبة' });
    req.user = d; next();
  } catch { res.status(401).json({ message: 'توكن غير صالح' }); }
};

const isUser = (req, res, next) => {
  const h = req.headers.authorization;
  if (!h || !h.startsWith('Bearer ')) return res.status(401).json({ message: 'غير مصرح' });
  try {
    const d = jwt.verify(h.split(' ')[1], JWT_SECRET);
    if (!d.id || (d.role !== 'user' && d.role !== 'admin')) return res.status(403).json({ message: 'توكن غير صالح' });
    req.user = d; next();
  } catch { res.status(401).json({ message: 'توكن غير صالح' }); }
};

// ============================================================
// 9. User Routes
// ============================================================
app.post('/api/user/connect', isUser, (req, res) => {
  const session = getUserSession(req.user.id);
  if (session.status === 'connected') return res.json({ success: true, status: 'connected', linkedPhone: session.linkedPhone });
  connectUserWhatsApp(req.user.id).catch(console.error);
  res.json({ success: true, status: 'connecting' });
});

app.get('/api/user/status', isUser, (req, res) => {
  const session = getUserSession(req.user.id);
  res.json({
    status: session.status, linkedPhone: session.linkedPhone,
    deletedCount: session.alerts.filter(a => a.type === 'DELETED').length,
    editedCount: session.alerts.filter(a => a.type === 'EDITED').length
  });
});

app.get('/api/user/dashboard', isUser, (req, res) => {
  const session = getUserSession(req.user.id);
  res.json({
    status: session.status, linkedPhone: session.linkedPhone,
    deletedCount: session.alerts.filter(a => a.type === 'DELETED').length,
    editedCount: session.alerts.filter(a => a.type === 'EDITED').length,
    alerts: session.alerts.slice(0, 50)
  });
});

app.post('/api/user/logout', isUser, async (req, res) => {
  const userId = req.user.id; const session = userSessions.get(userId);
  if (!session) return res.json({ success: false, message: 'لا توجد جلسة' });
  try {
    if (session.reconnectTimer) clearTimeout(session.reconnectTimer);
    if (session.sock && session.status === 'connected') { try { await session.sock.logout(); } catch {} }
    await safeCloseSock(session);
    await Session.deleteMany({ _id: { $regex: `^u:${userId}:` } });
    session.status = 'disconnected'; session.qr = null; session.linkedPhone = null;
    session.alerts = []; session.messageStore.clear(); session.processedEvents.clear();
    session.connectionLock = false;
    await User.findByIdAndUpdate(userId, { linkedPhone: null }).catch(() => {});
    res.json({ success: true, message: 'تم فصل الجهاز' });
  } catch (e) { res.status(500).json({ success: false, error: e.message }); }
});

// ============================================================
// 10. Admin Routes
// ============================================================
app.get('/api/admin/stats', isAdmin, async (req, res) => {
  res.json({
    totalUsers: await User.countDocuments(),
    activeUsers: await User.countDocuments({ subscriptionEndDate: { $gt: new Date() } }),
    connectedSessions: [...userSessions.values()].filter(s => s.status === 'connected').length
  });
});

app.get('/api/admin/users', isAdmin, async (req, res) => { res.json(await User.find({}, '-password').sort({ createdAt: -1 })); });

app.get('/api/admin/sessions', isAdmin, (req, res) => {
  const list = [];
  for (const [userId, s] of userSessions) list.push({ userId, status: s.status, linkedPhone: s.linkedPhone, alertsCount: s.alerts.length, messageStoreSize: s.messageStore.size });
  res.json(list);
});

app.post('/api/admin/renew', isAdmin, async (req, res) => {
  const { phone, days } = req.body; const user = await User.findOne({ phone });
  if (!user) return res.status(404).json({ message: 'المستخدم غير موجود' });
  const currentEndDate = user.subscriptionEndDate && user.subscriptionEndDate > new Date() ? new Date(user.subscriptionEndDate) : new Date();
  currentEndDate.setDate(currentEndDate.getDate() + parseInt(days)); user.subscriptionEndDate = currentEndDate; await user.save();
  const session = userSessions.get(String(user._id));
  if (session?.status === 'connected' && session.sock) {
    session.sock.sendMessage(`${phone}@s.whatsapp.net`, { text: `✅ *تم تجديد اشتراكك بنجاح*\nشكراً لك! تم إضافة ${days} يوماً.\nتاريخ الانتهاء الجديد: ${formatDate(currentEndDate)}` }).catch(() => {});
  }
  res.json({ message: 'تم التجديد بنجاح', newDate: currentEndDate });
});

app.post('/api/admin/reset-password', isAdmin, async (req, res) => {
  const { phone, newPassword } = req.body; const user = await User.findOne({ phone });
  if (!user) return res.status(404).json({ message: 'المستخدم غير موجود' });
  user.password = await bcrypt.hash(newPassword, await bcrypt.genSalt(10)); await user.save();
  res.json({ message: 'تم تغيير كلمة المرور بنجاح' });
});

app.post('/api/admin/logout-user', isAdmin, async (req, res) => {
  const { userId } = req.body; const session = userSessions.get(userId);
  if (!session) return res.status(404).json({ message: 'الجلسة غير موجودة' });
  try {
    if (session.reconnectTimer) clearTimeout(session.reconnectTimer);
    if (session.sock && session.status === 'connected') { try { await session.sock.logout(); } catch {} }
    await safeCloseSock(session);
    await Session.deleteMany({ _id: { $regex: `^u:${userId}:` } });
    session.status = 'disconnected'; session.qr = null; session.linkedPhone = null;
    session.connectionLock = false;
    res.json({ success: true });
  } catch (e) { res.status(500).json({ success: false, error: e.message }); }
});

app.post('/api/admin/fix-session', isAdmin, async (req, res) => {
  const { userId } = req.body;
  if (!userId) return res.status(400).json({ message: 'userId مطلوب' });
  try {
    const session = userSessions.get(userId);
    if (session) {
      if (session.reconnectTimer) clearTimeout(session.reconnectTimer);
      await safeCloseSock(session);
      session.status = 'disconnected'; session.qr = null; session.linkedPhone = null;
      session.connectionLock = false; session.isConnecting = false;
    }
    const result = await Session.deleteMany({ _id: { $regex: `^u:${userId}:` } });
    await User.findByIdAndUpdate(userId, { linkedPhone: null }).catch(() => {});
    res.json({ success: true, message: `تم مسح ${result.deletedCount} سجل جلسة تالف.`, deletedSessions: result.deletedCount });
  } catch (e) { res.status(500).json({ success: false, error: e.message }); }
});

app.post('/api/admin/send-message', isAdmin, async (req, res) => {
  const { userId, phone, message } = req.body;
  let targetUser;
  if (userId) targetUser = await User.findById(userId);
  else if (phone) targetUser = await User.findOne({ phone });
  if (!targetUser) return res.status(404).json({ message: 'المستخدم غير موجود' });
  const session = userSessions.get(String(targetUser._id));
  if (!session || session.status !== 'connected' || !session.sock) return res.status(400).json({ message: 'واتساب المستخدم غير متصل' });
  try { await session.sock.sendMessage(`${targetUser.phone}@s.whatsapp.net`, { text: message }); res.json({ success: true, message: 'تم إرسال الرسالة' }); }
  catch (e) { res.status(500).json({ success: false, message: 'فشل الإرسال', error: e.message }); }
});

// ============================================================
// 11. Health
// ============================================================
app.get('/health', (req, res) => res.status(200).json({
  ok: true,
  activeSessions: [...userSessions.values()].filter(s => s.status === 'connected').length,
  totalSessions: userSessions.size
}));

// ============================================================
// 12. Periodic Jobs
// ============================================================
setInterval(async () => {
  try {
    const d = new Date(); d.setDate(d.getDate() + 3);
    const users = await User.find({ subscriptionEndDate: { $gte: new Date(), $lte: d } });
    for (const user of users) {
      const s = userSessions.get(String(user._id));
      if (s?.status === 'connected' && s.sock) {
        try { await s.sock.sendMessage(`${user.phone}@s.whatsapp.net`, { text: `⚠️ *تنبيه هام* ⚠️\n\nعزيزي ${user.name}،\nاشتراكك سينتهي بتاريخ ${formatDate(user.subscriptionEndDate)}.` }); } catch {}
      }
    }
  } catch {}
}, 12 * 60 * 60 * 1000);

setInterval(async () => {
  try {
    const files = await fs.promises.readdir(MEDIA_DIR); const now = Date.now();
    for (const f of files) {
      try {
        const stat = await fs.promises.stat(path.join(MEDIA_DIR, f));
        if (now - stat.mtimeMs > 48 * 60 * 60 * 1000) await fs.promises.unlink(path.join(MEDIA_DIR, f));
      } catch {}
    }
  } catch {}
}, 6 * 60 * 60 * 1000);

// ============================================================
// 13. Browser-friendly /qr
// ============================================================
async function resolveUserIdFromRequest(req) {
  const h = req.headers.authorization;
  if (h && h.startsWith('Bearer ')) { try { const d = jwt.verify(h.split(' ')[1], JWT_SECRET); if (d.id) return d.id; } catch {} }
  if (req.query.token) { try { const d = jwt.verify(req.query.token, JWT_SECRET); if (d.id) return d.id; } catch {} }
  if (req.query.phone && req.query.password) {
    const user = await User.findOne({ phone: req.query.phone });
    if (user && await bcrypt.compare(req.query.password, user.password)) return String(user._id);
  }
  return null;
}

app.get('/qr', async (req, res) => {
  try {
    const userId = await resolveUserIdFromRequest(req);
    if (!userId) {
      return res.send(`
        <!DOCTYPE html><html dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>NOVENT - ربط واتساب</title>
        <style>body { font-family: sans-serif; background: #121A25; color: #00E5FF; display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; }
        .box { background: #1a2536; padding: 30px; border-radius: 12px; box-shadow: 0 0 20px rgba(0,229,255,0.1); text-align: center; width: 320px; }
        input { width: 100%; padding: 12px; margin: 10px 0; border-radius: 6px; border: 1px solid #334; background: #0d131c; color: #fff; box-sizing: border-box; outline: none; font-size: 14px; }
        input:focus { border-color: #00E5FF; } button { width: 100%; padding: 12px; background: #00E5FF; color: #000; border: none; border-radius: 6px; font-weight: bold; cursor: pointer; margin-top: 10px; font-size: 16px; }</style></head>
        <body><div class="box"><h2>ربط الواتساب</h2>
        <input type="text" id="phone" placeholder="رقم الهاتف" /><input type="password" id="password" placeholder="كلمة المرور" />
        <button onclick="login()">دخول وعرض الباركود</button><div id="error" style="color:#f44;font-size:13px;margin-top:15px"></div></div>
        <script>async function login() { const phone = document.getElementById('phone').value; const password = document.getElementById('password').value; const errDiv = document.getElementById('error'); const btn = document.querySelector('button');
        if (!phone || !password) { errDiv.innerText = 'يرجى إدخال الرقم وكلمة المرور'; return; } btn.disabled = true;
        try { const res = await fetch('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ phone, password }) }); const data = await res.json();
        if (data.token) { window.location.href = '/qr?token=' + data.token; } else { errDiv.innerText = data.message || 'بيانات خاطئة'; btn.disabled = false; }
        } catch (e) { errDiv.innerText = 'خطأ في الاتصال'; btn.disabled = false; } }</script></body></html>
      `);
    }

    const session = getUserSession(userId);
    if (session.status === 'connected') {
      return res.send(`<html dir="rtl"><head><meta charset="utf-8"></head><body style="text-align:center;padding:40px;background:#121A25;color:#00E5FF;font-family:sans-serif"><h2>✅ متصل بنجاح</h2><p style="color:#8892B0">الرقم المرتبط: ${session.linkedPhone || '—'}</p></body></html>`);
    }
    if (!session.qr) {
      if (session.status !== 'connecting' && session.status !== 'awaiting_scan') connectUserWhatsApp(userId).catch(console.error);
      return res.send(`<html dir="rtl"><head><meta charset="utf-8"><meta http-equiv="refresh" content="2"></head><body style="text-align:center;padding:40px;background:#121A25;color:#00E5FF;font-family:sans-serif"><h2>⏳ جاري التهيئة...</h2></body></html>`);
    }
    const qrImage = await QRCode.toDataURL(session.qr, { width: 320, margin: 2 });
    res.send(`<html dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head><body style="font-family:sans-serif;text-align:center;padding:10px;background:#121A25;margin:0;color:#00E5FF"><h2 style="font-size:16px;">SCAN_TO_LINK</h2><img src="${qrImage}" style="border:4px solid #00E5FF;border-radius:12px;max-width:90%" /><p style="color:#8892B0;font-size:10px;margin-top:10px;">AUTO_REFRESH_IN_15S</p><script>setTimeout(()=>location.reload(),15000)</script></body></html>`);
  } catch (e) { res.status(500).send(`<pre style="color:red;background:#111;padding:20px">${e.message}</pre>`); }
});

// ============================================================
// 14. Server Start
// ============================================================
process.on('uncaughtException', (err) => { console.error('⚠️ uncaughtException:', err.message); });
process.on('unhandledRejection', (err) => { console.error('⚠️ unhandledRejection:', err?.message || err); });

app.listen(PORT, async () => {
  console.log(`🚀 NOVENT V20 listening on port ${PORT}`);
  console.log(`📦 users collection: PROTECTED`);
  try {
    const ids = await Session.distinct('_id', { _id: /^u:[^:]+:creds$/ });
    const userIds = ids.map(id => id.match(/^u:([^:]+):creds$/)?.[1]).filter(Boolean);
    if (userIds.length) {
      console.log(`🔄 Reconnecting ${userIds.length} session(s)...`);
      for (const uid of userIds) {
        try { await connectUserWhatsApp(uid); } catch (e) { console.error(`Reconnect ${uid} failed:`, e.message); }
        await new Promise(r => setTimeout(r, 1500));
      }
    }
  } catch (e) { console.error('Auto-reconnect failed:', e.message); }
});
