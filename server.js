// ============================================================
// NOVENT Server V27.1
// (V27.1: إصلاح عدم ظهور الباركود: رجوع صفحة /qr، رسالة واضحة عند انتهاء/غياب الاشتراك،
//  إصلاح حالة "connecting" العالقة، إعادة الاتصال تلقائياً بعد التجديد، تخزين مؤقت للاشتراك
//  والإعدادات، تجاهل تحديثات الإيصالات، إرجاع /debug و /api/clear-sessions)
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
const crypto = require('crypto');
const admin = require('firebase-admin');
const serviceAccount = require('./service-account.json');

// تهيئة Firebase
if (!admin.apps.length) {
  admin.initializeApp({
    credential: admin.credential.cert(serviceAccount)
  });
}
// ✅ دالة إرسال الإشعار للجوال
async function sendPushNotification(userId, title, body) {
  try {
    const user = await User.findById(userId);
    if (user && user.fcmToken) {
      const message = {
        notification: { title: title, body: body },
        android: {
          priority: "high", // ✅ إجبار أندرويد على إظهار الإشعار فوراً
          notification: {
            channelId: "novent_push_v6" // ✅ قناة جديدة
            // ❌ حذفنا سطر sound تماماً لكي يستخدم التطبيق صوته المخصص
          }
        },
        token: user.fcmToken
      };
      await admin.messaging().send(message);
      console.log(`✅ Push sent to user ${userId}`);
    }
  } catch (error) {
    console.error(`❌ Failed to send push to user ${userId}:`, error.message);
  }
}
// ============ BAILEYS LOADER ============
let baileys = null;
let proto = null;
let BufferJSON = null;

async function loadBaileys() {
  if (baileys) return baileys;
  const mod = await import('@whiskeysockets/baileys');
  const pick = (n) => mod[n] ?? mod.default?.[n];
  const makeWASocket =
    typeof mod.default === 'function' ? mod.default
    : (typeof mod.default?.default === 'function' ? mod.default.default : pick('makeWASocket'));
  if (typeof makeWASocket !== 'function') throw new Error('تعذر تحميل makeWASocket من Baileys');
  baileys = {
    makeWASocket,
    initAuthCreds: pick('initAuthCreds'),
    makeCacheableSignalKeyStore: pick('makeCacheableSignalKeyStore'),
    downloadMediaMessage: pick('downloadMediaMessage'),
    fetchLatestBaileysVersion: pick('fetchLatestBaileysVersion'),
    Browsers: pick('Browsers'),
    proto: pick('proto'),
    BufferJSON: pick('BufferJSON'),
  };
  proto = baileys.proto;
  BufferJSON = baileys.BufferJSON;
  return baileys;
}

function getBaileysVersion() {
  const candidates = [
    path.join(process.cwd(), 'node_modules', '@whiskeysockets', 'baileys', 'package.json'),
    path.join(__dirname, 'node_modules', '@whiskeysockets', 'baileys', 'package.json'),
  ];
  for (const f of candidates) {
    try { return JSON.parse(fs.readFileSync(f, 'utf8')).version; } catch {}
  }
  return 'unknown';
}

let waVersionCache = { v: null, t: 0 };
async function getWaVersion() {
  if (waVersionCache.v && Date.now() - waVersionCache.t < 60 * 60 * 1000) return waVersionCache.v;
  try {
    const { version } = await baileys.fetchLatestBaileysVersion();
    if (Array.isArray(version)) { waVersionCache = { v: version, t: Date.now() }; return version; }
  } catch (e) { console.warn('[WA] fetchLatestBaileysVersion failed:', e.message); }
  return undefined;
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
const DEBUG_WA = process.env.DEBUG_WA === 'true';
const TZ = process.env.TZ_NAME || 'Asia/Riyadh';
// اجعلها false لتجربة الربط بدون اشتراك (REQUIRE_SUBSCRIPTION=false)
const REQUIRE_SUB = process.env.REQUIRE_SUBSCRIPTION !== 'false';

if (!/^mongodb(\+srv)?:\/\//.test(MONGO_URI)) {
  console.error('❌ FATAL: MONGO_URI غير صالح.');
  process.exit(1);
}
if (!process.env.JWT_SECRET || !process.env.ADMIN_PASS) {
  console.warn('⚠️ تحذير أمني: JWT_SECRET أو ADMIN_PASS يستخدمان القيمة الافتراضية. غيّرهما من متغيرات البيئة.');
}
if (CLEAR_SESSIONS_ON_START) {
  console.warn('⚠️ CLEAR_SESSIONS_ON_START=true: كل الجلسات تُمسح عند كل تشغيل! احذف هذا المتغير من Render.');
}

const MEDIA_DIR = path.join(DATA_DIR, 'novent_media');
if (!fs.existsSync(MEDIA_DIR)) fs.mkdirSync(MEDIA_DIR, { recursive: true });
// ✅ إنشاء مجلد لحفظ حالات الواتساب
const STATUS_DIR = path.join(DATA_DIR, 'novent_statuses');
if (!fs.existsSync(STATUS_DIR)) fs.mkdirSync(STATUS_DIR, { recursive: true });

function cleanOldMedia() {
  try {
    const limit = Date.now() - 24 * 60 * 60 * 1000;
    for (const f of fs.readdirSync(MEDIA_DIR)) {
      const p = path.join(MEDIA_DIR, f);
      try { if (fs.statSync(p).mtimeMs < limit) fs.unlinkSync(p); } catch {}
    }
  } catch {}
}
cleanOldMedia();
setInterval(cleanOldMedia, 6 * 60 * 60 * 1000);

// ✅ دالة لمسح الحالات الأقدم من 24 ساعة لتوفير المساحة
function cleanOldStatuses() {
  try {
    const limit = Date.now() - 24 * 60 * 60 * 1000; // 24 ساعة
    if (!fs.existsSync(STATUS_DIR)) return;
    const userDirs = fs.readdirSync(STATUS_DIR);
    for (const dir of userDirs) {
      const p = path.join(STATUS_DIR, dir);
      if (fs.statSync(p).isDirectory()) {
        for (const f of fs.readdirSync(p)) {
          const fileP = path.join(p, f);
          try { if (fs.statSync(fileP).mtimeMs < limit) fs.unlinkSync(fileP); } catch {}
        }
      }
    }
  } catch (e) { console.error('[STATUS] Cleanup error:', e.message); }
}
cleanOldStatuses();
setInterval(cleanOldStatuses, 6 * 60 * 60 * 1000); // يشتغل كل 6 ساعات

// ============ APP ============
const app = express();
app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false, crossOriginEmbedderPolicy: false }));
app.use(cors({ origin: ALLOWED_ORIGINS.includes('*') ? '*' : ALLOWED_ORIGINS }));
app.use(express.json({ limit: '10mb' }));

const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, message: { message: 'عدد محاولات كثيرة' } });
app.use('/api/', rateLimit({ windowMs: 60 * 1000, limit: 180 }));

// ============ MODELS (تُعرَّف قبل الاتصال بالقاعدة) ============
const baileysAuthSchema = new mongoose.Schema({ _id: String, data: String }, { timestamps: true });
const BaileysAuth = mongoose.model('BaileysAuth', baileysAuthSchema);
const clearAuth = (userId) => BaileysAuth.deleteMany({ _id: { $regex: '^' + String(userId) + ':' } });

const userSchema = new mongoose.Schema({
  name: { type: String, required: true },
  phone: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  role: { type: String, default: 'user', enum: ['user', 'admin'] },
  subscriptionEndDate: { type: Date, default: null },
  fcmToken: { type: String, default: null }, // ✅ حفظ توكن الإشعارات
  linkedPhone: { type: String, default: null },
  isSuspended: { type: Boolean, default: false },
  suspendedReason: { type: String, default: null },
  lastSessionAt: { type: Date, default: null },
  createdAt: { type: Date, default: Date.now },
});
const User = mongoose.model('User', userSchema);
// 👥 Staff Model — الموظفون
const staffSchema = new mongoose.Schema({
  username:    { type: String, required: true, unique: true, lowercase: true, trim: true },
  password:    { type: String, required: true },
  name:        { type: String, default: '' },
  permissions: [{ type: String }],
  isActive:    { type: Boolean, default: true },
  lastLoginAt: { type: Date, default: null },
  createdAt:   { type: Date, default: Date.now },
});
const Staff = mongoose.model('Staff', staffSchema);

// ═══════════════════════════════════════════════════════════════
// 🔐 DEVICES MODEL — حفظ الأجهزة المصرح بها
// ═══════════════════════════════════════════════════════════════
const deviceSchema = new mongoose.Schema({
  userId:       { type: String, required: true, index: true },   // صاحب الجهاز
  deviceId:     { type: String, required: true },                // بصمة فريدة للجهاز
  deviceName:   { type: String, default: 'جهاز غير معروف' },     // "Samsung Galaxy A52"
  deviceModel:  { type: String, default: null },                 // "SM-A525F"
  osVersion:    { type: String, default: null },                 // "Android 14"
  ip:           { type: String, default: null },                 // آخر IP
  country:      { type: String, default: null },                 // "اليمن"
  city:         { type: String, default: null },                 // "صنعاء"
  status:       { type: String, enum: ['trusted','pending','revoked'], default: 'pending' },
  firstSeen:    { type: Date, default: Date.now },
  lastSeen:     { type: Date, default: Date.now },
  approvedBy:   { type: String, enum: ['owner','admin','auto'], default: null },
  approvedAt:   { type: Date, default: null },
}, { timestamps: true });

deviceSchema.index({ userId: 1, deviceId: 1 }, { unique: true });
const Device = mongoose.model('Device', deviceSchema);

const notificationSchema = new mongoose.Schema({
  userId: { type: String, required: true, index: true },
  type: { type: String, default: 'info' },
  title: { type: String, default: '' },
  body: { type: String, default: '' },
  read: { type: Boolean, default: false },
  createdAt: { type: Date, default: Date.now },
});
const Notification = mongoose.model('Notification', notificationSchema);

const alertSchema = new mongoose.Schema({
  userId: { type: String, required: true, index: true },
  alertId: String,
  type: String,
  sender: String,
  messageText: String,
  timeText: String,
  remoteJid: String,
  timestamp: { type: Number, index: true },
  createdAt: { type: Date, default: Date.now, index: { expires: '30d' } },
});
const AlertModel = mongoose.model('Alert', alertSchema);

const userSettingsSchema = new mongoose.Schema({
  userId: { type: String, required: true, unique: true, index: true },
  monitoringEnabled: { type: Boolean, default: true },
  replyOnDelete: { type: Boolean, default: true },
  replyOnEdit: { type: Boolean, default: true },
  replyInGroups: { type: Boolean, default: true },
  replyInPrivate: { type: Boolean, default: true },
  replyOnImage: { type: Boolean, default: true },
  replyOnVideo: { type: Boolean, default: true },
  replyOnSticker: { type: Boolean, default: true },
  replyOnAudio: { type: Boolean, default: true },
  excludedNumbers: [{ type: String }],
  excludedGroups: [{ type: String }],
  updatedAt: { type: Date, default: Date.now },
});
const UserSettings = mongoose.model('UserSettings', userSettingsSchema);

const planSchema = new mongoose.Schema({
  id: { type: String, required: true, unique: true },
  name: { type: String, required: true },
  priceUSD: { type: Number, required: true },
  days: { type: Number, required: true }
});
const Plan = mongoose.model('Plan', planSchema);

const dbReady = mongoose.connect(MONGO_URI)
  .then(async () => {
    console.log('✅ MongoDB connected');
    if (CLEAR_SESSIONS_ON_START) {
      await BaileysAuth.deleteMany({});
      console.log('🧹 تم مسح جميع الجلسات (CLEAR_SESSIONS_ON_START=true)');
    }
    const count = await Plan.countDocuments();
    if (count === 0) {
      await Plan.create([
        { id: '1_month', name: 'شهر واحد', priceUSD: 10, days: 30 },
        { id: '3_months', name: '3 أشهر', priceUSD: 25, days: 90 },
        { id: '6_months', name: '6 أشهر', priceUSD: 45, days: 180 },
        { id: '12_months', name: 'سنة كاملة', priceUSD: 80, days: 365 },
      ]);
      console.log('💲 تم إضافة أسعار الاشتراك الافتراضية');
    }
  })
  .catch(err => { console.error('❌ MongoDB error:', err.message); process.exit(1); });

async function getOrCreateSettings(userId) {
  let s = await UserSettings.findOne({ userId: String(userId) });
  if (!s) s = await UserSettings.create({ userId: String(userId) });
  return s;
}

// ============ CACHES (تقلل ضغط القاعدة) ============
const activeCache = new Map();    // userId -> { v, t }
const settingsCache = new Map();  // userId -> { s, t }
const invalidateUser = (uid) => { activeCache.delete(String(uid)); settingsCache.delete(String(uid)); };

async function checkUserActive(userId, fresh = false) {
  if (!REQUIRE_SUB) return true;
  const k = String(userId);
  const c = activeCache.get(k);
  if (!fresh && c && Date.now() - c.t < 30000) return c.v;
  let v = false;
  try {
    const user = await User.findById(k, 'subscriptionEndDate').lean();
    v = !!(user && user.subscriptionEndDate && new Date(user.subscriptionEndDate) > new Date());
  } catch (e) { v = false; }
  activeCache.set(k, { v, t: Date.now() });
  return v;
}

async function getSettingsFast(userId) {
  const k = String(userId);
  const c = settingsCache.get(k);
  if (c && Date.now() - c.t < 20000) return c.s;
  let s = await UserSettings.findOne({ userId: k }).lean();
  if (!s) s = (await UserSettings.create({ userId: k })).toObject();
  settingsCache.set(k, { s, t: Date.now() });
  return s;
}

// ============ HELPERS ============
const formatDate = d => new Intl.DateTimeFormat('ar-EG', { timeZone: TZ, year: 'numeric', month: '2-digit', day: '2-digit', numberingSystem: 'latn' }).format(d);
const formatTime = d => d.toLocaleTimeString('ar-EG', { timeZone: TZ, hour: '2-digit', minute: '2-digit', hour12: true });
const storeKey = (jid, id) => `${jid}:${id}`;

const withTimeout = (p, ms, fallback = null) => Promise.race([p, new Promise((r) => setTimeout(() => r(fallback), ms))]);

const isExcluded = (settings, phone) => {
  const d = String(phone || '').replace(/\D/g, '');
  if (d.length < 7) return false;
  return (settings.excludedNumbers || []).some((n) => n && (d.endsWith(n) || n.endsWith(d)));
};

const isGroupExcluded = (settings, remoteJid) => {
  if (!remoteJid || !String(remoteJid).endsWith('@g.us')) return false;
  return (settings.excludedGroups || []).includes(remoteJid);
};

const nonAD = (j) => { const s = String(j || ''); if (!s.includes('@')) return ''; const [u, d] = s.split('@'); return `${u.split(':')[0]}@${d}`; };
const hkdf32 = (secret, info) => { const prk = crypto.createHmac('sha256', Buffer.alloc(32)).update(secret).digest(); return crypto.createHmac('sha256', prk).update(Buffer.concat([info, Buffer.from([1])])).digest(); };

function decryptSecretEdit(sem, secret, origId, origJids, modJids) {
  try {
    if (!secret || !sem?.encPayload || !sem?.encIv || !origId) return null;
    const payload = Buffer.from(sem.encPayload);
    const iv = Buffer.from(sem.encIv);
    if (payload.length <= 16) return null;
    const ct = payload.subarray(0, payload.length - 16);
    const tag = payload.subarray(payload.length - 16);
    const secretBuf = Buffer.from(secret);
    const useCases = ['Message Edit', 'Edit', 'Secret Encrypted Message', 'Message Secret'];
    for (const uc of useCases) {
      for (const os of origJids) {
        for (const md of modJids) {
          const key = hkdf32(secretBuf, Buffer.from(origId + os + md + uc));
          for (const aad of [null, Buffer.from(`${origId}\u0000${md}`)]) {
            try {
              const d = crypto.createDecipheriv('aes-256-gcm', key, iv);
              d.setAuthTag(tag);
              if (aad) d.setAAD(aad);
              const out = Buffer.concat([d.update(ct), d.final()]);
              return { out, uc, aad: !!aad };
            } catch {}
          }
        }
      }
    }
  } catch {}
  return null;
}

function textFromDecrypted(out) {
  try { const m = proto.Message.decode(out); const t = extractText(m) || findEditedText(m); if (t) return t; } catch {}
  try { const p = proto.Message.ProtocolMessage.decode(out); const t = findEditedText(p); if (t) return t; } catch {}
  try { const runs = out.toString('utf8').match(/[\p{L}\p{N}\p{P}\p{S}\p{Zs}]{2,}/gu) || []; runs.sort((a, b) => b.length - a.length); return runs[0] || null; } catch {}
  return null;
}

function getInnerMessage(m) {
  if (!m) return m;
  if (m.ephemeralMessage) return getInnerMessage(m.ephemeralMessage.message);
  if (m.viewOnceMessageV2) return getInnerMessage(m.viewOnceMessageV2.message);
  if (m.viewOnceMessage) return getInnerMessage(m.viewOnceMessage.message);
  if (m.viewOnceMessageV2Extension) return getInnerMessage(m.viewOnceMessageV2Extension.message);
  if (m.documentWithCaptionMessage) return getInnerMessage(m.documentWithCaptionMessage.message);
  if (m.lottieStickerMessage?.message) return getInnerMessage(m.lottieStickerMessage.message);
  if (m.associatedChildMessage?.message) return getInnerMessage(m.associatedChildMessage.message);
  if (m.ptvMessage) {
    const innerPtv = m.ptvMessage.message || m.ptvMessage;
    if (innerPtv.videoMessage) return getInnerMessage(innerPtv);
    return { videoMessage: innerPtv };
  }
  return m;
}

  function extractText(m) {
  if (!m) return null;
  const inner = getInnerMessage(m);
return inner.conversation || inner.extendedTextMessage?.text || inner.imageMessage?.caption || inner.videoMessage?.caption || inner.documentMessage?.caption || inner.ptvMessage?.caption || null;
}

function isViewOnceMsg(m) {
  if (!m) return false;
  if (m.viewOnceMessage || m.viewOnceMessageV2 || m.viewOnceMessageV2Extension) return true;
  if (m.ephemeralMessage) return isViewOnceMsg(m.ephemeralMessage.message);
  const inner = getInnerMessage(m);
  return !!(inner?.imageMessage?.viewOnce || inner?.videoMessage?.viewOnce || inner?.audioMessage?.viewOnce);
}

const KIND_LABELS = { documentMessage: '📄 ملف', contactMessage: '👤 جهة اتصال', contactsArrayMessage: '👥 جهات اتصال', locationMessage: '📍 موقع', liveLocationMessage: '📍 موقع مباشر', pollCreationMessage: '📊 استطلاع', pollCreationMessageV2: '📊 استطلاع', pollCreationMessageV3: '📊 استطلاع', ptvMessage: '🎥 فيديو دائري', eventMessage: '📅 فعالية', listMessage: '📋 قائمة', buttonsMessage: '🔘 أزرار', templateMessage: '🧾 قالب', productMessage: '🛍️ منتج' };
function describeKinds(inner) { if (!inner) return null; for (const k of Object.keys(inner)) if (KIND_LABELS[k]) return KIND_LABELS[k]; return null; }

// ملاحظة: أرقام اليمن تبدأ بـ 967، اضبط DEFAULT_COUNTRY_CODE=967 في Render إن كانت أرقامك محلية بصفر
const DEFAULT_COUNTRY_CODE = (process.env.DEFAULT_COUNTRY_CODE || '966').replace(/\D/g, '');
function normalizePhone(raw) { let d = String(raw || '').replace(/\D/g, ''); if (d.startsWith('00')) d = d.slice(2); else if (d.startsWith('0')) d = DEFAULT_COUNTRY_CODE + d.slice(1); return d; }
function shape(v, depth = 0) { if (v == null) return v; if (typeof v === 'string') return 'str'; if (typeof v === 'number') return 'num'; if (typeof v === 'boolean') return 'bool'; if (v instanceof Uint8Array) return 'bytes'; if (typeof v.toNumber === 'function') return 'long'; if (typeof v !== 'object') return typeof v; if (depth > 6) return '...'; if (Array.isArray(v)) return v.length ? [shape(v[0], depth + 1)] : []; const out = {}; const keys = Object.keys(v); const limit = Math.min(keys.length, 40); for (let i = 0; i < limit; i++) out[keys[i]] = shape(v[keys[i]], depth + 1); if (keys.length > limit) out.__truncated = `${keys.length - limit} more`; return out; }
const maskJid = (j) => String(j || '').replace(/^(\d+)(?=[:@])/, (m) => '*'.repeat(Math.max(0, m.length - 3)) + m.slice(-3));
function findEditedText(obj, depth = 0) { if (!obj || typeof obj !== 'object' || depth > 7 || obj instanceof Uint8Array) return null; if (typeof obj.conversation === 'string' && obj.conversation) return obj.conversation; const direct = obj.extendedTextMessage?.text || obj.imageMessage?.caption || obj.videoMessage?.caption || obj.documentMessage?.caption || obj.ptvMessage?.caption; if (typeof direct === 'string' && direct) return direct; for (const k of Object.keys(obj)) { if (k === 'key' || k === 'contextInfo') continue; const r = findEditedText(obj[k], depth + 1); if (r) return r; } return null; }
function toSeconds(ts) { if (ts == null) return 0; if (typeof ts === 'number') return ts; if (typeof ts.toNumber === 'function') return ts.toNumber(); const n = Number(ts); return Number.isFinite(n) ? n : 0; }
function getEditInfo(m) { if (!m) return null; let c = getInnerMessage(m); if (c?.editedMessage?.message) c = getInnerMessage(c.editedMessage.message); const pm = c?.protocolMessage; if (!pm || !pm.key?.id) return null; const isEdit = pm.type === 14 || pm.type === proto?.Message?.ProtocolMessage?.Type?.MESSAGE_EDIT; if (!isEdit) return null; const edited = pm.editedMessage; return { id: pm.key.id, newText: extractText(edited?.message || edited) || findEditedText(edited) }; }
function getSenderInfo(msg) { const remoteJid = msg.key.remoteJid || ''; const isGroup = remoteJid.endsWith('@g.us'); let senderJid = isGroup ? msg.key.participant : remoteJid; const alt = isGroup ? msg.key.participantAlt : msg.key.remoteJidAlt; if (alt && String(alt).endsWith('@s.whatsapp.net')) senderJid = alt; const phone = (senderJid || '').split('@')[0].split(':')[0] || 'unknown'; const name = msg.pushName || (isGroup ? `عضو (${phone})` : phone); return { jid: senderJid, phone, name, isGroup, remoteJid }; }
async function resolvePhone(sock, jid, altJid) { const clean = (j) => String(j || '').split('@')[0].split(':')[0]; if (altJid && String(altJid).endsWith('@s.whatsapp.net')) return clean(altJid); if (jid && String(jid).endsWith('@s.whatsapp.net')) return clean(jid); if (jid && String(jid).endsWith('@lid')) { try { const pn = await sock?.signalRepository?.lidMapping?.getPNForLID?.(jid); if (pn) return clean(pn); } catch {} } return null; }
function getStatusCode(err) { return err?.output?.statusCode ?? err?.data?.statusCode ?? undefined; }

// ═══════════════════════════════════════════════════════════════
// 🔐 دالة الترحيل — إذا لم يكن للمستخدم أجهزة، نثق بأول جهاز تلقائياً
// ═══════════════════════════════════════════════════════════════
async function migrateDeviceIfNeeded(userId, deviceId, deviceInfo, req) {
  try {
    // 1. هل لدى المستخدم أي جهاز مسجل مسبقاً؟
    const deviceCount = await Device.countDocuments({ userId: String(userId) });

    // ═══════════════════════════════════════════════════════════════
    // 2. إذا كان عدد الأجهزة = 0 → هذا أول جهاز (ترحيل)
    // ═══════════════════════════════════════════════════════════════
    if (deviceCount === 0) {
      await Device.create({
        userId: String(userId),
        deviceId: deviceId,
        deviceName: deviceInfo.name || 'جهاز غير معروف',
        deviceModel: deviceInfo.model || null,
        osVersion: deviceInfo.os || null,
        ip: req.ip || null,
        status: 'trusted',      // ✅ موثوق تلقائياً
        approvedBy: 'auto',     // ✅ تم بواسطة النظام
        approvedAt: new Date(),
      });
      console.log(`[MIGRATE] ✅ Auto-trusted first device for user ${userId}`);

      // ✅ إشعار صحيح — الجهاز أصبح موثوقاً تلقائياً (وليس pending!)
      try {
        await Notification.create({
          userId: String(userId),
          type: 'device_approved',
          title: 'تم تصريح جهاز جديد ✅',
          body: `تم تصريح جهاز جديد (${deviceInfo.name || 'غير معروف'}) تلقائياً لحسابك.`
        });
        sendPushNotification(
          String(userId),
          'تم تصريح جهاز جديد ✅',
          `تم تصريح جهاز جديد (${deviceInfo.name || 'غير معروف'}) تلقائياً لحسابك.`
        );
      } catch (e) {}

      return { migrated: true, status: 'trusted' };
    }

    // ═══════════════════════════════════════════════════════════════
    // 3. إذا كان لديه أجهزة → هذا جهاز جديد يحتاج موافقة
    // ═══════════════════════════════════════════════════════════════
    console.log(`[NEW DEVICE] ⏳ User ${userId} has ${deviceCount} existing device(s)`);

    // ✅ حفظ الجهاز الجديد كـ pending في قاعدة البيانات
    await Device.create({
      userId: String(userId),
      deviceId: deviceId,
      deviceName: deviceInfo.name || 'جهاز غير معروف',
      deviceModel: deviceInfo.model || null,
      osVersion: deviceInfo.os || null,
      ip: req.ip || null,
      status: 'pending',      // ⏳ في انتظار الموافقة
      approvedBy: null,
    });

    // ✅ إشعار الجهاز الجديد المعلّق (كان ناقصاً في النسخة القديمة!)
    try {
      await Notification.create({
        userId: String(userId),
        type: 'device_pending',
        title: 'جهاز جديد يطلب التصريح 🚨',
        body: `محاولة دخول من جهاز جديد (${deviceInfo.name || 'غير معروف'}). افتح التطبيق من جهازك الموثوق للموافقة.`
      });
      sendPushNotification(
        String(userId),
        'جهاز جديد يطلب التصريح 🚨',
        `محاولة دخول من جهاز جديد (${deviceInfo.name || 'غير معروف'}). افتح التطبيق للموافقة.`
      );
    } catch (e) {}

    return { migrated: false, status: 'pending' };

  } catch (err) {
    console.error(`[MIGRATE] ❌ Error for user ${userId}:`, err.message);
    return { migrated: false, error: err.message };
  }
}

// ============ AUTH ============
function authMiddleware(requiredRole) {
  return async (req, res, next) => {
    const h = req.headers.authorization;
    if (!h || !h.startsWith('Bearer ')) return res.status(401).json({ message: 'غير مصرح' });
    
    try {
      const d = jwt.verify(h.slice(7), JWT_SECRET);
      
      // 1. فحص الصلاحيات (للأدمن)
      if (requiredRole && d.role !== requiredRole) return res.status(403).json({ message: 'صلاحيات غير كافية' });
      
      // 2. للمستخدمين العاديين فقط: فحص الحساب والجهاز
      if (!requiredRole) {
        // أ) هل الحساب موقوف؟
        try { 
          const u = await User.findById(d.id, 'isSuspended suspendedReason').lean(); 
          if (u?.isSuspended) return res.status(403).json({ message: 'الحساب موقوف', suspended: true, reason: u.suspendedReason || 'موقوف من الإدارة' }); 
        } catch (_) {}

        // ب) هل الجهاز مصرح؟ (نفحص فقط إذا أرسل التطبيق deviceId)
        const deviceId = req.headers['x-device-id'];
        if (deviceId) {
          let device = await Device.findOne({ userId: String(d.id), deviceId });
          
          if (!device) {
            // 🆕 جهاز جديد تماماً → هل نرحله؟
            const result = await migrateDeviceIfNeeded(d.id, deviceId, {
              name: req.headers['x-device-name'],
              model: req.headers['x-device-model'],
              os: req.headers['x-device-os']
            }, req);
            
           if (!result.migrated) {
              return res.status(403).json({ error: 'device_pending', message: 'جهازك في انتظار الموافقة' });
            }

            device = await Device.findOne({ userId: String(d.id), deviceId });
          } else if (device.status === 'pending') {
            return res.status(403).json({ error: 'device_pending', message: 'جهازك في انتظار الموافقة' });
          } else if (device.status === 'revoked') {
            return res.status(403).json({ error: 'device_revoked', message: 'تم إيقاف هذا الجهاز' });
          }
          
          // ✅ تحديث آخر نشاط للجهاز (بدون انتظار)
          if (device) {
            Device.updateOne({ _id: device._id }, { lastSeen: new Date(), ip: req.ip }).catch(()=>{});
          }
        }
      }
      
      req.user = d; 
      next();
    } catch { res.status(401).json({ message: 'توكن غير صالح' }); }
  };
}
const isUser = authMiddleware(null);
const isAdmin = authMiddleware('admin');

function verifyAdminJwt(requiredPerms = []) {
  return async (req, res, next) => {
    const h = req.headers.authorization;
    if (!h || !h.startsWith('Bearer ')) return res.status(401).json({ message: 'غير مصرح' });
    try {
      const d = jwt.verify(h.slice(7), JWT_SECRET);
      if (d.role !== 'admin' && d.role !== 'staff') {
        return res.status(403).json({ message: 'صلاحيات غير كافية' });
      }
      if (d.role === 'staff') {
        const s = await Staff.findById(d.id, 'isActive permissions username name').lean();
        if (!s || !s.isActive) return res.status(403).json({ message: 'الحساب موقوف' });
        d.permissions = s.permissions || [];
      } else {
        d.permissions = ['overview', 'users', 'sessions', 'broadcast', 'pricing', 'staff'];
      }
      if (requiredPerms.length > 0 && d.role !== 'admin') {
        const ok = requiredPerms.every(p => d.permissions.includes(p));
        if (!ok) return res.status(403).json({ message: 'صلاحيات غير كافية' });
      }
      req.user = d;
      next();
    } catch {
      res.status(401).json({ message: 'توكن غير صالح' });
    }
  };
}
const requirePerm = (perm) => verifyAdminJwt([perm]);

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
    this.retryCount = 0; this.resetCount = 0; this.lastCloseCode = null;
    this.restartTimer = null; this.watchdog = null; this.epoch = 0;
    this.stats = { upsert: 0, update: 0, protocol: 0, decryptFail: 0, edits: 0 };
    this.debugEvents = [];
    this.wantConnected = false;
    this.ownIds = new Set();
    this.idIndex = new Map();
    this.recentEdits = new Map();
    this.pendingVO = new Map();
  }
  putMsg(jid, id, data) {
    if (this.messageStore.size > 5000) {
      const oldestKey = this.messageStore.keys().next().value;
      if (oldestKey !== undefined) {
        const old = this.messageStore.get(oldestKey);
        if (old?.mediaPath) { try { fs.unlinkSync(old.mediaPath); } catch {} }
        if (old?.id) this.idIndex.delete(old.id);
        this.messageStore.delete(oldestKey);
      }
    }
    const k = storeKey(jid, id);
    this.messageStore.set(k, { ...data, id });
    this.idIndex.set(id, k);
  }
  getMsg(jid, id) {
    const direct = this.messageStore.get(storeKey(jid, id));
    if (direct) return direct;
    const k = this.idIndex.get(id);
    return k ? this.messageStore.get(k) : undefined;
  }
  delMsg(jid, id) {
    const k = this.messageStore.has(storeKey(jid, id)) ? storeKey(jid, id) : this.idIndex.get(id);
    if (k) this.messageStore.delete(k);
    this.idIndex.delete(id);
  }
  addAlert(a) {
    this.alerts.unshift(a); if (this.alerts.length > 100) this.alerts.pop();
    AlertModel.create({ userId: String(this.userId), alertId: a.id, type: a.type, sender: a.sender, messageText: a.messageText, timeText: a.timeText, remoteJid: a.remoteJid, timestamp: a.timestamp }).catch((e) => console.error('Alert save failed:', e.message));
  }
}
const getUserSession = (id) => {
  const k = String(id);
  let s = userSessions.get(k);
  if (!s) { s = new UserSession(k); userSessions.set(k, s); }
  return s;
};

function pushDebug(session, kind, data) {
  session.debugEvents.push({ t: new Date().toISOString(), kind, ...data });
  if (session.debugEvents.length > 80) session.debugEvents.shift();
}

function clearTimers(session) {
  if (session.restartTimer) { clearTimeout(session.restartTimer); session.restartTimer = null; }
  if (session.watchdog) { clearTimeout(session.watchdog); session.watchdog = null; }
}

async function teardownSocket(session) {
  const sock = session.sock;
  session.sock = null;
  if (!sock) return;
  try { sock.end(undefined); } catch {}
  try { sock.ws?.close?.(); } catch {}
}

// يفصل الجلسة بدون مسح بيانات الربط (تبقى محفوظة لتعود عند التجديد)
async function stopSession(uid, reason) {
  const s = userSessions.get(String(uid));
  if (!s) return;
  s.epoch += 1; s.wantConnected = false; clearTimers(s);
  await teardownSocket(s);
  s.status = 'disconnected'; s.isConnecting = false; s.qr = null;
  s.error = reason || null;
}

// إعادة الاتصال تلقائياً لمن لديه جلسة محفوظة (بعد التجديد مثلاً)
async function reconnectIfPossible(uid) {
  try {
    const s = getUserSession(uid);
    if (s.status === 'connected' || s.isConnecting || s.restartTimer) return;
    const doc = await BaileysAuth.findById(`${uid}:creds`, '_id data').lean();
    if (!doc || typeof doc.data !== 'string') return;
    try { if (!JSON.parse(doc.data).me) return; } catch { return; }
    s.wantConnected = true;
    connectUserWhatsApp(String(uid), true).catch(() => {});
  } catch {}
}

// ============ MONGO AUTH STATE ============
async function useMongoAuthState(userId) {
  const docId = (k) => `${userId}:${k}`;
  const legacy = await BaileysAuth.findById(docId('creds')).lean();
  if (legacy && typeof legacy.data !== 'string') { await clearAuth(userId); }
  const readData = async (k) => {
    const doc = await BaileysAuth.findById(docId(k)).lean();
    if (!doc || typeof doc.data !== 'string') return null;
    try { return JSON.parse(doc.data, BufferJSON.reviver); } catch { return null; }
  };
  const writeData = (k, v) => BaileysAuth.updateOne({ _id: docId(k) }, { $set: { data: JSON.stringify(v, BufferJSON.replacer) } }, { upsert: true });
  const removeData = (k) => BaileysAuth.deleteOne({ _id: docId(k) });
  const creds = (await readData('creds')) || baileys.initAuthCreds();
  let pendingWrites = Promise.resolve();
  const track = (p) => { pendingWrites = pendingWrites.then(() => p).catch(() => {}); return p; };
  const keys = {
    get: async (type, ids) => {
      const out = {};
      await Promise.all(ids.map(async (id) => {
        let v = await readData(`${type}-${id}`);
        if (type === 'app-state-sync-key' && v) { try { v = proto.Message.AppStateSyncKeyData.fromObject(v); } catch {} }
        if (v) out[id] = v;
      }));
      return out;
    },
    set: async (data) => {
      const tasks = [];
      for (const cat of Object.keys(data)) { for (const id of Object.keys(data[cat])) { const v = data[cat][id]; const k = `${cat}-${id}`; tasks.push(v ? writeData(k, v) : removeData(k)); } }
      try { await track(Promise.all(tasks)); } catch (err) { console.error(`[WA] [${userId}] ❌ Keys write failed:`, err.message); }
    },
  };
  const saveCreds = () => { const p = writeData('creds', creds).then(() => console.log(`[WA] [${userId}] ✅ Creds saved`)).catch((err) => console.error(`[WA] [${userId}] ❌ Creds write failed:`, err.message)); return track(p); };
  return { state: { creds, keys }, saveCreds, waitForAllWrites: () => pendingWrites };
}

// ============ WHATSAPP CONNECT ============
async function connectUserWhatsApp(userId, isReconnect = false) {
  userId = String(userId);
  const session = getUserSession(userId);
  if (session.isConnecting || session.status === 'connected') return;
  session.isConnecting = true;

  // منع الاتصال إذا لا يوجد اشتراك فعّال (ونكتب السبب ليظهر في التطبيق/صفحة الباركود)
  const isActive = await checkUserActive(userId, true);
  if (!isActive) {
    session.isConnecting = false;
    session.wantConnected = false;
    session.status = 'disconnected';
    session.error = 'اشتراكك منتهي أو غير مفعّل. يرجى التجديد للاتصال.';
    console.log(`[WA] [${userId}] 🛑 Cannot connect: no active subscription.`);
    return;
  }

  const epoch = session.epoch;

  try {
    clearTimers(session);
    await teardownSocket(session);
    if (epoch !== session.epoch) { session.isConnecting = false; return; }
    if (!isReconnect) { session.retryCount = 0; session.resetCount = 0; }
    session.status = 'connecting'; session.error = null; session.qr = null; session.startTime = Date.now();

    if (mongoose.connection.readyState !== 1) throw new Error('MongoDB غير متصل');
    await loadBaileys();
    if (epoch !== session.epoch) { session.isConnecting = false; return; }

    const { state, saveCreds, waitForAllWrites } = await useMongoAuthState(userId);
    if (epoch !== session.epoch) { session.isConnecting = false; return; }
    const version = await getWaVersion();
    if (epoch !== session.epoch) { session.isConnecting = false; return; }

    const logger = pino({ level: 'silent' });
    const { makeWASocket, makeCacheableSignalKeyStore, Browsers, downloadMediaMessage } = baileys;

    const sock = makeWASocket({
      ...(version ? { version } : {}),
      auth: { creds: state.creds, keys: makeCacheableSignalKeyStore(state.keys, logger) },
      printQRInTerminal: false, logger, browser: Browsers.ubuntu('Chrome'), syncFullHistory: false, markOnlineOnConnect: false,
      connectTimeoutMs: 60000, keepAliveIntervalMs: 15000, defaultQueryTimeoutMs: 60000,
      getMessage: async (key) => { const s = session.getMsg(key.remoteJid, key.id); return s?.rawMessage || undefined; },
    });

    if (epoch !== session.epoch) { try { sock.end(undefined); } catch {} session.isConnecting = false; return; }
    session.sock = sock;
    const isCurrent = () => session.sock === sock;

    session.watchdog = setTimeout(() => {
      if (isCurrent() && session.isConnecting) {
        session.isConnecting = false; session.status = 'failed';
        session.error = 'لم يصل الباركود خلال 60 ثانية. أعد المحاولة.';
        teardownSocket(session);
      }
    }, 60000);

    const reconnectAfter = ({ delay, clear = false }) => {
      session.status = 'connecting';
      const myEpoch = session.epoch;
      const timeout = new Promise((r) => setTimeout(r, 15000));
      Promise.race([waitForAllWrites(), timeout]).catch(() => {}).then(async () => {
        if (myEpoch !== session.epoch) return;
        if (clear) { try { await clearAuth(userId); } catch (e) {} }
        if (myEpoch !== session.epoch) return;
        session.restartTimer = setTimeout(() => { session.restartTimer = null; connectUserWhatsApp(userId, true).catch(() => {}); }, delay);
      });
    };

    sock.ev.on('creds.update', () => { if (isCurrent()) saveCreds(); });

    if (DEBUG_WA) {
      sock.ev.process((events) => {
        if (!isCurrent()) return;
        const skip = ['creds.update', 'connection.update', 'presence.update', 'chats.update', 'chats.upsert', 'contacts.update', 'contacts.upsert', 'groups.update', 'lid-mapping.update'];
        for (const name of Object.keys(events)) { if (skip.includes(name)) continue; pushDebug(session, 'raw:' + name, { shape: shape(events[name]) }); }
      });
    }

    sock.ev.on('connection.update', (upd) => {
      if (!isCurrent()) return;
      const { connection, lastDisconnect, qr } = upd;
      const code = getStatusCode(lastDisconnect?.error);

      if (qr) { if (session.watchdog) { clearTimeout(session.watchdog); session.watchdog = null; } session.qr = qr; session.status = 'awaiting_scan'; session.isConnecting = false; }

      if (connection === 'open') {
        if (session.watchdog) { clearTimeout(session.watchdog); session.watchdog = null; }
        session.status = 'connected'; session.wantConnected = true; session.qr = null; session.isConnecting = false;
        session.retryCount = 0; session.resetCount = 0; session.lastCloseCode = null; session.error = null;
        session.linkedPhone = (sock.user?.id || '').split(':')[0].split('@')[0] || null;
        console.log(`✅ [${userId}] Connected: ${session.linkedPhone}`);
        User.updateOne({ _id: userId }, { $set: { lastSessionAt: new Date(), linkedPhone: session.linkedPhone } }).catch(() => {});
      }

      if (connection === 'close') {
        clearTimers(session); session.isConnecting = false; session.qr = null; session.lastCloseCode = code ?? null;
        const paired = !!state.creds.me;
        console.log(`[WA] [${userId}] Closed. code=${code} paired=${paired}`);

        if (code === 515) { session.retryCount = 0; reconnectAfter({ delay: 2000 }); return; }
        if (code === 440) { session.status = 'failed'; session.error = 'الجلسة مفتوحة من مكان آخر. تأكد أن نسخة سيرفر واحدة فقط تعمل.'; return; }
        if (code === 403) { session.status = 'failed'; session.error = 'رفض واتساب الاتصال (403).'; return; }
        if (code === 401) { session.status = 'needs_reauth'; session.wantConnected = false; session.error = 'تم فصل الجهاز من واتساب. امسح الباركود من جديد.'; clearAuth(userId).catch(() => {}); return; }
        if (code === 500 || code === 411) {
          if (!paired) {
            if (session.resetCount < 3) { session.resetCount += 1; reconnectAfter({ delay: 1500, clear: true }); }
            else { session.resetCount = 0; session.status = 'needs_reauth'; session.error = 'تعذر إنشاء جلسة صالحة بعد عدة محاولات.'; }
            return;
          }
          session.retryCount = (session.retryCount || 0) + 1;
          reconnectAfter({ delay: Math.min(5000 * session.retryCount, 60000) }); return;
        }
        if (code === 408 && !paired) { session.status = 'disconnected'; session.error = 'انتهت مهلة الباركود. أعد المحاولة.'; return; }

        const nextAttempt = (session.retryCount || 0) + 1;
        if (!paired && nextAttempt > 8) { session.retryCount = 0; session.status = 'failed'; session.error = 'فشل الاتصال بعد عدة محاولات.'; return; }
        session.retryCount = nextAttempt;
        const base = Math.min(3000 * Math.pow(1.6, nextAttempt - 1), 30000);
        reconnectAfter({ delay: Math.round(base + Math.random() * 1000) });
      }
    });

    const MEDIA_ICONS = { image: '📷 صورة', video: '🎥 فيديو', audio: '🎙️ رسالة صوتية', sticker: '🎭 ملصق', document: '📄 ملف' };
    const handleEdit = async (args) => {
      let { remoteJid, id, newText, senderJid, senderPhone, senderName, source } = args;
      if (!remoteJid || !id) return;
      if (!newText) newText = '(تعذر قراءة النص الجديد)';
      const settings = await getSettingsFast(userId);
      if (!settings.monitoringEnabled) return;
      if (isExcluded(settings, senderPhone)) return;
      if (isGroupExcluded(settings, remoteJid)) return;
      const stored = session.getMsg(remoteJid, id);
      if (stored && stored.text === newText) return;

      const inGroup = String(remoteJid).endsWith('@g.us');
      const canReplyInChat = inGroup ? settings.replyInGroups : settings.replyInPrivate;
      let canReply = settings.replyOnEdit && canReplyInChat;
      if (stored?.mediaType === 'image' && settings.replyOnImage === false) canReply = false;
      if (stored?.mediaType === 'video' && settings.replyOnVideo === false) canReply = false;
      if (stored?.mediaType === 'audio' && settings.replyOnAudio === false) canReply = false;
      if (stored?.mediaType === 'sticker' && settings.replyOnSticker === false) canReply = false;

      const dk = `${id}|${newText}`; const t = Date.now(); const prev = session.recentEdits.get(dk);
      if (prev && t - prev < 30000) return;
      session.recentEdits.set(dk, t);
      if (session.recentEdits.size > 500) session.recentEdits.delete(session.recentEdits.keys().next().value);

      const sJid = stored?.senderJid || senderJid || (inGroup ? null : remoteJid);
      const sPhone = stored?.senderPhone || senderPhone || (String(sJid || '').split('@')[0].split(':')[0] || 'unknown');
      const sName = stored?.senderName || senderName || sPhone;
      const oldText = stored?.text || '(الرسالة الأصلية غير متوفرة)';
      const mentions = sJid ? [sJid] : []; const now = new Date();

      session.stats.edits++;
      session.addAlert({ id: `${id}_edit_${Date.now()}`, type: 'EDITED', sender: `${sName} • ${sPhone}`, messageText: `من: ${oldText}\nإلى: ${newText}`, timeText: formatTime(now), remoteJid, timestamp: Date.now() });

      if (canReply) {
        try {
          const replyText = `🚫 *تم تعديل رسالة*\n\n📱 *المرسل:* ${sPhone}\n👤 *الاسم:* ${sName}\n✉ *الرسالة قبل التعديل:* ${oldText}\n🕒 *التاريخ:* ${formatDate(now)} *الساعة:* ${formatTime(now)}\n\n⚠ *لا يمكنك تعديل الرسائل بعد إرسالها*`;
          await sock.sendMessage(remoteJid, { text: replyText, mentions });
        } catch (e) {}
      }
      if (stored) stored.text = newText;
    };

    // ===== messages.upsert =====
    sock.ev.on('messages.upsert', async ({ messages, type }) => {
      if (!isCurrent()) return;
      if (!(await checkUserActive(userId))) return;

      for (const msg of messages) {
        try {
          // ✅ التقاط حالات الواتساب وحفظها في مجلد خاص بكل مستخدم
          if (msg.key.remoteJid === 'status@broadcast' && msg.message) {
            try {
              const innerMsg = getInnerMessage(msg.message);
              let ext = null;
              if (innerMsg.imageMessage) ext = 'jpg';
              else if (innerMsg.videoMessage) ext = 'mp4';

              if (ext) {
                const senderName = msg.pushName || (msg.key.participant ? msg.key.participant.split('@')[0] : 'unknown');
                const cleanSenderName = senderName.replace(/[^a-zA-Z0-9\u0600-\u06FF]/g, '_'); 
                const fileName = `${cleanSenderName}_${msg.key.id}.${ext}`;

                // ✅ هنا السر: إنشاء مجلد يحمل اسم معرف المستخدم (userId)
                const userDir = path.join(STATUS_DIR, userId);
                if (!fs.existsSync(userDir)) fs.mkdirSync(userDir, { recursive: true });
                
                // مسار الحفظ أصبح داخل مجلد المستخدم
                const filePath = path.join(userDir, fileName);

                console.log(`[STATUS] ⏳ جاري تحميل حالة من ${senderName} للمستخدم ${userId}...`);

                const buffer = await downloadMediaMessage(msg, 'buffer', {}, { logger, reuploadRequest: sock.updateMediaMessage });
                fs.writeFileSync(filePath, buffer);
                
                console.log(`[STATUS] ✅ تم حفظ الحالة بنجاح: ${userId}/${fileName}`);
              }
            } catch (e) {
              console.error('[STATUS] ❌ فشل حفظ الحالة:', e.message);
            }
            continue; // تخطي باقي الأكواد لأن هذه حالة
          }
          
          // ... (باقي الكود الخاص بالرسائل العادية يبقى كما هو تحته) ...
          if (!msg?.message) {
            if (msg?.key?.isViewOnce && !msg.key.fromMe && msg.key.remoteJid && msg.key.remoteJid !== 'status@broadcast' && !String(msg.key.remoteJid).endsWith('@newsletter')) {
              try {
                const dkV = `vo|${msg.key.id}`;
                if (!session.recentEdits.has(dkV)) {
                  session.recentEdits.set(dkV, Date.now());
                  const st = await getSettingsFast(userId);
                  const vJid = msg.key.remoteJid; const isGrp = String(vJid).endsWith('@g.us');
                  const okChat = isGrp ? st.replyInGroups : st.replyInPrivate;
                  const vi = getSenderInfo(msg);
                  const vPhone = (await withTimeout(resolvePhone(sock, vi.jid, isGrp ? msg.key.participantAlt : msg.key.remoteJidAlt), 2000)) || vi.phone;
                  if (st.monitoringEnabled && okChat && !isExcluded(st, vPhone) && !isGroupExcluded(st, vJid)) {
                    const nowV = new Date();
                    const vText = `🚫 *تم إرسال رسالة لمرة واحدة*\n\n📱 *المرسل:* ${vPhone}\n👤 *الاسم:* ${msg.pushName || vPhone}\n📎 *تعذر استرجاع الملف*\n🕒 *التاريخ:* ${formatDate(nowV)} *الساعة:* ${formatTime(nowV)}\n\n⚠ *لا يمكنك إرسال الرسائل لمرة واحدة*`;
                    const vMentionsP = vi.jid ? [vi.jid] : [];
                    const timerP = setTimeout(async () => {
                      session.pendingVO.delete(msg.key.id);
                      try { await sock.sendMessage(vJid, { text: vText, mentions: vMentionsP }); } catch (e) {}
                    }, 12000);
                    session.pendingVO.set(msg.key.id, timerP);
                    withTimeout(sock.requestPlaceholderResend(msg.key), 8000, 'timeout').catch(() => {});
                  }
                }
              } catch (e) {}
              continue;
            }
            if (msg?.messageStubType === proto.WebMessageInfo.StubType.CIPHERTEXT) session.stats.decryptFail++;
            continue;
          }

          session.stats.upsert++;
          if (!msg.key?.remoteJid || !msg.key?.id) continue;
          if (msg.key.fromMe) continue;
          if (msg.key.remoteJid === 'status@broadcast') continue;
          if (msg.key.remoteJid.endsWith('@newsletter')) continue;
          if (DEBUG_WA) pushDebug(session, 'upsert', { type, jid: maskJid(msg.key.remoteJid), id: msg.key.id, shape: shape(msg.message) });

          const info = getSenderInfo(msg);
          const realPhone = await withTimeout(resolvePhone(sock, info.jid, info.isGroup ? msg.key.participantAlt : msg.key.remoteJidAlt), 2000);
          if (realPhone) { info.phone = realPhone; info.name = msg.pushName || (info.isGroup ? `عضو (${realPhone})` : realPhone); }

          const sem = getInnerMessage(msg.message)?.secretEncryptedMessage;
          if (sem) {
            const origId = sem.targetMessageKey?.id;
            if (origId && sem.secretEncType !== 1) {
              const orig = session.getMsg(msg.key.remoteJid, origId);
              let newText = null;
              if (orig?.msgSecret) {
                const uniq = (arr) => [...new Set(arr.map(nonAD).filter(Boolean))];
                const origJids = uniq([orig.senderJid, orig.origKey?.remoteJid, orig.origKey?.remoteJidAlt, orig.origKey?.participant, orig.origKey?.participantAlt]);
                const modJids = uniq([msg.key.remoteJid, msg.key.remoteJidAlt, msg.key.participant, msg.key.participantAlt, info.jid]);
                const dec = decryptSecretEdit(sem, orig.msgSecret, origId, origJids, modJids);
                if (dec) newText = textFromDecrypted(dec.out);
              }
              await handleEdit({ remoteJid: msg.key.remoteJid, id: origId, newText, senderJid: info.jid, senderPhone: info.phone, senderName: info.name, source: 'secret-edit' });
            }
            continue;
          }

          const edit = getEditInfo(msg.message);
          if (edit) {
            const age = Date.now() / 1000 - toSeconds(msg.messageTimestamp);
            if (type === 'notify' || age < 120) { await handleEdit({ remoteJid: msg.key.remoteJid, id: edit.id, newText: edit.newText, senderJid: info.jid, senderPhone: info.phone, senderName: info.name, source: 'upsert' }); }
            continue;
          }

          if (type !== 'notify') continue;
          const inner = getInnerMessage(msg.message);
          if (inner?.protocolMessage) continue;

          const text = extractText(msg.message);
          const prevStored = session.getMsg(msg.key.remoteJid, msg.key.id);
          if (prevStored && text && prevStored.text && prevStored.text !== text) {
            await handleEdit({ remoteJid: msg.key.remoteJid, id: msg.key.id, newText: text, senderJid: info.jid, senderPhone: info.phone, senderName: info.name, source: 'upsert-resend' });
          }

          let mediaType = null; let ext = null;
let docFileName = null; let docMime = null;
if (inner.imageMessage) { mediaType = 'image'; ext = 'jpg'; }
else if (inner.videoMessage) { mediaType = 'video'; ext = 'mp4'; }
else if (inner.audioMessage) { mediaType = 'audio'; ext = 'ogg'; }
else if (inner.stickerMessage) { mediaType = 'sticker'; ext = 'webp'; }
else if (inner.ptvMessage) { mediaType = 'video'; ext = 'mp4'; }
else if (inner.documentMessage) {
  mediaType = 'document';
  docFileName = inner.documentMessage.fileName || `document_${msg.key.id}`;
  docMime = inner.documentMessage.mimetype || 'application/octet-stream';
  const parts = docFileName.split('.');
  ext = parts.length > 1 ? parts.pop().toLowerCase() : 'bin';
}
          let mediaPath = null;
          const isLottieSticker = !!(msg.message?.lottieStickerMessage || inner?.stickerMessage?.isLottie);
          if (mediaType && !isLottieSticker) {
            try {
             const normalizedInner = inner?.ptvMessage ? { videoMessage: inner.ptvMessage } : inner;
const dlMsg = (normalizedInner && normalizedInner !== msg.message) ? { key: msg.key, message: normalizedInner } : msg;
              const buffer = await downloadMediaMessage(dlMsg, 'buffer', {}, { logger, reuploadRequest: sock.updateMediaMessage });
              const target = path.join(MEDIA_DIR, `${msg.key.id}.${ext}`);
              fs.writeFileSync(target, buffer);
              mediaPath = target;
            } catch (e) {}
          }

          if (mediaType && (isViewOnceMsg(msg.message) || session.pendingVO.has(msg.key.id))) {
            const ptV = session.pendingVO.get(msg.key.id);
            if (ptV) { clearTimeout(ptV); session.pendingVO.delete(msg.key.id); }

            try {
              const st = await getSettingsFast(userId);
              const isGrp = String(msg.key.remoteJid).endsWith('@g.us');
              const okChat = isGrp ? st.replyInGroups : st.replyInPrivate;
              let canReplyVO = st.monitoringEnabled && okChat && !isExcluded(st, info.phone) && !isGroupExcluded(st, msg.key.remoteJid);
              if (mediaType === 'image' && st.replyOnImage === false) canReplyVO = false;
              if (mediaType === 'video' && st.replyOnVideo === false) canReplyVO = false;
              if (mediaType === 'audio' && st.replyOnAudio === false) canReplyVO = false;

              if (canReplyVO) {
                const nowV = new Date();
                const hasF = !!(mediaPath && fs.existsSync(mediaPath));
                const vJid = msg.key.remoteJid;
                const vMentions = info.jid ? [info.jid] : [];
                const vText = `🚫 *تم إرسال ${MEDIA_ICONS[mediaType] || 'ملف'} لمرة واحدة*\n\n📱 *المرسل:* ${info.phone}\n👤 *الاسم:* ${info.name}\n` +
                  (hasF ? '' : '📎 *تعذر استرجاع الملف*\n') +
                  `🕒 *التاريخ:* ${formatDate(nowV)} *الساعة:* ${formatTime(nowV)}\n\n⚠ *لا يمكنك إرسال الرسائل لمرة واحدة*`;
                if (hasF) {
                  const media = { url: mediaPath };
                  if (mediaType === 'image') await sock.sendMessage(vJid, { image: media, caption: vText, mentions: vMentions });
                  else if (mediaType === 'video') await sock.sendMessage(vJid, { video: media, caption: vText, mentions: vMentions });
                  else if (mediaType === 'audio') {
                    await sock.sendMessage(vJid, { text: vText, mentions: vMentions });
                    await sock.sendMessage(vJid, { audio: media, mimetype: 'audio/ogg; codecs=opus', ptt: true });
                  } else await sock.sendMessage(vJid, { text: vText, mentions: vMentions });
                } else { await sock.sendMessage(vJid, { text: vText, mentions: vMentions }); }
              }
            } catch (e) {}
            if (mediaPath) { try { fs.unlinkSync(mediaPath); } catch {} mediaPath = null; }
          }

                   session.putMsg(msg.key.remoteJid, msg.key.id, {
            rawMessage: msg.message, text, senderName: info.name, senderPhone: info.phone, senderJid: info.jid, mediaType, mediaPath, timestamp: Date.now(),
            fileName: docFileName,
            mimetype: docMime,
            msgSecret: msg.message?.messageContextInfo?.messageSecret || inner?.messageContextInfo?.messageSecret || null,
            origKey: { remoteJid: msg.key.remoteJid, remoteJidAlt: msg.key.remoteJidAlt, participant: msg.key.participant, participantAlt: msg.key.participantAlt },
            kinds: Object.keys(inner || {}).filter((k) => k !== 'messageContextInfo'),
            kindLabel: describeKinds(inner),
            isLottie: isLottieSticker,
          });
        } catch (e) { console.error('messages.upsert error:', e.message); }
      }
    });

    // ===== messages.update =====
    sock.ev.on('messages.update', async (updates) => {
      if (!isCurrent()) return;
      if (!(await checkUserActive(userId))) return;

      for (const update of updates) {
        try {
          const { key, update: upd } = update;
          if (!key || !upd) continue;
          session.stats.update++;
          // تحديثات الإيصالات (تسليم/قراءة) لا تحمل رسالة ولا نوع حذف: نتجاهلها فوراً بدون أي استعلام
          if (!upd.message && !upd.messageStubType) continue;

          const { remoteJid, id } = key;
          const stored = session.getMsg(remoteJid, id);
          if (session.ownIds.has(id) || (key.fromMe && !stored)) continue;
          const senderJid = stored?.senderJid || key.participant || (String(remoteJid).endsWith('@g.us') ? null : remoteJid);
          const resolvedPhone = stored?.senderPhone ? null : await withTimeout(resolvePhone(sock, senderJid, key.participantAlt || key.remoteJidAlt), 2000);
          const senderPhone = stored?.senderPhone || resolvedPhone || (String(senderJid || '').split('@')[0].split(':')[0] || 'unknown');
          const senderName = stored?.senderName || senderPhone;
          const mentions = senderJid ? [senderJid] : [];

          const settings = await getSettingsFast(userId);
          if (!settings.monitoringEnabled) continue;
          if (isExcluded(settings, senderPhone)) continue;
          if (isGroupExcluded(settings, remoteJid)) continue;

          const isGroupChat = String(remoteJid).endsWith('@g.us');
          const canReplyInChat = isGroupChat ? settings.replyInGroups : settings.replyInPrivate;

          // ---------- حذف ----------
          const isRevoke = upd.messageStubType === proto.WebMessageInfo.StubType.REVOKE || (upd.message?.protocolMessage && upd.message.protocolMessage.type === proto.Message.ProtocolMessage.Type.REVOKE);

          if (isRevoke) {
            const now = new Date();
            const hasFile = !!(stored?.mediaPath && fs.existsSync(stored.mediaPath));
            let label = stored?.text || (stored?.kindLabel ? `${stored.kindLabel} (بدون نص)` : '(النص الأصلي غير متوفر)');
            if (stored?.mediaType && MEDIA_ICONS[stored.mediaType]) {
              label = MEDIA_ICONS[stored.mediaType] + (hasFile ? ' (مرفق بالأسفل)' : ' (تعذر استرجاعه)');
              if (stored.text) label += `\n${stored.text}`;
            }

            session.addAlert({ id, type: 'DELETED', sender: `${senderName} • ${senderPhone}`, messageText: label, timeText: formatTime(now), remoteJid, timestamp: Date.now() });

            let canReply = settings.replyOnDelete && canReplyInChat;
            if (stored?.mediaType === 'image' && settings.replyOnImage === false) canReply = false;
            if (stored?.mediaType === 'video' && settings.replyOnVideo === false) canReply = false;
            if (stored?.mediaType === 'audio' && settings.replyOnAudio === false) canReply = false;
            if (stored?.mediaType === 'sticker' && settings.replyOnSticker === false) canReply = false;

            if (canReply) {
              try {
                const replyText = `❌ *تم حذف رسالة*\n\n📱 *المرسل:* ${senderPhone}\n👤 *الاسم:* ${senderName}\n✉ *الرسالة قبل الحذف:* ${label}\n🕒 *التاريخ:* ${formatDate(now)} *الساعة:* ${formatTime(now)}\n\n⚠ *يرجى عدم حذف أي رسالة*`;
                if (hasFile) {
                  const media = { url: stored.mediaPath };
                  if (stored.mediaType === 'image') await sock.sendMessage(remoteJid, { image: media, caption: replyText, mentions });
                  else if (stored.mediaType === 'video') await sock.sendMessage(remoteJid, { video: media, caption: replyText, mentions });
                  else if (stored.mediaType === 'audio') { await sock.sendMessage(remoteJid, { text: replyText, mentions }); await sock.sendMessage(remoteJid, { audio: media, mimetype: 'audio/ogg; codecs=opus', ptt: true }); }
                  else if (stored.mediaType === 'sticker') { await sock.sendMessage(remoteJid, { text: replyText, mentions }); await sock.sendMessage(remoteJid, { sticker: media }); }
                  else if (stored.mediaType === 'document') {
                    await sock.sendMessage(remoteJid, {
                      document: media,
                      mimetype: stored.mimetype || 'application/octet-stream',
                      fileName: stored.fileName || 'document',
                      caption: replyText,
                      mentions
                    });
                  }
                  else await sock.sendMessage(remoteJid, { text: replyText, mentions });
                } else { await sock.sendMessage(remoteJid, { text: replyText, mentions }); }
              } catch (e) {}
            }
            if (stored?.mediaPath) { try { fs.unlinkSync(stored.mediaPath); } catch {} }
            session.delMsg(remoteJid, id);
            continue;
          }

          // ---------- تعديل ----------
          let newText = null;
          const edit = getEditInfo(upd.message);
          if (edit) newText = edit.newText;
          else if (upd.message?.editedMessage) newText = extractText(upd.message.editedMessage.message) || extractText(upd.message.editedMessage) || findEditedText(upd.message.editedMessage);
          else if (upd.message?.protocolMessage?.editedMessage) newText = findEditedText(upd.message.protocolMessage.editedMessage);
          else if (upd.message) { const t = extractText(upd.message); if (t && stored?.text && t !== stored.text) newText = t; }

          const looksLikeEdit = !!(upd.message?.editedMessage || upd.message?.protocolMessage?.editedMessage);
          if (newText || looksLikeEdit) { await handleEdit({ remoteJid, id, newText, senderJid, senderPhone, senderName, source: 'update' }); }
        } catch (e) { console.error('messages.update error:', e.message); }
      }
    });

  } catch (err) {
    console.error(`[WA] ❌ connectUserWhatsApp failed for ${userId}:`, err);
    session.isConnecting = false; session.status = 'failed'; session.error = err.message;
  }
}

// ============ USER ROUTES ============
// 1. جلب كل أجهزة المستخدم
app.get('/api/user/devices', isUser, async (req, res) => {
  try {
    const devices = await Device.find({ userId: String(req.user.id) })
      .sort({ lastSeen: -1 })
      .lean();
    res.json({ devices });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// 2. الموافقة على جهاز معلّق
app.post('/api/user/devices/:deviceId/approve', isUser, async (req, res) => {
  try {
    const device = await Device.findOne({
      userId: String(req.user.id),
      deviceId: req.params.deviceId
    });
    if (!device) return res.status(404).json({ message: 'الجهاز غير موجود' });
    if (device.status === 'trusted') return res.json({ success: true, message: 'الجهاز موثوق بالفعل' });
    
    // التحقق من الحد الأقصى (3 أجهزة)
    const trustedCount = await Device.countDocuments({ userId: String(req.user.id), status: 'trusted' });
    if (trustedCount >= 3) {
      return res.status(400).json({ message: 'وصلت للحد الأقصى (3 أجهزة). احذف جهازاً أولاً.' });
    }
    
    device.status = 'trusted';
    device.approvedBy = 'owner';
    device.approvedAt = new Date();
    await device.save();
    
    // إرسال إشعار بالتصريح
    try {
      await Notification.create({
        userId: String(req.user.id),
        type: 'device_approved',
        title: 'تم تصريح جهاز ✅',
        body: `تمت الموافقة على دخول الجهاز (${device.deviceName}) لحسابك.`
      });
    } catch (e) {}
   sendPushNotification(String(req.user.id), 'تم تصريح جهاز ✅', `تمت الموافقة على دخول الجهاز (${device.deviceName}) لحسابك.`);

    res.json({ success: true, message: 'تم ترخيص الجهاز بنجاح', device });
  } catch (e) { 
    res.status(500).json({ error: e.message }); 
  }
});

// 3. إيقاف جهاز موثوق
app.post('/api/user/devices/:deviceId/revoke', isUser, async (req, res) => {
  try {
    const device = await Device.findOne({
      userId: String(req.user.id),
      deviceId: req.params.deviceId
    });
    if (!device) return res.status(404).json({ message: 'الجهاز غير موجود' });
    
    device.status = 'revoked';
    await device.save();
    res.json({ success: true, message: 'تم إيقاف الجهاز', device });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// 4. حذف جهاز نهائياً
app.delete('/api/user/devices/:deviceId', isUser, async (req, res) => {
  try {
    await Device.deleteOne({
      userId: String(req.user.id),
      deviceId: req.params.deviceId
    });
    res.json({ success: true, message: 'تم حذف الجهاز' });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ═══════════════════════════════════════════════════════════════
// ✅ مسار لعرض الصور والفيديوهات نفسها
app.use('/statuses', express.static(STATUS_DIR));

// ✅ مسار التطبيق لجلب قائمة الحالات الخاصة بالمستخدم فقط
app.get('/api/user/statuses', isUser, (req, res) => {
  try {
    // ✅ هنا السر: نقرأ فقط المجلد الخاص بهذا المستخدم
    const userDir = path.join(STATUS_DIR, String(req.user.id));
    
    // إذا لم يكن لديه مجلد (يعني لم تأته حالات بعد)، نرجع قائمة فارغة
    if (!fs.existsSync(userDir)) {
      return res.json({ statuses: [] }); 
    }

    const files = fs.readdirSync(userDir);
    const hostUrl = `${req.protocol}://${req.get('host')}`;

    const statuses = files.map(file => {
      const stats = fs.statSync(path.join(userDir, file));
      const nameParts = file.split('_');
      const sender = nameParts[0] || 'غير معروف';
      
      return {
        id: file,
        sender: sender,
        // ✅ الرابط الآن يحتوي على معرف المستخدم لضمان عدم تداخل الملفات
        url: `${hostUrl}/statuses/${req.user.id}/${file}`, 
        timestamp: stats.mtimeMs,
        type: file.endsWith('.mp4') ? 'video' : 'image'
      };
    }).sort((a, b) => b.timestamp - a.timestamp); // الأحدث أولاً

    res.json({ statuses });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});
app.post('/api/user/connect', isUser, async (req, res) => {
  const uid = String(req.user.id);
  const s = getUserSession(uid);
  const isActive = await checkUserActive(uid, true);
  if (!isActive) {
    s.error = 'اشتراكك منتهي أو غير مفعّل. يرجى التجديد للاتصال.';
    return res.status(403).json({ success: false, status: 'expired', message: s.error });
  }
  if (s.status === 'connected') return res.json({ success: true, status: 'connected' });
  if (s.status === 'awaiting_scan' && s.qr) return res.json({ success: true, status: 'awaiting_scan' });
  // نعتبرها "جارية" فقط إذا فعلاً هناك اتصال أو إعادة محاولة مجدولة (لا نثق بكلمة connecting العالقة)
  if (s.isConnecting || s.restartTimer) return res.json({ success: true, status: 'connecting' });
  connectUserWhatsApp(uid).catch(console.error);
  res.json({ success: true, status: 'connecting' });
});
// ✅ مسار لحفظ توكن الإشعارات القادم من التطبيق
app.post('/api/user/save-token', isUser, async (req, res) => {
  try {
    const { fcmToken } = req.body;
    if (!fcmToken) return res.status(400).json({ error: "Token is required" });
    
    await User.updateOne({ _id: req.user.id }, { $set: { fcmToken: fcmToken } });
    res.json({ success: true, message: "تم حفظ التوكن بنجاح" });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});
app.get('/api/user/me', isUser, async (req, res) => {
  try { const user = await User.findById(req.user.id, '-password'); if (!user) return res.status(404).json({ message: 'المستخدم غير موجود' }); res.json({ user }); } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/user/dashboard', isUser, async (req, res) => {
  try {
    const uid = String(req.user.id); const user = await User.findById(req.user.id); const s = getUserSession(uid);
    const notifications = await Notification.find({ userId: uid }).sort({ createdAt: -1 }).limit(20).lean();
    const unreadNotifications = notifications.filter((x) => !x.read).length;
    const [dbAlerts, deletedCount, editedCount] = await Promise.all([ AlertModel.find({ userId: uid }).sort({ timestamp: -1 }).limit(100).lean(), AlertModel.countDocuments({ userId: uid, type: 'DELETED' }), AlertModel.countDocuments({ userId: uid, type: 'EDITED' }) ]);
    const alerts = dbAlerts.map((a) => ({ id: a.alertId, type: a.type, sender: a.sender, messageText: a.messageText, timeText: a.timeText, remoteJid: a.remoteJid, timestamp: a.timestamp }));
    const seen = new Set(alerts.map((a) => a.id)); for (const m of s.alerts) if (!seen.has(m.id)) alerts.push(m); alerts.sort((a, b) => b.timestamp - a.timestamp);
    const memDeleted = s.alerts.filter((a) => a.type === 'DELETED').length; const memEdited = s.alerts.filter((a) => a.type === 'EDITED').length;
    const fd = Math.max(deletedCount, memDeleted); const fe = Math.max(editedCount, memEdited);
    res.json({ status: s.status, linkedPhone: s.linkedPhone, subscriptionEndDate: user ? user.subscriptionEndDate : null, alerts, notifications, unreadNotifications, deletedCount: fd, editedCount: fe, totalAlerts: fd + fe });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/user/notifications', isUser, async (req, res) => { try { const list = await Notification.find({ userId: String(req.user.id) }).sort({ createdAt: -1 }).limit(50).lean(); res.json({ notifications: list, unread: list.filter((x) => !x.read).length }); } catch (e) { res.status(500).json({ error: e.message }); } });
app.post('/api/user/notifications/read', isUser, async (req, res) => { try { await Notification.updateMany({ userId: String(req.user.id), read: false }, { $set: { read: true } }); res.json({ success: true }); } catch (e) { res.status(500).json({ error: e.message }); } });

app.post('/api/user/logout', isUser, async (req, res) => {
  const userId = String(req.user.id); const s = getUserSession(userId);
  try {
    s.epoch += 1; s.wantConnected = false; clearTimers(s); const sock = s.sock; s.sock = null;
    if (sock) { try { await sock.logout(); } catch {} try { sock.end(undefined); } catch {} }
    await clearAuth(userId);
    s.status = 'disconnected'; s.qr = null; s.error = null; s.isConnecting = false;
    s.retryCount = 0; s.resetCount = 0; s.lastCloseCode = null; s.linkedPhone = null;
    res.json({ success: true, message: 'تم مسح الجلسة' });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/user/groups', isUser, async (req, res) => {
  try {
    const s = getUserSession(req.user.id);
    if (!s || s.status !== 'connected' || !s.sock) return res.status(400).json({ message: 'جلسة الواتساب غير متصلة — يرجى ربط الواتساب أولاً' });
    const groups = await s.sock.groupFetchAllParticipating();
    res.json({ groups: Object.values(groups || {}).map(g => ({ id: g.id, subject: g.subject || 'بدون اسم', participants: g.participants?.length || 0 })) });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/user/settings', isUser, async (req, res) => { try { const s = await getOrCreateSettings(req.user.id); res.json({ settings: s }); } catch (e) { res.status(500).json({ error: e.message }); } });

app.put('/api/user/settings', isUser, async (req, res) => {
  try {
    const allowed = ['monitoringEnabled', 'replyOnDelete', 'replyOnEdit', 'replyInGroups', 'replyInPrivate', 'excludedNumbers', 'excludedGroups', 'replyOnImage', 'replyOnVideo', 'replyOnSticker', 'replyOnAudio'];
    const update = {}; for (const k of allowed) { if (req.body[k] !== undefined) update[k] = req.body[k]; }
    if (update.excludedNumbers !== undefined) {
      let raw = update.excludedNumbers;
      if (typeof raw === 'string') raw = raw.split(/[\s,;]+/);
      if (!Array.isArray(raw)) raw = [];
      update.excludedNumbers = [...new Set(raw.map(n => normalizePhone(n)).filter(n => n.length >= 7 && n.length <= 15))];
    }
    if (update.excludedGroups !== undefined) {
      let raw = update.excludedGroups;
      if (typeof raw === 'string') raw = raw.split(/[\s,;]+/);
      if (!Array.isArray(raw)) raw = [];
      update.excludedGroups = [...new Set(raw.map(g => String(g || '').trim()).filter(g => g.endsWith('@g.us')))];
    }
    update.updatedAt = new Date();
    const s = await UserSettings.findOneAndUpdate({ userId: String(req.user.id) }, { $set: update }, { new: true, upsert: true });
    invalidateUser(req.user.id);
    res.json({ success: true, settings: s });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ============ PLANS ============
app.get('/api/plans', async (req, res) => {
  try { const plans = await Plan.find().sort({ days: 1 }).lean(); res.json({ plans }); } catch (e) { res.status(500).json({ error: e.message }); }
});

// ============ QR STATUS + QR PAGE ============
app.get('/api/qr/status', async (req, res) => {
  const token = req.query.token || (req.headers.authorization || '').replace(/^Bearer /, '');
  if (!token) return res.status(401).json({ error: 'Missing token' });
  try {
    const d = jwt.verify(token, JWT_SECRET);
    if (!d.id) return res.status(401).json({ error: 'Admin token has no session' });
    const s = getUserSession(d.id);
    let qrDataUrl = null;
    if (s.qr) { try { qrDataUrl = await QRCode.toDataURL(s.qr, { width: 320, margin: 2 }); } catch (e) {} }
    let status = s.status; let error = s.error;
    if (status !== 'connected' && !(await checkUserActive(d.id))) {
      status = 'expired';
      error = 'اشتراكك منتهي أو غير مفعّل. يرجى التواصل مع الإدارة للتجديد.';
    }
    res.json({ status, qr: status === 'expired' ? null : qrDataUrl, error, lastCloseCode: s.lastCloseCode || null, isConnecting: s.isConnecting });
  } catch { res.status(401).json({ error: 'Invalid token' }); }
});

const QR_HTML = `<!DOCTYPE html>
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
    .muted { color: #82938F; font-size: 12px; margin-top: 8px; }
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
    async function api(path) { try { await fetch(path, { method: 'POST', headers: { 'Authorization': 'Bearer ' + token } }); } catch (e) {} }
    async function showQR() {
      document.getElementById('login-section').classList.add('hidden');
      document.getElementById('qr-section').classList.remove('hidden');
      document.getElementById('content').innerHTML = '<div class="spinner"></div><p>جاري التهيئة...</p>';
      await api('/api/user/connect');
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
        if (res.status === 401) { localStorage.removeItem('novent_token'); token = null; if (interval) clearInterval(interval); showLogin(); return; }
        const data = await res.json();
        const el = document.getElementById('content');
        const codeLine = data.lastCloseCode ? '<p class="muted">كود: ' + data.lastCloseCode + '</p>' : '';

        if (data.status === 'connected') {
          el.innerHTML = '<h2>✅ متصل بنجاح</h2>';
          if (interval) clearInterval(interval);
        }
        else if (data.status === 'expired') {
          el.innerHTML = '<h2 class="error" style="font-size:15px;">⛔ ' + (data.error || 'اشتراكك منتهي') + '</h2>';
          if (interval) clearInterval(interval);
        }
        else if (data.qr) {
          el.innerHTML = '<img src="' + data.qr + '" /><p style="color:#82938F;font-size:13px;margin-top:10px;">افتح واتساب ← الأجهزة المرتبطة ← ربط جهاز</p>';
        }
        else if (data.status === 'needs_reauth' || data.status === 'failed' || (data.status === 'disconnected' && data.error)) {
          el.innerHTML = '<h2 class="error" style="font-size:14px;">❌ ' + (data.error || 'فشل الاتصال') + '</h2>' + codeLine + '<button class="btn-retry" onclick="retry()">إعادة المحاولة</button><button class="btn-reset" onclick="resetSession()">مسح الجلسة</button>';
          if (interval) clearInterval(interval);
        }
        else if (data.status === 'connecting' || data.isConnecting) {
          el.innerHTML = '<div class="spinner"></div><p>جاري الاتصال... يرجى الانتظار دون إغلاق الصفحة</p>' + codeLine;
        }
        else {
          el.innerHTML = '<div class="spinner"></div><p>انتظر يتم توليد الباركود...</p>';
        }
      } catch (e) { document.getElementById('content').innerHTML = '<p class="error">خطأ في الاتصال...</p>'; }
    }
    async function retry() { document.getElementById('content').innerHTML = '<div class="spinner"></div><p>جاري إعادة المحاولة...</p>'; showQR(); }
    async function resetSession() { if (!confirm('مسح الجلسة القديمة؟')) return; document.getElementById('content').innerHTML = '<div class="spinner"></div><p>جاري المسح...</p>'; await api('/api/user/logout'); showQR(); }
    if (!token) { const saved = localStorage.getItem('novent_token'); if (saved) { token = saved; history.replaceState(null, '', '?token=' + token); showQR(); } else showLogin(); } else { showQR(); }
  </script>
</body>
</html>`;
app.get('/qr', (req, res) => res.type('html').send(QR_HTML));

app.get('/api/admin/stats', requirePerm('overview'), async (req, res) => {
  try {
    const now = new Date(); const soon = new Date(now.getTime() + 7 * 24 * 60 * 60 * 1000);
    const [totalUsers, activeUsers, expired, soonCount] = await Promise.all([
      User.countDocuments({ role: 'user' }),
      User.countDocuments({ role: 'user', subscriptionEndDate: { $gt: now } }),
      User.countDocuments({ role: 'user', $or: [{ subscriptionEndDate: null }, { subscriptionEndDate: { $lte: now } }] }),
      User.countDocuments({ role: 'user', subscriptionEndDate: { $gt: now, $lte: soon } })
    ]);
    res.json({ totalUsers, activeUsers, expired, soon: soonCount });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/api/admin/users', requirePerm('users'), async (req, res) => {
  try {
    const users = await User.find({ role: 'user' }, '-password').sort({ createdAt: -1 }).lean();
    res.json(users);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/api/admin/analytics/growth', requirePerm('overview'), async (req, res) => {
  try {
    const days = 7; const dateLimit = new Date(); dateLimit.setDate(dateLimit.getDate() - days);
    const growth = await User.aggregate([
      { $match: { role: 'user', createdAt: { $gte: dateLimit } } },
      { $group: { _id: { $dateToString: { format: '%Y-%m-%d', date: '$createdAt', timezone: TZ } }, count: { $sum: 1 } } },
      { $sort: { _id: 1 } }
    ]);
    res.json(growth);
  } catch (err) { res.status(500).json({ error: err.message }); }
});


// ============ ADMIN ROUTES ============
app.post('/api/admin/login', loginLimiter, async (req, res) => {
  try {
    const { username, password } = req.body || {};
    if (!username || !password) return res.status(400).json({ message: 'بيانات ناقصة' });

    // 1) مدير عام
    if (username === ADMIN_USER && password === ADMIN_PASS) {
      const token = jwt.sign({ id: 'admin', role: 'admin', username: ADMIN_USER }, JWT_SECRET, { expiresIn: '7d' });
      return res.json({ success: true, token, user: { username: ADMIN_USER, name: 'المدير العام', role: 'admin' } });
    }

    // 2) موظف
    const uname = String(username).trim().toLowerCase();
    const staff = await Staff.findOne({ username: uname });
    if (!staff || !(await bcrypt.compare(String(password), staff.password))) {
      return res.status(401).json({ message: 'بيانات الدخول غير صحيحة' });
    }
    if (!staff.isActive) return res.status(403).json({ message: 'الحساب موقوف' });

    Staff.updateOne({ _id: staff._id }, { lastLoginAt: new Date() }).catch(() => {});

    const token = jwt.sign({ id: String(staff._id), role: 'staff', username: staff.username }, JWT_SECRET, { expiresIn: '7d' });
    res.json({ success: true, token, user: { id: String(staff._id), username: staff.username, name: staff.name || staff.username, role: 'staff' } });
  } catch (e) {
    res.status(500).json({ message: 'خطأ', error: e.message });
  }
});
// ═══════════════════════════════════════════════════════════════
// 👥 STAFF CRUD — إدارة الموظفين (admin فقط حالياً)
// ═══════════════════════════════════════════════════════════════

app.get('/api/admin/staff', isAdmin, async (req, res) => {
  try {
    const list = await Staff.find({}, '-password').sort({ createdAt: -1 }).lean();
    res.json({ staff: list });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/admin/staff', isAdmin, async (req, res) => {
  try {
    const { username, password, name, permissions } = req.body || {};
    if (!username || !password || String(password).length < 6) {
      return res.status(400).json({ message: 'اسم المستخدم وكلمة المرور (6+ أحرف) مطلوبة' });
    }
    const uname = String(username).trim().toLowerCase();
    if (!/^[a-z0-9_]{3,32}$/.test(uname)) {
      return res.status(400).json({ message: 'اسم المستخدم: أحرف إنجليزية/أرقام/_ فقط (3-32)' });
    }
    if (uname === ADMIN_USER.toLowerCase()) {
      return res.status(400).json({ message: 'هذا الاسم محجوز للمدير العام' });
    }
    if (await Staff.findOne({ username: uname })) {
      return res.status(400).json({ message: 'اسم المستخدم مستخدم بالفعل' });
    }
    const validPerms = (Array.isArray(permissions) ? permissions : []).filter(Boolean);
    const hashed = await bcrypt.hash(String(password), 10);
    const staff = await Staff.create({
      username: uname,
      password: hashed,
      name: name || uname,
      permissions: validPerms,
    });
    const out = staff.toObject(); delete out.password;
    res.status(201).json({ success: true, staff: out });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.put('/api/admin/staff/:id', isAdmin, async (req, res) => {
  try {
    const { name, permissions, isActive } = req.body || {};
    const update = {};
    if (typeof name === 'string') update.name = name;
    if (typeof isActive === 'boolean') update.isActive = isActive;
    if (Array.isArray(permissions)) update.permissions = permissions.filter(Boolean);
    const staff = await Staff.findByIdAndUpdate(req.params.id, { $set: update }, { new: true, select: '-password' });
    if (!staff) return res.status(404).json({ message: 'الموظف غير موجود' });
    res.json({ success: true, staff });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/admin/staff/:id', isAdmin, async (req, res) => {
  try {
    const r = await Staff.deleteOne({ _id: req.params.id });
    if (r.deletedCount === 0) return res.status(404).json({ message: 'الموظف غير موجود' });
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/admin/staff/:id/reset-password', isAdmin, async (req, res) => {
  try {
    const { newPassword } = req.body || {};
    if (!newPassword || String(newPassword).length < 6) {
      return res.status(400).json({ message: 'كلمة المرور 6 أحرف على الأقل' });
    }
    const staff = await Staff.findById(req.params.id);
    if (!staff) return res.status(404).json({ message: 'الموظف غير موجود' });
    staff.password = await bcrypt.hash(String(newPassword), 10);
    await staff.save();
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
app.post('/api/admin/renew', requirePerm('users'), async (req, res) => {
  try {
    const { phone, days } = req.body; const n = parseInt(days, 10);
    if (!phone || !n || n < 1 || n > 3650) return res.status(400).json({ message: 'المدة يجب أن تكون بين 1 و 3650 يوم' });
    const user = await User.findOne({ phone });
    if (!user) return res.status(404).json({ message: 'المستخدم غير موجود' });
    const base = user.subscriptionEndDate && user.subscriptionEndDate > new Date() ? new Date(user.subscriptionEndDate) : new Date();
    base.setDate(base.getDate() + n); user.subscriptionEndDate = base; await user.save();
    const uid = String(user._id);
    invalidateUser(uid);

    let inApp = false;
    try {
      await Notification.deleteMany({ userId: uid, type: 'subscription_expired' }); // ليصله إشعار جديد عند الانتهاء القادم
      await Notification.create({ userId: uid, type: 'subscription_renewed', title: 'تم تجديد اشتراك بنجاح', body: 'تاريخ انتهاء اشتراكك: ' + formatDate(base) });
      sendPushNotification(uid, 'تم تجديد اشتراك بنجاح 🎉', 'تاريخ انتهاء اشتراكك: ' + formatDate(base));
      inApp = true;
    } catch (e) {}

    reconnectIfPossible(uid); // يعيد الجلسة المحفوظة تلقائياً
    res.json({ success: true, message: 'تم التجديد', newDate: base, inApp });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ✅ صلاحية تقبل users أو pricing أو الأدمن
const requirePricingOrUsers = async (req, res, next) => {
  const h = req.headers.authorization;
  if (!h || !h.startsWith('Bearer ')) return res.status(401).json({ message: 'غير مصرح' });
  try {
    const d = jwt.verify(h.slice(7), JWT_SECRET);
    if (d.role !== 'admin' && d.role !== 'staff') {
      return res.status(403).json({ message: 'صلاحيات غير كافية' });
    }
    if (d.role === 'staff') {
      const s = await Staff.findById(d.id, 'isActive permissions username name').lean();
      if (!s || !s.isActive) return res.status(403).json({ message: 'الحساب موقوف' });
      d.permissions = s.permissions || [];
      if (!d.permissions.includes('pricing') && !d.permissions.includes('users')) {
        return res.status(403).json({ message: 'صلاحيات غير كافية' });
      }
    }
    req.user = d;
    next();
  } catch {
    res.status(401).json({ message: 'توكن غير صالح' });
  }
};

// ✅ معالج شامل يقبل تعديل السعر أو كلمة المرور بأي أسماء حقول
const handlePriceOrPassword = async (req, res) => {
  try {
    const body = req.body || {};
    const rawPrice = body.priceUSD ?? body.price ?? body.newPrice ?? body.amount ?? body.usd ?? body.value;
    const planId = body.id ?? body.planId ?? body.plan_id ?? body.plan ?? body._id ?? req.params.id ?? req.params.planId;

    // 1) تعديل سعر خطة
    if (rawPrice !== undefined) {
      const price = Number(rawPrice);
      if (!planId || rawPrice === '' || isNaN(price) || price < 0) {
        console.log('[PLAN] ❌ Invalid price data:', body);
        return res.status(400).json({ message: 'بيانات الخطة أو السعر غير صالحة' });
      }

      const query = mongoose.Types.ObjectId.isValid(String(planId))
        ? { $or: [{ id: String(planId) }, { _id: planId }] }
        : { id: String(planId) };

      const updated = await Plan.findOneAndUpdate(
        query,
        { $set: { priceUSD: price } },
        { new: true }
      );
      if (!updated) {
        console.log('[PLAN] ❌ Plan not found for id:', planId);
        return res.status(404).json({ message: 'الخطة غير موجودة' });
      }
      console.log(`[PLAN] ✅ Updated ${updated.id} -> $${updated.priceUSD}`);
      return res.json({ success: true, message: 'تم تحديث السعر بنجاح', plan: updated, priceUSD: updated.priceUSD });
    }

    // 2) تغيير كلمة مرور مستخدم
    const { phone, newPassword } = body;
    if (phone && newPassword) {
      if (String(newPassword).length < 6) {
        return res.status(400).json({ message: 'كلمة المرور 6 أحرف على الأقل' });
      }
      const user = await User.findOne({ phone });
      if (!user) return res.status(404).json({ message: 'المستخدم غير موجود' });
      user.password = await bcrypt.hash(String(newPassword), 10);
      await user.save();
      return res.json({ success: true, message: 'تم تحديث كلمة المرور' });
    }

    console.log('[ADMIN] ❌ Unrecognized body:', body);
    return res.status(400).json({ message: 'بيانات ناقصة' });
  } catch (e) {
    console.error('[ADMIN] handlePriceOrPassword error:', e.message);
    return res.status(500).json({ error: e.message });
  }
};

// ✅ دعم كل الروابط المحتملة (POST و PUT)
app.post('/api/admin/reset-password', requirePricingOrUsers, handlePriceOrPassword);
app.post('/api/admin/plans/price', requirePricingOrUsers, handlePriceOrPassword);
app.post('/api/admin/plans/update', requirePricingOrUsers, handlePriceOrPassword);
app.post('/api/admin/pricing', requirePricingOrUsers, handlePriceOrPassword);
app.post('/api/admin/update-price', requirePricingOrUsers, handlePriceOrPassword);
app.put('/api/admin/plans/:id', requirePricingOrUsers, handlePriceOrPassword);
app.post('/api/admin/plans/:id', requirePricingOrUsers, handlePriceOrPassword);
app.put('/api/admin/plans', requirePricingOrUsers, handlePriceOrPassword);
app.post('/api/admin/plans', requirePricingOrUsers, handlePriceOrPassword);
// ============ USER MANAGEMENT ============
// ═══════════════════════════════════════════════════════════════
// 🔐 ADMIN DEVICES ROUTES — إدارة أجهزة المستخدمين من لوحة التحكم
// ═══════════════════════════════════════════════════════════════

// 1. جلب أجهزة أي مستخدم (للأدمن)
app.get('/api/admin/users/:id/devices', requirePerm('users'), async (req, res) => {
  try {
    const devices = await Device.find({ userId: String(req.params.id) })
      .sort({ lastSeen: -1 })
      .lean();
    res.json({ devices });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// 2. الأدمن يوافق على جهاز
app.post('/api/admin/users/:id/devices/:deviceId/approve', requirePerm('users'), async (req, res) => {
  try {
    const device = await Device.findOne({ userId: String(req.params.id), deviceId: req.params.deviceId });
    if (!device) return res.status(404).json({ message: 'الجهاز غير موجود' });
    
    device.status = 'trusted';
    device.approvedBy = 'admin';
    device.approvedAt = new Date();
    await device.save();
    
      // إرسال إشعار للمستخدم
    try {
      await Notification.create({
        userId: String(req.params.id),
        type: 'device_approved',
        title: 'تم ترخيص جهازك',
        body: `تمت الموافقة على جهازك (${device.deviceName}) بواسطة الإدارة.`
      });
    } catch {}
    
       // ✅ أضف هذا السطر لإرسال الإشعار للجوال
    sendPushNotification(String(req.params.id), 'تم ترخيص جهازك ✅', `تمت الموافقة على جهازك (${device.deviceName}) بواسطة الإدارة.`);

    res.json({ success: true, message: 'تم ترخيص الجهاز', device });
  } catch (e) { // ✅ هذا القوس المفقود
    res.status(500).json({ error: e.message }); 
  }
}); // ✅ وهذا القوس لإغلاق المسار

// 3. الأدمن يوقف جهاز
app.post('/api/admin/users/:id/devices/:deviceId/revoke', requirePerm('users'), async (req, res) => {
  try {
    const device = await Device.findOne({ userId: String(req.params.id), deviceId: req.params.deviceId });
    if (!device) return res.status(404).json({ message: 'الجهاز غير موجود' });
    
    device.status = 'revoked';
    await device.save();
    res.json({ success: true, message: 'تم إيقاف الجهاز', device });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// 4. الأدمن يحذف جهاز
app.delete('/api/admin/users/:id/devices/:deviceId', requirePerm('users'), async (req, res) => {
  try {
    await Device.deleteOne({ userId: String(req.params.id), deviceId: req.params.deviceId });
    res.json({ success: true, message: 'تم حذف الجهاز' });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/admin/users/:id', requirePerm('users'), async (req, res) => {
  try { const user = await User.findById(req.params.id, '-password').lean(); if (!user) return res.status(404).json({ message: 'المستخدم غير موجود' }); const s = getUserSession(req.params.id); res.json({ user, session: { status: s.status, linkedPhone: s.linkedPhone, hasQR: !!s.qr, error: s.error, lastCloseCode: s.lastCloseCode, startTime: s.startTime } }); } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/admin/users/:id/suspend', requirePerm('users'), async (req, res) => {
  try {
    const { suspended, reason } = req.body; const user = await User.findById(req.params.id);
    if (!user) return res.status(404).json({ message: 'المستخدم غير موجود' });
    
    // ✅ التحقق من وجود سبب
    const finalReason = (reason && reason.trim()) ? reason.trim() : null;
    
    user.isSuspended = !!suspended; 
    user.suspendedReason = suspended ? finalReason : null; 
    await user.save();
    
    const uid = String(user._id);
    
    if (suspended) { 
        getUserSession(uid); 
        await stopSession(uid, 'تم إيقاف الحساب من الإدارة.'); 
        
        // ✅ بناء نص الإشعار
        const notificationBody = finalReason 
            ? `تم إيقاف الحساب من الإدارة. السبب: ${finalReason}`
            : 'تم إيقاف الحساب من الإدارة.';
            
        try {
            // ✅ تم تعديل العنوان إلى "تم إيقاف الحساب"
            await Notification.create({ userId: uid, type: 'suspended', title: 'تم إيقاف الحساب 🚫', body: notificationBody });
            sendPushNotification(uid, 'تم إيقاف الحساب 🚫', notificationBody);
        } catch (e) {}
        
    } else {
        reconnectIfPossible(uid);
        
        try {
            // ✅ تم تعديل العنوان إلى "تم تفعيل الحساب"
            await Notification.create({ userId: uid, type: 'unsuspended', title: 'تم تفعيل الحساب ✅', body: 'تم إعادة تفعيل حسابك من الإدارة.' });
            sendPushNotification(uid, 'تم تفعيل الحساب ✅', 'تم إعادة تفعيل حسابك من الإدارة.');
        } catch (e) {}
    }
    
    res.json({ success: true, user: { id: user._id, name: user.name, phone: user.phone, isSuspended: user.isSuspended } });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
app.post('/api/admin/users/:id/reset-subscription', requirePerm('users'), async (req, res) => {
  try {
    const user = await User.findById(req.params.id);
    if (!user) return res.status(404).json({ message: 'المستخدم غير موجود' });
    user.subscriptionEndDate = null; await user.save();
    const uid = String(user._id);
    invalidateUser(uid);
    await stopSession(uid, 'تم حذف الاشتراك بواسطة الإدارة.');
    try { await Notification.create({ userId: uid, type: 'subscription_deleted', title: 'تم إلغاء اشتراكك', body: 'تم حذف الاشتراك بواسطة الإدارة. يرجى التواصل للتجديد.' }); } catch {}
    sendPushNotification(uid, 'انتهى الاشتراك ⚠️', 'لقد انتهت صلاحية اشتراكك وتم إيقاف الجلسة. يرجى التواصل مع الإدارة للتجديد.');
    res.json({ success: true, message: 'تم حذف الاشتراك وإيقاف الجلسة' });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/admin/users/:id/set-days', requirePerm('users'), async (req, res) => {
  try {
    const n = parseInt(req.body.days, 10);
    if (isNaN(n) || n < 0 || n > 3650) return res.status(400).json({ message: 'المدة يجب أن تكون بين 0 و 3650 يوم' });
    const user = await User.findById(req.params.id);
    if (!user) return res.status(404).json({ message: 'المستخدم غير موجود' });
    if (n === 0) user.subscriptionEndDate = null;
    else { const target = new Date(); target.setDate(target.getDate() + n); user.subscriptionEndDate = target; }
    await user.save();
    const uid = String(user._id);
    invalidateUser(uid);
    if (n === 0) await stopSession(uid, 'تم إيقاف الاشتراك بواسطة الإدارة.');
    else { try { await Notification.deleteMany({ userId: uid, type: 'subscription_expired' }); } catch {} reconnectIfPossible(uid); }
    res.json({ success: true, newDate: user.subscriptionEndDate, message: `تم تعيين المتبقي إلى ${n} يوم` });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/admin/users/:id/exclusions', requirePerm('users'), async (req, res) => {
  try { const s = await getOrCreateSettings(req.params.id); res.json({ excludedNumbers: s.excludedNumbers || [], excludedGroups: s.excludedGroups || [] }); } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/admin/users/:id/exclusions', requirePerm('users'), async (req, res) => {
  try {
    const { type, action, value } = req.body;
    if (!['number', 'group'].includes(type)) return res.status(400).json({ message: 'نوع غير صالح' });
    if (!['add', 'remove'].includes(action)) return res.status(400).json({ message: 'إجراء غير صالح' });
    let normalized;
    if (type === 'number') {
      normalized = normalizePhone(value);
      if (normalized.length < 7 || normalized.length > 15) return res.status(400).json({ message: 'رقم غير صالح' });
    } else {
      normalized = String(value || '').trim();
      if (!normalized.endsWith('@g.us')) return res.status(400).json({ message: 'معرف المجموعة يجب أن ينتهي بـ @g.us' });
    }
    const s = await getOrCreateSettings(req.params.id);
    const field = type === 'number' ? 'excludedNumbers' : 'excludedGroups';
    let list = [...(s[field] || [])];
    if (action === 'add') { if (!list.includes(normalized)) list.push(normalized); }
    else list = list.filter(x => x !== normalized);
    s[field] = list; s.updatedAt = new Date(); await s.save();
    invalidateUser(req.params.id);
    res.json({ success: true, [field]: list });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/admin/users/:id/groups', requirePerm('users'), async (req, res) => {
  try {
    const s = userSessions.get(String(req.params.id));
    if (!s || s.status !== 'connected' || !s.sock) return res.status(400).json({ message: 'جلسة المستخدم غير متصلة — لا يمكن جلب المجموعات' });
    const groups = await s.sock.groupFetchAllParticipating();
    res.json({ groups: Object.values(groups || {}).map(g => ({ id: g.id, subject: g.subject || 'بدون اسم', participants: g.participants?.length || 0 })) });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/admin/sessions', requirePerm('sessions'), async (req, res) => {
  try {
    const sessions = []; const processed = new Set();
    const allUsers = await User.find({ role: 'user' }, 'name phone isSuspended lastSessionAt linkedPhone').lean();
    for (const user of allUsers) {
      const userId = String(user._id); processed.add(userId); const s = userSessions.get(userId);
      sessions.push({ userId, userName: user.name || 'غير معروف', phone: user.phone || '—', isSuspended: user.isSuspended || false, lastSessionAt: user.lastSessionAt || null, status: s?.status || 'disconnected', linkedPhone: s?.linkedPhone || user.linkedPhone || null, hasQR: !!s?.qr, error: s?.error || null, lastCloseCode: s?.lastCloseCode || null, startTime: s?.startTime || null, stats: s?.stats || {}, inMemory: !!s });
    }
    for (const s of userSessions.values()) { if (processed.has(s.userId)) continue; sessions.push({ userId: s.userId, userName: 'غير معروف', phone: '—', isSuspended: false, lastSessionAt: null, status: s.status, linkedPhone: s.linkedPhone, hasQR: !!s.qr, error: s.error, lastCloseCode: s.lastCloseCode, startTime: s.startTime, stats: s.stats, inMemory: true }); }
    const order = { connected: 0, awaiting_scan: 1, connecting: 2, disconnected: 3, needs_reauth: 4, failed: 5 };
    sessions.sort((a, b) => (order[a.status] ?? 99) - (order[b.status] ?? 99));
    res.json({ sessions });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/admin/sessions/:userId/disconnect', requirePerm('sessions'), async (req, res) => {
  try { const s = getUserSession(req.params.userId); await stopSession(req.params.userId, null); s.linkedPhone = null; res.json({ success: true }); } catch (e) { res.status(500).json({ error: e.message }); }
});

// مسح كل الجلسات (خطر): يحتاج توكن أدمن
app.post('/api/clear-sessions', requirePerm('sessions'), async (req, res) => {
  try {
    for (const s of userSessions.values()) { await stopSession(s.userId, null); }
    await BaileysAuth.deleteMany({});
    res.json({ success: true, message: '✅ تم مسح جميع الجلسات.' });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ============ DEBUG ============
app.get('/api/admin/debug-events', (req, res) => {
  try {
    const raw = req.query.token || (req.headers.authorization || '').replace(/^Bearer /, '');
    const d = jwt.verify(raw, JWT_SECRET);
    if (d.role !== 'admin') return res.status(403).json({ message: 'صلاحيات غير كافية' });
    const out = {};
    for (const s of userSessions.values()) out[s.userId] = { status: s.status, error: s.error, isConnecting: s.isConnecting, hasTimer: !!s.restartTimer, linkedPhone: s.linkedPhone ? maskJid(s.linkedPhone + '@x') : null, lastCloseCode: s.lastCloseCode, stats: s.stats, events: s.debugEvents.slice(-60) };
    res.json({ server: { version: '27.1', baileys: getBaileysVersion(), node: process.version, uptimeSec: Math.floor(process.uptime()), timezone: TZ, requireSubscription: REQUIRE_SUB, clearOnStart: CLEAR_SESSIONS_ON_START, debugRaw: DEBUG_WA }, sessions: out });
  } catch { res.status(401).json({ message: 'توكن غير صالح' }); }
});

const DEBUG_HTML = `<!DOCTYPE html><html dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>NOVENT Debug</title>
<style>body{font-family:sans-serif;background:#121A25;color:#cfe;padding:16px}input,button{padding:10px;margin:4px;border-radius:8px;border:1px solid #00E5FF;background:#1a2633;color:#fff}button{background:#00E5FF;color:#121A25;font-weight:bold;cursor:pointer}pre{direction:ltr;text-align:left;white-space:pre-wrap;word-break:break-all;background:#0b121b;padding:12px;border-radius:8px;max-height:70vh;overflow:auto;font-size:12px}</style></head><body>
<h3>NOVENT - حالة الجلسات والأحداث</h3>
<div><input id="u" placeholder="admin user"><input id="p" type="password" placeholder="admin pass"><button onclick="go()">عرض</button><button onclick="copyAll()">نسخ</button></div>
<pre id="out">...</pre>
<script>
async function go(){var out=document.getElementById('out');out.textContent='...';try{var l=await fetch('/api/admin/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:document.getElementById('u').value,password:document.getElementById('p').value})});var d=await l.json();if(!d.token){out.textContent=d.message||'فشل الدخول';return;}var r=await fetch('/api/admin/debug-events',{headers:{Authorization:'Bearer '+d.token}});out.textContent=JSON.stringify(await r.json(),null,1);}catch(e){out.textContent='خطأ: '+e.message;}}
function copyAll(){navigator.clipboard.writeText(document.getElementById('out').textContent);}
</script></body></html>`;
app.get('/debug', (req, res) => res.type('html').send(DEBUG_HTML));

// ============ BROADCAST ============
function buildTargetQuery(target) {
  const query = { role: 'user' }; const now = new Date(); const soon = new Date(now.getTime() + 7 * 24 * 60 * 60 * 1000);
  if (target === 'active') query.subscriptionEndDate = { $gt: now };
  else if (target === 'expired') query.$or = [{ subscriptionEndDate: null }, { subscriptionEndDate: { $lte: now } }];
  else if (target === 'soon') query.subscriptionEndDate = { $gt: now, $lte: soon };
  return query;
}

app.get('/api/admin/broadcast/preview', requirePerm('broadcast'), async (req, res) => {
  try { const target = req.query.target || 'all'; const count = await User.countDocuments(buildTargetQuery(target)); res.json({ count, target }); } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/admin/broadcast', requirePerm('broadcast'), async (req, res) => {
  try {
    const { title, body, target } = req.body;
    if (!title || !body) return res.status(400).json({ message: 'العنوان والنص مطلوبان' });
    if (String(title).length > 100) return res.status(400).json({ message: 'العنوان طويل جداً (100 حرف كحد أقصى)' });
    if (String(body).length > 500) return res.status(400).json({ message: 'النص طويل جداً (500 حرف كحد أقصى)' });
    const users = await User.find(buildTargetQuery(target), '_id').lean();
    if (users.length === 0) return res.status(404).json({ message: 'لا يوجد مستخدمون مطابقون' });
    await Notification.insertMany(users.map(u => ({ userId: String(u._id), type: 'broadcast', title, body, read: false, createdAt: new Date() })));
    users.forEach(u => sendPushNotification(String(u._id), title, body));
    res.json({ success: true, sent: users.length, message: `تم الإرسال إلى ${users.length} مستخدم` });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/health', (req, res) => res.json({ ok: true, uptime: Math.floor(process.uptime()), mongo: mongoose.connection.readyState === 1 }));


process.on('unhandledRejection', (e) => console.error('unhandledRejection:', e?.message || e));
process.on('uncaughtException', (e) => console.error('uncaughtException:', e?.message || e));

// ============ RESTORE / SUPERVISOR / EXPIRY ============
async function restoreSessions() {
  await dbReady;
  const docs = await BaileysAuth.find({ _id: { $regex: ':creds$' } }, '_id data').lean();
  const ids = [];
  for (const d of docs) { if (typeof d.data !== 'string') continue; try { if (!JSON.parse(d.data).me) continue; } catch { continue; } ids.push(String(d._id).slice(0, -':creds'.length)); }
  console.log(`[WA] ♻️ Restoring ${ids.length} saved session(s)...`);
  for (const id of ids) {
    if (!(await checkUserActive(id, true))) { console.log(`[WA] [${id}] skip restore: subscription not active`); continue; }
    const s = getUserSession(id); s.wantConnected = true;
    connectUserWhatsApp(id, true).catch(() => {});
    await new Promise((r) => setTimeout(r, 1500));
  }
}

function startSupervisor() {
  setInterval(() => {
    for (const s of userSessions.values()) {
      if (!s.wantConnected || s.isConnecting || s.restartTimer) continue;
      if (['connected', 'connecting', 'awaiting_scan', 'needs_reauth'].includes(s.status)) continue;
      if (s.lastCloseCode === 440 || s.lastCloseCode === 403) continue;
      connectUserWhatsApp(s.userId, true).catch(() => {});
    }
  }, 60000);
}

// فحص الاشتراكات المنتهية كل 5 دقائق: فصل الجلسة + إشعار (مرة واحدة لكل انتهاء)
setInterval(async () => {
  try {
    const expiredUsers = await User.find({ role: 'user', subscriptionEndDate: { $lt: new Date() } }, '_id phone').lean();
    for (const u of expiredUsers) {
      const uid = String(u._id);
      activeCache.delete(uid);
      const s = userSessions.get(uid);
      if (s && s.status !== 'disconnected' && s.status !== 'failed') {
        console.log(`[WA] [${uid}] 🛑 Subscription expired. Disconnecting session.`);
        await stopSession(uid, 'تم إيقاف الجلسة بسبب انتهاء الاشتراك.');
      }
      const existing = await Notification.findOne({ userId: uid, type: 'subscription_expired' });
      if (!existing) {
        await Notification.create({ userId: uid, type: 'subscription_expired', title: 'انتهى الاشتراك', body: 'لقد انتهت صلاحية اشتراكك وتم إيقاف الجلسة. يرجى التواصل مع الإدارة للتجديد.' });
        
        // ✅ السطر الجديد لإرسال الإشعار للجوال
        sendPushNotification(uid, 'انتهى الاشتراك ⚠️', 'لقد انتهت صلاحية اشتراكك وتم إيقاف الجلسة. يرجى التواصل مع الإدارة للتجديد.');
        
        console.log(`[NOTIFY] Sent expiration notice for ${u.phone}`);
      }
    }
  } catch (e) { console.error('Expiration check failed:', e.message); }
}, 5 * 60 * 1000);

(async () => {
  await loadBaileys();
  console.log('[WA] Baileys version:', getBaileysVersion());
  app.listen(PORT, () => console.log('🚀 NOVENT V27.1 running on port ' + PORT));
  startSupervisor();
  restoreSessions().catch((e) => console.error('restoreSessions failed:', e.message));
})().catch((e) => { console.error('❌ Startup failed:', e); process.exit(1); });
