import express from "express";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// ---------- config (all secrets come from environment variables) ----------
const PORT = process.env.PORT || 3000;
const BOT_TOKEN = process.env.BOT_TOKEN || "";
// Key material for per-user Link Codes. Set this explicitly on Render and never change it
// (changing it invalidates every user's Link Code).
const LINK_SECRET = process.env.LINK_SECRET || BOT_TOKEN;
const BOT_USERNAME = (process.env.BOT_USERNAME || "lappyalertnotifierbot").replace(/^@/, "");
const GITHUB_URL = process.env.GITHUB_URL || "https://github.com/YOUR_GITHUB_USERNAME/lappy-alert-notifier";
const PUBLIC_URL = (process.env.PUBLIC_URL || process.env.RENDER_EXTERNAL_URL || "").replace(/\/+$/, "");

if (!BOT_TOKEN) console.warn("WARNING: BOT_TOKEN is not set - alerts will fail.");

const hmac = (msg) => crypto.createHmac("sha256", LINK_SECRET).update(msg).digest("hex");
const linkKey = (chatId) => hmac("link:" + chatId).slice(0, 32);
const WEBHOOK_SECRET = hmac("webhook").slice(0, 48);

function keyMatches(chatId, key) {
  const a = Buffer.from(linkKey(chatId));
  const b = Buffer.from(String(key));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

// ---------- small helpers ----------
const clean = (v, max = 64) => String(v ?? "").replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, max);
const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const MAC_RE = /^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$/;

function clientIp(req) {
  const h = req.headers["cf-connecting-ip"] || req.headers["true-client-ip"];
  const ip = (typeof h === "string" && h) || req.ip || "";
  return ip.replace(/^::ffff:/, "");
}

function makeLimiter(windowMs, max) {
  const hits = new Map();
  setInterval(() => {
    const now = Date.now();
    for (const [k, v] of hits) {
      const fresh = v.filter((t) => now - t < windowMs);
      fresh.length ? hits.set(k, fresh) : hits.delete(k);
    }
  }, windowMs).unref();
  return (key) => {
    const now = Date.now();
    const arr = (hits.get(key) || []).filter((t) => now - t < windowMs);
    if (arr.length >= max) { hits.set(key, arr); return false; }
    arr.push(now);
    hits.set(key, arr);
    return true;
  };
}
const ipLimit = makeLimiter(10 * 60_000, 60);   // 60 requests / 10 min / IP
const chatLimit = makeLimiter(10 * 60_000, 12); // 12 alerts / 10 min / Telegram chat

async function tg(method, params) {
  const r = await fetch(`https://api.telegram.org/bot${BOT_TOKEN}/${method}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(params),
    signal: AbortSignal.timeout(10_000),
  });
  const data = await r.json().catch(() => ({}));
  return { status: r.status, ok: r.ok && data.ok === true, data };
}

// ---------- IP -> approximate location (server-side, so the client can't fake it) ----------
const geoCache = new Map();
async function geolocate(ip) {
  if (!ip || !net.isIP(ip)) return null;
  const hit = geoCache.get(ip);
  if (hit && Date.now() - hit.t < 30 * 60_000) return hit.v;
  try {
    const r = await fetch(`https://ipwho.is/${encodeURIComponent(ip)}`, { signal: AbortSignal.timeout(5000) });
    const d = await r.json();
    const v = d.success
      ? {
          city: d.city, region: d.region, country: d.country,
          lat: d.latitude, lon: d.longitude,
          isp: d.connection?.isp || d.connection?.org || "",
        }
      : null;
    if (geoCache.size > 5000) geoCache.clear();
    geoCache.set(ip, { t: Date.now(), v });
    return v;
  } catch {
    return null;
  }
}

// ---------- build the Telegram message from validated fields only ----------
function sanitize(raw) {
  const r = raw && typeof raw === "object" ? raw : {};
  const ip = (v) => (net.isIP(String(v ?? "")) ? String(v) : "");
  const mac = (v) => (MAC_RE.test(String(v ?? "")) ? String(v) : "");
  return {
    test: r.test === true,
    connection: ["wifi", "ethernet"].includes(r.connection) ? r.connection : "unknown",
    ssid: clean(r.ssid, 64),
    bssid: mac(r.bssid),
    signal: clean(r.signal, 4).replace(/\D/g, ""),
    security: clean(r.security, 40),
    channel: clean(r.channel, 4).replace(/\D/g, ""),
    frequency: clean(r.frequency, 12),
    interface: clean(r.interface, 16),
    local_ip: ip(r.local_ip),
    gateway: ip(r.gateway),
    mac: mac(r.mac),
    hostname: clean(r.hostname, 64),
    os: clean(r.os, 64),
    battery: clean(r.battery, 24),
    time_local: clean(r.time_local, 19),
    timezone: clean(r.timezone, 32),
  };
}

function buildMessage(d, publicIp, geo) {
  const title =
    d.connection === "wifi" ? "Wi-Fi connected" : d.connection === "ethernet" ? "Wired network connected" : "Network connected";
  const L = [`${d.test ? "🧪 <b>Test alert</b> · " : "🔔 "}<b>${title}</b>`, ""];
  const row = (icon, label, val) => val && L.push(`${icon} <b>${label}:</b> ${esc(val)}`);

  if (d.connection === "wifi") {
    row("📶", "SSID", d.ssid || "unknown");
    row("📡", "Signal", d.signal && d.signal + "%");
    row("🔐", "Security", d.security);
    row("📻", "Channel", [d.channel && "ch " + d.channel, d.frequency].filter(Boolean).join(" · "));
    row("🆔", "BSSID", d.bssid);
  }
  L.push("");
  row("🏠", "Local IP", d.local_ip);
  row("🌍", "Public IP", publicIp);
  row("🚪", "Gateway", d.gateway);
  row("🔌", "Interface", d.interface);
  row("🏷", "MAC", d.mac);

  if (geo) {
    L.push("");
    row("📍", "Location (approx.)", [geo.city, geo.region, geo.country].filter(Boolean).join(", "));
    row("🏢", "ISP", geo.isp);
    if (geo.lat != null && geo.lon != null) {
      L.push(`🗺 <a href="https://www.google.com/maps?q=${geo.lat},${geo.lon}">Open in Maps</a>`);
    }
  }

  L.push("");
  row("💻", "Device", d.hostname);
  row("🐧", "OS", d.os);
  row("🔋", "Battery", d.battery);
  row("🕒", "Device time", [d.time_local, d.timezone].filter(Boolean).join(" "));
  row("🛰", "Server time", new Date().toISOString().replace("T", " ").slice(0, 19) + " UTC");
  return L.join("\n").replace(/\n{3,}/g, "\n\n");
}

// ---------- app ----------
const app = express();
app.disable("x-powered-by");
app.set("trust proxy", true);
app.use(express.json({ limit: "16kb" }));
app.use((req, res, next) => {
  res.set({
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy":
      "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'",
  });
  next();
});
app.use(express.static(path.join(__dirname, "public")));

app.get("/health", (_req, res) => res.json({ ok: true }));

app.get("/api/config", (_req, res) =>
  res.json({ botUsername: BOT_USERNAME, githubUrl: GITHUB_URL }),
);

// Client download: the relay's own URL is baked in, so users never edit anything.
app.get("/download/kali-alert-ctl", (req, res) => {
  const file = [path.join(__dirname, "kali-alert-ctl"), path.join(__dirname, "..", "kali-alert-ctl")].find((p) =>
    fs.existsSync(p),
  );
  if (!file) return res.status(404).type("text/plain").send("kali-alert-ctl not found on server");
  const origin = PUBLIC_URL || `${req.protocol}://${req.get("host")}`;
  const body = fs.readFileSync(file, "utf8").split("https://YOUR-RENDER-URL.onrender.com").join(origin);
  res.set({
    "Content-Type": "application/octet-stream",
    "Content-Disposition": 'attachment; filename="kali-alert-ctl"',
  });
  res.send(body);
});

app.post("/api/notify", async (req, res) => {
  if (!BOT_TOKEN) return res.status(500).json({ ok: false, error: "Server is not configured" });
  if (!ipLimit(clientIp(req))) return res.status(429).json({ ok: false, error: "Too many requests" });

  const chatId = clean(req.body?.chat_id, 20);
  const key = clean(req.body?.key, 64);
  if (!/^\d{3,20}$/.test(chatId)) return res.status(400).json({ ok: false, error: "Invalid chat_id" });
  if (!keyMatches(chatId, key)) {
    return res.status(403).json({ ok: false, error: "Invalid Link Code - send /start to the bot to get a new one" });
  }
  if (!chatLimit(chatId)) return res.status(429).json({ ok: false, error: "Too many alerts for this chat" });

  const publicIp = clientIp(req);
  const geo = await geolocate(publicIp);
  const text = buildMessage(sanitize(req.body?.data), publicIp, geo);

  try {
    const r = await tg("sendMessage", {
      chat_id: chatId,
      text,
      parse_mode: "HTML",
      disable_web_page_preview: true,
    });
    if (!r.ok) {
      const blocked = r.status === 403 || r.status === 400;
      return res.status(blocked ? 403 : 502).json({
        ok: false,
        error: blocked ? "Telegram refused the message - open the bot and tap Start" : "Telegram error",
      });
    }
    return res.json({ ok: true });
  } catch {
    return res.status(502).json({ ok: false, error: "Could not reach Telegram" });
  }
});

// Telegram webhook: /start replies with the user's Link Code (no @userinfobot needed)
app.post("/telegram/webhook", (req, res) => {
  if (req.get("x-telegram-bot-api-secret-token") !== WEBHOOK_SECRET) return res.sendStatus(403);
  res.sendStatus(200);

  const msg = req.body?.message;
  if (!msg?.text || msg.chat?.type !== "private") return;
  const chatId = String(msg.chat.id);
  const cmd = msg.text.trim().split(/[\s@]/)[0].toLowerCase();

  let text;
  if (["/start", "/link", "/id"].includes(cmd)) {
    text =
      "✅ <b>Lappy Alert Notifier</b>\n\nYour Link Code (tap to copy):\n" +
      `<code>${chatId}:${linkKey(chatId)}</code>\n\n` +
      "Paste it when <code>kali-alert-ctl</code> asks for it. Keep it private - anyone with this code can send alerts to this chat.";
  } else {
    text = "Send /start to get your Link Code.";
  }
  tg("sendMessage", { chat_id: chatId, text, parse_mode: "HTML" }).catch(() => {});
});

app.use((err, _req, res, _next) => {
  if (err.type === "entity.parse.failed" || err.type === "entity.too.large") {
    return res.status(400).json({ ok: false, error: "Bad request body" });
  }
  console.error("Unhandled error:", err.message);
  res.status(500).json({ ok: false, error: "Server error" });
});

async function registerWebhook() {
  if (!BOT_TOKEN || !PUBLIC_URL) {
    console.warn("Webhook not registered (need BOT_TOKEN and PUBLIC_URL / RENDER_EXTERNAL_URL).");
    return;
  }
  try {
    const r = await tg("setWebhook", {
      url: PUBLIC_URL + "/telegram/webhook",
      secret_token: WEBHOOK_SECRET,
      allowed_updates: ["message"],
    });
    console.log("Telegram webhook:", r.ok ? "registered" : "failed - " + (r.data.description || r.status));
    await tg("setMyCommands", {
      commands: [{ command: "start", description: "Get your Link Code" }],
    });
  } catch (err) {
    console.warn("Webhook registration error:", err.message);
  }
}

app.listen(PORT, () => {
  console.log("lappy-alert-relay listening on " + PORT);
  registerWebhook();
});
