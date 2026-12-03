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
// Key material for per-user Link Codes. Set explicitly on Render and never change it
// (changing it invalidates every user's Link Code).
const LINK_SECRET = process.env.LINK_SECRET || BOT_TOKEN;
const BOT_USERNAME = (process.env.BOT_USERNAME || "lappyalertnotifierbot").replace(/^@/, "");
const GITHUB_URL = process.env.GITHUB_URL || "https://github.com/YOUR_GITHUB_USERNAME/lappy-alert-notifier";
const PUBLIC_URL = (process.env.PUBLIC_URL || process.env.RENDER_EXTERNAL_URL || "").replace(/\/+$/, "");
// Optional but strongly recommended: Google "Geolocation API" key for accurate Wi-Fi positioning.
const GOOGLE_KEY = process.env.GOOGLE_GEOLOCATION_KEY || "";
// Free alternative: Unwired Labs LocationAPI "Developer" plan token (https://locationapi.org).
const UNWIRED_TOKEN = process.env.UNWIRED_TOKEN || "";
const UNWIRED_REGION = process.env.UNWIRED_REGION || "us1"; // e.g. us1, eu1, ap1 - see your dashboard
const UA = `lappy-alert-relay/3.0 (${GITHUB_URL})`; // Beacon DB asks every client to identify itself
const MAX_ACCURACY_M = 2000; // anything vaguer than this is really a cell/IP guess, not Wi-Fi positioning

if (!BOT_TOKEN) console.warn("WARNING: BOT_TOKEN is not set - alerts will fail.");
console.log(
  "Wi-Fi location providers:",
  [GOOGLE_KEY && "Google", UNWIRED_TOKEN && "Unwired Labs", "Beacon DB"].filter(Boolean).join(" -> "),
);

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

function cached(map, key, ttl) {
  const hit = map.get(key);
  return hit && Date.now() - hit.t < ttl ? hit : null;
}
function remember(map, key, v) {
  if (map.size > 5000) map.clear();
  map.set(key, { t: Date.now(), v });
  return v;
}

// ---------- approximate location from the public IP (also gives the ISP name) ----------
const ipCache = new Map();
async function ipGeolocate(ip) {
  if (!ip || !net.isIP(ip)) return null;
  const hit = cached(ipCache, ip, 30 * 60_000);
  if (hit) return hit.v;
  try {
    const r = await fetch(`https://ipwho.is/${encodeURIComponent(ip)}`, { signal: AbortSignal.timeout(5000) });
    const d = await r.json();
    const v = d.success
      ? {
          city: d.city, region: d.region, country: d.country,
          lat: d.latitude, lon: d.longitude,
          isp: d.connection?.isp || d.connection?.org || "",
          source: "ip",
        }
      : null;
    return remember(ipCache, ip, v);
  } catch {
    return null;
  }
}

// ---------- precise location from nearby Wi-Fi access points ----------
async function postGeolocate(url, aps, extra = {}) {
  try {
    const r = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json", "User-Agent": UA },
      body: JSON.stringify({
        considerIp: false,
        ...extra,
        wifiAccessPoints: aps.map((a) => ({
          macAddress: a.mac,
          signalStrength: a.signal,
          ...(a.channel ? { channel: a.channel } : {}),
        })),
      }),
      signal: AbortSignal.timeout(7000),
    });
    const host = new URL(url).hostname;
    if (!r.ok) {
      console.log(`[geo] ${host}: HTTP ${r.status}, aps=${aps.length}`);
      return null;
    }
    const d = await r.json();
    if (typeof d?.location?.lat !== "number" || typeof d?.location?.lng !== "number") {
      console.log(`[geo] ${host}: no location in reply, aps=${aps.length}`);
      return null;
    }
    console.log(`[geo] ${host}: ok, accuracy=${d.accuracy}m, aps=${aps.length}`);
    return { lat: d.location.lat, lon: d.location.lng, accuracy: Math.round(d.accuracy) || null, source: "wifi" };
  } catch {
    return null;
  }
}

let unwiredBlocked = false; // set when Unwired says this token has no Wi-Fi access, to stop wasting quota

async function unwiredLocate(aps) {
  if (unwiredBlocked) return null;
  try {
    const r = await fetch(`https://${UNWIRED_REGION}.unwiredlabs.com/v2/process`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "User-Agent": UA },
      body: JSON.stringify({
        token: UNWIRED_TOKEN,
        wifi: aps.slice(0, 15).map((a) => ({
          bssid: a.mac,
          signal: a.signal,
          ...(a.channel ? { channel: a.channel } : {}),
        })),
        address: 0,
      }),
      signal: AbortSignal.timeout(7000),
    });
    const d = await r.json();
    if (d?.status !== "ok" || typeof d.lat !== "number" || typeof d.lon !== "number") {
      console.log(`[geo] Unwired Labs: HTTP ${r.status}, status=${d?.status}, message=${d?.message ?? "-"}, aps=${aps.length}`);
      if (/not enabled/i.test(String(d?.message ?? ""))) {
        unwiredBlocked = true;
        console.log("[geo] Unwired Labs disabled until restart (Wi-Fi access is not enabled for this token).");
      }
      return null;
    }
    console.log(`[geo] Unwired Labs: ok, accuracy=${d.accuracy}m, aps=${aps.length}`);
    return { lat: d.lat, lon: d.lon, accuracy: Math.round(d.accuracy) || null, source: "wifi" };
  } catch {
    return null;
  }
}

// Try providers in order of accuracy; skip results that are really cell-tower / IP guesses.
async function wifiLocate(aps) {
  if (aps.length < 2) return null;
  const providers = [
    GOOGLE_KEY && ["Google", () => postGeolocate(`https://www.googleapis.com/geolocation/v1/geolocate?key=${GOOGLE_KEY}`, aps)],
    UNWIRED_TOKEN && ["Unwired Labs", () => unwiredLocate(aps)],
    ["Beacon DB", () => postGeolocate("https://api.beacondb.net/v1/geolocate", aps, { fallbacks: { lacf: false, ipf: false } })],
  ].filter(Boolean);
  for (const [provider, lookup] of providers) {
    const g = await lookup();
    if (g && (!g.accuracy || g.accuracy <= MAX_ACCURACY_M)) return { ...g, provider };
    if (g) console.log(`[geo] ${provider}: result too vague (${g.accuracy} m), skipped`);
  }
  return null;
}

// ---------- coordinates -> street address (OpenStreetMap Nominatim) ----------
const addrCache = new Map();
async function reverseGeocode(lat, lon) {
  const k = lat.toFixed(4) + "," + lon.toFixed(4);
  const hit = cached(addrCache, k, 60 * 60_000);
  if (hit) return hit.v;
  try {
    const r = await fetch(
      `https://nominatim.openstreetmap.org/reverse?format=jsonv2&zoom=18&lat=${lat}&lon=${lon}`,
      {
        headers: { "User-Agent": UA, "Accept-Language": "en" },
        signal: AbortSignal.timeout(5000),
      },
    );
    const d = await r.json();
    return remember(addrCache, k, clean(d?.display_name, 220) || null);
  } catch {
    return null;
  }
}

// ---------- validate what the client sends, build the Telegram message ----------
function sanitize(raw) {
  const r = raw && typeof raw === "object" ? raw : {};
  const ip = (v) => (net.isIP(String(v ?? "")) ? String(v) : "");
  const mac = (v) => (MAC_RE.test(String(v ?? "")) ? String(v) : "");
  const aps = Array.isArray(r.aps)
    ? r.aps
        .slice(0, 30)
        .map((a) => {
          const sig = Number(a?.signal);
          const ch = Number(a?.channel);
          return {
            mac: String(a?.mac ?? "").toLowerCase(),
            signal: Number.isFinite(sig) ? Math.max(-120, Math.min(0, Math.round(sig))) : -80,
            channel: Number.isInteger(ch) && ch > 0 && ch < 300 ? ch : undefined,
          };
        })
        .filter((a) => MAC_RE.test(a.mac))
    : [];
  return {
    test: r.test === true,
    precise: r.precise === true,
    saved: (() => {
      const p = r.saved_place;
      const lat = Number(p?.lat), lon = Number(p?.lon), acc = Number(p?.accuracy);
      if (!p || !Number.isFinite(lat) || !Number.isFinite(lon) || Math.abs(lat) > 90 || Math.abs(lon) > 180) return null;
      return {
        lat, lon,
        accuracy: Number.isFinite(acc) && acc > 0 && acc < 100000 ? Math.round(acc) : null,
        name: clean(p.name, 40),
        live: p.live === true,
        os: p.source === "os_geoclue",
      };
    })(),
    aps,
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

function buildMessage(d, publicIp, ipGeo, loc, address) {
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

  if (loc && loc.source !== "ip") {
    L.push("");
    row("📍", "Location", address || `${loc.lat.toFixed(5)}, ${loc.lon.toFixed(5)}`);
    const how =
      loc.source === "os" ? "OS location service"
      : loc.source === "browser" ? "live browser location"
      : loc.source === "saved" ? `saved place${loc.name ? ' "' + loc.name + '"' : ""}, browser location`
      : "Wi-Fi positioning";
    row("🎯", "Accuracy", loc.accuracy ? `±${loc.accuracy} m (${how})` : how);
    row("🧭", "Coordinates", `${loc.lat.toFixed(6)}, ${loc.lon.toFixed(6)}`);
    row("🏢", "ISP", ipGeo?.isp);
    L.push(`🗺 <a href="https://www.google.com/maps?q=${loc.lat},${loc.lon}">Open in Maps</a>`);
  } else if (ipGeo) {
    L.push("");
    row("📍", "Location (approx., from IP)", [ipGeo.city, ipGeo.region, ipGeo.country].filter(Boolean).join(", "));
    row("🏢", "ISP", ipGeo.isp);
    if (ipGeo.lat != null && ipGeo.lon != null) {
      L.push(`🗺 <a href="https://www.google.com/maps?q=${ipGeo.lat},${ipGeo.lon}">Open in Maps</a>`);
    }
    if (d.precise) {
      L.push(
        d.aps.length < 2
          ? `ℹ️ Precise location unavailable: the laptop saw only ${d.aps.length} Wi-Fi network(s). Virtual machines and Ethernet-only machines cannot scan Wi-Fi, so this shows the IP-based area.`
          : `ℹ️ Precise location unavailable: ${d.aps.length} Wi-Fi networks were sent but no location service matched them (token/region problem, or no coverage here). Showing the IP-based area.`,
      );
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

app.get("/api/config", (_req, res) => res.json({ botUsername: BOT_USERNAME, githubUrl: GITHUB_URL }));

app.get("/download/kali-alert-ctl", (_req, res) => {
  const file = [path.join(__dirname, "kali-alert-ctl"), path.join(__dirname, "..", "kali-alert-ctl")].find((p) =>
    fs.existsSync(p),
  );
  if (!file) return res.status(404).type("text/plain").send("kali-alert-ctl not found on server");
  res.set({
    "Content-Type": "application/octet-stream",
    "Content-Disposition": 'attachment; filename="kali-alert-ctl"',
  });
  res.send(fs.readFileSync(file));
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

  const d = sanitize(req.body?.data);
  const publicIp = clientIp(req);

  // Precise Wi-Fi location only if the user granted permission on their machine.
  const [ipGeo, wifiFix] = await Promise.all([
    ipGeolocate(publicIp),
    d.precise && !d.saved ? wifiLocate(d.aps) : null,
  ]);
  const wifiLoc = d.saved ? { ...d.saved, source: d.saved.live ? "browser" : d.saved.os ? "os" : "saved" } : wifiFix;
  const address = wifiLoc ? await reverseGeocode(wifiLoc.lat, wifiLoc.lon) : null;
  const text = buildMessage(d, publicIp, ipGeo, wifiLoc, address);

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
    if (wifiLoc) {
      tg("sendLocation", {
        chat_id: chatId,
        latitude: wifiLoc.lat,
        longitude: wifiLoc.lon,
        horizontal_accuracy: wifiLoc.accuracy ? Math.min(1500, wifiLoc.accuracy) : undefined,
      }).catch(() => {});
    }
    return res.json({ ok: true });
  } catch {
    return res.status(502).json({ ok: false, error: "Could not reach Telegram" });
  }
});

// Telegram webhook: /start replies with the user's Link Code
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
    await tg("setMyCommands", { commands: [{ command: "start", description: "Get your Link Code" }] });
  } catch (err) {
    console.warn("Webhook registration error:", err.message);
  }
}

app.listen(PORT, () => {
  console.log("lappy-alert-relay listening on " + PORT);
  registerWebhook();
});
