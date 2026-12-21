const crypto = require("crypto");

module.exports = async function handler(req, res) {
  const password = process.env.ADMIN_PASSWORD;
  const url = process.env.SUPABASE_URL;
  const key = process.env.SUPABASE_SECRET_KEY;
const adminId = process.env.ADMIN_TELEGRAM_ID;
const botToken = process.env.TELEGRAM_BOT_TOKEN;

function verifyTelegram(initData) {
  if (!adminId || !botToken ||
      typeof initData !== "string" ||
      initData.length > 8192) {
    return false;
  }

  try {
    const params = new URLSearchParams(initData);
    const hash = params.get("hash");

    if (!hash || !/^[a-f0-9]{64}$/i.test(hash)) {
      return false;
    }

    params.delete("hash");

    const dataCheckString = [...params.entries()]
      .sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
      .map(([key, value]) => `${key}=${value}`)
      .join("\n");

    const secretKey = crypto
      .createHmac("sha256", "WebAppData")
      .update(botToken)
      .digest();

    const calculatedHash = crypto
      .createHmac("sha256", secretKey)
      .update(dataCheckString)
      .digest("hex");

    if (!crypto.timingSafeEqual(
      Buffer.from(hash, "hex"),
      Buffer.from(calculatedHash, "hex")
    )) {
      return false;
    }

    const authDate = Number(params.get("auth_date"));
    const now = Math.floor(Date.now() / 1000);

    if (!Number.isSafeInteger(authDate) ||
        authDate > now + 30 ||
        now - authDate > 300) {
      return false;
    }

    const user = JSON.parse(params.get("user"));

    return String(user.id) === adminId;

  } catch {
    return false;
  }
}
  res.setHeader("Cache-Control", "no-store");
  
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "same-origin");
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  const scriptNonce = crypto.randomBytes(24).toString("base64");

res.setHeader("Content-Security-Policy",
  `default-src 'none'; script-src https://telegram.org 'nonce-${scriptNonce}'; style-src 'unsafe-inline'; img-src 'self' blob:; connect-src 'self'; form-action 'self'; frame-ancestors https://web.telegram.org; base-uri 'none'`);

  if (!password || !url || !key || !adminId || !botToken) {
    return res.status(500).send("Configuration missing");
  }

  const headers = {
    apikey: key,
    "Content-Type": "application/json"
  };

  const table = `${url}/rest/v1/admin_login_attempts`;

  function sign(value) {
  return crypto.createHmac("sha256", botToken)
    .update("telegram-admin-v2:" + adminId + ":" + password + ":" + value)
    .digest("hex");
}

  function equal(a, b) {
    const hash = v => crypto.createHash("sha256")
      .update(String(v)).digest();
    return crypto.timingSafeEqual(hash(a), hash(b));
  }

  const ip = String(
    req.headers["x-vercel-forwarded-for"] ||
    req.headers["x-forwarded-for"] ||
    req.socket?.remoteAddress ||
    "unknown"
  ).split(",")[0].trim();

  const ipHash = sign("ip:" + ip);

  function createSession() {
    const expires = Date.now() + 30 * 60 * 1000;
    const nonce = crypto.randomBytes(24).toString("hex");
    const value = `${expires}.${nonce}`;
    return `${value}.${sign("session:" + value)}`;
  }

  function validSession() {
    const cookie = String(req.headers.cookie || "")
      .split(";")
      .map(v => v.trim())
      .find(v => v.startsWith("navroz_admin="));

    if (!cookie) return false;

    const parts = cookie.slice("navroz_admin=".length).split(".");
    if (parts.length !== 3) return false;

    const [expires, nonce, signature] = parts;

    if (!/^\d+$/.test(expires) ||
        Number(expires) <= Date.now()) return false;

    return equal(signature,
      sign(`session:${expires}.${nonce}`));
  }

  function setSession() {
    res.setHeader("Set-Cookie",
      `navroz_admin=${createSession()}; HttpOnly; Secure; SameSite=None; Partitioned; Path=/api/admin; Max-Age=1800`);
  }

  function clearSession() {
    res.setHeader("Set-Cookie",
      "navroz_admin=; HttpOnly; Secure; SameSite=None; Partitioned; Path=/api/admin; Max-Age=0");
  }

  async function reserveAttempt() {
    for (let retry = 0; retry < 6; retry++) {
      const response = await fetch(
        `${table}?ip_hash=eq.${ipHash}&select=*`,
        { headers }
      );

      if (!response.ok) throw new Error("Database error");

      const rows = await response.json();
      const row = rows[0];
      const now = Date.now();

      if (row && row.blocked_until &&
          Date.parse(row.blocked_until) > now) {
        return false;
      }

      const expired = !row ||
        now - Date.parse(row.last_attempt) >= 900000 ||
        (row.blocked_until &&
         Date.parse(row.blocked_until) <= now);

      const attempts = expired ? 1 : row.attempts + 1;

      const data = {
        ip_hash: ipHash,
        attempts,
        last_attempt: new Date(now).toISOString(),
        blocked_until: attempts >= 5
          ? new Date(now + 900000).toISOString()
          : null
      };

      if (!row) {
        const insert = await fetch(table, {
          method: "POST",
          headers,
          body: JSON.stringify(data)
        });

        if (insert.ok) return true;
        if (insert.status === 409) continue;
        throw new Error("Database error");
      }

      const update = await fetch(
        `${table}?ip_hash=eq.${ipHash}&attempts=eq.${row.attempts}&last_attempt=eq.${encodeURIComponent(row.last_attempt)}`,
        {
          method: "PATCH",
          headers: {
            ...headers,
            Prefer: "return=representation"
          },
          body: JSON.stringify(data)
        }
      );

      if (!update.ok) throw new Error("Database error");

      const changed = await update.json();
      if (changed.length) return true;
    }

    return false;
  }

  async function resetAttempts() {
    const response = await fetch(
      `${table}?ip_hash=eq.${ipHash}`,
      { method: "DELETE", headers }
    );

    if (!response.ok) throw new Error("Database error");
  }
  function validateCampaign(body) {
  const message = typeof body?.message === "string"
    ? body.message.trim()
    : "";

  if (!message || message.length > 1024) {
    throw new Error("Reklama matni 1–1024 belgi bo‘lishi kerak.");
  }

  let image = null;

  if (body.image) {
    const { type, data } = body.image;

    if (!["image/jpeg", "image/png"].includes(type)) {
      throw new Error("Faqat JPG va PNG rasmlar qabul qilinadi.");
    }

    if (typeof data !== "string" ||
        data.length > 4000000 ||
        !/^[A-Za-z0-9+/]+={0,2}$/.test(data)) {
      throw new Error("Rasm ma’lumotlari noto‘g‘ri.");
    }

    const buffer = Buffer.from(data, "base64");

    if (!buffer.length || buffer.length > 3000000) {
      throw new Error("Rasm hajmi 3 MB dan oshmasligi kerak.");
    }

    const isJpeg =
      buffer.subarray(0, 3).toString("hex") === "ffd8ff";

    const isPng =
      buffer.subarray(0, 8).toString("hex") ===
      "89504e470d0a1a0a";

    if ((type === "image/jpeg" && !isJpeg) ||
        (type === "image/png" && !isPng)) {
      throw new Error("Rasm formati noto‘g‘ri.");
    }

    image = { type, buffer };
  }

  return { message, image };
}
  async function getSubscribers() {
  const subscribers = [];
  const limit = 500;
  let offset = 0;

  while (true) {
    const response = await fetch(
      url + "/rest/v1/bot_users" +
      "?select=telegram_id" +
      "&marketing_consent=eq.true" +
      "&is_active=eq.true" +
      "&order=telegram_id.asc" +
      "&limit=" + limit +
      "&offset=" + offset,
      { headers }
    );

    if (!response.ok) {
      throw new Error("Subscribers loading failed");
    }

    const rows = await response.json();

    subscribers.push(...rows);

    if (rows.length < limit) break;

    offset += limit;
  }

  return [...new Set(
    subscribers.map(row => String(row.telegram_id))
  )];
}
  async function canReceiveCampaign(chatId) {
  const response = await fetch(
    url + "/rest/v1/bot_users" +
    "?select=telegram_id" +
    "&telegram_id=eq." + encodeURIComponent(chatId) +
    "&marketing_consent=eq.true" +
    "&is_active=eq.true" +
    "&limit=1",
    { headers }
  );

  if (!response.ok) {
    throw new Error("Consent verification failed");
  }

  const rows = await response.json();

  return rows.length === 1;
}
  async function saveCampaignImage(image) {
  if (!image) return null;

  const extension =
    image.type === "image/png" ? "png" : "jpg";

  const fileName =
    crypto.randomUUID() + "." + extension;

  const response = await fetch(
    url + "/storage/v1/object/marketing-images/" + fileName,
    {
      method: "POST",
      headers: {
        apikey: key,
        "Content-Type": image.type,
        "x-upsert": "false"
      },
      body: image.buffer
    }
  );

  if (!response.ok) {
    throw new Error("Image storage failed");
  }

  return fileName;
}
  async function createCampaign(id, message, imagePath, total) {
  const response = await fetch(
    url + "/rest/v1/marketing_campaigns",
    {
      method: "POST",
      headers: {
        ...headers,
        Prefer: "return=minimal"
      },
      body: JSON.stringify({
        id: id,
        message: message,
        image_url: imagePath,
        status: "sending",
        total_recipients: total,
        sent_count: 0,
        failed_count: 0
      })
    }
  );

  if (response.status === 409) {
    throw new Error("Bu reklama avval ro‘yxatga olingan.");
  }

  if (!response.ok) {
    throw new Error("Campaign creation failed");
  }

  return id;
}
  async function updateCampaign(id, data) {
  const response = await fetch(
    url + "/rest/v1/marketing_campaigns" +
    "?id=eq." + encodeURIComponent(id),
    {
      method: "PATCH",
      headers: {
        ...headers,
        Prefer: "return=representation"
      },
      body: JSON.stringify(data)
    }
  );

  if (!response.ok) {
    throw new Error("Campaign update failed");
  }

  const rows = await response.json();

  if (rows.length !== 1) {
    throw new Error("Campaign not found");
  }

  return rows[0];
}
  function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}
  async function getMarketingStatistics() {
    try {
      const response = await fetch(url + "/rest/v1/rpc/get_marketing_statistics", {
        method: "POST", headers, body: "{}", signal: AbortSignal.timeout(10000)
      });
      if (!response.ok) throw new Error("Statistics unavailable");
      const data = await response.json();
      const fields = ["total", "sent", "failed", "skipped", "pending", "processing", "uncertain", "legacy_failed"];
      if (!data || !fields.every(k => Number.isSafeInteger(data[k]) && data[k] >= 0)) throw new Error("Invalid statistics");
      return data;
    } catch { return null; }
  }
  async function getCampaignHistory() {
  const response = await fetch(
    url + "/rest/v1/marketing_campaigns" +
    "?select=id,message,image_url,status," +
    "total_recipients,sent_count,failed_count," +
    "created_at,sent_at" +
    "&order=created_at.desc" +
    "&limit=20",
    { headers }
  );

  if (!response.ok) {
    throw new Error("Campaign history loading failed");
  }

  return await response.json();
}
async function sendCampaignMessage(chatId, message, image) {
  let method;
  let payload;

  if (image) {
    method = "sendPhoto";

    payload = new FormData();
    payload.append("chat_id", String(chatId));
    payload.append("caption", message);
    payload.append(
      "photo",
      new Blob([image.buffer], { type: image.type }),
      image.type === "image/png" ? "photo.png" : "photo.jpg"
    );
  } else {
    method = "sendMessage";

    payload = new FormData();
    payload.append("chat_id", String(chatId));
    payload.append("text", message);
  }

  const response = await fetch(
    "https://api.telegram.org/bot" + botToken + "/" + method,
    {
      method: "POST",
      body: payload
    }
  );

  const result = await response.json();

  if (!response.ok || !result.ok) {
    throw new Error("Telegram message sending failed");
  }

  return result.result;
}
  async function count(filter = "") {
    const response = await fetch(
      `${url}/rest/v1/bot_users?select=telegram_id${filter}`,
      {
        method: "HEAD",
        headers: {
          apikey: key,
          Prefer: "count=exact"
        }
      }
    );

    if (!response.ok) throw new Error("Database error");

    const total = response.headers
      .get("content-range")?.split("/")[1];

    if (!total || !/^\d+$/.test(total)) {
      throw new Error("Count unavailable");
    }

    return Number(total);
  }

  function page(content) {
    return `<!DOCTYPE html>
<html lang="uz">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Navroz Osh Markazi | Admin</title>
<style>
*{box-sizing:border-box}
body{margin:0;background:#0b1426;color:#fff;
font-family:Arial,sans-serif;padding:24px}
main{max-width:850px;margin:40px auto}
h1{color:#e5bd72}
.panel{background:#152238;border:1px solid #30405a;
padding:28px;border-radius:18px;margin-bottom:20px}
.login{max-width:420px;margin:80px auto}
input,button{width:100%;padding:15px;margin-top:15px;
border-radius:10px;font-size:16px}
input{background:#0b1426;color:white;
border:1px solid #46546a}
button{background:#e5bd72;color:#111827;border:0;
font-weight:bold;cursor:pointer}
.grid{display:grid;grid-template-columns:repeat(2,1fr);
gap:16px}
.number{font-size:36px;font-weight:bold;color:#e5bd72}
.muted{color:#aab7cc}
.error{color:#ff9292}
.secure{color:#6ee7a0;font-size:13px}
a{color:#e5bd72}
@media(max-width:500px){
.grid{grid-template-columns:1fr}
body{padding:14px}
}
textarea {
  width: 100%;
  padding: 15px;
  margin-top: 12px;
  background: #0b1426;
  color: #ffffff;
  border: 1px solid #46546a;
  border-radius: 10px;
  font-family: Arial, sans-serif;
  font-size: 16px;
  resize: vertical;
}

textarea:focus {
  outline: none;
  border-color: #e5bd72;
}

label {
  display: block;
  margin-top: 20px;
  color: #e5bd72;
  font-weight: bold;
}

input[type="file"] {
  border: 1px dashed #46546a;
  padding: 20px;
  cursor: pointer;
}

button:disabled {
  opacity: 0.5;
  cursor: not-allowed;
}

#previewButton,
#testButton {
  background: #30405a;
  color: #ffffff;
}

.stats-grid {display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}
.stat-tile {background:#0b1426;border:1px solid #30405a;border-radius:12px;padding:14px;overflow-wrap:anywhere}
.stat-tile p {margin:0 0 8px;color:#aab7cc;font-size:14px}
.stat-tile .number {font-size:30px}
#charCount {
  text-align: right;
  font-size: 13px;
}
</style>
</head>
<body><main>${content}</main></body>
</html>`;
  }

  function login(error = "") {
    return page(`
      <div class="panel login">
        <h1>NAVRO'Z</h1>
        <p>Osh Markazi — Admin panel</p>
        <p class="secure">🔒 Himoyalangan kirish</p>
        <form method="POST" action="/api/admin">
          <input type="hidden" name="action" value="login">
          <input type="hidden" name="initData" id="initData">
          <input type="password" name="password"
          placeholder="Maxfiy parol"
          autocomplete="current-password"
          maxlength="256" required>
          <button type="submit" id="loginButton" disabled>Kirish</button>
        </form>
        <script src="https://telegram.org/js/telegram-web-app.js"></script>

<script nonce="${scriptNonce}">
  const app = window.Telegram?.WebApp;

  if (app && app.initData) {
    app.ready();
    document.getElementById("initData").value = app.initData;
    document.getElementById("loginButton").disabled = false;
  } else {
    document.getElementById("loginButton").textContent =
      "Telegram orqali kiring";
  }
</script>
        <p class="error">${error}</p>
      </div>
    `);
  }

  try {
    if (req.method === "POST") {
      const origin = req.headers.origin;

      if (origin !== "https://navrozoshmarkaziminiapp.vercel.app") {
        return res.status(403).send("Access denied");
      }

      const body = typeof req.body === "string"
        ? Object.fromEntries(new URLSearchParams(req.body))
        : req.body;
      if (body?.action === "process_queue") {
  res.setHeader(
    "Content-Type",
    "application/json; charset=utf-8"
  );

  if (!validSession()) {
    return res.status(401).json({
      ok: false,
      error: "Sessiya tugagan. Qayta kiring."
    });
  }

  const workerSecret =
    process.env.MARKETING_WORKER_SECRET;

  if (!workerSecret) {
    return res.status(503).json({
      ok: false,
      error: "Worker secret missing"
    });
  }

  try {
    const response = await fetch(
      "https://navrozoshmarkaziminiapp.vercel.app/api/marketing-worker",
      {
        method: "POST",
        headers: {
          Authorization: "Bearer " + workerSecret,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          action: "process_queue"
        }),
        signal: AbortSignal.timeout(45000)
      }
    );

    const result = await response.json();

    if (!response.ok || !result.success) {
      return res.status(502).json({
        ok: false,
        error: "Worker execution failed"
      });
    }

    return res.status(200).json({
      ok: true,
      busy: result.busy === true,
      recovered: result.recovered || 0,
      results: result.results || {}
    });

  } catch {
    return res.status(502).json({
      ok: false,
      error: "Worker natijasi tasdiqlanmadi. Tarixni tekshiring."
    });
  }
}
      if (body?.action === "test_worker") {
  res.setHeader(
    "Content-Type",
    "application/json; charset=utf-8"
  );

  if (!validSession()) {
    return res.status(401).json({
      ok: false,
      error: "Sessiya tugagan."
    });
  }

  const workerSecret = process.env.MARKETING_WORKER_SECRET;

  if (!workerSecret) {
    return res.status(503).json({
      ok: false,
      error: "Worker secret missing"
    });
  }

  try {
    const response = await fetch(
      "https://navrozoshmarkaziminiapp.vercel.app/api/marketing-worker",
      {
        method: "POST",
        headers: {
          Authorization: "Bearer " + workerSecret
        },
        signal: AbortSignal.timeout(12000)
      }
    );

    const result = await response.json();

    return res.status(response.ok ? 200 : 502).json({
      ok: response.ok && result.database === "connected",
      workerStatus: response.status,
      database: result.database || "not confirmed"
    });

  } catch {
    return res.status(502).json({
      ok: false,
      error: "Worker connection failed"
    });
  }
}
      if (body?.action === "send_campaign") {
  res.setHeader("Content-Type", "application/json; charset=utf-8");

  if (!validSession()) {
    return res.status(401).json({
      ok: false,
      error: "Sessiya tugagan. Qayta kiring."
    });
  }

  const id = body.campaignId;

  if (typeof id !== "string" ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id)) {
    return res.status(400).json({
      ok: false,
      error: "Reklama ID noto‘g‘ri."
    });
  }

  let campaign;

  try {
    campaign = validateCampaign(body);
  } catch (error) {
    return res.status(400).json({
      ok: false,
      error: error.message
    });
  }

  try {
    const imagePath = await saveCampaignImage(campaign.image);
    const response = await fetch(
      url + "/rest/v1/rpc/create_queued_campaign",
      {
        method: "POST",
        headers,
        body: JSON.stringify({
          p_campaign_id: id,
          p_message: campaign.message,
          p_image_path: imagePath
        }),
        signal: AbortSignal.timeout(15000)
      }
    );

    const result = await response.json();

    if (!response.ok) {
      if (result.code === "23505") {
        return res.status(409).json({
          ok: false,
          error: "Bu reklama avval ro‘yxatga olingan."
        });
      }
      if (result.message === "No active subscribers") {
        return res.status(400).json({
          ok: false,
          error: "Faol obunachilar mavjud emas."
        });
      }
      throw new Error("Queue creation failed");
    }

    if (!Number.isInteger(result) || result < 1) {
      throw new Error("Queue result not confirmed");
    }

    return res.status(200).json({
      ok: true,
      queued: result,
      campaignId: id
    });
  } catch {
    return res.status(502).json({
      ok: false,
      error: "Navbatga qo‘shish natijasi tasdiqlanmadi."
    });
  }
}
if (body?.action === "test_campaign") {
  res.setHeader("Content-Type", "application/json; charset=utf-8");

  if (!validSession()) {
    return res.status(401).json({
      ok: false,
      error: "Sessiya tugagan. Qayta kiring."
    });
  }

  let campaign;

  try {
    campaign = validateCampaign(body);
  } catch (error) {
    return res.status(400).json({
      ok: false,
      error: error.message
    });
  }

  try {
    await sendCampaignMessage(
      adminId,
      campaign.message,
      campaign.image
    );

    return res.status(200).json({
      ok: true,
      message: "Sinov xabari muvaffaqiyatli yuborildi!"
    });

  } catch {
    return res.status(502).json({
      ok: false,
      error: "Sinov xabarini yuborishda xatolik yuz berdi."
    });
  }
}
      if (body?.action === "logout") {
        clearSession();
        return res.redirect(303, "/api/admin");
      }

      if (body?.action !== "login") {
        return res.status(400).send("Invalid request");
      }
if (!verifyTelegram(body?.initData)) {
  return res.status(403).send(
    page(`
      <div class="panel login">
        <h1>⛔ Kirish taqiqlangan</h1>
        <p>Admin panelga faqat ruxsat berilgan Telegram akkaunti orqali kirish mumkin.</p>
      </div>
    `)
  );
}
      const entered = typeof body.password === "string"
        ? body.password : "";

      if (!entered || entered.length > 256) {
        return res.status(400).send(login("Parol noto'g'ri!"));
      }

      if (!(await reserveAttempt())) {
        return res.status(429).send(login(
          "Juda ko'p urinish. 15 daqiqadan keyin qayta urinib ko'ring."
        ));
      }

      if (!equal(entered, password)) {
        return res.status(403).send(login("Parol noto'g'ri!"));
      }

      await resetAttempts();
      setSession();

      return res.redirect(303, "/api/admin");
    }

    if (req.method !== "GET") {
      return res.status(405).end();
    }

    if (!validSession()) {
      clearSession();
      return res.status(200).send(login());
    }

    const [total, subscribers, active, campaigns, statistics] = await Promise.all([
      count(),
      count("&marketing_consent=eq.true&is_active=eq.true"),
      count("&is_active=eq.true"),
getCampaignHistory(),
      getMarketingStatistics()
    ]);

    return res.status(200).send(page(`
      <h1>NAVRO'Z OSH MARKAZI</h1>
      <p class="muted">Admin Dashboard</p>
      <p class="secure">🔒 Himoyalangan sessiya</p>
<div class="panel">
  <h2>⚙️ Marketing tizimi</h2>

  <button type="button" id="workerTestButton">
    🔍 Worker holatini tekshirish
  </button>

  <p id="workerTestResult" class="muted"></p>
  <button type="button" id="processQueueButton">
  🚀 Navbatdagi xabarlarni yuborish
</button>

<p id="processQueueResult" class="muted"></p>

<script nonce="${scriptNonce}">
  (() => {
    const button = document.getElementById("processQueueButton");
    const output = document.getElementById("processQueueResult");

    button.addEventListener("click", async () => {
      if (!confirm("Navbatdagi xabarlarni yuborishni tasdiqlaysizmi?")) {
        return;
      }

      button.disabled = true;
      output.textContent = "Yuborilmoqda...";

      try {
        const response = await fetch("/api/admin", {
          method: "POST",
          credentials: "same-origin",
          headers: {
            "Content-Type": "application/json"
          },
          body: JSON.stringify({
            action: "process_queue"
          })
        });

        const result = await response.json();

        if (!response.ok || !result.ok) {
          throw new Error(
            result.error || "Worker execution failed"
          );
        }

        if (result.busy) {
          output.style.color = "#e5bd72";
          output.textContent =
            "Worker hozir ishlayapti. Keyinroq urinib ko‘ring.";
          return;
        }

        const r = result.results || {};

        output.style.color = "#6ee7a0";
        output.style.whiteSpace = "pre-line";

        output.textContent = [
          "Navbatni qayta ishlash yakunlandi.",
          "✅ Yuborildi: " + (r.sent || 0),
          "❌ Yuborilmadi: " + (r.failed || 0),
          "⏭ O‘tkazib yuborildi: " + (r.skipped || 0),
          "⚠️ Tasdiqlanmadi: " + (r.uncertain || 0),
          "⏳ Qayta urinish: " + (r.pending || 0),
          "🚦 Tezlik cheklovi: " + (r.rate_limited || 0),
          "🔄 Tiklandi: " + (result.recovered || 0)
        ].join("\\n");

      } catch (error) {
        output.style.color = "#ff9292";
        output.textContent = error.message +
          " Reklamalar tarixini tekshiring.";
      } finally {
        button.disabled = false;
      }
    });
  })();
</script>
</div>

<script nonce="${scriptNonce}">
  (() => {
    const button = document.getElementById("workerTestButton");
    const output = document.getElementById("workerTestResult");

    button.addEventListener("click", async () => {
      button.disabled = true;
      output.textContent = "Tekshirilmoqda...";

      try {
        const response = await fetch("/api/admin", {
          method: "POST",
          credentials: "same-origin",
          headers: {
            "Content-Type": "application/json"
          },
          body: JSON.stringify({
            action: "test_worker"
          })
        });

        const result = await response.json();

        if (response.ok && result.ok &&
            result.database === "connected") {
          output.style.color = "#6ee7a0";
          output.textContent =
            "✅ Worker va Supabase muvaffaqiyatli ulangan!";
        } else {
          output.style.color = "#ff9292";
          output.textContent =
            "❌ Ulanishda xatolik: " +
            (result.error || result.workerStatus || response.status);
        }
      } catch {
        output.style.color = "#ff9292";
        output.textContent = "❌ Server bilan bog‘lanib bo‘lmadi.";
      } finally {
        button.disabled = false;
      }
    });
  })();
</script>
      <div class="grid">
        <div class="panel">
          <p>Jami foydalanuvchilar</p>
          <div class="number">${total}</div>
        </div>

        <div class="panel">
          <p>Faol obunachilar</p>
          <div class="number">${subscribers}</div>
        </div>

        <div class="panel">
          <p>Faol foydalanuvchilar</p>
          <div class="number">${active}</div>
        </div>

        <div class="panel">
          <p>Faol obunachilar ulushi</p>
          <div class="number">
            ${total ? Math.round(subscribers / total * 100) : 0}%
          </div>
        </div>
      </div>

      <div class="panel">
  <h2>📊 Xabarlar statistikasi</h2>
  <p class="muted">Barcha kampaniyalar bo‘yicha, sahifa ochilgan paytdagi natijalar.</p>
  ${statistics ? `<div class="stats-grid">
    ${[
      ["Jami", "total", "#e5bd72"],
      ["Yuborildi", "sent", "#6ee7a0"],
      ["Yuborilmadi", "failed", "#ff9292"],
      ["O‘tkazib yuborildi", "skipped", "#aab7cc"],
      ["Navbatda", "pending", "#e5bd72"],
      ["Yuborilmoqda", "processing", "#e5bd72"],
      ["Tasdiqlanmadi", "uncertain", "#ffb978"],
      ["Eski kampaniyalardagi xatolar", "legacy_failed", "#ff9292"]
    ].map(([label, field, color]) => `<div class="stat-tile"><p>${label}</p><div class="number" style="color:${color}">${statistics[field]}</div></div>`).join("")}
  </div>` : '<p class="error">Statistika vaqtincha mavjud emas. Keyinroq yangilang.</p>'}
  <p class="muted">Sinov xabarlari (faqat o‘zingizga yuborilgan) bu hisobga kirmaydi.</p>
  <button type="button" id="refreshStatsButton">🔄 Statistikani yangilash</button>
  <script nonce="${scriptNonce}">
    document.getElementById("refreshStatsButton").addEventListener("click", () => {
      const draft = document.getElementById("campaignMessage")?.value || document.getElementById("campaignImage")?.files.length;
      if (!draft || confirm("Sahifa yangilansa, yozilayotgan reklama saqlanmaydi. Davom etasizmi?")) window.location.reload();
    });
  </script>
</div>
      <div class="panel">
  <h2>📢 Yangiliklar va aksiyalar</h2>

  <p class="muted">
    Xabarlar faqat faol obunachilarga yuboriladi.
  </p>

  <label for="campaignMessage">Reklama matni</label>

  <textarea
    id="campaignMessage"
    maxlength="1024"
    rows="6"
    placeholder="Hurmatli mijozlar! Bugun sizlar uchun maxsus taklif..."
  ></textarea>

  <p class="muted" id="charCount">0 / 1024</p>

  <label for="campaignImage">Reklama rasmi (ixtiyoriy)</label>

  <input
    type="file"
    id="campaignImage"
    accept="image/jpeg,image/png"
  >

  <p class="muted">JPG, PNG — maksimum 3 MB</p>

  <button type="button" id="previewButton" disabled>
    👁 Xabarni ko‘rib chiqish
  </button>

  <button type="button" id="testButton" disabled>
    🧪 O‘zimga sinov xabarini yuborish
  </button>

  <button type="button" id="sendButton" disabled>
    📋 Navbatga qo‘shish (${subscribers})
  </button>
  <div id="campaignPreview" hidden
  style="margin-top:20px;padding:20px;background:#0b1426;border-radius:12px;">

  <h3>👁 Reklama ko‘rinishi</h3>

  <img id="previewImage" hidden
    style="width:100%;border-radius:10px;">

  <p id="previewText"
    style="white-space:pre-wrap;overflow-wrap:anywhere;">
  </p>

</div>

<p id="campaignError" class="error"></p>
<script nonce="${scriptNonce}">
  (() => {
    const message = document.getElementById("campaignMessage");
    const image = document.getElementById("campaignImage");
    const counter = document.getElementById("charCount");
    const previewButton = document.getElementById("previewButton");
    const testButton = document.getElementById("testButton");
    const sendButton = document.getElementById("sendButton");
let campaignId = crypto.randomUUID();
let broadcasting = false;
let sending = false;
    const preview = document.getElementById("campaignPreview");
    const previewText = document.getElementById("previewText");
    const previewImage = document.getElementById("previewImage");
    const error = document.getElementById("campaignError");

    let imageUrl = null;
    function validate() {
      counter.textContent = message.value.length + " / 1024";
      error.textContent = "";
      preview.hidden = true;
      previewButton.disabled = true;
      testButton.disabled = true;
      sendButton.disabled = true;

      const file = image.files[0];

      if (file) {
        if (!["image/jpeg", "image/png"].includes(file.type)) {
          error.textContent = "Faqat JPG va PNG rasmlar yuklanadi.";
          return false;
        }

        if (file.size > 3000000) {
          error.textContent = "Rasm hajmi 3 MB dan oshmasligi kerak.";
          return false;
        }
      }

      if (!message.value.trim()) {
        return false;
      }

      previewButton.disabled = false;
      testButton.disabled = sending;
      sendButton.disabled =
  broadcasting || sending || ${subscribers} === 0;
      return true;
    }
    sendButton.addEventListener("click", async () => {
  if (broadcasting || sending || !validate()) return;

  const confirmed = confirm(
    "Reklamani faol obunachilar uchun navbatga qo‘shishni tasdiqlaysizmi?"
  );

  if (!confirmed) return;

  broadcasting = true;
  sendButton.disabled = true;
  testButton.disabled = true;
  sendButton.textContent = "Navbatga qo‘shilmoqda...";

  try {
    const payload = {
      action: "send_campaign",
      campaignId: campaignId,
      message: message.value.trim()
    };

    const file = image.files[0];

    if (file) {
      const data = await new Promise((resolve, reject) => {
        const reader = new FileReader();

        reader.onload = () => {
          resolve(String(reader.result).split(",")[1]);
        };

        reader.onerror = reject;
        reader.readAsDataURL(file);
      });

      payload.image = {
        type: file.type,
        data: data
      };
    }

    const response = await fetch("/api/admin", {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify(payload)
    });

    const result = await response.json();

    if (!response.ok || !result.ok) {
      throw new Error(
        result.error || "Navbatga qo‘shish tasdiqlanmadi."
      );
    }

    alert(
      "Reklama navbatga qo‘shildi!" +
      "\\nNavbatdagi obunachilar: " + result.queued +
      "\\nXabarlar avtomatik yuboriladi. Natijani tarixdan tekshiring."
    );

    window.location.reload();

  } catch (err) {
    alert(
      err.message +
      " Qayta yuborishdan oldin reklamalar tarixini tekshiring."
    );

    sendButton.textContent = "Tarixni tekshiring";
    sendButton.disabled = true;
    testButton.disabled = true;
  }
});
testButton.addEventListener("click", async () => {
  if (sending || !validate()) return;

  sending = true;
  testButton.disabled = true;
  testButton.textContent = "Yuborilmoqda...";

  try {
    const payload = {
      action: "test_campaign",
      message: message.value.trim()
    };

    const file = image.files[0];

    if (file) {
      const data = await new Promise((resolve, reject) => {
        const reader = new FileReader();

        reader.onload = () => {
          resolve(String(reader.result).split(",")[1]);
        };

        reader.onerror = reject;
        reader.readAsDataURL(file);
      });

      payload.image = {
        type: file.type,
        data: data
      };
    }

    const response = await fetch("/api/admin", {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify(payload)
    });

    const result = await response.json();

    if (!response.ok || !result.ok) {
      throw new Error(
        result.error || "Xabar yuborilmadi."
      );
    }

    alert("Sinov xabari Telegram akkauntingizga yuborildi!");

  } catch (err) {
    alert(err.message || "Xatolik yuz berdi.");
  } finally {
    sending = false;
    testButton.textContent =
      "🧪 O‘zimga sinov xabarini yuborish";
    validate();
  }
});
    message.addEventListener("input", validate);
    image.addEventListener("change", validate);

    previewButton.addEventListener("click", () => {
      if (!validate()) return;

      previewText.textContent = message.value;

      if (imageUrl) {
        URL.revokeObjectURL(imageUrl);
        imageUrl = null;
      }

      const file = image.files[0];

      if (file) {
        imageUrl = URL.createObjectURL(file);
        previewImage.src = imageUrl;
        previewImage.hidden = false;
      } else {
        previewImage.removeAttribute("src");
        previewImage.hidden = true;
      }

      preview.hidden = false;
    });

    validate();
  })();
</script>
</div>

<div class="panel">
  <h2>📁 Reklamalar tarixi</h2>
  ${campaigns.length === 0
  ? '<p class="muted">Hozircha reklama yuborilmagan.</p>'
  : campaigns.map(c => `
    <div style="background:#0b1426;padding:18px;
      border-radius:12px;margin-top:15px;">

      <p style="white-space:pre-wrap;overflow-wrap:anywhere;">${escapeHtml(c.message)}</p>

      <p class="muted">
        📅 ${new Date(c.created_at).toLocaleString("uz-UZ", {
          timeZone: "Asia/Tashkent"
        })}
      </p>

      <p>👥 Jami: ${c.total_recipients}</p>
      <p>⏳ Qolgan: ${Math.max(0, c.total_recipients - c.sent_count - c.failed_count)}</p>

      <p style="color:#6ee7a0;">
        ✅ Yuborildi: ${c.sent_count}
      </p>

      <p style="color:#ff9292;">
        ⚠️ Yuborilmagan / o‘tkazilgan / tasdiqlanmagan: ${c.failed_count}
      </p>

      <p>📊 Holati: ${escapeHtml(c.status)}</p>

    </div>
  `).join("")
}
</div>

      <form method="POST" action="/api/admin">
        <input type="hidden" name="action" value="logout">
        <button type="submit">Chiqish</button>
      </form>
    `));

  } catch {
    return res.status(500).send(page(`
      <div class="panel">
        <h2>Tizimda vaqtinchalik xatolik</h2>
        <p>Keyinroq qayta urinib ko'ring.</p>
        <a href="/api/admin">Qayta urinish</a>
      </div>
    `));
  }
};
