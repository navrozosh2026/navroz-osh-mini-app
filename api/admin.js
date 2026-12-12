
const crypto = require("crypto");

module.exports = async function handler(req, res) {
  const password = process.env.ADMIN_PASSWORD;
  const url = process.env.SUPABASE_URL;
  const key = process.env.SUPABASE_SECRET_KEY;

  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");

  if (!password || !url || !key) {
    return res.status(500).send("Configuration missing");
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
input{background:#0b1426;color:white;border:1px solid #46546a}
button{background:#e5bd72;color:#111827;border:0;
font-weight:bold;cursor:pointer}
.grid{display:grid;grid-template-columns:repeat(2,1fr);gap:16px}
.number{font-size:36px;font-weight:bold;color:#e5bd72}
.muted{color:#aab7cc}
.error{color:#ff9292}
@media(max-width:500px){
.grid{grid-template-columns:1fr}
body{padding:14px}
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
        <form method="POST">
          <input type="password" name="password"
          placeholder="Maxfiy parol" required>
          <button type="submit">Kirish</button>
        </form>
        <p class="error">${error}</p>
      </div>
    `);
  }

  res.setHeader("Content-Type", "text/html; charset=utf-8");

  if (req.method === "GET") {
    return res.status(200).send(login());
  }

  if (req.method !== "POST") {
    return res.status(405).end();
  }

  const body = typeof req.body === "string"
    ? Object.fromEntries(new URLSearchParams(req.body))
    : req.body;

  const entered = typeof body?.password === "string"
    ? body.password : "";

  const hash = value => crypto
    .createHash("sha256").update(value).digest();

  if (!crypto.timingSafeEqual(hash(entered), hash(password))) {
    return res.status(403).send(login("Parol noto'g'ri!"));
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

    if (!response.ok) {
      throw new Error("Database error");
    }

    const total = response.headers
      .get("content-range")?.split("/")[1];

    if (!total || !/^\d+$/.test(total)) {
      throw new Error("Count unavailable");
    }

    return Number(total);
  }

  try {
    const [total, subscribers, active] = await Promise.all([
      count(),
      count("&marketing_consent=eq.true&is_active=eq.true"),
      count("&is_active=eq.true")
    ]);

    return res.status(200).send(page(`
      <h1>NAVRO'Z OSH MARKAZI</h1>
      <p class="muted">Admin Dashboard</p>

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
        <h2>Yangiliklar va aksiyalar</h2>
        <p class="muted">
          Xabar yuborish funksiyasi keyingi bosqichda qo'shiladi.
        </p>
      </div>

      <form method="GET">
        <button type="submit">Chiqish</button>
      </form>
    `));

  } catch {
    return res.status(500).send(page(`
      <div class="panel">
        <h2>Ma'lumotlarni olishda xatolik</h2>
        <p>Supabase ulanishini tekshiring.</p>
        <a href="/api/admin" style="color:#e5bd72">
          Qayta urinish
        </a>
      </div>
    `));
  }
};
