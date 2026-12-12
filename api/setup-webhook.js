module.exports = async function handler(req, res) {
  const token = process.env.TELEGRAM_BOT_TOKEN;
  const secret = process.env.TELEGRAM_WEBHOOK_SECRET;

  if (!token || !secret) {
    return res.status(500).send("Configuration missing");
  }

  if (req.method === "GET") {
    res.setHeader("Cache-Control", "no-store");
    return res.status(200).send(`
      <form method="POST">
        <h2>Telegram Webhook Setup</h2>
        <input type="password" name="secret"
          placeholder="Webhook secret" required>
        <button type="submit">Connect webhook</button>
      </form>
    `);
  }

  if (req.method !== "POST") {
    return res.status(405).end();
  }

  const body = typeof req.body === "string"
    ? Object.fromEntries(new URLSearchParams(req.body))
    : req.body;

  if (body?.secret !== secret) {
    return res.status(403).send("Access denied");
  }

  try {
    const response = await fetch(
      `https://api.telegram.org/bot${token}/setWebhook`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          url: "https://navrozoshmarkaziminiapp.vercel.app/api/webhook",
          secret_token: secret
        })
      }
    );

    const result = await response.json();
    return res.status(result.ok ? 200 : 502).json(result);
  } catch {
    return res.status(500).send("Connection failed");
  }
};
