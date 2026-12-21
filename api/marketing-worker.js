const crypto = require("crypto");

const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_KEY = process.env.SUPABASE_SECRET_KEY;
const BOT_TOKEN = process.env.TELEGRAM_BOT_TOKEN;

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

async function db(path, options = {}) {
  const response = await fetch(
    `${SUPABASE_URL}/rest/v1/${path}`,
    {
      ...options,
      headers: {
        apikey: SUPABASE_KEY,
        "Content-Type": "application/json",
        ...options.headers
      },
      signal: AbortSignal.timeout(5000)
    }
  );

  if (!response.ok) {
    throw new Error("Database error: " + response.status);
  }

  const text = await response.text();
  return text ? JSON.parse(text) : null;
}

async function rpc(name, params = {}) {
  return db("rpc/" + name, {
    method: "POST",
    body: JSON.stringify(params)
  });
}

async function getCampaign(id) {
  const rows = await db(
    "marketing_campaigns?select=id,message,image_url,status" +
    "&id=eq." + encodeURIComponent(id) +
    "&limit=1"
  );

  return rows[0] || null;
}

async function canReceive(chatId) {
  const rows = await db(
    "bot_users?select=telegram_id" +
    "&telegram_id=eq." + encodeURIComponent(chatId) +
    "&marketing_consent=eq.true" +
    "&is_active=eq.true&limit=1"
  );

  return rows.length === 1;
}

async function getImage(path) {
  if (!path) return null;

  if (!/^[a-f0-9-]{36}\.(jpg|png)$/i.test(path)) {
    throw new Error("Invalid image path");
  }

  const response = await fetch(
    SUPABASE_URL +
    "/storage/v1/object/authenticated/marketing-images/" +
    encodeURIComponent(path),
    {
      headers: {
        apikey: SUPABASE_KEY
      },
      signal: AbortSignal.timeout(5000)
    }
  );

  if (!response.ok) {
    throw new Error("Image loading failed");
  }

  const buffer = await response.arrayBuffer();

  if (!buffer.byteLength || buffer.byteLength > 3000000) {
    throw new Error("Invalid image size");
  }

  const type = path.endsWith(".png")
    ? "image/png"
    : "image/jpeg";

  return new Blob([buffer], { type });
}

async function finish(job, status, error = null, retry = 60) {
  const result = await rpc("finish_marketing_job", {
    p_campaign_id: job.campaign_id,
    p_telegram_id: String(job.telegram_id),
    p_attempt: job.attempts,
    p_status: status,
    p_error: error,
    p_retry_seconds: retry
  });

  if (result !== true) {
    throw new Error("Queue update not confirmed");
  }
}

async function deactivateUser(chatId) {
  await db(
    "bot_users?telegram_id=eq." +
    encodeURIComponent(chatId),
    {
      method: "PATCH",
      body: JSON.stringify({
        is_active: false
      })
    }
  );
}

async function processJob(job, lockToken) {
  const chatId = String(job.telegram_id);

  let campaign;
  let image;

  try {
    campaign = await getCampaign(job.campaign_id);

    if (!campaign || campaign.status !== "sending") {
      await finish(job, "skipped", "Campaign inactive");
      return "skipped";
    }

    image = await getImage(campaign.image_url);

    if (!(await canReceive(chatId))) {
      await finish(job, "skipped", "Subscriber inactive");
      return "skipped";
    }

  } catch {
    const status = job.attempts >= 5
      ? "failed"
      : "pending";

    await finish(job, status, "Preparation failed", 60);
    return status;
  }

  const payload = new FormData();
  payload.append("chat_id", chatId);

  let method;

  if (image) {
    method = "sendPhoto";
    payload.append("caption", campaign.message);
    payload.append(
      "photo",
      image,
      campaign.image_url
    );
  } else {
    method = "sendMessage";
    payload.append("text", campaign.message);
  }

  let response;
  let result;

  try {
    response = await fetch(
      "https://api.telegram.org/bot" +
      BOT_TOKEN + "/" + method,
      {
        method: "POST",
        body: payload,
        signal: AbortSignal.timeout(8000)
      }
    );

    result = await response.json();

  } catch {
    await finish(
      job,
      "uncertain",
      "Telegram delivery not confirmed"
    );

    return "uncertain";
  }

  if (response.ok && result.ok === true) {
    await finish(job, "sent");
    return "sent";
  }

  if (result.ok === false &&
      result.error_code === 429) {

    const retryValue = Number(
      result.parameters?.retry_after
    );

    const retry = Number.isFinite(retryValue) &&
      retryValue > 0
      ? Math.min(Math.ceil(retryValue), 2147483645) + 2
      : 62;

    const cooldownSaved = await rpc(
      "set_marketing_cooldown",
      {
        p_token: lockToken,
        p_retry_seconds: retry
      }
    );

    if (cooldownSaved !== true) {
      throw new Error("Global cooldown not confirmed");
    }

    const status = job.attempts >= 5
      ? "failed"
      : "pending";

    await finish(
      job,
      status,
      "Telegram rate limit",
      retry
    );

    return "rate_limited";
  }

  if (result.ok === false &&
      result.error_code === 403) {

    const description = String(
      result.description || ""
    ).toLowerCase();

    if (
      description.includes("blocked by the user") ||
      description.includes("user is deactivated")
    ) {
      try {
        await deactivateUser(chatId);
      } catch {}
    }

    await finish(job, "failed", "Telegram forbidden");
    return "failed";
  }

  if (
    response.status >= 500 ||
    result.ok !== false
  ) {
    await finish(
      job,
      "uncertain",
      "Telegram delivery not confirmed"
    );

    return "uncertain";
  }

  await finish(
    job,
    "failed",
    "Telegram error: " + response.status
  );

  return "failed";
}

module.exports = async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");

  if (req.method !== "POST") {
    return res.status(405).json({
      error: "Method not allowed"
    });
  }

  const secret = process.env.MARKETING_WORKER_SECRET;

  if (!secret || !SUPABASE_URL ||
      !SUPABASE_KEY || !BOT_TOKEN) {
    return res.status(503).json({
      error: "Worker is not configured"
    });
  }

  const expected = Buffer.from("Bearer " + secret);

  const received = Buffer.from(
    req.headers.authorization || ""
  );

  if (
    expected.length !== received.length ||
    !crypto.timingSafeEqual(expected, received)
  ) {
    return res.status(401).json({
      error: "Unauthorized"
    });
  }

  try {
    if (req.body?.action !== "process_queue") {
      await db(
        "marketing_queue?select=campaign_id&limit=1"
      );

      return res.status(200).json({
        success: true,
        database: "connected",
        message: "Marketing worker is ready"
      });
    }

    const lockToken = crypto.randomUUID();

    const acquired = await rpc(
      "acquire_marketing_lock",
      { p_token: lockToken }
    );

    if (acquired !== true) {
      return res.status(200).json({
        success: true,
        busy: true,
        message: "Worker is running or cooling down"
      });
    }

    let recovered;

    const results = {
      sent: 0,
      failed: 0,
      skipped: 0,
      uncertain: 0,
      pending: 0,
      rate_limited: 0
    };

    try {
      recovered = await rpc(
        "recover_marketing_queue"
      );

      const started = Date.now();

      for (let i = 0; i < 5; i++) {
        if (Date.now() - started > 10000) break;

        const jobs = await rpc(
          "claim_marketing_queue",
          { batch_size: 1 }
        );

        if (!jobs.length) break;

        const status = await processJob(
          jobs[0],
          lockToken
        );

        results[status]++;

        if (status === "rate_limited") break;

        await sleep(350);
      }

    } finally {
      try {
        const released = await rpc(
          "release_marketing_lock",
          { p_token: lockToken }
        );

        if (released !== true) {
          console.error("Worker lock release not confirmed");
        }

      } catch {
        console.error("Worker lock release failed");
      }
    }

    return res.status(200).json({
      success: true,
      recovered,
      results
    });

  } catch {
    return res.status(500).json({
      error: "Marketing worker failed"
    });
  }
};