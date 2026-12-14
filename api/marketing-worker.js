const crypto = require("crypto");

const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_KEY = process.env.SUPABASE_SECRET_KEY;

async function supabaseRequest(path, options = {}) {
  const response = await fetch(
    `${SUPABASE_URL}/rest/v1/${path}`,
    {
      ...options,
      headers: {
        apikey: SUPABASE_KEY,
        "Content-Type": "application/json",
        ...options.headers
      },
      signal: AbortSignal.timeout(8000)
    }
  );

  if (!response.ok) {
    throw new Error(`Database error: ${response.status}`);
  }

  const text = await response.text();
  return text ? JSON.parse(text) : null;
}

async function rpc(name, params = {}) {
  return supabaseRequest(`rpc/${name}`, {
    method: "POST",
    body: JSON.stringify(params)
  });
}

module.exports = async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");

  if (req.method !== "POST") {
    return res.status(405).json({
      error: "Method not allowed"
    });
  }

  const secret = process.env.MARKETING_WORKER_SECRET;

  if (!secret || !SUPABASE_URL || !SUPABASE_KEY) {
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
    await supabaseRequest(
      "marketing_queue?select=campaign_id&limit=1"
    );

    return res.status(200).json({
      success: true,
      database: "connected",
      message: "Marketing worker is ready"
    });

  } catch (error) {
    console.error("Marketing worker:", error.message);

    return res.status(500).json({
      error: "Database connection failed"
    });
  }
};
