const crypto = require("crypto");

module.exports = async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");

  if (req.method !== "POST") {
    return res.status(405).json({
      error: "Method not allowed"
    });
  }

  const secret = process.env.MARKETING_WORKER_SECRET;

  if (!secret) {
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

  return res.status(200).json({
    success: true,
    message: "Marketing worker is ready"
  });
};
