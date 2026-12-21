
const MENU_URL = "https://navrozoshmarkaziminiapp.vercel.app";
const GOOGLE_MAPS_URL = "https://maps.app.goo.gl/R7pvM3mazARiCpud8";
const YANDEX_MAPS_URL = "https://yandex.com/maps/org/qarshi_somsa/15111051234/";

async function telegram(method, data) {
  const response = await fetch(
    `https://api.telegram.org/bot${process.env.TELEGRAM_BOT_TOKEN}/${method}`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(data)
    }
  );

  const result = await response.json();
  if (!response.ok || !result.ok) {
    throw new Error("Telegram API error");
  }
  return result;
}

async function database(query, method, data) {
  const response = await fetch(
    `${process.env.SUPABASE_URL}/rest/v1/bot_users${query}`,
    {
      method,
      headers: {
        apikey: process.env.SUPABASE_SECRET_KEY,
        "Content-Type": "application/json",
        Prefer: method === "POST"
          ? "resolution=merge-duplicates,return=minimal"
          : "return=minimal"
      },
      body: JSON.stringify(data)
    }
  );

  if (!response.ok) {
    throw new Error("Database error");
  }
}

async function saveUser(user) {
  await database("?on_conflict=telegram_id", "POST", {
    telegram_id: user.id,
    first_name: user.first_name || "",
    username: user.username || null,
    last_active: new Date().toISOString(),
    is_active: true
  });
}

async function setConsent(userId, consent) {
  await database(`?telegram_id=eq.${userId}`, "PATCH", {
    marketing_consent: consent,
    consent_at: consent ? new Date().toISOString() : null
  });
}

module.exports = async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).end();
  }

  const secret = process.env.TELEGRAM_WEBHOOK_SECRET;

  if (!secret ||
      req.headers["x-telegram-bot-api-secret-token"] !== secret) {
    return res.status(403).end();
  }

  try {
    const update = req.body;

    if (update.message) {
      const msg = update.message;

      if (msg.chat.type !== "private" || !msg.from) {
        return res.status(200).json({ ok: true });
      }

      const user = msg.from;
      const chatId = msg.chat.id;
      const text = (msg.text || "").trim();
      const command = text.split(/\s+/)[0].split("@")[0];

      await saveUser(user);

      if (command === "/admin") {
        if (String(user.id) !== process.env.ADMIN_TELEGRAM_ID) {
          return res.status(200).json({ ok: true });
        }

        await telegram("sendMessage", {
          chat_id: chatId,
          text: "🔐 Navro‘z Osh Markazi\n\nAdmin boshqaruv paneliga xush kelibsiz!",
          reply_markup: {
            inline_keyboard: [
              [
                {
                  text: "📊 Admin panel",
                  web_app: {
                    url: MENU_URL + "/api/admin"
                  }
                }
              ]
            ]
          }
        });

        return res.status(200).json({ ok: true });
      }

      if (command === "/start") {
        await telegram("sendMessage", {
          chat_id: chatId,
          text:
            "Assalomu alaykum! 👋\n\n" +
            "Navro‘z Osh Markaziga xush kelibsiz!\n\n" +
            "🍽 Milliy taomlarimiz bilan tanishing.\n\n" +
            "🎁 Aksiyalar, yangi taomlar va maxsus takliflar haqida xabar olishni istasangiz, obuna bo‘ling.\n\n" +
            "Obuna ixtiyoriy. Menyudan obunasiz ham foydalanishingiz mumkin.",
          reply_markup: {
            inline_keyboard: [
              [
                {
                  text: "🍽 Menyuni ko‘rish",
                  web_app: { url: MENU_URL }
                }
              ],
              [
                {
                  text: "📍 Google Maps",
                  url: GOOGLE_MAPS_URL
                },
                {
                  text: "📍 Yandex Maps",
                  url: YANDEX_MAPS_URL
                }
              ],
              [
                {
                  text: "🔔 Yangiliklarga obuna bo‘lish",
                  callback_data: "subscribe"
                }
              ],
              [
                {
                  text: "🔕 Obunani bekor qilish",
                  callback_data: "unsubscribe"
                }
              ]
            ]
          }
        });
      }

      if (command === "/subscribe") {
        await setConsent(user.id, true);

        await telegram("sendMessage", {
          chat_id: chatId,
          text: "✅ Yangiliklar va maxsus takliflarga obuna bo‘ldingiz!"
        });
      }

      if (command === "/unsubscribe") {
        await setConsent(user.id, false);

        await telegram("sendMessage", {
          chat_id: chatId,
          text: "🔕 Obunangiz bekor qilindi. Menyudan foydalanishda davom etishingiz mumkin."
        });
      }
    }

    if (update.callback_query) {
      const callback = update.callback_query;
      const user = callback.from;

      if (callback.message?.chat?.type !== "private") {
        await telegram("answerCallbackQuery", {
          callback_query_id: callback.id
        });
        return res.status(200).json({ ok: true });
      }

      await saveUser(user);

      if (callback.data === "subscribe" ||
          callback.data === "unsubscribe") {

        const consent = callback.data === "subscribe";

        await setConsent(user.id, consent);

        await telegram("answerCallbackQuery", {
          callback_query_id: callback.id
        });

        await telegram("sendMessage", {
          chat_id: user.id,
          text: consent
            ? "✅ Yangiliklar va maxsus takliflarga obuna bo‘ldingiz!"
            : "🔕 Obunangiz muvaffaqiyatli bekor qilindi."
        });
      } else {
        await telegram("answerCallbackQuery", {
          callback_query_id: callback.id
        });
      }
    }

    return res.status(200).json({ ok: true });

  } catch (error) {
    console.error(error.message);
    return res.status(500).json({ ok: false });
  }
};
