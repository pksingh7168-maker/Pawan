const json = (data, status = 200, extraHeaders = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json", ...extraHeaders }
  });

function getCookie(request, name) {
  const raw = request.headers.get("cookie") || "";
  for (const part of raw.split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return decodeURIComponent(v.join("="));
  }
  return null;
}

async function verifyRazorpaySignature(rawBody, signature, secret) {
  if (!signature || !secret) return false;
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuf = await crypto.subtle.sign("HMAC", key, enc.encode(rawBody));
  const expected = [...new Uint8Array(sigBuf)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  return expected === signature;
}

async function getSessionUser(request, env) {
  const token = getCookie(request, "bw_session");
  if (!token || !env.DB) return null;
  const row = await env.DB
    .prepare(
      `SELECT u.id, u.phone, u.email, u.name
       FROM sessions s JOIN users u ON u.id = s.user_id
       WHERE s.token = ? AND s.expires_at > datetime('now')`
    )
    .bind(token)
    .first();
  return row || null;
}

function isAdmin(request, env) {
  const auth = request.headers.get("authorization") || "";
  const bearer = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  return Boolean(env.ADMIN_API_TOKEN && bearer === env.ADMIN_API_TOKEN);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/api/health") {
      return json({ ok: true, service: "bazarwalastorec" });
    }

    if (url.pathname === "/api/auth/me" && request.method === "GET") {
      const user = await getSessionUser(request, env);
      return json({ authenticated: Boolean(user), user });
    }

    if (url.pathname === "/api/auth/request-otp" && request.method === "POST") {
      const body = await request.json().catch(() => ({}));
      const contact = String(body.contact || "").trim();
      if (!contact) return json({ error: "Phone or email required" }, 400);
      return json({ ok: true, message: "OTP dispatch queued" });
    }

    if (url.pathname === "/api/checkout/create-order" && request.method === "POST") {
      const body = await request.json().catch(() => ({}));
      const gateway = body.gateway === "cashfree" ? "cashfree" : "razorpay";
      const items = Array.isArray(body.items) ? body.items : [];
      const isTestOrder = Boolean(body.test_order);

      if (!items.length && !isTestOrder) {
        return json({ error: "Cart is empty" }, 400);
      }

      const user = await getSessionUser(request, env);
      const orderId = "BW-" + crypto.randomUUID().slice(0, 8).toUpperCase();
      const amountPaise = Math.max(100, Number(body.amount_paise || 10000));
      const customerJson = JSON.stringify(body.customer || {});
      const itemsJson = JSON.stringify(items);

      if (env.DB) {
        try {
          await env.DB
            .prepare(
              `INSERT INTO orders (id, user_id, gateway, amount_paise, status, customer_json, items_json, created_at)
               VALUES (?, ?, ?, ?, 'pending', ?, ?, datetime('now'))`
            )
            .bind(orderId, user ? user.id : null, gateway, amountPaise, customerJson, itemsJson)
            .run();
        } catch (err) {
          return json(
            { error: "D1 order insert failed", detail: String(err?.message || err) },
            500
          );
        }
      }

      return json({
        ok: true,
        order_id: orderId,
        gateway,
        amount_paise: amountPaise,
        currency: "INR",
        razorpay_key_id: gateway === "razorpay" ? (env.RAZORPAY_KEY_ID || "") : ""
      });
    }

    if (url.pathname === "/api/webhooks/razorpay" && request.method === "POST") {
      const rawBody = await request.text();
      const sig = request.headers.get("x-razorpay-signature") || "";
      const valid = await verifyRazorpaySignature(rawBody, sig, env.RAZORPAY_WEBHOOK_SECRET);
      if (!valid) return json({ error: "Invalid signature" }, 401);

      const event = JSON.parse(rawBody || "{}");
      const paymentEntity = event?.payload?.payment?.entity || {};
      const orderId = paymentEntity?.notes?.bw_order_id || paymentEntity?.order_id;
      if (env.DB && orderId && event.event === "payment.captured") {
        await env.DB
          .prepare("UPDATE orders SET status = 'paid', gateway_ref = ? WHERE id = ?")
          .bind(paymentEntity.id || "", orderId)
          .run();
      }
      return json({ received: true });
    }

    if (url.pathname.startsWith("/api/admin/")) {
      if (!isAdmin(request, env)) return json({ error: "Unauthorized" }, 401);
      if (url.pathname === "/api/admin/orders" && request.method === "GET") {
        const rows = env.DB
          ? (await env.DB.prepare("SELECT * FROM orders ORDER BY created_at DESC LIMIT 50").all()).results
          : [];
        return json({ orders: rows });
      }
    }

    return env.ASSETS.fetch(request);
  }
};
