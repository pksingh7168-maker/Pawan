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

      const orderNo = "BW-" + crypto.randomUUID().slice(0, 8).toUpperCase();
      const amountPaise = Math.max(100, Number(body.amount_paise || 10000));
      const totalRupees = Number((amountPaise / 100).toFixed(2));
      const customer = body.customer && typeof body.customer === "object" ? body.customer : {};
      const customerName = String(customer.name || "Test Customer").trim();
      const phone = String(customer.phone || "0000000000").trim();
      const address = String(customer.address || "Test Address").trim();
      const city = String(customer.city || "Ranchi").trim();
      const pincode = String(customer.pincode || "834001").trim();

      if (env.DB) {
        try {
          await env.DB
            .prepare(
              `INSERT INTO orders (
                 order_no, customer_name, phone, address, city, pincode,
                 total, payment_status, order_status, created_at
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))`
            )
            .bind(
              orderNo,
              customerName,
              phone,
              address,
              city,
              pincode,
              totalRupees,
              `pending_${gateway}`,
              "pending"
            )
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
        order_id: orderNo,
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
          .prepare("UPDATE orders SET payment_status = 'paid', order_status = 'confirmed' WHERE order_no = ?")
          .bind(orderId)
          .run();
      }
      return json({ received: true });
    }

    if (url.pathname.startsWith("/api/admin/")) {
      if (!isAdmin(request, env)) return json({ error: "Unauthorized" }, 401);
      if (url.pathname === "/api/admin/orders" && request.method === "GET") {
        const rows = env.DB
          ? (await env.DB.prepare("SELECT * FROM orders ORDER BY id DESC LIMIT 50").all()).results
          : [];
        return json({ orders: rows });
      }
    }
    if (url.pathname === "/api/coupons/validate" && request.method === "POST") {
      const body = await request.json().catch(() => ({}));
      const code = String(body.code || "").trim().toUpperCase();
      const subtotal = Math.max(0, Number(body.subtotal || 0));
      if (!code) return json({ error: "Coupon code required" }, 400);
      if (!env.DB) return json({ error: "Database unavailable" }, 500);

      const c = await env.DB
        .prepare(
          `SELECT code, discount_type, discount_value, min_order, active
           FROM coupons WHERE UPPER(code) = ?`
        )
        .bind(code)
        .first();

      if (!c || !c.active) return json({ valid: false, error: "Invalid or inactive coupon" }, 404);

      const minOrder = Number(c.min_order || 0);
      if (subtotal < minOrder) {
        return json({ valid: false, error: `Minimum order ₹${minOrder}` }, 400);
      }

      const isPercent = String(c.discount_type || "").toLowerCase() === "percent";
      const discount = isPercent
        ? Math.min(subtotal, Number(((subtotal * Number(c.discount_value)) / 100).toFixed(2)))
        : Math.min(subtotal, Number(c.discount_value));

      return json({
        valid: true,
        code: c.code,
        discount,
        final_total: Math.max(0, Number((subtotal - discount).toFixed(2)))
      });
    }

    if (url.pathname === "/api/admin/coupons" && request.method === "GET") {
      if (!isAdmin(request, env)) return json({ error: "Unauthorized" }, 401);
      const rows = env.DB
        ? (await env.DB.prepare("SELECT * FROM coupons ORDER BY id DESC").all()).results
        : [];
      return json({ coupons: rows });
    }

    if (url.pathname === "/api/admin/coupons" && request.method === "POST") {
      if (!isAdmin(request, env)) return json({ error: "Unauthorized" }, 401);
      const body = await request.json().catch(() => ({}));
      const code = String(body.code || "").trim().toUpperCase();
      const type = body.discount_type === "flat" ? "flat" : "percent";
      const value = Math.max(1, Number(body.discount_value || 10));
      const minOrder = Math.max(0, Number(body.min_order ?? body.min_order_total ?? 0));
      const active = body.active === 0 ? 0 : 1;
      if (!code) return json({ error: "Coupon code required" }, 400);

      const existing = await env.DB
        .prepare("SELECT id FROM coupons WHERE UPPER(code) = ?")
        .bind(code)
        .first();

      if (existing) {
        await env.DB
          .prepare(
            `UPDATE coupons
             SET discount_type = ?, discount_value = ?, min_order = ?, active = ?
             WHERE id = ?`
          )
          .bind(type, value, minOrder, active, existing.id)
          .run();
      } else {
        await env.DB
          .prepare(
            `INSERT INTO coupons (code, discount_type, discount_value, min_order, active)
             VALUES (?, ?, ?, ?, ?)`
          )
          .bind(code, type, value, minOrder, active)
          .run();
      }

      return json({ ok: true, code });
    }

    return env.ASSETS.fetch(request);
  }
};
