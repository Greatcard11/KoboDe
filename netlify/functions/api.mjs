import { HttpError, json, body, env, store, authed } from "../lib/core.mjs";
import * as F from "../lib/features.mjs";
import { adminRoute } from "../lib/admin.mjs";

export default async (req) => {
  try {
    const url = new URL(req.url), path = url.pathname.replace(/^\/api/, "") || "/", m = req.method;
    if (m === "GET" && path === "/health") {
      let blobs = "ok";
      try { await store("users").list(); } catch (e) { blobs = e.name + ": " + e.message; }
      return json({ jwt: !!env("JWT_SECRET"), paystack: !!env("PAYSTACK_SECRET_KEY"), sms: !!env("TERMII_API_KEY"), whatsapp: !!(env("WHATSAPP_TOKEN") && env("WHATSAPP_PHONE_ID")), blobs });
    }
    if (!env("JWT_SECRET")) throw new HttpError(500, "Server setup incomplete: JWT_SECRET is missing in Netlify environment variables.");
    if (m === "POST" && path === "/billing/webhook") return await F.webhook(req);
    const b = m === "POST" ? await body(req) : {};
    if (m === "POST" && path === "/auth/register") return await F.register(b, req);
    if (m === "POST" && path === "/auth/login") return await F.login(b, req, false);
    if (m === "POST" && path === "/admin/login") return await F.login(b, req, true);
    if (m === "POST" && path === "/auth/otp/request") return await F.otpRequest(b, req);
    if (m === "POST" && path === "/auth/otp/reset") return await F.otpReset(b);
    if (path.startsWith("/admin/")) return await adminRoute(req, path.slice(6), m, url, b);
    const c = await authed(req);
    if (m === "GET" && path === "/me") return await F.me(c);
    if (m === "POST" && path === "/me/settings") return await F.settings(c, b);
    if (m === "POST" && path === "/me/reminder-test") return await F.reminderTest(c);
    if (m === "GET" && path === "/entries") return await F.getEntries(c);
    if (m === "POST" && path === "/entries") return await F.saveEntries(c, b);
    if (m === "GET" && path === "/stock") return await F.getStock(c);
    if (m === "POST" && path === "/stock") return await F.saveStock(c, b);
    if (m === "POST" && path === "/stock/restock") return await F.restock(c, b);
    if (m === "POST" && path === "/stock/remove") return await F.removeStock(c, b);
    if (m === "GET" && path === "/staff") return await F.staffList(c);
    if (m === "POST" && path === "/staff") return await F.staffAdd(c, b);
    if (m === "POST" && path === "/staff/remove") return await F.staffRemove(c, b);
    if (m === "POST" && path === "/promo/apply") return await F.promoApply(c, b);
    if (m === "POST" && path === "/billing/init") return await F.billingInit(c, b, req);
    if (m === "GET" && path === "/billing/verify") return await F.billingVerify(c, req);
    throw new HttpError(404, "Not found");
  } catch (e) {
    if (e instanceof HttpError) return json({ error: e.message }, e.s);
    console.error(e);
    return json({ error: `Something went wrong (${e.name || "Error"}). Please try again.` }, 500);
  }
};
export const config = { path: "/api/*" };
