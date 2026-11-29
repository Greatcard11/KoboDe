import { getStore } from "@netlify/blobs";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import crypto from "node:crypto";

const { JWT_SECRET, PAYSTACK_SECRET_KEY, ADMIN_PHONES = "" } = process.env;
const DAY = 864e5, PLANS = { weekly: { kobo: 35000, days: 7 }, monthly: { kobo: 150000, days: 30 } };
const admins = ADMIN_PHONES.split(",").map((s) => s.trim().replace(/\D/g, "").replace(/^0/, "234")).filter(Boolean);
const store = (n) => getStore({ name: n, consistency: "strong" });
const json = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { "content-type": "application/json", "cache-control": "no-store" } });
const fail = (s, m) => { throw Object.assign(new Error(m), { s }); };
const all = async (s, limit = 500) => {
  const keys = (await s.list()).blobs.slice(-limit);
  return Promise.all(keys.map(async (k) => ({ key: k.key, ...(await s.get(k.key, { type: "json" })) })));
};
const log = (admin, action, d) => store("audit").setJSON(String(Date.now()).padStart(13, "0") + "-" + crypto.randomUUID().slice(0, 6), { at: Date.now(), admin, action, ...d });

export default async (req) => {
  try {
    if (!JWT_SECRET) fail(500, "Not configured");
    let me;
    try { me = jwt.verify((req.headers.get("authorization") || "").replace(/^Bearer /, ""), JWT_SECRET).sub; } catch { fail(401, "Please log in"); }
    if (!admins.includes(me)) fail(403, "Not an admin");
    const url = new URL(req.url), path = url.pathname.replace(/^\/api\/admin/, "") || "/", m = req.method, users = store("users");
    const b = m === "POST" ? await req.json().catch(() => fail(400, "Bad JSON")) : {};
    const getUser = async () => {
      const phone = String(b.phone || "").replace(/\D/g, "");
      const u = await users.get(phone, { type: "json" });
      return u || fail(404, "User not found");
    };

    if (m === "GET" && path === "/users") {
      const q = (url.searchParams.get("q") || "").toLowerCase();
      const list = (await all(users)).filter((u) => !q || u.phone.includes(q) || u.shop.toLowerCase().includes(q))
        .map(({ hash, fails, lockUntil, key, ...u }) => ({ ...u, active: Math.max(u.trialEnds || 0, u.paidUntil || 0) > Date.now() }))
        .sort((a, c) => c.created - a.created);
      return json({ users: list.slice(0, 200), total: list.length });
    }
    if (m === "POST" && path === "/users/adjust") {
      const u = await getUser(), d = parseInt(b.days, 10), reason = String(b.reason || "").trim().slice(0, 200);
      if (!d || Math.abs(d) > 365 || !reason) fail(400, "Days (±365) and reason are required");
      const f = b.target === "trial" ? "trialEnds" : "paidUntil";
      u[f] = d > 0 ? Math.max(Date.now(), u[f] || 0) + d * DAY : Math.max(0, (u[f] || 0) + d * DAY);
      await users.setJSON(u.phone, u); await log(me, "adjust_" + f, { phone: u.phone, days: d, reason });
      return json({ ok: true });
    }
    if (m === "POST" && path === "/users/suspend") {
      const u = await getUser(); u.suspended = !!b.suspended;
      await users.setJSON(u.phone, u); await log(me, u.suspended ? "suspend" : "unsuspend", { phone: u.phone });
      return json({ ok: true });
    }
    if (m === "POST" && path === "/users/password") {
      const u = await getUser();
      if (String(b.password || "").length < 6) fail(400, "Password must be at least 6 characters");
      u.hash = await bcrypt.hash(b.password, 10); u.fails = 0; u.lockUntil = 0;
      await users.setJSON(u.phone, u); await log(me, "reset_password", { phone: u.phone });
      return json({ ok: true });
    }
    if (m === "GET" && path === "/payments") {
      const list = (await all(store("payments"), 200)).map(({ key, ...p }) => ({ reference: key, ...p, kobo: PLANS[p.plan]?.kobo })).sort((a, c) => c.at - a.at);
      return json({ payments: list });
    }
    if (m === "POST" && path === "/payments/refund") {
      const pays = store("payments"), ref = String(b.reference || ""), rec = await pays.get(ref, { type: "json" });
      if (!rec) fail(404, "Payment not found");
      if (rec.refunded) fail(409, "Already refunded");
      const r = await fetch("https://api.paystack.co/refund", { method: "POST", headers: { authorization: "Bearer " + PAYSTACK_SECRET_KEY, "content-type": "application/json" }, body: JSON.stringify({ transaction: ref }) });
      const d = await r.json().catch(() => ({}));
      if (!r.ok || d.status === false) fail(502, d.message || "Paystack refused the refund");
      rec.refunded = Date.now(); await pays.setJSON(ref, rec);
      const u = await users.get(rec.uid, { type: "json" });
      if (u) { u.paidUntil = Math.max(0, (u.paidUntil || 0) - PLANS[rec.plan].days * DAY); await users.setJSON(u.phone, u); }
      await log(me, "refund", { phone: rec.uid, reference: ref, plan: rec.plan });
      return json({ ok: true });
    }
    if (m === "GET" && path === "/audit") {
      const keys = (await store("audit").list()).blobs.slice(-100).reverse();
      return json({ audit: await Promise.all(keys.map((k) => store("audit").get(k.key, { type: "json" }))) });
    }
    fail(404, "Not found");
  } catch (e) {
    if (e.s) return json({ error: e.message }, e.s);
    console.error(e); return json({ error: "Server error" }, 500);
  }
};
export const config = { path: "/api/admin/*" };
