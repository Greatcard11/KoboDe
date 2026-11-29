import { getStore } from "@netlify/blobs";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import crypto from "node:crypto";

const { JWT_SECRET, PAYSTACK_SECRET_KEY } = process.env;
const DAY = 864e5, PLANS = { weekly: { kobo: 35000, days: 7 }, monthly: { kobo: 150000, days: 30 } };
const store = (n) => getStore({ name: n, consistency: "strong" });
const json = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { "content-type": "application/json", "cache-control": "no-store" } });
const fail = (s, m) => { throw Object.assign(new Error(m), { s }); };
const all = async (s, limit = 500) => {
  const keys = (await s.list()).blobs.slice(-limit);
  return Promise.all(keys.map(async (k) => ({ key: k.key, ...((await s.get(k.key, { type: "json" })) || {}) })));
};
const log = (admin, action, d) => store("audit").setJSON(String(Date.now()).padStart(13, "0") + "-" + crypto.randomUUID().slice(0, 6), { at: Date.now(), admin, action, ...d });

const normPhone = (p) => {
  let d = String(p || "").replace(/\D/g, "");
  if (d.startsWith("234") && d.length === 13) d = "0" + d.slice(3);
  return d;
};

function getStaffMap() {
  const map = {};
  if (process.env.ADMIN_ACCOUNTS_JSON) {
    let parsed;
    try {
      parsed = JSON.parse(process.env.ADMIN_ACCOUNTS_JSON);
    } catch {
      fail(500, "Server setup error: ADMIN_ACCOUNTS_JSON is invalid JSON.");
    }
    for (const [phone, cfg] of Object.entries(parsed || {})) {
      const k = normPhone(phone);
      if (k && cfg?.password) {
        map[k] = { password: String(cfg.password).trim(), role: cfg.role === "it" ? "it" : "admin" };
      }
    }
  }
  const phones = String(process.env.ADMIN_PHONES || process.env.ADMIN_PHONE || "")
    .split(",")
    .map(normPhone)
    .filter(Boolean);
  const sharedPw = String(process.env.ADMIN_PASSWORD || "").trim();
  for (const ph of phones) {
    if (!map[ph] && sharedPw) {
      map[ph] = { password: sharedPw, role: "admin" };
    }
  }
  return map;
}

export default async (req) => {
  try {
    if (!JWT_SECRET) fail(500, "Server setup incomplete: JWT_SECRET is missing.");
    const url = new URL(req.url), path = url.pathname.replace(/^\/api\/admin/, "") || "/", m = req.method;
    const b = m === "POST" ? await req.json().catch(() => fail(400, "Bad JSON")) : {};

    // Public staff login route — MUST run before jwt.verify()
    if (m === "POST" && path === "/login") {
      const phone = normPhone(b.phone);
      const password = String(b.password || "").trim();
      const staffMap = getStaffMap();
      if (!Object.keys(staffMap).length) {
        fail(500, "Server setup incomplete: ADMIN_PHONE or ADMIN_PASSWORD is missing.");
      }
      const staff = staffMap[phone];
      if (!staff || password !== staff.password) {
        fail(401, "Invalid staff phone number or password");
      }
      const token = jwt.sign({ sub: `staff:${phone}`, role: staff.role }, JWT_SECRET, { expiresIn: "12h" });
      return json({ token, role: staff.role });
    }

    let me, role;
    try {
      const t = jwt.verify((req.headers.get("authorization") || "").replace(/^Bearer /, ""), JWT_SECRET);
      me = String(t.sub); role = t.role;
    } catch { fail(401, "Please log in"); }
    if (!me.startsWith("staff:") || !["admin", "it"].includes(role)) fail(403, "Staff only");
    const needAdmin = () => { if (role !== "admin") fail(403, "Admin role required for this action"); };
    const users = store("users");
    const getUser = async () => {
      const phone = normPhone(b.phone);
      return (await users.get(phone, { type: "json" })) || fail(404, "User not found");
    };

    if (m === "GET" && path === "/users") {
      const q = (url.searchParams.get("q") || "").toLowerCase();
      const list = (await all(users, 2000)).filter((u) => u.phone && (!q || u.phone.includes(q) || String(u.shop).toLowerCase().includes(q)))
        .map(({ hash, fails, lockUntil, key, ...u }) => ({ ...u, active: Math.max(u.trialEnds || 0, u.paidUntil || 0) > Date.now() }))
        .sort((a, c) => c.created - a.created);
      return json({ users: list.slice(0, 200), total: list.length, role });
    }
    if (m === "POST" && path === "/users/adjust") {
      needAdmin();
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
      u.hash = await bcrypt.hash(String(b.password), 10); u.fails = 0; u.lockUntil = 0;
      await users.setJSON(u.phone, u); await log(me, "reset_password", { phone: u.phone });
      return json({ ok: true });
    }
    if (m === "GET" && path === "/payments") {
      const list = (await all(store("payments"), 300)).map(({ key, ...p }) => ({ reference: key, ...p, kobo: p.kobo || PLANS[p.plan]?.kobo })).sort((a, c) => (c.at || 0) - (a.at || 0));
      return json({ payments: list, role });
    }
    if (m === "POST" && path === "/payments/refund") {
      needAdmin();
      if (!PAYSTACK_SECRET_KEY) fail(503, "PAYSTACK_SECRET_KEY is not set");
      const pays = store("payments"), ref = String(b.reference || ""), rec = await pays.get(ref, { type: "json" });
      if (!rec) fail(404, "Payment not found");
      if (rec.refunded) fail(409, "Already refunded");
      const r = await fetch("https://api.paystack.co/refund", { method: "POST", headers: { authorization: "Bearer " + PAYSTACK_SECRET_KEY, "content-type": "application/json" }, body: JSON.stringify({ transaction: ref }) });
      const d = await r.json().catch(() => ({}));
      if (!r.ok || d.status === false) fail(502, d.message || "Paystack refused the refund");
      rec.refunded = Date.now(); await pays.setJSON(ref, rec);
      const u = await users.get(rec.uid, { type: "json" });
      if (u && PLANS[rec.plan]) { u.paidUntil = Math.max(0, (u.paidUntil || 0) - PLANS[rec.plan].days * DAY); await users.setJSON(u.phone, u); }
      await log(me, "refund", { phone: rec.uid, reference: ref, plan: rec.plan });
      return json({ ok: true });
    }
    if (m === "GET" && path === "/audit") {
      const a = store("audit"), keys = (await a.list()).blobs.slice(-100).reverse();
      return json({ audit: (await Promise.all(keys.map((k) => a.get(k.key, { type: "json" })))).filter(Boolean) });
    }
    fail(404, "Not found");
  } catch (e) {
    if (e.s) return json({ error: e.message }, e.s);
    console.error(e); return json({ error: `Server error (${e.name || "Error"})` }, 500);
  }
};
export const config = { path: "/api/admin/*" };
