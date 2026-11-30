import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import { DAY, PLANS, HttpError, env, store, json, str, wat, activeUntil, track } from "./core.mjs";

const all = async (s, limit = 5000) => {
  const keys = (await s.list()).blobs.slice(-limit);
  return Promise.all(keys.map(async (k) => ({ key: k.key, ...((await s.get(k.key, { type: "json" })) || {}) })));
};
const clean = ({ hash, fails, lockUntil, key, ...u }) => ({ ...u, active: activeUntil(u) > Date.now() });

export async function adminRoute(req, path, m, url, b) {
  let me, role;
  try {
    const t = jwt.verify((req.headers.get("authorization") || "").replace(/^Bearer /, ""), env("JWT_SECRET"));
    me = String(t.sub); role = t.role;
  } catch { throw new HttpError(401, "Please log in"); }
  if (!me.startsWith("staff:") || !["admin", "it"].includes(role)) throw new HttpError(403, "Staff only");
  const needAdmin = () => { if (role !== "admin") throw new HttpError(403, "Admin role required for this action"); };
  const users = store("users");
  const toKey = (v) => { const d = String(v || "").replace(/\D/g, ""); return d.startsWith("0") ? "234" + d.slice(1) : d; };
  const getUser = async () => (await users.get(toKey(b.phone), { type: "json" })) || (() => { throw new HttpError(404, "User not found"); })();

  if (m === "GET" && path === "/overview") {
    const now = Date.now(), us = (await all(users)).filter((u) => u.phone), owners = us.filter((u) => u.role !== "staff");
    const pays = (await all(store("payments"), 5000)).filter((p) => p.kobo), live = pays.filter((p) => !p.refunded);
    const days = [...Array(14)].map((_, i) => wat(now - (13 - i) * DAY));
    const series = await Promise.all(days.map(async (d) => ({ day: d, ...((await store("stats").get("d:" + d, { type: "json" })) || {}) })));
    const act = (await Promise.all([...Array(7)].map((_, i) => store("act").get("a:" + wat(now - i * DAY), { type: "json" })))).map((a) => a || []);
    return json({
      role,
      metrics: {
        shops: owners.length, staffAccounts: us.length - owners.length,
        paidActive: owners.filter((u) => (u.paidUntil || 0) > now).length,
        trialActive: owners.filter((u) => (u.paidUntil || 0) <= now && (u.trialEnds || 0) > now).length,
        expired: owners.filter((u) => activeUntil(u) <= now).length, suspended: us.filter((u) => u.suspended).length,
        new7: owners.filter((u) => u.created > now - 7 * DAY).length, new30: owners.filter((u) => u.created > now - 30 * DAY).length,
        revenue: live.reduce((a, p) => a + p.kobo, 0), revenue30: live.filter((p) => p.at > now - 30 * DAY).reduce((a, p) => a + p.kobo, 0),
        payments: live.length, refunded: pays.length - live.length, activeToday: act[0].length, active7: new Set(act.flat()).size,
        referred: owners.filter((u) => u.referredBy).length,
      },
      series,
      config: { paystack: !!env("PAYSTACK_SECRET_KEY"), sms: !!env("TERMII_API_KEY"), whatsapp: !!(env("WHATSAPP_TOKEN") && env("WHATSAPP_PHONE_ID")) },
    });
  }
  if (m === "GET" && path === "/users") {
    const q = (url.searchParams.get("q") || "").toLowerCase();
    const list = (await all(users)).filter((u) => u.phone && (!q || u.phone.includes(q) || String(u.shop).toLowerCase().includes(q) || String(u.name || "").toLowerCase().includes(q))).map(clean).sort((a, c) => c.created - a.created);
    return json({ users: list.slice(0, 300), total: list.length, role });
  }
  if (m === "GET" && path === "/user") {
    const u = (await users.get(toKey(url.searchParams.get("phone")), { type: "json" })) || (() => { throw new HttpError(404, "User not found"); })();
    const shop = u.role === "staff" ? u.owner : u.phone;
    const entries = (await store("entries").get(shop, { type: "json" })) || [], stock = (await store("stock").get(shop, { type: "json" })) || [];
    const staff = (await store("staff").get(shop, { type: "json" })) || [];
    return json({ user: clean(u), shop, entries: entries.length, lastEntry: entries[0] ? entries[0].date : null, owing: entries.filter((e) => e.type === "debt" && !e.paid).reduce((a, e) => a + e.amount, 0), stockItems: stock.length, staff });
  }
  if (m === "POST" && path === "/users/adjust") {
    needAdmin();
    const u = await getUser(), d = parseInt(b.days, 10), reason = str(b.reason, 200);
    if (!d || Math.abs(d) > 365 || !reason) throw new HttpError(400, "Days (±365) and reason are required");
    const f = b.target === "trial" ? "trialEnds" : "paidUntil";
    u[f] = d > 0 ? Math.max(Date.now(), u[f] || 0) + d * DAY : Math.max(0, (u[f] || 0) + d * DAY);
    await users.setJSON(u.phone, u); await track("admin_adjust", me, { phone: u.phone, field: f, days: d, reason });
    return json({ ok: true });
  }
  if (m === "POST" && path === "/users/suspend") {
    const u = await getUser(); u.suspended = !!b.suspended;
    await users.setJSON(u.phone, u); await track(u.suspended ? "admin_suspend" : "admin_unsuspend", me, { phone: u.phone });
    return json({ ok: true });
  }
  if (m === "POST" && path === "/users/password") {
    const u = await getUser();
    if (String(b.password || "").length < 6) throw new HttpError(400, "Password must be at least 6 characters");
    u.hash = await bcrypt.hash(String(b.password), 10); u.fails = 0; u.lockUntil = 0;
    await users.setJSON(u.phone, u); await track("admin_reset_password", me, { phone: u.phone });
    return json({ ok: true });
  }
  if (m === "GET" && path === "/payments") {
    const list = (await all(store("payments"), 500)).map(({ key, ...p }) => ({ reference: key, ...p, kobo: p.kobo || PLANS[p.plan]?.kobo })).sort((a, c) => (c.at || 0) - (a.at || 0));
    return json({ payments: list, role });
  }
  if (m === "POST" && path === "/payments/refund") {
    needAdmin();
    if (!env("PAYSTACK_SECRET_KEY")) throw new HttpError(503, "PAYSTACK_SECRET_KEY is not set");
    const pays = store("payments"), ref = String(b.reference || ""), rec = await pays.get(ref, { type: "json" });
    if (!rec) throw new HttpError(404, "Payment not found");
    if (rec.refunded) throw new HttpError(409, "Already refunded");
    const r = await fetch("https://api.paystack.co/refund", { method: "POST", headers: { authorization: "Bearer " + env("PAYSTACK_SECRET_KEY"), "content-type": "application/json" }, body: JSON.stringify({ transaction: ref }) });
    const d = await r.json().catch(() => ({}));
    if (!r.ok || d.status === false) throw new HttpError(502, d.message || "Paystack refused the refund");
    rec.refunded = Date.now(); await pays.setJSON(ref, rec);
    const u = await users.get(rec.uid, { type: "json" });
    if (u && PLANS[rec.plan]) { u.paidUntil = Math.max(0, (u.paidUntil || 0) - PLANS[rec.plan].days * DAY); await users.setJSON(u.phone, u); }
    await track("admin_refund", me, { phone: rec.uid, reference: ref, plan: rec.plan });
    return json({ ok: true });
  }
  if (m === "GET" && path === "/promos") {
    return json({ promos: (await all(store("promos"), 500)).map(({ key, ...p }) => p).sort((a, c) => (c.created || 0) - (a.created || 0)), role });
  }
  if (m === "POST" && path === "/promos") {
    needAdmin();
    const code = String(b.code || "").trim().toUpperCase(), type = b.type === "days" ? "days" : "percent", value = parseInt(b.value, 10);
    if (!/^[A-Z0-9_-]{3,20}$/.test(code)) throw new HttpError(400, "Code must be 3-20 letters, numbers, - or _");
    if (!(value >= 1 && value <= (type === "percent" ? 90 : 365))) throw new HttpError(400, type === "percent" ? "Percent must be 1-90" : "Days must be 1-365");
    const validDays = parseInt(b.validDays, 10) || 0, ps = store("promos"), ex = await ps.get(code, { type: "json" });
    await ps.setJSON(code, { code, type, value, max: Math.max(0, parseInt(b.max, 10) || 0), used: ex ? ex.used || 0 : 0, exp: validDays > 0 ? Date.now() + validDays * DAY : 0, note: str(b.note, 80), active: true, created: ex ? ex.created : Date.now() });
    await track("admin_promo", me, { code, type, value });
    return json({ ok: true });
  }
  if (m === "POST" && path === "/promos/toggle") {
    needAdmin();
    const ps = store("promos"), p = await ps.get(String(b.code || ""), { type: "json" });
    if (!p) throw new HttpError(404, "Code not found");
    p.active = !p.active; await ps.setJSON(p.code, p); await track("admin_promo_toggle", me, { code: p.code, active: p.active });
    return json({ ok: true });
  }
  if (m === "GET" && path === "/activity") {
    const only = url.searchParams.get("kind") === "admin", es = store("events");
    const keys = (await es.list()).blobs.map((k) => k.key).sort().slice(-400).reverse();
    const list = (await Promise.all(keys.map((k) => es.get(k, { type: "json" })))).filter((e) => e && (!only || String(e.kind).startsWith("admin_")));
    return json({ events: list.slice(0, 200) });
  }
  throw new HttpError(404, "Not found");
}
  
