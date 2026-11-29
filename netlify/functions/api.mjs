import { getStore } from "@netlify/blobs";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import crypto from "node:crypto";

const { JWT_SECRET, PAYSTACK_SECRET_KEY, SITE_URL } = process.env;
const DAY = 864e5;
const PLANS = { weekly: { kobo: 35000, days: 7 }, monthly: { kobo: 150000, days: 30 } };
const TYPES = ["sale", "expense", "debt"];
const STAFF = {
  admin: { role: "admin", hash: "$2a$10$/cC1BhYVaRroZj097wzLouVV7of3x.FV9mjLCXyswS084K7W2Xi6K" },
  it1: { role: "it", hash: "$2a$10$YrjnkpVKz6Uaz/ypkkEc/eOYE/Fz.0l9p4dNuvbgbeOE.TgwIvmGm" },
  it2: { role: "it", hash: "$2a$10$eu08rHcze4tbB/dDT/KTru7cnlPeGnHyqocsVlWgjoV5spPwCTiYm" },
  it3: { role: "it", hash: "$2a$10$Q.dswQZSXnbNVO0UdbsPKuZy12pZgCiVZyKgMxe5n/RpROYE/YU2K" },
};
const store = (n) => getStore({ name: n, consistency: "strong" });

class HttpError extends Error { constructor(s, m) { super(m); this.s = s; } }
const json = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { "content-type": "application/json", "cache-control": "no-store", "x-content-type-options": "nosniff" } });
const body = (req) => req.json().catch(() => { throw new HttpError(400, "Invalid JSON body"); });
const str = (v, n) => String(v ?? "").trim().slice(0, n);
const needPaystack = () => { if (!PAYSTACK_SECRET_KEY) throw new HttpError(503, "Payments are not set up yet. Please contact support."); };

const phoneOf = (v, optional = false) => {
  let p = String(v || "").replace(/\D/g, "");
  if (!p && optional) return "";
  if (p.startsWith("0")) p = "234" + p.slice(1);
  if (!/^234[789]\d{9}$/.test(p)) throw new HttpError(400, "Enter a valid Nigerian phone number");
  return p;
};
const activeUntil = (u) => Math.max(u.trialEnds || 0, u.paidUntil || 0);
const pub = (u) => ({ phone: u.phone, shop: u.shop, trialEnds: u.trialEnds, paidUntil: u.paidUntil || 0, active: activeUntil(u) > Date.now() });
const token = (u) => jwt.sign({ sub: u.phone }, JWT_SECRET, { expiresIn: "30d" });

async function authed(req) {
  const t = (req.headers.get("authorization") || "").replace(/^Bearer /, "");
  let u = null;
  try {
    const { sub } = jwt.verify(t, JWT_SECRET);
    u = await store("users").get(sub, { type: "json" });
  } catch {}
  if (!u) throw new HttpError(401, "Please log in again");
  if (u.suspended) throw new HttpError(403, "Account suspended. Please contact support.");
  return u;
}

async function register(b) {
  const phone = phoneOf(b.phone), shop = str(b.shop, 60), pw = String(b.password || "");
  if (shop.length < 2) throw new HttpError(400, "Enter your shop name");
  if (pw.length < 6) throw new HttpError(400, "Password must be at least 6 characters");
  const s = store("users");
  if (await s.get(phone, { type: "json" })) throw new HttpError(409, "This number already has an account. Please log in.");
  const user = { phone, shop, hash: await bcrypt.hash(pw, 10), trialEnds: Date.now() + 14 * DAY, paidUntil: 0, created: Date.now() };
  await s.setJSON(phone, user);
  return json({ token: token(user), user: pub(user) }, 201);
}

async function staffLogin(name, pw) {
  const s = STAFF[name];
  if (!s) throw new HttpError(401, "Wrong username or password");
  const locks = store("locks"), l = (await locks.get(name, { type: "json" })) || {};
  if ((l.until || 0) > Date.now()) throw new HttpError(429, "Too many attempts. Try again in 15 minutes.");
  if (!(await bcrypt.compare(pw, s.hash))) {
    const fails = (l.fails || 0) + 1;
    await locks.setJSON(name, fails >= 5 ? { fails: 0, until: Date.now() + 15 * 60e3 } : { fails });
    throw new HttpError(401, "Wrong username or password");
  }
  await locks.setJSON(name, {});
  return json({ token: jwt.sign({ sub: "staff:" + name, role: s.role }, JWT_SECRET, { expiresIn: "12h" }), user: { staff: true, name, role: s.role } });
}

async function login(b) {
  const id = String(b.phone || "").trim().toLowerCase();
  if (/^[a-z][a-z0-9]{2,15}$/.test(id)) return staffLogin(id, String(b.password || ""));
  const phone = phoneOf(b.phone), s = store("users");
  const u = await s.get(phone, { type: "json" });
  if (!u) throw new HttpError(401, "Wrong phone number or password");
  if ((u.lockUntil || 0) > Date.now()) throw new HttpError(429, "Too many attempts. Try again in a few minutes.");
  if (!(await bcrypt.compare(String(b.password || ""), u.hash))) {
    u.fails = (u.fails || 0) + 1;
    if (u.fails >= 5) { u.lockUntil = Date.now() + 15 * 60e3; u.fails = 0; }
    await s.setJSON(phone, u);
    throw new HttpError(401, "Wrong phone number or password");
  }
  if (u.suspended) throw new HttpError(403, "Account suspended. Please contact support.");
  if (u.fails || u.lockUntil) { u.fails = 0; u.lockUntil = 0; await s.setJSON(phone, u); }
  return json({ token: token(u), user: pub(u) });
}

function cleanEntry(e) {
  if (!e || !/^[\w-]{8,40}$/.test(e.id || "") || !TYPES.includes(e.type)) throw new HttpError(400, "Invalid entry");
  const amount = Math.round(Number(e.amount));
  if (!(amount > 0 && amount < 1e9)) throw new HttpError(400, "Invalid amount");
  if (!/^\d{4}-\d{2}-\d{2}$/.test(e.date)) throw new HttpError(400, "Invalid date");
  return {
    id: e.id, type: e.type, amount, date: e.date,
    method: e.method === "transfer" ? "transfer" : "cash",
    party: str(e.party, 60), phone: phoneOf(e.phone, true), note: str(e.note, 120),
    paid: !!e.paid, del: !!e.del, ts: Number(e.ts) || Date.now(),
  };
}

async function saveEntries(u, b) {
  if (activeUntil(u) <= Date.now()) throw new HttpError(402, "Your trial has ended. Activate a pass to continue.");
  if (!Array.isArray(b.entries) || b.entries.length < 1 || b.entries.length > 100) throw new HttpError(400, "Send 1-100 entries");
  const s = store("entries"), list = (await s.get(u.phone, { type: "json" })) || [];
  const map = new Map(list.map((e) => [e.id, e]));
  b.entries.map(cleanEntry).forEach((e) => (e.del ? map.delete(e.id) : map.set(e.id, e)));
  const next = [...map.values()].sort((a, c) => c.ts - a.ts).slice(0, 10000);
  await s.setJSON(u.phone, next);
  return json({ ok: true, count: next.length });
}

async function applyPayment(ref) {
  needPaystack();
  if (!ref) return null;
  const r = await fetch("https://api.paystack.co/transaction/verify/" + encodeURIComponent(ref), { headers: { authorization: "Bearer " + PAYSTACK_SECRET_KEY } });
  const d = (await r.json().catch(() => ({}))).data;
  if (!r.ok || !d || d.status !== "success") return null;
  const { uid, plan } = d.metadata || {}, p = PLANS[plan];
  if (!p || d.amount !== p.kobo || d.currency !== "NGN") return null;
  const users = store("users"), pays = store("payments");
  const u = await users.get(uid, { type: "json" });
  if (!u) return null;
  if (!(await pays.get(ref, { type: "json" }))) {
    await pays.setJSON(ref, { uid, plan, kobo: d.amount, at: Date.now() });
    u.paidUntil = Math.max(Date.now(), u.paidUntil || 0) + p.days * DAY;
    await users.setJSON(uid, u);
  }
  return u;
}

async function webhook(req) {
  needPaystack();
  const raw = await req.text();
  const sig = crypto.createHmac("sha512", PAYSTACK_SECRET_KEY).update(raw).digest("hex");
  if (sig !== req.headers.get("x-paystack-signature")) return json({ error: "Bad signature" }, 401);
  const ev = JSON.parse(raw);
  if (ev.event === "charge.success") await applyPayment(ev.data.reference);
  return json({ ok: true });
}

export default async (req) => {
  try {
    const path = new URL(req.url).pathname.replace(/^\/api/, "") || "/", m = req.method;
    if (m === "GET" && path === "/health") {
      let blobs = "ok";
      try { await store("users").list(); } catch (e) { blobs = e.name + ": " + e.message; }
      return json({ jwt: !!JWT_SECRET, paystack: !!PAYSTACK_SECRET_KEY, blobs });
    }
    if (!JWT_SECRET) throw new HttpError(500, "Server setup incomplete: JWT_SECRET is missing in Netlify environment variables.");
    if (m === "POST" && path === "/billing/webhook") return await webhook(req);
    if (m === "POST" && path === "/auth/register") return await register(await body(req));
    if (m === "POST" && path === "/auth/login") return await login(await body(req));
    const u = await authed(req);
    if (m === "GET" && path === "/me") return json({ user: pub(u) });
    if (m === "GET" && path === "/entries") {
      if (activeUntil(u) <= Date.now()) throw new HttpError(402, "Your trial has ended. Activate a pass to continue.");
      return json({ entries: (await store("entries").get(u.phone, { type: "json" })) || [], user: pub(u) });
    }
    if (m === "POST" && path === "/entries") return await saveEntries(u, await body(req));
    if (m === "POST" && path === "/billing/init") {
      needPaystack();
      const plan = (await body(req)).plan, p = PLANS[plan];
      if (!p) throw new HttpError(400, "Unknown plan");
      const r = await fetch("https://api.paystack.co/transaction/initialize", {
        method: "POST", headers: { authorization: "Bearer " + PAYSTACK_SECRET_KEY, "content-type": "application/json" },
        body: JSON.stringify({ email: `${u.phone}@kobodesk.ng`, amount: p.kobo, currency: "NGN", reference: "kd_" + crypto.randomUUID().replace(/-/g, ""), callback_url: (SITE_URL || new URL(req.url).origin) + "/", metadata: { uid: u.phone, plan } }),
      });
      const d = await r.json().catch(() => ({}));
      if (!r.ok || !d.data) throw new HttpError(502, "Payment provider unavailable. Try again.");
      return json({ url: d.data.authorization_url });
    }
    if (m === "GET" && path === "/billing/verify") {
      const ref = new URL(req.url).searchParams.get("reference") || "";
      const paid = await applyPayment(ref);
      const fresh = await store("users").get(u.phone, { type: "json" });
      return json({ user: pub(fresh), verified: !!paid && paid.phone === u.phone });
    }
    throw new HttpError(404, "Not found");
  } catch (e) {
    if (e instanceof HttpError) return json({ error: e.message }, e.s);
    console.error(e);
    return json({ error: `Something went wrong (${e.name || "Error"}). Please try again.` }, 500);
  }
};
export const config = { path: "/api/*" };
    
