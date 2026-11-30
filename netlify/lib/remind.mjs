import { env, store, wat, activeUntil, sendWhatsApp, track } from "./core.mjs";

export async function runReminders() {
  if (!env("WHATSAPP_TOKEN") || !env("WHATSAPP_PHONE_ID")) { console.log("Reminders skipped: WhatsApp is not configured"); return { sent: 0, skipped: true }; }
  const t0 = Date.now(), us = store("users"), day = wat(), keys = (await us.list()).blobs.map((b) => b.key);
  let sent = 0, failed = 0;
  for (let i = 0; i < keys.length && Date.now() - t0 < 24000; i += 10) {
    const batch = (await Promise.all(keys.slice(i, i + 10).map((k) => us.get(k, { type: "json" })))).filter((u) => u && u.role !== "staff" && u.remind && !u.suspended && activeUntil(u) > Date.now() && u.lastRem !== day);
    await Promise.all(batch.map(async (u) => {
      try {
        const es = (await store("entries").get(u.phone, { type: "json" })) || [];
        if (es.some((e) => e.date === day)) return;
        await sendWhatsApp(u.phone, u.shop);
        u.lastRem = day; await us.setJSON(u.phone, u); sent++;
      } catch (e) { failed++; console.error("reminder failed", u.phone, e.message); }
    }));
  }
  if (sent || failed) await track("reminders_sent", "system", { sent, failed }, { n: sent });
  return { sent, failed };
}
