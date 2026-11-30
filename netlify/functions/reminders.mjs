import { runReminders } from "../lib/remind.mjs";

// Runs every day at 17:30 UTC = 6:30 PM Nigerian time
export default async () => { console.log("reminders", await runReminders()); };
export const config = { schedule: "30 17 * * *" };
