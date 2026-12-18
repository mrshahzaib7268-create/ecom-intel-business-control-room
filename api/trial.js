import { neon } from "@neondatabase/serverless";
import { createRemoteJWKSet, jwtVerify } from "jose";

const AUTH_BASE = "https://ep-old-star-biv5hvk9.neonauth.c-5.ap-southeast-1.aws.neon.tech/ecom_intel/auth";
const JWKS = createRemoteJWKSet(new URL(AUTH_BASE + "/.well-known/jwks.json"));
const TRIAL_LAUNCH_AT = "2026-12-18T11:00:00+05:00";
const sql = neon(process.env.DATABASE_URL);

export default async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");
  if (req.method !== "GET") return res.status(405).json({ error: "Method not allowed" });
  try {
    const header = req.headers.authorization || "";
    if (!header.startsWith("Bearer ")) return res.status(401).json({ error: "Sign in required" });
    const { payload } = await jwtVerify(header.slice(7), JWKS);
    const userId = payload.sub;
    if (!userId) return res.status(401).json({ error: "Invalid session" });

    const users = await sql`SELECT id, role, "createdAt" FROM neon_auth."user" WHERE id = ${userId} LIMIT 1`;
    if (!users.length) return res.status(401).json({ error: "Account not found" });
    const user = users[0];
    if (String(user.role || "").split(",").includes("admin")) {
      return res.status(200).json({ isAdmin: true, active: true, trialRequired: false });
    }

    // Only accounts created after the trial launch get a trial. Older existing accounts are unaffected.
    const trials = await sql`
      INSERT INTO public.user_trials (user_id, starts_at, ends_at)
      SELECT id, "createdAt", "createdAt" + interval '3 days'
      FROM neon_auth."user"
      WHERE id = ${userId} AND "createdAt" >= ${TRIAL_LAUNCH_AT}::timestamptz
      ON CONFLICT (user_id) DO UPDATE SET user_id = EXCLUDED.user_id
      RETURNING starts_at, ends_at
    `;
    if (!trials.length) {
      return res.status(200).json({ isAdmin: false, active: true, trialRequired: false, legacyAccount: true });
    }
    const trial = trials[0];
    const now = Date.now();
    const end = new Date(trial.ends_at).getTime();
    const remainingMs = Math.max(0, end - now);
    return res.status(200).json({
      isAdmin: false, trialRequired: true, active: remainingMs > 0,
      startsAt: trial.starts_at, endsAt: trial.ends_at,
      remainingSeconds: Math.floor(remainingMs / 1000),
      expired: remainingMs <= 0
    });
  } catch (error) {
    console.error("Trial status check failed:", error);
    return res.status(401).json({ error: "Could not verify account access. Please sign in again." });
  }
}
