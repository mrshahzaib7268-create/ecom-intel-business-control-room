import { neon } from "@neondatabase/serverless";
import { createRemoteJWKSet, jwtVerify } from "jose";

const AUTH_BASE = "https://ep-old-star-biv5hvk9.neonauth.c-5.ap-southeast-1.aws.neon.tech/ecom_intel/auth";
const JWKS = createRemoteJWKSet(new URL(AUTH_BASE + "/.well-known/jwks.json"));
const TRIAL_LAUNCH_AT = "2026-12-18T16:06:00+05:00";
const sql = neon(process.env.DATABASE_URL);

async function identity(req) {
  const h = req.headers.authorization || "";
  if (!h.startsWith("Bearer ")) throw new Error("Sign in required");
  const { payload } = await jwtVerify(h.slice(7), JWKS);
  if (!payload.sub) throw new Error("Invalid session");
  const rows = await sql`SELECT id, role, "createdAt" FROM neon_auth."user" WHERE id = ${String(payload.sub)}::uuid LIMIT 1`;
  if (!rows.length) throw new Error("Account not found");
  return { id: String(rows[0].id), role: String(rows[0].role || "user"), createdAt: rows[0].createdAt, isAdmin: String(rows[0].role || "").split(",").includes("admin") };
}

async function ensureTrial(userId, createdAt) {
  const rows = await sql`
    INSERT INTO public.user_trials (user_id, starts_at, ends_at)
    VALUES (${userId}::uuid, ${createdAt}, ${createdAt}::timestamptz + interval '3 days')
    ON CONFLICT (user_id) DO NOTHING
    RETURNING starts_at, ends_at
  `;
  return rows[0] || (await sql`SELECT starts_at, ends_at FROM public.user_trials WHERE user_id = ${userId}::uuid LIMIT 1`)[0];
}

export default async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");
  let caller;
  try { caller = await identity(req); }
  catch (e) { return res.status(401).json({ error: e.message }); }

  try {
    if (req.method === "POST") {
      const targetId = String(req.body?.userId || caller.id);
      if (targetId !== caller.id && !caller.isAdmin) return res.status(403).json({ error: "Administrator access required" });
      const target = targetId === caller.id ? caller : (await sql`SELECT id, "createdAt" FROM neon_auth."user" WHERE id = ${targetId}::uuid LIMIT 1`)[0];
      if (!target) return res.status(404).json({ error: "User account not found" });
      const trial = await ensureTrial(targetId, target.createdAt);
      if (!trial) return res.status(500).json({ error: "Could not create trial" });
      return res.status(200).json({ ok: true, startsAt: trial.starts_at, endsAt: trial.ends_at });
    }

    if (req.method === "GET") {
      if (caller.isAdmin && req.query?.all === "1") {
        const all = await sql`SELECT user_id, starts_at, ends_at FROM public.user_trials ORDER BY starts_at DESC`;
        return res.status(200).json({ trials: all });
      }
      if (caller.isAdmin) return res.status(200).json({ isAdmin: true, active: true, trialRequired: false });
      let rows = await sql`SELECT starts_at, ends_at FROM public.user_trials WHERE user_id = ${caller.id}::uuid LIMIT 1`;
      if (!rows.length && new Date(caller.createdAt).getTime() >= new Date(TRIAL_LAUNCH_AT).getTime()) {
        const created = await ensureTrial(caller.id, caller.createdAt);
        if (created) rows = [created];
      }
      if (!rows.length) return res.status(200).json({ active: true, trialRequired: false, legacyAccount: true });
      const startsAt = new Date(rows[0].starts_at);
      const endsAt = new Date(rows[0].ends_at);
      const remainingMs = Math.max(0, endsAt.getTime() - Date.now());
      return res.status(200).json({
        active: remainingMs > 0, trialRequired: true, expired: remainingMs <= 0,
        startsAt: startsAt.toISOString(), endsAt: endsAt.toISOString(),
        remainingSeconds: Math.floor(remainingMs / 1000)
      });
    }
    return res.status(405).json({ error: "Method not allowed" });
  } catch (e) {
    console.error("Trial API error:", e);
    return res.status(500).json({ error: "Unable to verify trial access" });
  }
}
