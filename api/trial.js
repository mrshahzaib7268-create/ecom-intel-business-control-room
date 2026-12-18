import { neon } from "@neondatabase/serverless";
import { createRemoteJWKSet, jwtVerify } from "jose";

const AUTH_BASE = "https://ep-old-star-biv5hvk9.neonauth.c-5.ap-southeast-1.aws.neon.tech/ecom_intel/auth";
const JWKS = createRemoteJWKSet(new URL(AUTH_BASE + "/.well-known/jwks.json"));
const sql = neon(process.env.DATABASE_URL);
const TRIAL_MS = 3 * 24 * 60 * 60 * 1000;

async function identity(req) {
  const h = req.headers.authorization || "";
  if (!h.startsWith("Bearer ")) throw new Error("Sign in required");
  const { payload } = await jwtVerify(h.slice(7), JWKS);
  if (!payload.sub) throw new Error("Invalid session");
  const roles = [payload.role, ...(Array.isArray(payload.roles) ? payload.roles : [])].flatMap(x => String(x || "").split(","));
  return { id: String(payload.sub), isAdmin: roles.includes("admin") };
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
      const rows = await sql`
        INSERT INTO public.user_trials (user_id, starts_at, ends_at)
        VALUES (${targetId}::uuid, now(), now() + interval '3 days')
        ON CONFLICT (user_id) DO NOTHING
        RETURNING starts_at, ends_at
      `;
      const result = rows[0] || (await sql`SELECT starts_at, ends_at FROM public.user_trials WHERE user_id = ${targetId}::uuid LIMIT 1`)[0];
      if (!result) return res.status(500).json({ error: "Could not create trial" });
      return res.status(200).json({ ok: true, startsAt: result.starts_at, endsAt: result.ends_at });
    }

    if (req.method === "GET") {
      if (caller.isAdmin && req.query?.all === "1") {
        const all = await sql`SELECT user_id, starts_at, ends_at FROM public.user_trials ORDER BY starts_at DESC`;
        return res.status(200).json({ trials: all });
      }
      const rows = await sql`SELECT starts_at, ends_at FROM public.user_trials WHERE user_id = ${caller.id}::uuid LIMIT 1`;
      if (!rows.length) return res.status(200).json({ active: true, trialRequired: false, legacyOrUninitialized: true });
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
