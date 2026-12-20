import type { Context, Config } from "@netlify/functions";
import { getStore } from "@netlify/blobs";
import { scryptSync, timingSafeEqual } from "node:crypto";

const MAX_FAILS = 5;
const LOCK_MS = 15 * 60 * 1000;
const KINDS = ["formal", "biodata"];
const MAX_BYTES = 2_000_000;

const json = (obj: any, status = 200) =>
  new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json" } });

function checkPwd(pwd: string, rec: { salt: string; hash: string }) {
  const h = scryptSync(pwd, Buffer.from(rec.salt, "hex"), 32);
  const exp = Buffer.from(rec.hash, "hex");
  return h.length === exp.length && timingSafeEqual(h, exp);
}

export default async (req: Request, context: Context) => {
  if (req.method !== "POST") return json({ error: "method not allowed" }, 405);

  let body: any;
  try { body = await req.json(); } catch { return json({ error: "invalid body" }, 400); }

  const code = String(body.code || "").trim().toUpperCase();
  const password = String(body.password || "");
  const kind = String(body.kind || "").trim();
  const payload = body.payload;

  if (!code || !password || !KINDS.includes(kind) || payload === undefined) {
    return json({ error: "missing fields" }, 400);
  }
  if (JSON.stringify(payload).length > MAX_BYTES) return json({ error: "too large" }, 413);

  const codes = getStore({ name: "access-codes", consistency: "strong" });
  const entry: any = await codes.get(code, { type: "json" });
  const now = Date.now();
  if (!entry || !entry.active || !entry.pwd || (entry.lockUntil && entry.lockUntil > now)) {
    return json({ error: "invalid credentials" }, 403);
  }
  if (!checkPwd(password, entry.pwd)) {
    entry.failCount = (entry.failCount || 0) + 1;
    if (entry.failCount >= MAX_FAILS) { entry.failCount = 0; entry.lockUntil = now + LOCK_MS; }
    await codes.setJSON(code, entry);
    return json({ error: "invalid credentials" }, 403);
  }

  await getStore("cv-data").setJSON(`${code}:${kind}`, payload);
  return json({ ok: true });
};

export const config: Config = {
  path: "/api/save-data",
};
