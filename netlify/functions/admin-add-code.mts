import type { Context, Config } from "@netlify/functions";
import { getStore } from "@netlify/blobs";
import { timingSafeEqual } from "node:crypto";

const json = (obj: any, status = 200) =>
  new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json" } });

function sameSecret(a: string, b: string) {
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

export default async (req: Request, context: Context) => {
  if (req.method !== "POST") return json({ error: "method not allowed" }, 405);

  const secret = Netlify.env.get("ADMIN_SECRET") || "";
  const provided = req.headers.get("x-admin-secret") || "";
  if (!secret || !sameSecret(provided, secret)) return json({ error: "unauthorized" }, 401);

  let body: any;
  try { body = await req.json(); } catch { return json({ error: "invalid body" }, 400); }

  const code = String(body.code || "").trim().toUpperCase();
  const label = String(body.label || "").trim().slice(0, 120);
  if (!/^[A-Z0-9_-]{4,40}$/.test(code)) {
    return json({ error: "El código debe tener entre 4 y 40 caracteres: letras, números, guion o guion bajo." }, 400);
  }

  const store = getStore({ name: "access-codes", consistency: "strong" });
  const existing = await store.get(code, { type: "json" });
  if (existing) return json({ error: "Ese código ya existe." }, 409);

  await store.setJSON(code, {
    active: true,
    label,
    createdAt: new Date().toISOString(),
    pwd: null,
  });
  return json({ ok: true, code });
};

export const config: Config = {
  path: "/api/admin-add-code",
};
