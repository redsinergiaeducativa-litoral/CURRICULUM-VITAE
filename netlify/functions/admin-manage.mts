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

  const action = String(body.action || "");
  const codes = getStore({ name: "access-codes", consistency: "strong" });
  const data = getStore("cv-data");

  if (action === "list") {
    const { blobs } = await codes.list();
    const rows: any[] = [];
    for (const b of blobs) {
      const e: any = await codes.get(b.key, { type: "json" });
      if (!e) continue;
      rows.push({
        code: b.key,
        label: e.label || "",
        active: !!e.active,
        hasPassword: !!e.pwd,
        createdAt: e.createdAt || null,
        lastLogin: e.lastLogin || null,
        locked: !!(e.lockUntil && e.lockUntil > Date.now()),
      });
    }
    rows.sort((a, b) => String(b.createdAt || "").localeCompare(String(a.createdAt || "")));
    return json({ ok: true, rows });
  }

  const code = String(body.code || "").trim().toUpperCase();
  const entry: any = code ? await codes.get(code, { type: "json" }) : null;
  if (!entry) return json({ error: "Ese código no existe." }, 404);

  if (action === "reset-password") {
    entry.pwd = null;
    entry.failCount = 0;
    entry.lockUntil = null;
    await codes.setJSON(code, entry);
    return json({ ok: true });
  }
  if (action === "set-active") {
    entry.active = body.active === true;
    await codes.setJSON(code, entry);
    return json({ ok: true, active: entry.active });
  }
  if (action === "delete-data") {
    await data.delete(`${code}:formal`);
    await data.delete(`${code}:biodata`);
    return json({ ok: true });
  }
  if (action === "delete-code") {
    await data.delete(`${code}:formal`);
    await data.delete(`${code}:biodata`);
    await codes.delete(code);
    return json({ ok: true });
  }
  return json({ error: "acción desconocida" }, 400);
};

export const config: Config = {
  path: "/api/admin-manage",
};
