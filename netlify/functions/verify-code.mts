import type { Context, Config } from "@netlify/functions";
import { getStore } from "@netlify/blobs";
import { scryptSync, randomBytes, timingSafeEqual } from "node:crypto";

const MAX_FAILS = 5;
const LOCK_MS = 15 * 60 * 1000;
const MIN_PWD = 8;
const MAX_PWD = 100;

const json = (obj: any, status = 200) =>
  new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json" } });

const GENERIC = { valid: false, error: "Código o contraseña incorrectos." };

function hashPwd(pwd: string) {
  const salt = randomBytes(16);
  const hash = scryptSync(pwd, salt, 32);
  return { salt: salt.toString("hex"), hash: hash.toString("hex") };
}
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
  const action = String(body.action || "login");
  if (!code || code.length > 60) return json(GENERIC);

  const store = getStore({ name: "access-codes", consistency: "strong" });
  const entry: any = await store.get(code, { type: "json" });
  if (!entry || !entry.active) return json(GENERIC);

  const now = Date.now();
  if (entry.lockUntil && entry.lockUntil > now) {
    return json({ valid: false, locked: true, error: "Demasiados intentos. Probá de nuevo en unos minutos." });
  }

  // ---- Primer ingreso: todavía no hay contraseña ----
  if (!entry.pwd) {
    if (action !== "setup") return json({ valid: false, needsSetup: true });
    const np = String(body.newPassword || "");
    if (body.accept !== true) return json({ valid: false, needsSetup: true, error: "Tenés que aceptar el aviso para continuar." });
    if (np.length < MIN_PWD || np.length > MAX_PWD || np.toUpperCase() === code) {
      return json({ valid: false, needsSetup: true, error: "La contraseña debe tener al menos 8 caracteres y no ser igual a tu código." });
    }
    entry.pwd = hashPwd(np);
    entry.consentAt = new Date(now).toISOString();
    entry.lastLogin = new Date(now).toISOString();
    entry.failCount = 0;
    entry.lockUntil = null;
    await store.setJSON(code, entry);
    return json({ valid: true, label: entry.label || "", lastLogin: null, firstTime: true });
  }

  if (action === "setup") return json(GENERIC); // ya tiene contraseña

  // ---- Verificación de contraseña ----
  if (!password || password.length > MAX_PWD) return json(GENERIC);
  if (!checkPwd(password, entry.pwd)) {
    entry.failCount = (entry.failCount || 0) + 1;
    if (entry.failCount >= MAX_FAILS) {
      entry.failCount = 0;
      entry.lockUntil = now + LOCK_MS;
    }
    await store.setJSON(code, entry);
    return json(GENERIC);
  }

  // ---- Cambio de contraseña ----
  if (action === "change") {
    const np = String(body.newPassword || "");
    if (np.length < MIN_PWD || np.length > MAX_PWD || np.toUpperCase() === code) {
      return json({ valid: true, changed: false, error: "La contraseña nueva debe tener al menos 8 caracteres y no ser igual a tu código." });
    }
    entry.pwd = hashPwd(np);
    await store.setJSON(code, entry);
    return json({ valid: true, changed: true });
  }

  // ---- Ingreso correcto ----
  const prev = entry.lastLogin || null;
  entry.lastLogin = new Date(now).toISOString();
  entry.failCount = 0;
  entry.lockUntil = null;
  await store.setJSON(code, entry);
  return json({ valid: true, label: entry.label || "", lastLogin: prev });
};

export const config: Config = {
  path: "/api/verify-code",
};
