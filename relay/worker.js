// Elements: Nexus - web editor relay
// Holds encrypted editor sessions in R2. It never sees readable data:
// Nexus encrypts before upload and the key only lives in the link's # part.

const MAX_BYTES = 5 * 1024 * 1024; // largest session or save
const MAX_MINUTES = 60;            // hard cap on a session's life
const MAX_STRIKES = 5;             // wrong-IP attempts before a session is wiped

export default {
  async fetch(request, env) {
    const cors = {
      "Access-Control-Allow-Origin": env.PAGE_ORIGIN || "*",
      "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "Access-Control-Max-Age": "86400",
    };
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
    let res;
    try {
      res = await route(request, env);
    } catch (e) {
      res = json({ error: "server_error" }, 500);
    }
    for (const [k, v] of Object.entries(cors)) res.headers.set(k, v);
    res.headers.set("Cache-Control", "no-store");
    return res;
  },
};

async function route(request, env) {
  const url = new URL(request.url);
  const parts = url.pathname.split("/").filter(Boolean);
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";

  // Health check: Nexus uses this to tell whether the relay is reachable
  if (parts.length === 0 && request.method === "GET") return json({ ok: true, service: "nexus-editor-relay" });
  if (parts[0] !== "session") return json({ error: "not_found" }, 404);

  // Nexus opens a session (1 per minute per server IP)
  if (parts.length === 1 && request.method === "POST") {
    const { success } = await env.EditorLimit.limit({ key: ip });
    if (!success) return json({ error: "rate_limited" }, 429);
    const body = await readBody(request);
    if (!body) return json({ error: "too_large_or_empty" }, 413);
    let minutes = parseInt(url.searchParams.get("minutes") || "15", 10);
    if (!(minutes > 0)) minutes = 15;
    minutes = Math.min(minutes, MAX_MINUTES);
    const id = randomHex(16);
    const token = randomHex(32);
    await env.Sessions.put("s/" + id, body, {
      customMetadata: {
        token: await sha256(token),
        expires: String(Date.now() + minutes * 60000),
        viewer: "",
        strikes: "0",
        saved: "0",
      },
    });
    return json({ id, token, expires_in: minutes * 60 });
  }

  const id = parts[1] || "";
  if (!/^[0-9a-f]{32}$/.test(id)) return json({ error: "not_found" }, 404);
  const key = "s/" + id;
  const head = await env.Sessions.head(key);
  if (!head) return json({ error: "not_found" }, 404);
  const meta = { ...(head.customMetadata || {}) };
  const expired = Date.now() > Number(meta.expires || 0);

  // Browser loads the session (locks to the first IP that opens it)
  if (parts.length === 2 && request.method === "GET") {
    if (expired) { await wipe(env, id); return json({ error: "expired" }, 410); }
    if (meta.saved === "1") return json({ error: "closed" }, 410);
    if (!(await viewerOk(env, key, meta, ip))) return json({ error: "locked" }, 403);
    const obj = await env.Sessions.get(key);
    if (!obj) return json({ error: "not_found" }, 404);
    return new Response(obj.body, { headers: { "Content-Type": "application/octet-stream" } });
  }

  // Browser sends the one final Save
  if (parts.length === 3 && parts[2] === "save" && request.method === "POST") {
    if (expired) { await wipe(env, id); return json({ error: "expired" }, 410); }
    if (meta.saved === "1") return json({ error: "closed" }, 410);
    if (!(await viewerOk(env, key, meta, ip))) return json({ error: "locked" }, 403);
    const body = await readBody(request);
    if (!body) return json({ error: "too_large_or_empty" }, 413);
    await env.Sessions.put("r/" + id, body);
    await setMeta(env, key, { ...meta, saved: "1" });
    return json({ ok: true });
  }

  // Nexus closes a session early
  if (parts.length === 2 && request.method === "DELETE") {
    if (!(await tokenOk(request, meta))) return json({ error: "forbidden" }, 403);
    await wipe(env, id);
    return json({ ok: true });
  }

  // Nexus collects the saved changes (then everything is deleted)
  if (parts.length === 3 && parts[2] === "result" && request.method === "GET") {
    if (!(await tokenOk(request, meta))) return json({ error: "forbidden" }, 403);
    const res = await env.Sessions.get("r/" + id);
    if (!res) {
      if (expired) { await wipe(env, id); return json({ status: "expired" }, 410); }
      return json({ status: "waiting" }, 202);
    }
    const data = await res.arrayBuffer();
    await wipe(env, id);
    return new Response(data, { headers: { "Content-Type": "application/octet-stream" } });
  }

  return json({ error: "not_found" }, 404);
}

async function viewerOk(env, key, meta, ip) {
  const h = await sha256(ip);
  if (!meta.viewer) {
    meta.viewer = h;
    await setMeta(env, key, meta);
    return true;
  }
  if (meta.viewer === h) return true;
  const strikes = Number(meta.strikes || 0) + 1;
  if (strikes >= MAX_STRIKES) await wipe(env, key.slice(2));
  else await setMeta(env, key, { ...meta, strikes: String(strikes) });
  return false;
}

async function tokenOk(request, meta) {
  const auth = request.headers.get("Authorization") || "";
  if (!auth.startsWith("Bearer ")) return false;
  return (await sha256(auth.slice(7))) === meta.token;
}

async function setMeta(env, key, meta) {
  const obj = await env.Sessions.get(key);
  if (!obj) return;
  await env.Sessions.put(key, await obj.arrayBuffer(), { customMetadata: meta });
}

async function wipe(env, id) {
  await env.Sessions.delete(["s/" + id, "r/" + id]);
}

async function readBody(request) {
  const len = Number(request.headers.get("Content-Length") || 0);
  if (len > MAX_BYTES) return null;
  const buf = await request.arrayBuffer();
  if (buf.byteLength === 0 || buf.byteLength > MAX_BYTES) return null;
  return buf;
}

function randomHex(bytes) {
  const a = new Uint8Array(bytes);
  crypto.getRandomValues(a);
  return [...a].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function sha256(text) {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json" } });
}
