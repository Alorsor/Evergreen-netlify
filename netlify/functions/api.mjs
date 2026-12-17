import { getStore } from "@netlify/blobs";
import { randomUUID, createHmac, timingSafeEqual } from "node:crypto";

const store = getStore("evergreen-christmas");
const COOKIE = "evergreen_admin";
const DAY = 60 * 60 * 24;

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...headers }
  });
}
function secret() {
  const value = Netlify.env.get("SESSION_SECRET");
  if (!value) throw new Error("The site owner must set SESSION_SECRET in Netlify environment variables.");
  return value;
}
function sign(value) {
  return createHmac("sha256", secret()).update(value).digest("hex");
}
function cookieValue(request) {
  const cookie = request.headers.get("cookie") || "";
  const item = cookie.split(";").map(v => v.trim()).find(v => v.startsWith(COOKIE + "="));
  return item ? decodeURIComponent(item.slice(COOKIE.length + 1)) : "";
}
function authenticated(request) {
  const token = cookieValue(request);
  const [expires, signature, extra] = token.split(".");
  if (!expires || !signature || extra || Number(expires) < Date.now()) return false;
  const expected = sign(expires);
  const a = Buffer.from(signature);
  const b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}
function sessionCookie(value, maxAge) {
  return `${COOKIE}=${encodeURIComponent(value)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
}
function cleanRecord(record) {
  return {
    id: record.id,
    sender: record.sender,
    recipient: record.recipient,
    createdAt: record.createdAt,
    photo: record.photo || null
  };
}
async function records() {
  const listing = await store.list({ prefix: "greeting:" });
  const result = [];
  for (const item of listing.blobs || []) {
    const record = await store.get(item.key, { type: "json" });
    if (record) result.push(cleanRecord(record));
  }
  return result.sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
}

function routeFrom(request, context) {
  const splat = context.params?.splat;
  const url = new URL(request.url);

  let path = splat
    ? "/" + splat.replace(/^\/+/, "")
    : url.pathname.replace(
        /^\/\.netlify\/functions\/api\/?/,
        "/"
      );

  path = path.replace(/^\/api(?=\/|$)/, "");

  return path || "/";
}

export default async (request, context) => {
  try {
    const route = routeFrom(request, context);
    const method = request.method.toUpperCase();

    if (route === "/greetings" && method === "POST") {
      const body = await request.json();
      const sender = String(body.sender || "").trim().slice(0, 100);
      const recipient = String(body.recipient || "").trim().slice(0, 100);
      if (!sender || !recipient) return json({ error: "Please enter both names." }, 400);
      let photo = null;
      if (body.photo) {
        const type = String(body.photoType || "");
        if (!["image/jpeg", "image/png", "image/webp", "image/gif"].includes(type)) {
          return json({ error: "Unsupported picture format." }, 400);
        }
        if (typeof body.photo !== "string" || body.photo.length > 7_000_000) {
          return json({ error: "The picture is too large. Please use an image under 5 MB." }, 413);
        }
        photo = `data:${type};base64,${body.photo}`;
      }
      const id = randomUUID();
      await store.setJSON(`greeting:${id}`, { id, sender, recipient, createdAt: new Date().toISOString(), photo });
      const origin = new URL(request.url).origin;
      return json({ id, url: `${origin}/g/${encodeURIComponent(id)}` }, 201);
    }

    if (route.startsWith("/greetings/") && method === "GET") {
      const id = decodeURIComponent(route.slice("/greetings/".length));
      const record = await store.get(`greeting:${id}`, { type: "json" });
      return record ? json(cleanRecord(record)) : json({ error: "Greeting not found." }, 404);
    }

    if (route === "/admin/login" && method === "POST") {
      const configured = Netlify.env.get("ADMIN_PASSWORD");
      if (!configured) return json({ error: "Admin login is not configured. Set ADMIN_PASSWORD in Netlify." }, 503);
      const body = await request.json();
      const supplied = String(body.password || "");
      const a = Buffer.from(supplied);
      const b = Buffer.from(configured);
      const valid = a.length === b.length && timingSafeEqual(a, b);
      if (!valid) return json({ error: "Incorrect administrator password." }, 401);
      const expires = String(Date.now() + DAY * 1000);
      const token = `${expires}.${sign(expires)}`;
      return json({ ok: true }, 200, { "Set-Cookie": sessionCookie(token, DAY) });
    }

    if (route === "/admin/session" && method === "GET") {
      return authenticated(request) ? json({ authenticated: true }) : json({ error: "Unauthorized." }, 401);
    }
    if (route === "/admin/logout" && method === "POST") {
      return json({ ok: true }, 200, { "Set-Cookie": sessionCookie("", 0) });
    }

    if (route === "/admin/greetings" && method === "GET") {
      if (!authenticated(request)) return json({ error: "Unauthorized." }, 401);
      const all = await records();
      return json({
        records: all,
        totalGreetings: all.length,
        totalPictures: all.filter(r => r.photo).length,
        totalSenders: new Set(all.map(r => r.sender)).size,
        totalRecipients: new Set(all.map(r => r.recipient)).size
      });
    }
    if (route.startsWith("/admin/greetings/") && method === "DELETE") {
      if (!authenticated(request)) return json({ error: "Unauthorized." }, 401);
      const id = decodeURIComponent(route.slice("/admin/greetings/".length));
      await store.delete(`greeting:${id}`);
      return json({ ok: true });
    }
    return json({ error: "API route not found." }, 404);
  } catch (error) {
    console.error("Evergreen API error:", error);
    return json({ error: "The server could not complete this request. Check the Netlify function logs." }, 500);
  }
};
