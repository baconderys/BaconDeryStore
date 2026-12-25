const crypto = require("node:crypto");

const USERNAME = process.env.ADMIN_USERNAME || "BaconDeryStore02";
const PASSWORD = process.env.ADMIN_PASSWORD;
const JWT_SECRET = process.env.JWT_SECRET;

function json(statusCode, body) {
  return { statusCode, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" }, body: JSON.stringify(body) };
}
function safeEqual(a, b) {
  const aa = Buffer.from(String(a || ""));
  const bb = Buffer.from(String(b || ""));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}
function sign(payload) {
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const input = `${header}.${body}`;
  const sig = crypto.createHmac("sha256", JWT_SECRET).update(input).digest("base64url");
  return `${input}.${sig}`;
}
exports.handler = async (event) => {
  if (event.httpMethod !== "POST") return json(405, { error: "Method not allowed" });
  if (!PASSWORD || !JWT_SECRET) return json(503, { error: "Konfigurasi autentikasi server belum lengkap." });
  let body;
  try { body = JSON.parse(event.body || "{}"); } catch { return json(400, { error: "Format permintaan tidak valid." }); }
  if (!safeEqual(body.username, USERNAME) || !safeEqual(body.password, PASSWORD)) {
    return json(401, { error: "Username atau password salah." });
  }
  const now = Math.floor(Date.now() / 1000);
  const token = sign({ sub: USERNAME, iat: now, exp: now + 8 * 60 * 60 });
  return json(200, { token, expiresIn: 28800 });
};
