const crypto = require("node:crypto");

const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;
const JWT_SECRET = process.env.JWT_SECRET;

function json(statusCode, body) {
  return { statusCode, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" }, body: JSON.stringify(body) };
}
function verifyToken(token) {
  if (!token || !JWT_SECRET) return false;
  const parts = token.split(".");
  if (parts.length !== 3) return false;
  const input = `${parts[0]}.${parts[1]}`;
  const expected = crypto.createHmac("sha256", JWT_SECRET).update(input).digest();
  let supplied;
  try { supplied = Buffer.from(parts[2], "base64url"); } catch { return false; }
  if (expected.length !== supplied.length || !crypto.timingSafeEqual(expected, supplied)) return false;
  try {
    const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
    return payload.sub === (process.env.ADMIN_USERNAME || "BaconDeryStore02") && payload.exp > Math.floor(Date.now()/1000);
  } catch { return false; }
}
async function dbRequest(path, options = {}) {
  const response = await fetch(`${SUPABASE_URL}/rest/v1/${path}`, {
    ...options,
    headers: {
      "apikey": SUPABASE_SERVICE_ROLE_KEY,
      "Authorization": `Bearer ${SUPABASE_SERVICE_ROLE_KEY}`,
      "Content-Type": "application/json",
      "Prefer": "return=representation",
      ...(options.headers || {})
    }
  });
  const text = await response.text();
  if (!response.ok) throw new Error(`Database error (${response.status}): ${text.slice(0, 250)}`);
  return text ? JSON.parse(text) : [];
}
function requireConfig() {
  return SUPABASE_URL && SUPABASE_SERVICE_ROLE_KEY && JWT_SECRET;
}
exports.handler = async (event) => {
  if (!requireConfig()) return json(503, { error: "Konfigurasi database server belum lengkap." });
  try {
    if (event.httpMethod === "GET") {
      const rows = await dbRequest("product_stock?select=product_id,stock");
      const stocks = {};
      for (const row of rows) stocks[row.product_id] = row.stock;
      return json(200, { stocks });
    }
    if (event.httpMethod === "POST") {
      const auth = event.headers.authorization || event.headers.Authorization || "";
      const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
      if (!verifyToken(token)) return json(401, { error: "Sesi admin tidak valid. Login kembali." });
      let body;
      try { body = JSON.parse(event.body || "{}"); } catch { return json(400, { error: "Format data tidak valid." }); }
      if (!body.stocks || typeof body.stocks !== "object" || Array.isArray(body.stocks)) return json(400, { error: "Data stok tidak valid." });
      const entries = Object.entries(body.stocks);
      if (entries.length > 100 || entries.some(([id, stock]) => !/^\d+$/.test(id) || !Number.isInteger(stock) || stock < 0 || stock > 1000000)) {
        return json(400, { error: "Ada nilai stok yang tidak valid." });
      }
      const rows = entries.map(([product_id, stock]) => ({ product_id: Number(product_id), stock }));
      await dbRequest("product_stock?on_conflict=product_id", {
        method: "POST",
        headers: { "Prefer": "resolution=merge-duplicates,return=representation" },
        body: JSON.stringify(rows)
      });
      const fresh = await dbRequest("product_stock?select=product_id,stock");
      const stocks = {};
      for (const row of fresh) stocks[row.product_id] = row.stock;
      return json(200, { stocks });
    }
    return json(405, { error: "Method not allowed" });
  } catch (error) {
    console.error(error);
    return json(500, { error: "Terjadi kesalahan saat mengakses database." });
  }
};
