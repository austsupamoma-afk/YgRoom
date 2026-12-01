export default {
  async fetch(req, env) {
    const h = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type",
      "Content-Type": "application/json"
    };
    if (req.method === "OPTIONS") return new Response(null, { headers: h });
    const u = new URL(req.url);
    const ch = u.searchParams.get("channel") || "YouGud";
    const uid = Number(u.searchParams.get("uid")) || 0;
    if (!env.APP_ID || !env.APP_CERTIFICATE) {
      return new Response(JSON.stringify({ error: "Missing credentials" }), { status: 500, headers: h });
    }
    const token = await makeToken(env.APP_ID, env.APP_CERTIFICATE, ch, uid, 3600);
    return new Response(JSON.stringify({ token }), { headers: h });
  }
};

async function makeToken(appId, cert, ch, uid, exp) {
  const enc = new TextEncoder();
  const u16 = v => { const b = new Uint8Array(2); new DataView(b.buffer).setUint16(0, v, true); return b; };
  const u32 = v => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, v, true); return b; };
  const str = s => { const a = enc.encode(s); return cat([u16(a.length), a]); };
  const cat = arr => {
    const r = new Uint8Array(arr.reduce((n, x) => n + x.length, 0));
    let o = 0; for (const x of arr) { r.set(x, o); o += x.length; } return r;
  };
  const hmac = async (k, d) => {
    const key = await crypto.subtle.importKey("raw", k, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    return new Uint8Array(await crypto.subtle.sign("HMAC", key, d));
  };
  const ts = Math.floor(Date.now() / 1000);
  const salt = Math.floor(Math.random() * 99999999) + 1;
  const priv = cat([u16(1), u32(exp), u16(2), u32(exp), u16(3), u32(exp), u16(4), u32(exp)]);
  const svc = cat([u16(1), u16(4), priv, str(ch), str(uid === 0 ? "" : String(uid))]);
  const body = cat([str(appId), u32(ts), u32(exp), u32(salt), u16(1), svc]);
  let s = await hmac(u32(ts), enc.encode(cert));
  s = await hmac(u32(salt), s);
  const sig = await hmac(body, s);
  const raw = cat([u16(sig.length), sig, body]);
  const cs = new CompressionStream("deflate");
  const w = cs.writable.getWriter(); w.write(raw); w.close();
  const z = new Uint8Array(await new Response(cs.readable).arrayBuffer());
  let bin = ""; for (let i = 0; i < z.length; i++) bin += String.fromCharCode(z[i]);
  return "007" + btoa(bin);
}
