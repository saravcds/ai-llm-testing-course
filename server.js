// Password-protected static course site. No dependencies.
// The password comes from the SITE_PASSWORD environment variable (set in Render), never from the code.
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const PORT = process.env.PORT || 10000;
const PASSWORD = process.env.SITE_PASSWORD || "";
const SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString("hex");
const PAGE = fs.readFileSync(path.join(__dirname, "index.html"));
const TOKEN = crypto.createHmac("sha256", SECRET).update("ok:" + PASSWORD).digest("hex");

const loginPage = (msg = "") => `<!DOCTYPE html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Sign in</title>
<style>body{font:16px -apple-system,Segoe UI,Roboto,sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;background:#f5f6f8}
form{background:#fff;padding:32px;border-radius:12px;box-shadow:0 2px 12px rgba(0,0,0,.08);width:320px}
h1{font-size:18px;margin:0 0 16px}input{width:100%;padding:10px;margin:8px 0 16px;border:1px solid #ccc;border-radius:8px;font-size:15px;box-sizing:border-box}
button{width:100%;padding:10px;border:0;border-radius:8px;background:#0b57d0;color:#fff;font-size:15px;cursor:pointer}.e{color:#b00020;font-size:14px}</style></head>
<body><form method="POST" action="/login"><h1>AI/LLM Testing course</h1>
<label for="p">Password</label><input id="p" type="password" name="password" autofocus required>
${msg ? `<div class="e">${msg}</div>` : ""}<button type="submit">Open course</button></form></body></html>`;

const safeEq = (a, b) => {
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};
const cookieToken = (req) => {
  const m = (req.headers.cookie || "").match(/(?:^|;\s*)auth=([a-f0-9]+)/);
  return m ? m[1] : "";
};
const send = (res, code, body, headers = {}) => {
  res.writeHead(code, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store",
    "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff", ...headers });
  res.end(body);
};

http.createServer((req, res) => {
  if (!PASSWORD) return send(res, 503, "Site password is not configured yet.");
  const url = req.url.split("?")[0];

  if (req.method === "POST" && url === "/login") {
    let body = "";
    req.on("data", (c) => { body += c; if (body.length > 10000) req.destroy(); });
    req.on("end", () => {
      const pw = new URLSearchParams(body).get("password") || "";
      if (safeEq(pw, PASSWORD)) {
        return send(res, 303, "", { Location: "/",
          "Set-Cookie": `auth=${TOKEN}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=2592000` });
      }
      setTimeout(() => send(res, 401, loginPage("Wrong password. Try again.")), 800);
    });
    return;
  }
  if (url === "/logout") {
    return send(res, 303, "", { Location: "/", "Set-Cookie": "auth=; Path=/; Max-Age=0" });
  }
  if (safeEq(cookieToken(req), TOKEN)) return send(res, 200, PAGE);
  return send(res, 401, loginPage());
}).listen(PORT, () => console.log("Listening on " + PORT));
