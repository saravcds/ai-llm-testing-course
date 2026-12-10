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
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Sign in · AI/LLM Testing course</title>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600;800&display=swap" rel="stylesheet">
<style>*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;font:16px Inter,system-ui,sans-serif;color:#fff;
background:radial-gradient(800px 400px at 80% 0,#3b2a8a,transparent 60%),radial-gradient(600px 400px at 0 100%,#0f4c5c,transparent 60%),#0b1020}
body:before{content:"";position:fixed;inset:0;background-image:linear-gradient(#ffffff0d 1px,transparent 1px),linear-gradient(90deg,#ffffff0d 1px,transparent 1px);background-size:36px 36px}
form{position:relative;width:min(380px,90vw);background:#ffffff0f;border:1px solid #ffffff22;border-radius:22px;padding:34px;backdrop-filter:blur(10px)}
.logo{width:48px;height:48px;border-radius:14px;background:linear-gradient(135deg,#8b5cf6,#3b82f6);display:grid;place-items:center;font-weight:800;margin-bottom:16px}
h1{font-size:22px;margin:0 0 4px}p{color:#94a3b8;margin:0 0 22px;font-size:14px}label{font-size:13px;color:#cbd5e1}
input{width:100%;padding:12px 14px;margin:8px 0 16px;border:1px solid #334155;border-radius:12px;background:#0b1020;color:#fff;font-size:15px}
input:focus{outline:2px solid #8b5cf6;border-color:transparent}button{width:100%;padding:12px;border:0;border-radius:12px;background:linear-gradient(90deg,#8b5cf6,#3b82f6);color:#fff;font:600 15px Inter;cursor:pointer}
.e{color:#fda4af;font-size:14px;margin:-6px 0 12px}</style></head>
<body><form method="POST" action="/login"><div class="logo">AI</div><h1>AI/LLM Testing &amp; Data Quality</h1><p>Expert training course · sign in to continue</p>
<label for="p">Password</label><input id="p" type="password" name="password" autofocus required>
${msg ? `<div class="e">${msg}</div>` : ""}<button type="submit">Open course →</button></form></body></html>`;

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
