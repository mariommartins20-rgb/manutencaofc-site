const USERS = {
  jose: "Jose",
  nelson: "Nelson",
  paulo: "Paulo",
  mario: "Mario",
  semedo: "Semedo",
  alexandre: "Alexandre",
};

const SESSION_TTL_SECONDS = 60 * 60 * 12;
const PASSWORD_ITERATIONS = 100000;

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", ...headers },
  });
}

function corsHeaders(request, env) {
  const origin = request.headers.get("Origin");
  const workerOrigin = new URL(request.url).origin;
  if (!origin || (origin !== env.APP_ORIGIN && origin !== workerOrigin)) return null;
  return {
    "access-control-allow-origin": origin,
    "access-control-allow-credentials": "true",
    "access-control-allow-headers": "authorization,content-type",
    "access-control-allow-methods": "GET,POST,OPTIONS",
    "vary": "Origin",
  };
}

function bytesToHex(bytes) {
  return Array.from(new Uint8Array(bytes), byte => byte.toString(16).padStart(2, "0")).join("");
}

function hexToBytes(hex) {
  if (!/^(?:[0-9a-f]{2})+$/i.test(hex)) return null;
  return new Uint8Array(hex.match(/.{2}/g).map(byte => parseInt(byte, 16)));
}

function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function digest(value) {
  return bytesToHex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)));
}

async function passwordHash(password, saltHex) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({
    name: "PBKDF2",
    hash: "SHA-256",
    salt: hexToBytes(saltHex),
    iterations: PASSWORD_ITERATIONS,
  }, key, 256);
  return bytesToHex(bits);
}

function randomHex(length) {
  const bytes = crypto.getRandomValues(new Uint8Array(length));
  return bytesToHex(bytes);
}

async function readJson(request) {
  try {
    return await request.json();
  } catch {
    return null;
  }
}

async function authenticatedUser(request, env) {
  const token = request.headers.get("Authorization")?.replace(/^Bearer\s+/i, "");
  if (!token || token.length < 32) return null;
  const tokenHash = await digest(token);
  const result = await env.DB.prepare(
    `SELECT users.id, users.name FROM sessions
     JOIN users ON users.id = sessions.user_id
     WHERE sessions.token_hash = ? AND sessions.expires_at > ?`
  ).bind(tokenHash, Math.floor(Date.now() / 1000)).first();
  return result || null;
}

async function login(request, env, cors) {
  const payload = await readJson(request);
  if (!payload || typeof payload.user !== "string" || typeof payload.password !== "string") {
    return json({ error: "Dados de login inválidos." }, 400, cors);
  }
  const now = Math.floor(Date.now() / 1000);
  const sourceHash = await digest(request.headers.get("CF-Connecting-IP") || "unknown");
  await env.DB.prepare(
    `INSERT INTO login_attempts (source_hash, window_start, attempts) VALUES (?, ?, 1)
     ON CONFLICT(source_hash) DO UPDATE SET
       attempts = CASE WHEN window_start <= ? THEN 1 ELSE attempts + 1 END,
       window_start = CASE WHEN window_start <= ? THEN excluded.window_start ELSE window_start END`
  ).bind(sourceHash, now, now - 900, now - 900).run();
  const attempts = await env.DB.prepare(
    "SELECT attempts FROM login_attempts WHERE source_hash = ?"
  ).bind(sourceHash).first();
  if (attempts?.attempts > 10) return json({ error: "Demasiadas tentativas. Tente novamente mais tarde." }, 429, cors);

  if (!/^\d{4}$/.test(payload.password)) {
    return json({ error: "Utilizador ou palavra-passe inválidos." }, 401, cors);
  }
  const user = await env.DB.prepare(
    "SELECT id, name, salt, password_hash FROM users WHERE id = ?"
  ).bind(payload.user).first();
  const fakeSalt = "00000000000000000000000000000000";
  const calculated = await passwordHash(payload.password, user?.salt || fakeSalt);
  const expected = hexToBytes(user?.password_hash || "");
  const actual = hexToBytes(calculated);
  if (!user || !expected || !actual || !constantTimeEqual(actual, expected)) {
    return json({ error: "Utilizador ou palavra-passe inválidos." }, 401, cors);
  }
  const token = randomHex(32);
  await env.DB.prepare(
    "INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)"
  ).bind(await digest(token), user.id, now + SESSION_TTL_SECONDS, now).run();
  await env.DB.prepare("UPDATE login_attempts SET attempts = 0 WHERE source_hash = ?").bind(sourceHash).run();
  return json({ user: { id: user.id, name: user.name }, token, expiresIn: SESSION_TTL_SECONDS }, 200, cors);
}

async function bootstrap(request, env, cors) {
  const provided = (request.headers.get("Authorization")?.replace(/^Bearer\s+/i, "") || "").trim();
  const expected = (env.BOOTSTRAP_TOKEN || "").trim();
  if (!expected || !constantTimeEqual(
    new TextEncoder().encode(provided),
    new TextEncoder().encode(expected)
  )) {
    return json({ error: "Não autorizado." }, 401, cors);
  }
  let count;
  try {
    count = await env.DB.prepare("SELECT COUNT(*) AS count FROM users").first();
  } catch (error) {
    return json({ error: `Erro na base D1: ${error instanceof Error ? error.message : "falha ao consultar utilizadores"}` }, 500, cors);
  }
  if (count?.count) return json({ error: "A configuração inicial já foi concluída." }, 409, cors);

  const payload = await readJson(request);
  if (!payload || !Array.isArray(payload.users) || payload.users.length !== Object.keys(USERS).length) {
    return json({ error: "É necessário configurar os seis utilizadores." }, 400, cors);
  }
  const submitted = new Map(payload.users.map(user => [user?.id, user?.password]));
  const statements = [];
  const now = Math.floor(Date.now() / 1000);
  for (const [id, name] of Object.entries(USERS)) {
    const password = submitted.get(id);
    if (typeof password !== "string" || !/^\d{4}$/.test(password)) {
      return json({ error: "Cada utilizador precisa de um PIN individual de exatamente 4 dígitos." }, 400, cors);
    }
    const salt = randomHex(16);
    let hash;
    try {
      hash = await passwordHash(password, salt);
    } catch (error) {
      return json({ error: `Erro ao gerar PIN protegido: ${error instanceof Error ? error.message : "falha criptográfica"}` }, 500, cors);
    }
    statements.push(env.DB.prepare(
      "INSERT INTO users (id, name, salt, password_hash, created_at) VALUES (?, ?, ?, ?, ?)"
    ).bind(id, name, salt, hash, now));
  }
  try {
    await env.DB.batch(statements);
  } catch (error) {
    return json({ error: `Erro ao criar utilizadores: ${error instanceof Error ? error.message : "falha no batch D1"}` }, 500, cors);
  }
  return json({ configured: true }, 201, cors);
}

function setupPage() {
  const users = Object.entries(USERS).map(([id, name]) => ({ id, name }));
  const html = `<!doctype html><html lang="pt-BR"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Configuração inicial</title>
  <style>body{font:16px system-ui,sans-serif;background:#edf1f4;color:#17212a;margin:0;padding:24px}.box{max-width:560px;margin:6vh auto;background:white;border:1px solid #d4dde4;border-radius:8px;padding:24px}label{display:grid;gap:6px;margin:14px 0}input{font:inherit;padding:10px;border:1px solid #b8c5cf;border-radius:6px}button{font:inherit;background:#215e87;color:white;border:0;border-radius:6px;padding:10px 16px;cursor:pointer}.notice{color:#8a5a00;background:#faefd4;padding:10px;border-radius:6px}#result{margin-top:14px}</style>
  <main class="box"><h1>Configuração inicial</h1><p class="notice">Use esta página uma vez. Defina um PIN diferente de exatamente 4 dígitos para cada pessoa.</p>
  <form id="setup"><label>Token de configuração<input name="token" type="password" autocomplete="off" required></label>
  ${users.map(user => `<label>${user.name}<input name="${user.id}" type="password" inputmode="numeric" pattern="[0-9]{4}" minlength="4" maxlength="4" autocomplete="new-password" required></label>`).join("")}
  <button type="submit">Criar utilizadores</button></form><p id="result" role="status"></p></main>
  <script>const users=${JSON.stringify(users)};document.querySelector("#setup").addEventListener("submit",async e=>{e.preventDefault();const form=new FormData(e.target);const result=document.querySelector("#result");result.textContent="A configurar…";try{const response=await fetch("/api/bootstrap",{method:"POST",headers:{"Content-Type":"application/json","Authorization":"Bearer "+String(form.get("token")).trim()},body:JSON.stringify({users:users.map(user=>({id:user.id,password:String(form.get(user.id)).trim()}))})});const data=await response.json();if(!response.ok)throw new Error(data.error||"Falha na configuração.");result.textContent="Utilizadores criados. Remova agora o secret BOOTSTRAP_TOKEN do Worker.";e.target.reset()}catch(error){result.textContent=error.message}});</script></html>`;
  return new Response(html, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
}

async function whatsappWebhook(request, env) {
  if (request.method === "GET") {
    const url = new URL(request.url);
    const mode = url.searchParams.get("hub.mode");
    const token = url.searchParams.get("hub.verify_token");
    const challenge = url.searchParams.get("hub.challenge");
    if (mode === "subscribe" && env.WHATSAPP_VERIFY_TOKEN && token === env.WHATSAPP_VERIFY_TOKEN && challenge) {
      return new Response(challenge, { headers: { "content-type": "text/plain" } });
    }
    return new Response("Verificação inválida.", { status: 403 });
  }

  if (request.method !== "POST") return new Response("Método não permitido.", { status: 405 });
  if (!env.META_APP_SECRET) return new Response("Webhook não configurado.", { status: 503 });
  const rawBody = await request.text();
  const supplied = request.headers.get("X-Hub-Signature-256")?.replace(/^sha256=/, "") || "";
  const secretKey = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(env.META_APP_SECRET),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const expected = new Uint8Array(await crypto.subtle.sign("HMAC", secretKey, new TextEncoder().encode(rawBody)));
  const received = hexToBytes(supplied);
  if (!received || !constantTimeEqual(expected, received)) return new Response("Assinatura inválida.", { status: 401 });

  let payload;
  try {
    payload = JSON.parse(rawBody);
  } catch {
    return new Response("JSON inválido.", { status: 400 });
  }

  const contacts = new Map();
  const messages = [];
  for (const entry of payload.entry || []) {
    for (const change of entry.changes || []) {
      const value = change.value || {};
      for (const contact of value.contacts || []) {
        if (contact.wa_id && contact.profile?.name) contacts.set(contact.wa_id, contact.profile.name);
      }
      for (const message of value.messages || []) {
        const groupId = message.group_id || message.groupId || value.group_id || value.group?.id;
        if (!groupId || !message.id) continue;
        const type = typeof message.type === "string" ? message.type : "unknown";
        const body = message.text?.body || message.image?.caption || message.document?.caption || `[${type} recebido]`;
        messages.push({
          id: message.id,
          groupId: String(groupId),
          groupName: String(value.group?.subject || value.group_name || "Grupo WhatsApp"),
          senderId: String(message.from || ""),
          senderName: contacts.get(message.from) || String(message.from || "Utilizador"),
          type,
          body: String(body).slice(0, 4000),
          mediaId: message.image?.id || message.document?.id || message.video?.id || null,
          sentAt: Number(message.timestamp) || Math.floor(Date.now() / 1000),
        });
      }
    }
  }

  if (messages.length) {
    const receivedAt = Math.floor(Date.now() / 1000);
    await env.DB.batch(messages.map(message => env.DB.prepare(
      `INSERT OR IGNORE INTO whatsapp_messages
       (message_id, group_id, group_name, sender_id, sender_name, message_type, body, media_id, sent_at, received_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).bind(
      message.id, message.groupId, message.groupName, message.senderId,
      message.senderName, message.type, message.body, message.mediaId,
      message.sentAt, receivedAt
    )));
  }
  return json({ received: true });
}

async function route(request, env) {
  const url = new URL(request.url);
  if (url.pathname === "/webhooks/whatsapp") return whatsappWebhook(request, env);
  if (url.pathname === "/setup" && request.method === "GET") {
    let count;
    try {
      count = await env.DB.prepare("SELECT COUNT(*) AS count FROM users").first();
    } catch (error) {
      return json({ error: `Erro na base D1: ${error instanceof Error ? error.message : "falha ao consultar utilizadores"}` }, 500);
    }
    return count?.count ? new Response("Not found.", { status: 404 }) : setupPage();
  }
  if (request.method === "OPTIONS") {
    const headers = corsHeaders(request, env);
    return headers
      ? new Response(null, { status: 204, headers })
      : new Response(null, { status: 403 });
  }

  const cors = corsHeaders(request, env);
  if (!cors) return json({ error: "Origem não autorizada." }, 403);
  if (url.pathname === "/api/login" && request.method === "POST") return login(request, env, cors);
  if (url.pathname === "/api/bootstrap" && request.method === "POST") return bootstrap(request, env, cors);
  if (url.pathname === "/api/messages" && request.method === "GET") {
    if (!await authenticatedUser(request, env)) return json({ error: "Sessão inválida ou expirada." }, 401);
    const result = await env.DB.prepare(
      `SELECT message_id AS id, group_id AS groupId, group_name AS groupName,
              sender_id AS senderId, sender_name AS senderName, message_type AS type,
              body, media_id AS mediaId, sent_at AS sentAt
       FROM whatsapp_messages ORDER BY sent_at DESC LIMIT 200`
    ).all();
    return json({ messages: result.results || [] }, 200, cors);
  }
  if (url.pathname === "/api/logout" && request.method === "POST") {
    const token = request.headers.get("Authorization")?.replace(/^Bearer\s+/i, "");
    if (token) await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(await digest(token)).run();
    return json({ loggedOut: true }, 200, cors);
  }
  return json({ error: "Não encontrado." }, 404, cors);
}

export default {
  async fetch(request, env) {
    try {
      return await route(request, env);
    } catch (error) {
      console.error("Worker request failed:", error instanceof Error ? error.message : "unknown error");
      return json({ error: "Erro interno do serviço." }, 500);
    }
  },
};
