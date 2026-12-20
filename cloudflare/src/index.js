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
const CATEGORIES = [
  "Frio e refrigeração",
  "Equipamento de cozinha",
  "Canalização e esgotos",
  "Eletricidade e iluminação",
  "Exaustão e climatização",
  "Gás",
  "Estrutura e acabamentos",
  "Outros",
];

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
    "access-control-allow-methods": "GET,POST,PATCH,OPTIONS",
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
  <main class="box"><h1>Configuração inicial</h1><p class="notice">Use esta página uma vez. Defina um PIN de exatamente 4 dígitos para cada pessoa.</p>
  <form id="setup"><label>Token de configuração<input name="token" type="password" autocomplete="off" required></label>
  ${users.map(user => `<label>${user.name}<input name="${user.id}" type="password" inputmode="numeric" pattern="[0-9]{4}" minlength="4" maxlength="4" autocomplete="new-password" required></label>`).join("")}
  <button type="submit">Criar utilizadores</button></form><p id="result" role="status"></p></main>
  <script>const users=${JSON.stringify(users)};document.querySelector("#setup").addEventListener("submit",async e=>{e.preventDefault();const form=new FormData(e.target);const result=document.querySelector("#result");result.textContent="A configurar…";try{const response=await fetch("/api/bootstrap",{method:"POST",headers:{"Content-Type":"application/json","Authorization":"Bearer "+String(form.get("token")).trim()},body:JSON.stringify({users:users.map(user=>({id:user.id,password:String(form.get(user.id)).trim()}))})});const data=await response.json();if(!response.ok)throw new Error(data.error||"Falha na configuração.");result.textContent="Utilizadores criados. Remova agora o secret BOOTSTRAP_TOKEN do Worker.";e.target.reset()}catch(error){result.textContent=error.message}});</script></html>`;
  return new Response(html, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
}

async function classifyMaintenance(env, restaurant, text) {
  if (!env.AI) throw new Error("Workers AI não está configurado.");
  const result = await env.AI.run("@cf/meta/llama-3.1-8b-instruct", {
    messages: [
      {
        role: "system",
        content: `Classifica pedidos de manutenção de restaurantes. Responde apenas JSON válido, sem Markdown, com estas chaves: title (máximo 90 caracteres), summary (máximo 500), equipment (máximo 80), category (uma destas: ${CATEGORIES.join(", ")}), urgency (normal ou urgente), urgency_reason (máximo 180). Marca urgente apenas quando houver risco de segurança, fuga de gás/água significativa, falha elétrica perigosa ou equipamento essencial que impeça o serviço. Não inventes detalhes; usa "Não identificado" quando necessário.`,
      },
      { role: "user", content: `Restaurante: ${restaurant}\nMensagem: ${text}` },
    ],
    max_tokens: 300,
  });
  let parsed;
  try {
    parsed = JSON.parse(result.response);
  } catch {
    throw new Error("A IA devolveu uma classificação inválida.");
  }
  if (!parsed || typeof parsed !== "object" || typeof parsed.title !== "string" ||
      typeof parsed.summary !== "string" || typeof parsed.equipment !== "string" ||
      !CATEGORIES.includes(parsed.category) ||
      !["normal", "urgente"].includes(parsed.urgency) ||
      typeof parsed.urgency_reason !== "string") {
    throw new Error("A IA devolveu campos de classificação inválidos.");
  }
  return {
    title: parsed.title.slice(0, 90),
    summary: parsed.summary.slice(0, 500),
    equipment: parsed.equipment.slice(0, 80),
    category: parsed.category,
    urgency: parsed.urgency,
    urgency_reason: parsed.urgency_reason.slice(0, 180),
  };
}

async function createTicket(env, { restaurant, text, sourceMessageId = null, senderPhone = null }) {
  if (sourceMessageId) {
    const existing = await env.DB.prepare(
      "SELECT id FROM tickets WHERE source_message_id = ?",
    ).bind(sourceMessageId).first();
    if (existing) return null;
  }
  const classification = await classifyMaintenance(env, restaurant, text);
  const result = await env.DB.prepare(
    `INSERT OR IGNORE INTO tickets
     (source_message_id, restaurant, sender_phone, title, summary, equipment, category,
      urgency, urgency_reason, created_at, original_text)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).bind(
    sourceMessageId,
    restaurant,
    senderPhone,
    classification.title,
    classification.summary,
    classification.equipment,
    classification.category,
    classification.urgency,
    classification.urgency_reason,
    Math.floor(Date.now() / 1000),
    text,
  ).run();
  if (!result.meta.changes) return null;
  return env.DB.prepare("SELECT * FROM tickets WHERE id = ?").bind(result.meta.last_row_id).first();
}

async function whatsappWebhook(request, env) {
  const url = new URL(request.url);
  if (request.method === "GET") {
    const mode = url.searchParams.get("hub.mode");
    const token = url.searchParams.get("hub.verify_token");
    const challenge = url.searchParams.get("hub.challenge");
    if (mode === "subscribe" && env.WHATSAPP_VERIFY_TOKEN &&
        constantTimeEqual(new TextEncoder().encode(token || ""), new TextEncoder().encode(env.WHATSAPP_VERIFY_TOKEN))) {
      return new Response(challenge || "", { headers: { "content-type": "text/plain; charset=utf-8" } });
    }
    return new Response("Não autorizado.", { status: 403 });
  }
  if (request.method !== "POST") return new Response("Método não permitido.", { status: 405 });
  if (!env.META_APP_SECRET || !env.WHATSAPP_PHONE_NUMBER_ID) {
    return json({ error: "Webhook WhatsApp não configurado." }, 503);
  }
  if (Number(request.headers.get("Content-Length")) > 1_000_000) {
    return json({ error: "Pedido demasiado grande." }, 413);
  }
  const rawBody = await request.text();
  const signature = request.headers.get("X-Hub-Signature-256") || "";
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(env.META_APP_SECRET),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const expected = bytesToHex(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(rawBody)));
  const received = signature.match(/^sha256=([0-9a-f]{64})$/i)?.[1] || "";
  if (!received || !constantTimeEqual(new TextEncoder().encode(received.toLowerCase()), new TextEncoder().encode(expected))) {
    return json({ error: "Assinatura inválida." }, 401);
  }
  let payload;
  try {
    payload = JSON.parse(rawBody);
  } catch {
    return json({ error: "JSON inválido." }, 400);
  }
  const messages = (payload.entry || [])
    .flatMap(entry => entry.changes || [])
    .filter(change => change.value?.metadata?.phone_number_id === env.WHATSAPP_PHONE_NUMBER_ID)
    .flatMap(change => (change.value.messages || []).map(message => ({
      message,
      contacts: change.value.contacts || [],
    })));
  for (const { message, contacts } of messages) {
    const text = message.type === "text" ? message.text?.body?.trim() : "";
    if (!text || !message.id || !message.from || message.from.includes("-")) continue;
    const contactName = contacts.find(contact => contact.wa_id === message.from)?.profile?.name;
    const restaurant = typeof contactName === "string" && contactName.trim()
      ? contactName.trim().slice(0, 120)
      : `WhatsApp ${message.from}`;
    try {
      await createTicket(env, {
        restaurant,
        text: text.slice(0, 3000),
        sourceMessageId: message.id,
        senderPhone: message.from.slice(0, 32),
      });
    } catch (error) {
      console.error("WhatsApp ticket processing failed:", error instanceof Error ? error.message : "unknown error");
      return json({ error: "Falha ao classificar a mensagem. A Meta pode tentar novamente." }, 503);
    }
  }
  return json({ received: true });
}

function ticketResponse(ticket) {
  return {
    id: String(ticket.id),
    seq: ticket.id,
    restaurante: ticket.restaurant,
    titulo: ticket.title,
    descricao: ticket.summary,
    resumo: ticket.summary,
    equipamento: ticket.equipment,
    categoria: ticket.category,
    urgencia: ticket.urgency === "urgente" ? "urgente" : "normal",
    motivoUrgencia: ticket.urgency_reason,
    estado: ticket.status,
    tecnicoId: ticket.technician_id,
    tecnicoNome: ticket.technician_name,
    criadoEm: ticket.created_at * 1000,
    aceiteEm: ticket.accepted_at ? ticket.accepted_at * 1000 : null,
    iniciadoEm: ticket.started_at ? ticket.started_at * 1000 : null,
    concluidoEm: ticket.completed_at ? ticket.completed_at * 1000 : null,
    notaFinal: ticket.final_note,
    textoOriginal: ticket.original_text,
  };
}

async function tickets(request, env, cors, user) {
  const url = new URL(request.url);
  if (url.pathname === "/api/tickets" && request.method === "GET") {
    const result = await env.DB.prepare("SELECT * FROM tickets ORDER BY created_at DESC, id DESC").all();
    return json({ tickets: result.results.map(ticketResponse) }, 200, cors);
  }
  if (url.pathname === "/api/tickets" && request.method === "POST") {
    const payload = await readJson(request);
    if (!payload || typeof payload.restaurant !== "string" || typeof payload.text !== "string" ||
        !payload.restaurant.trim() || !payload.text.trim() ||
        payload.restaurant.length > 120 || payload.text.length > 3000) {
      return json({ error: "Restaurante e descrição são obrigatórios (máximo 120 e 3000 caracteres)." }, 400, cors);
    }
    let created;
    try {
      created = await createTicket(env, {
        restaurant: payload.restaurant.trim(),
        text: payload.text.trim(),
      });
    } catch (error) {
      console.error("Manual ticket classification failed:", error instanceof Error ? error.message : "unknown error");
      return json({ error: "Falha ao classificar o pedido com IA. Verifique a configuração e tente novamente." }, 503, cors);
    }
    return json({ ticket: ticketResponse(created) }, 201, cors);
  }
  const match = url.pathname.match(/^\/api\/tickets\/(\d+)$/);
  if (match && request.method === "PATCH") {
    const payload = await readJson(request);
    const status = payload?.status;
    const id = Number(match[1]);
    const current = await env.DB.prepare("SELECT id, status FROM tickets WHERE id = ?").bind(id).first();
    if (!current) return json({ error: "Pedido não encontrado." }, 404, cors);
    let update;
    const now = Math.floor(Date.now() / 1000);
    if (status === "aceite" && current.status === "novo") {
      update = env.DB.prepare(
        "UPDATE tickets SET status = 'aceite', technician_id = ?, technician_name = ?, accepted_at = ? WHERE id = ? AND status = 'novo'",
      ).bind(user.id, user.name, now, id);
    } else if (status === "em_curso" && current.status === "aceite") {
      update = env.DB.prepare("UPDATE tickets SET status = 'em_curso', started_at = ? WHERE id = ? AND status = 'aceite'").bind(now, id);
    } else if (status === "concluido" && ["aceite", "em_curso"].includes(current.status)) {
      if (typeof payload.note !== "string" || !payload.note.trim() || payload.note.length > 1000) {
        return json({ error: "Indique uma nota final (máximo 1000 caracteres)." }, 400, cors);
      }
      update = env.DB.prepare(
        "UPDATE tickets SET status = 'concluido', completed_at = ?, final_note = ? WHERE id = ? AND status = ?",
      ).bind(now, payload.note.trim(), id, current.status);
    } else if (status === "novo" && ["aceite", "em_curso"].includes(current.status)) {
      update = env.DB.prepare(
        "UPDATE tickets SET status = 'novo', technician_id = NULL, technician_name = NULL, accepted_at = NULL, started_at = NULL WHERE id = ? AND status = ?",
      ).bind(id, current.status);
    } else {
      return json({ error: "Transição de estado inválida." }, 409, cors);
    }
    const result = await update.run();
    if (!result.meta.changes) return json({ error: "O pedido foi alterado por outro utilizador. Atualize a lista." }, 409, cors);
    const updated = await env.DB.prepare("SELECT * FROM tickets WHERE id = ?").bind(id).first();
    return json({ ticket: ticketResponse(updated) }, 200, cors);
  }
  return null;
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
  if (url.pathname === "/api/tickets" || url.pathname.startsWith("/api/tickets/")) {
    const user = await authenticatedUser(request, env);
    if (!user) return json({ error: "Não autorizado." }, 401, cors);
    const response = await tickets(request, env, cors, user);
    if (response) return response;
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
