const origin = 'https://dotway.arionkrstic.dev';
const safe = {
  'cache-control': 'no-store', 'referrer-policy': 'no-referrer',
  'content-security-policy': "default-src 'none'; frame-ancestors 'none'; sandbox",
  'x-content-type-options': 'nosniff',
};
const fail = status => new Response(null, {status, headers: safe});

const metadata = '/.well-known/oauth-protected-resource';
const scopes_supported = ['events:read', 'messages:reply', 'agents:act'];
const challenge = 'Bearer resource_metadata="' + origin + metadata + '/mcp", scope="events:read messages:reply"';
const deviceId = /^[a-f0-9]{64}$/;
const bearerToken = /^Bearer ([a-f0-9]{64})\.([A-Za-z0-9_-]{43})$/;
const jsonContentType = /^application\/json(?:\s*;\s*charset\s*=\s*(?:utf-8|"utf-8"))?$/i;
const enrolled = (env, id) => env.ENROLLMENT === 'open' || Boolean(env.ENROLLMENT?.split(',').includes(id));

async function sha256Hex(value) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), n => n.toString(16).padStart(2, '0')).join('');
}

function discovery(path) {
  if (path === metadata || path === metadata + '/mcp')
    return Response.json({resource:origin+'/mcp', authorization_servers:[origin], scopes_supported}, {headers:safe});
  if (path === '/.well-known/oauth-authorization-server') return Response.json({
    issuer:origin, authorization_response_iss_parameter_supported:true,
    authorization_endpoint:origin+'/authorize', token_endpoint:origin+'/token', scopes_supported,
    response_types_supported:['code'], grant_types_supported:['authorization_code','refresh_token'],
    token_endpoint_auth_methods_supported:['client_secret_post','client_secret_basic'],
    code_challenge_methods_supported:['S256'],
  }, {headers:safe});
}

function client(params, auth, token) {
  if (new Set(params.keys()).size !== [...params].length) return;
  if (auth !== undefined) {
    if (!token || params.has('client_id') || params.has('client_secret') || !/^Basic [A-Za-z0-9+/]+=*$/.test(auth)) return;
    try {
      const decoded = atob(auth.slice(6));
      if (btoa(decoded) === auth.slice(6)) return /^([a-f0-9]{64}):.+$/.exec(decoded)?.[1];
    } catch { return; }
    return;
  }
  if (token ? !params.get('client_secret') : params.has('client_secret')) return;
  return params.get('client_id');
}

function validJsonDepth(text, max = 64) {
  let depth = 0, inString = false, escaped = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inString) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inString = false;
    } else if (ch === '"') inString = true;
    else if (ch === '{' || ch === '[') {
      if (++depth > max) return false;
    } else if (ch === '}' || ch === ']') depth--;
  }
  return true;
}

async function readBody(stream) {
  let size = 0, text = '';
  const decoder = new TextDecoder('utf-8', {fatal:true});
  if (stream) for await (const part of stream) {
    size += part.byteLength;
    if (size > 131072) return null;
    text += decoder.decode(part, {stream:true});
  }
  return text + decoder.decode();
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const {pathname, search} = url;
    if (url.origin !== origin || search.length > 8192 || (search && pathname !== '/authorize')) return fail(404);
    const key = req.headers.get('cf-connecting-ip') || 'local';
    if (!(await env.LIMIT.limit({key})).success) return fail(429);
    const get = req.method === 'GET', post = req.method === 'POST';
    const transport = get && pathname.match(/^\/d\/([a-f0-9]{64})\/(connect|\.well-known\/dotbridge-[\w-]{43})$/);
    const path = transport ? '/' + transport[2] : pathname;
    const upgrade = req.headers.get('upgrade');
    if (upgrade !== null && !transport) return fail(400);
    if (get && !search) {
      const info = discovery(path);
      if (info) return info;
    }
    if (get && path === '/agent/mcp') return new Response(null, {status:405, headers:{...safe, allow:'POST'}});
    if (!transport && !(get && path === '/authorize') && !(post && ['/token','/mcp','/agent/mcp'].includes(path))) return fail(404);
    const headers = {};
    for (const name of ['content-type','authorization','origin']) {
      const value = req.headers.get(name);
      if (value === null) continue;
      if (value.length > 4096 || value.includes(',')) return fail(400);
      headers[name] = value;
    }
    const auth = headers.authorization;
    let device, body = '';
    if (transport) {
      device = transport[1];
      if (path !== '/connect' && (upgrade !== null || auth !== undefined)) return fail(400);
    } else if (path === '/mcp') {
      const match = typeof auth === 'string' ? bearerToken.exec(auth) : null;
      if (!match) return new Response(null, {status:401, headers:{...safe,'www-authenticate':challenge}});
      device = match[1];
      headers.authorization = 'Bearer ' + match[2];
    } else if (path === '/agent/mcp') {
      if (headers.origin !== undefined) return fail(403);
      const match = typeof auth === 'string' ? bearerToken.exec(auth) : null;
      if (!match) return fail(401);
      device = match[1];
      headers.authorization = 'Bearer ' + match[2];
    }
    if (path === '/agent/mcp') {
      if (!enrolled(env, device)) return fail(403);
      if (await sha256Hex(headers.authorization.slice(7)) === device) return fail(401);
      if (typeof headers['content-type'] !== 'string' || !jsonContentType.test(headers['content-type'])) return fail(415);
      try { body = await readBody(req.body); } catch { return fail(400); }
      if (body === null) return fail(413);
      if (!validJsonDepth(body)) return fail(400);
      let parsed;
      try { parsed = JSON.parse(body); } catch { return fail(400); }
      if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) return fail(400);
    } else if (post) {
      try { body = await readBody(req.body); } catch { return fail(400); }
      if (body === null) return fail(413);
    }
    if (!device) {
      if (post && (!/^application\/x-www-form-urlencoded(?:;|$)/i.test(headers['content-type']) || body.startsWith('?'))) return fail(400);
      device = client(post ? new URLSearchParams(body) : url.searchParams, auth, post);
      if (!deviceId.test(device)) return fail(400);
    }
    if (!enrolled(env, device)) return fail(403);
    const stub = () => env.DEVICES.get(env.DEVICES.idFromName(device));
    if (path === '/connect') {
      const token = /^Device ([\w-]{43})$/.exec(auth)?.[1];
      if (upgrade?.toLowerCase() !== 'websocket' || !token || req.headers.has('origin')) return fail(403);
      if (await sha256Hex(token) !== device) return fail(403);
      return stub().fetch('https://device/connect', {headers:{Upgrade:'websocket'}});
    }
    return stub().fetch('https://device/request', {
      method:'POST', redirect:'manual', body:JSON.stringify({device, path:path+search, method:req.method, headers, body}),
    });
  },
};

// Never serve device-selected content types, cookies, arbitrary redirects or authentication challenges.
function response(frame, {status, body, headers}) {
  if (!Number.isInteger(status) || typeof body !== 'string' || body.length > 524288) return fail(502);
  const out = {...safe, 'content-type':frame.path.startsWith('/.well-known/dotbridge-') ? 'text/plain' : 'application/json'};
  if (status === 303) {
    const request = new URL(frame.path, origin);
    const callback = request.searchParams.get('redirect_uri');
    const result = new URL(headers.location);
    if (request.pathname !== '/authorize' || !/^https:\/\/chatgpt\.com\/(connector_platform_oauth_redirect|connector\/oauth\/[\w.~\-]+)$/.test(callback)
        || result.href.split('?')[0] !== callback || result.href.includes('#') || !request.searchParams.get('state')
        || [...result.searchParams].length !== 3 || !(result.searchParams.get('code') || result.searchParams.get('error') === 'access_denied')
        || result.searchParams.getAll('iss').length !== 1 || result.searchParams.get('iss') !== origin
        || result.searchParams.getAll('state').length !== 1 || result.searchParams.get('state') !== request.searchParams.get('state')) return fail(502);
    out.location = result.href;
  } else if (![200,202].includes(status) && (status < 400 || status > 599)) return fail(502);
  if (frame.path === '/agent/mcp' && status === 202 && body === '') return new Response(null, {status:202, headers:safe});
  if (status === 401 && frame.path === '/mcp') out['www-authenticate'] = challenge;
  if (frame.path === '/token' && status < 300) {
    const token = JSON.parse(body);
    if (status !== 200 || typeof token?.access_token !== 'string' || !/^[\w-]{43}$/.test(token.access_token)) return fail(502);
    token.access_token = frame.device + '.' + token.access_token;
    body = JSON.stringify(token);
  }
  return new Response(body, {status, headers:out});
}

export class Device {
  constructor(ctx) {
    this.ctx = ctx;
    this.pending = new Map();
  }
  async fetch(req) {
    if (req.headers.has('upgrade')) {
      if (this.ctx.getWebSockets().length) return fail(409);
      const [client, server] = Object.values(new WebSocketPair());
      this.ctx.acceptWebSocket(server);
      return new Response(null, {status:101, webSocket:client});
    }
    const frame = await req.json();
    const [ws] = this.ctx.getWebSockets();
    if (!ws || ws.readyState !== WebSocket.OPEN) return fail(503);
    if (this.pending.size >= 16) return fail(429);
    const id = crypto.randomUUID();
    return new Promise(resolve => {
      const timer = setTimeout(() => finish(fail(504)), 55000);
      const finish = r => {
        clearTimeout(timer);
        this.pending.delete(id);
        resolve(r);
      };
      this.pending.set(id, {ws, frame, finish});
      try { ws.send(JSON.stringify({...frame, id})); } catch { finish(fail(503)); }
    });
  }
  webSocketMessage(ws, message) {
    if (typeof message !== 'string' || message.length > 1048576) return ws.close(1009, 'size');
    let reply;
    try { reply = JSON.parse(message); } catch { return ws.close(1003, 'format'); }
    const job = this.pending.get(reply?.id);
    if (job?.ws !== ws) return;
    try { job.finish(response(job.frame, reply)); } catch { job.finish(fail(502)); }
  }
  webSocketClose(ws) {
    for (const job of this.pending.values()) if (job.ws === ws) job.finish(fail(503));
    ws.close(1000);
  }
  webSocketError(ws) { this.webSocketClose(ws); }
}
