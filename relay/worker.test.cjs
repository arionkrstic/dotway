const { test } = require('node:test');
const assert = require('node:assert/strict');
const { createHash, randomBytes } = require('node:crypto');
const { Miniflare } = require('miniflare');
const path = require('node:path');
const root = 'https://dotway.arionkrstic.dev';
const device = () => {
  const key = randomBytes(32).toString('base64url');
  const id = createHash('sha256').update(key).digest('hex');
  return { key, id, token:randomBytes(32).toString('base64url'), agentSecret:randomBytes(32).toString('base64url'), path: `/d/${id}` };
};
const a = device(), b = device();
const options = {
  host: '127.0.0.1', port: 0, modules: true, compatibilityDate: '2026-03-01',
  scriptPath: path.join(__dirname, 'worker.mjs'),
  durableObjects: { DEVICES: { className: 'Device', useSQLite: true } },
  ratelimits: { LIMIT: { namespace_id:'1001', simple: { limit: 120, period: 60 } } },
  bindings: { ENROLLMENT: 'open' },
};
function fixture(t, config = {}) {
  const mf = new Miniflare({ ...options, ...config });
  t.after(() => mf.dispose());
  const send = (url, init) => mf.dispatchFetch(root + url, { redirect: 'manual', ...init });
  const connect = (d, key = d.key) => send(d.path + '/connect', {
    headers: { Upgrade: 'websocket', Authorization: `Device ${key}` }
  });
  async function attach(d) {
    const r = await connect(d);
    assert.equal(r.status, 101);
    r.webSocket.accept();
    return r.webSocket;
  }
  return { send, connect, attach };
}
const next = ws => new Promise(resolve => ws.addEventListener('message', e => resolve(JSON.parse(e.data)), { once: true }));
const post = body => ({ method:'POST', headers: { 'content-type':'application/json', cookie:'ignore', 'x-forwarded-user':'ignore' }, body });
const reply = (ws, id, body, status=200, headers={}) => ws.send(JSON.stringify({id, status, body, headers}));

test('closed unless enabled', async t => {
  const { connect } = fixture(t, { bindings:{} });
  assert.equal((await connect(a)).status, 403);
});

const callback = 'https://chatgpt.com/connector/oauth/test';
const authorize = '/authorize?' + new URLSearchParams({client_id:a.id, redirect_uri:callback, state:'s+1', resource:root+'/mcp'});
const challenge = `Bearer resource_metadata="${root}/.well-known/oauth-protected-resource/mcp", scope="events:read messages:reply"`;
function mcp(d, body='{}', token=d.token) {
  const init = post(body);
  init.headers.authorization = `Bearer ${d.id}.${token}`;
  return init;
}
const basic = 'Basic ' + Buffer.from(a.id+':secret').toString('base64');
const form = (body, authorization) => ({method:'POST', body, headers:{
  'content-type':'application/x-www-form-urlencoded', ...(authorization && {authorization})
}});

test('static discovery and challenge without enrollment', async t => {
  const {send} = fixture(t, {bindings:{}});
  const scopes = ['events:read','messages:reply','agents:act'];
  for (const suffix of ['', '/mcp']) {
    const res = await send('/.well-known/oauth-protected-resource'+suffix);
    assert.deepEqual(await res.json(), {resource:root+'/mcp',authorization_servers:[root],scopes_supported:scopes});
  }
  const issuer = await (await send('/.well-known/oauth-authorization-server')).json();
  assert.equal(issuer.issuer,root);
  assert.deepEqual(issuer.scopes_supported,scopes);
  assert.equal(issuer.token_endpoint,root+'/token');
  assert.equal(issuer.authorization_endpoint,root+'/authorize');
  for (const authorization of ['', 'Bearer '+a.key, 'Bearer '+a.id+'.bad']) {
    const r = await send('/mcp',{method:'POST',headers:{authorization}});
    assert.equal(r.status,401);
    assert.equal(r.headers.get('www-authenticate'),challenge);
  }
  assert.equal((await send('/mcp',mcp(a))).status,403);
});

test('reject mixed, duplicate and malformed credentials before routing', async t => {
  const {send} = fixture(t);
  const pair = 'client_id='+a.id+'&client_secret=test';
  for (const init of [form(pair,basic),form('client_id='+a.id,basic),form('client_secret=x',basic),
    form(pair+'&client_%69d='+b.id),form(pair+'&client_secret=x'),form('',basic+', '+basic),
    form('', 'Basic !'),form('client_id='+ 'A'.repeat(64)+'&client_secret=x'),form('client_id='+a.id)]) {
    assert.equal((await send('/token',init)).status,400);
  }
  // Legacy 43-character client IDs cannot identify a shared relay device.
  const wrong = '/authorize?response_type=code&client_id='+'Z'.repeat(43)+'&redirect_uri=https%3A%2F%2Fchatgpt.com%2Fconnector_platform_oauth_redirect';
  assert.equal((await send(wrong)).status,400);
  assert.equal((await send(authorize+'&client_id='+a.id)).status,400);
  assert.equal((await send(authorize,{headers:{authorization:basic}})).status,400);
});

test('proof, OAuth redirects, Basic and form routing, wrong device bearer', {timeout:12000}, async t => {
  const {send,attach} = fixture(t);
  const x = await attach(a), y = await attach(b);
  const proof = '/.well-known/dotbridge-'+b.key;
  const incoming = next(x), response = send(a.path+proof);
  const frame = await incoming;
  assert.equal(frame.path,proof);
  reply(x,frame.id,'proof');
  assert.equal(await (await response).text(),'proof');
  const location = callback+'?'+new URLSearchParams({iss:root,state:'s+1',code:'ok'});
  for (const url of [location,location+'&state=x',location.replace('iss=', 'iss=bad'),location+'#fragment']) {
    const auth = next(x), result = send(authorize);
    const request = await auth;
    assert.equal(request.path,authorize);
    reply(x,request.id,'',303,{location:url});
    assert.equal((await result).status,url===location?303:502);
  }
  for (const [ws,d,init] of [[x,a,form('grant_type=refresh_token',basic)],
    [y,b,form('client_id='+b.id+'&client_secret=other&grant_type=authorization_code')]]) {
    const event = next(ws), result = send('/token',init);
    const request = await event;
    assert.equal(request.body,init.body);
    assert.equal(request.headers.authorization,init.headers.authorization);
    reply(ws,request.id,JSON.stringify({access_token:d.token,refresh_token:'unchanged'}));
    assert.deepEqual(await (await result).json(),{access_token:d.id+'.'+d.token,refresh_token:'unchanged'});
  }
  const event = next(y), result = send('/mcp',mcp(b,'{}',a.token));
  const wrong = await event;
  assert.equal(wrong.headers.authorization,'Bearer '+a.token);
  reply(y,wrong.id,'',401);
  assert.equal((await result).headers.get('www-authenticate'),challenge);
  x.close(); y.close();
});

test('device attachment requires its own key, refuses duplicates and only exposes the protocol', async t => {
  const { connect, send, attach } = fixture(t);
  assert.equal((await connect(a, b.key)).status, 403);
  assert.equal((await send('/mcp',mcp(a))).status,503);
  assert.equal((await send(a.path+'/mcp',mcp(a))).status,404);
  assert.equal((await send(a.path+'/token',form('',basic))).status,404);
  const duplicate = mcp(a);
  duplicate.headers.authorization += ', Bearer '+b.id+'.'+b.token;
  assert.equal((await send('/mcp',duplicate)).status,400);
  const ws = await attach(a);
  assert.equal((await connect(a)).status,409);
  for (const url of [a.path+'/mcp',a.path+'/authorize',a.path+'/token','/.well-known/oauth-authorization-server'+a.path,'/.well-known/oauth-protected-resource'+a.path+'/mcp',a.path+'/admin',a.path+'/mcp?target=other',a.path+'/connect?key=anything']) {
    assert.equal((await send(url)).status,404);
  }
  assert.equal((await send('/mcp',mcp(a,'z'.repeat(131073)))).status,413);
  ws.close();
});

function agentMcp(d, body='{"jsonrpc":"2.0","id":1,"method":"tools/list"}', secret=d.agentSecret, headers={}) {
  return {
    method:'POST',
    headers: {
      'content-type':'application/json',
      authorization:`Bearer ${d.id}.${secret}`,
      ...headers,
    },
    body,
  };
}

test('two devices, concurrent requests, crossed and stale replies, disconnect with a pending request', {timeout:12000}, async t => {
  const { attach, send } = fixture(t);
  const x = await attach(a), y = await attach(b);
  const mx = next(x), my = next(y);
  const one = send('/mcp',mcp(a,'{"a":1}'));
  const two = send('/mcp',mcp(b,'{"b":2}'));
  const [p,q] = await Promise.all([mx,my]);
  assert.equal(p.body,'{"a":1}'); assert.equal(q.body,'{"b":2}');
  assert.deepEqual(p.headers,{'content-type':'application/json',authorization:`Bearer ${a.token}`});
  assert.equal(p.path,'/mcp'); assert.equal(p.device,a.id);
  reply(y,p.id,'crossed'); reply(x,q.id,'crossed');
  reply(y,q.id,'{}'); reply(x,p.id,'[]',200,{'set-cookie':'bad','content-type':'text/html'});
  const response = await one;
  assert.equal(await response.text(),'[]'); assert.equal(await (await two).text(),'{}');
  assert.equal(response.headers.get('set-cookie'),null);
  assert.notEqual(response.headers.get('content-type'),'text/html');
  assert.equal(response.headers.get('cache-control'),'no-store');
  const auth = next(x);
  const redirect = send(authorize);
  reply(x,p.id,'stale');
  reply(x,(await auth).id,'',303,{location:'https://example.org/'});
  assert.equal((await redirect).status,502);
  const incoming = next(x);
  const pending = send('/mcp',mcp(a));
  assert.equal((await incoming).path,'/mcp');
  x.close(); assert.equal((await pending).status,503); y.close();
});

test('agent mcp strips device, forwards raw secret, preserves 200 and 202 notifications, and strips backend headers', {timeout:12000}, async t => {
  const { attach, send } = fixture(t);
  const x = await attach(a);
  const payload = JSON.stringify({ jsonrpc:'2.0', id:7, method:'tools/list' });
  const incoming = next(x);
  const resPromise = send('/agent/mcp', agentMcp(a, payload, a.agentSecret, {
    'content-type':'application/json; charset=UTF-8',
    cookie:'ignore',
    'x-forwarded-user':'ignore',
  }));
  const frame = await incoming;
  assert.equal(frame.device, a.id);
  assert.equal(frame.path, '/agent/mcp');
  assert.equal(frame.method, 'POST');
  assert.deepEqual(frame.headers, {
    'content-type':'application/json; charset=UTF-8',
    authorization:`Bearer ${a.agentSecret}`,
  });
  assert.equal(frame.body, payload);
  const replyBody = JSON.stringify({ jsonrpc:'2.0', id:7, result:{ tools:[] } });
  reply(x, frame.id, replyBody, 200, {
    'set-cookie':'bad=1',
    'content-type':'text/html',
    'www-authenticate':challenge,
    'access-control-allow-origin':'*',
  });
  const res = await resPromise;
  assert.equal(res.status, 200);
  assert.equal(await res.text(), replyBody);
  assert.equal(res.headers.get('content-type'), 'application/json');
  assert.equal(res.headers.get('set-cookie'), null);
  assert.equal(res.headers.get('www-authenticate'), null);
  assert.equal(res.headers.get('access-control-allow-origin'), null);
  assert.equal(res.headers.get('cache-control'), 'no-store');
  assert.equal(res.headers.get('referrer-policy'), 'no-referrer');
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff');

  // Quoted charset=utf-8 and empty 202 notification.
  const notifyBody = JSON.stringify({ jsonrpc:'2.0', method:'notifications/initialized' });
  const notifyIn = next(x);
  const notifyResP = send('/agent/mcp', agentMcp(a, notifyBody, a.agentSecret, {
    'content-type':'application/json; charset="utf-8"',
  }));
  const notifyFrame = await notifyIn;
  assert.equal(notifyFrame.path, '/agent/mcp');
  assert.equal(notifyFrame.body, notifyBody);
  reply(x, notifyFrame.id, '', 202, { 'www-authenticate':challenge, 'set-cookie':'bad=1' });
  const notifyRes = await notifyResP;
  assert.equal(notifyRes.status, 202);
  assert.equal(await notifyRes.text(), '');
  assert.equal(notifyRes.headers.get('content-type'), null);
  assert.equal(notifyRes.headers.get('www-authenticate'), null);
  assert.equal(notifyRes.headers.get('set-cookie'), null);
  assert.equal(notifyRes.headers.get('cache-control'), 'no-store');

  // Non-empty 202 body is also preserved.
  const notifyIn2 = next(x);
  const notifyResP2 = send('/agent/mcp', agentMcp(a, notifyBody));
  const notifyFrame2 = await notifyIn2;
  reply(x, notifyFrame2.id, '{"ok":true}', 202);
  const notifyRes2 = await notifyResP2;
  assert.equal(notifyRes2.status, 202);
  assert.equal(await notifyRes2.text(), '{"ok":true}');
  assert.equal(notifyRes2.headers.get('content-type'), 'application/json');

  // Backend 401 returns 401 with NO OAuth www-authenticate challenge.
  const unauthIn = next(x);
  const unauthResP = send('/agent/mcp', agentMcp(a, payload, a.token));
  const unauthFrame = await unauthIn;
  assert.equal(unauthFrame.headers.authorization, `Bearer ${a.token}`);
  reply(x, unauthFrame.id, '', 401, { 'www-authenticate':challenge });
  const unauthRes = await unauthResP;
  assert.equal(unauthRes.status, 401);
  assert.equal(unauthRes.headers.get('www-authenticate'), null);
  assert.equal(await unauthRes.text(), '');

  // Disallowed backend statuses (303 redirect, 204, 201) fail closed with 502.
  for (const [status, headers] of [[303, { location:'https://example.org/' }], [204, {}], [201, {}]]) {
    const badIn = next(x);
    const badP = send('/agent/mcp', agentMcp(a, payload));
    reply(x, (await badIn).id, '', status, headers);
    const badRes = await badP;
    assert.equal(badRes.status, 502);
    assert.equal(badRes.headers.get('location'), null);
  }
  x.close();
});

test('agent mcp returns 405 on GET, rejects non-POST methods, and has no OAuth crossover or subpaths', async t => {
  const { send } = fixture(t, { bindings:{} });
  for (const headers of [{}, { authorization:`Bearer ${a.id}.${a.agentSecret}` }, { origin:'https://evil.example' }]) {
    const r = await send('/agent/mcp', { method:'GET', headers });
    assert.equal(r.status, 405);
    assert.equal(r.headers.get('allow'), 'POST');
    assert.equal(r.headers.get('www-authenticate'), null);
    assert.equal(r.headers.get('cache-control'), 'no-store');
    assert.equal(await r.text(), '');
  }
  assert.equal((await send('/agent/mcp', { method:'GET', headers:{ upgrade:'websocket' } })).status, 400);
  for (const method of ['PUT', 'DELETE', 'PATCH', 'OPTIONS', 'HEAD']) {
    const r = await send('/agent/mcp', { method });
    assert.equal(r.status, 404);
    assert.equal(r.headers.get('access-control-allow-origin'), null);
  }
  for (const url of [
    '/agent/mcp?x=1',
    '/agent/mcp/',
    '/agent/mcp/extra',
    '/AGENT/MCP',
    '/agent/%6dcp',
    a.path + '/agent/mcp',
    '/.well-known/oauth-protected-resource/agent/mcp',
    '/.well-known/oauth-authorization-server/agent/mcp',
    '/agent/mcp/.well-known/oauth-protected-resource',
  ]) {
    assert.equal((await send(url)).status, 404);
    assert.equal((await send(url, agentMcp(a))).status, 404);
  }
  const asMeta = await (await send('/.well-known/oauth-authorization-server')).text();
  assert.equal(asMeta.includes('/agent/mcp'), false);
  const prMeta = await (await send('/.well-known/oauth-protected-resource')).text();
  assert.equal(prMeta.includes('/agent/mcp'), false);
  // Enrollment closed still returns 403 without www-authenticate.
  const closed = await send('/agent/mcp', agentMcp(a));
  assert.equal(closed.status, 403);
  assert.equal(closed.headers.get('www-authenticate'), null);
});

test('agent mcp rejects bad bearer formats, relay device key, origin, malformed requests, and keeps secrets out of responses', {timeout:12000}, async t => {
  const { send, attach } = fixture(t);
  const x = await attach(a);

  // Missing or malformed bearer tokens return 401 with no www-authenticate.
  const badAuths = [
    undefined,
    '',
    `Bearer ${a.agentSecret}`,
    `Bearer ${a.id}.bad`,
    `Bearer ${a.id}.${a.agentSecret.slice(0, 42)}`,
    `Bearer ${a.id}.${a.agentSecret}x`,
    `Bearer ${a.id.toUpperCase()}.${a.agentSecret}`,
    `Bearer ${a.id}.${'A'.repeat(42)}=`,
    `Bearer ${a.id}.${'A'.repeat(42)}+`,
    `Bearer ${a.id}.${'A'.repeat(42)}/`,
    `Bearer ${a.id}.${'A'.repeat(42)}.`,
    `Bearer ${a.id}.${'A'.repeat(20)} ${'A'.repeat(22)}`,
    `bearer ${a.id}.${a.agentSecret}`,
    `Bearer  ${a.id}.${a.agentSecret}`,
    `Basic ${Buffer.from(a.id + ':' + a.agentSecret).toString('base64')}`,
    `Device ${a.key}`,
    `Bearer ${a.id}.${a.key}`,
  ];
  for (const auth of badAuths) {
    const headers = { 'content-type':'application/json' };
    if (auth !== undefined) headers.authorization = auth;
    const r = await send('/agent/mcp', { method:'POST', headers, body:'{}' });
    assert.equal(r.status, 401, `expected 401 for auth=${String(auth)}`);
    assert.equal(r.headers.get('www-authenticate'), null);
    const text = await r.text();
    assert.equal(text, '');
    assert.equal(text.includes(a.agentSecret), false);
    assert.equal(text.includes(a.key), false);
  }
  // Duplicate/oversized Authorization returns 400 with no www-authenticate.
  const dup = await send('/agent/mcp', agentMcp(a, '{}', a.agentSecret, {
    authorization:`Bearer ${a.id}.${a.agentSecret}, Bearer ${b.id}.${b.agentSecret}`,
  }));
  assert.equal(dup.status, 400);
  assert.equal(dup.headers.get('www-authenticate'), null);
  assert.equal((await send('/agent/mcp', agentMcp(a, '{}', a.agentSecret, {
    authorization:`Bearer ${a.id}.${a.agentSecret}${'x'.repeat(4096)}`,
  }))).status, 400);

  // Any Origin header is rejected with 403 and no www-authenticate.
  // (Empty Origin headers are dropped by workerd before fetch; covered directly below.)
  for (const originHeader of [
    'https://evil.example',
    'https://chatgpt.com',
    root,
    'null',
  ]) {
    const r = await send('/agent/mcp', agentMcp(a, '{}', a.agentSecret, { origin:originHeader }));
    assert.equal(r.status, 403, `expected 403 for origin=${JSON.stringify(originHeader)}`);
    assert.equal(r.headers.get('www-authenticate'), null);
    assert.equal(r.headers.get('access-control-allow-origin'), null);
    assert.equal(await r.text(), '');
  }

  // Upgrade header on POST /agent/mcp is tested directly below (undici forbids Upgrade on POST).

  // Missing or non-JSON content-type is rejected with 415.
  for (const ct of [
    undefined,
    '',
    'text/plain',
    'application/x-www-form-urlencoded',
    'application/json-patch+json',
    'application/json; charset=latin1',
    'application/json; charset=utf-16',
    'application/json; charset=utf-8; extra=1',
    'application/json;',
    'application/json; charset="utf-8',
  ]) {
    const init = agentMcp(a, '{}');
    if (ct === undefined) delete init.headers['content-type'];
    else init.headers['content-type'] = ct;
    const r = await send('/agent/mcp', init);
    assert.equal(r.status, 415, `expected 415 for content-type=${String(ct)}`);
    assert.equal(r.headers.get('www-authenticate'), null);
    assert.equal(await r.text(), '');
  }

  // Malformed JSON / non-object JSON / invalid UTF-8 rejected with 400.
  for (const badBody of ['', '{bad', 'null', '[]', '123', '"str"', 'true', '{"a":'.repeat(4000) + '1' + '}'.repeat(4000)]) {
    const r = await send('/agent/mcp', agentMcp(a, badBody));
    assert.equal(r.status, 400, `expected 400 for body=${badBody.slice(0, 24)}`);
    assert.equal(r.headers.get('www-authenticate'), null);
    assert.equal(await r.text(), '');
  }
  const invalidUtf8 = new Uint8Array([0x7b, 0x22, 0xff, 0x22, 0x3a, 0x31, 0x7d]);
  assert.equal((await send('/agent/mcp', agentMcp(a, invalidUtf8))).status, 400);

  // Exact 131072-byte body passes; 131073 ASCII, 131073 multibyte UTF-8, and streaming overflow return 413.
  const exactPrefix = '{"pad":"';
  const exactSuffix = '"}';
  const exactBody = exactPrefix + 'a'.repeat(131072 - exactPrefix.length - exactSuffix.length) + exactSuffix;
  assert.equal(Buffer.byteLength(exactBody, 'utf8'), 131072);
  const exactIn = next(x);
  const exactResP = send('/agent/mcp', agentMcp(a, exactBody));
  const exactFrame = await exactIn;
  assert.equal(exactFrame.body, exactBody);
  reply(x, exactFrame.id, '{"ok":true}');
  assert.equal((await exactResP).status, 200);

  const overBody = exactPrefix + 'a'.repeat(131073 - exactPrefix.length - exactSuffix.length) + exactSuffix;
  assert.equal((await send('/agent/mcp', agentMcp(a, overBody))).status, 413);

  // 2-byte UTF-8 char 'é': 65532 chars * 2 + 10 overhead = 131074 bytes (< 131072 JS string length).
  const multiBody = exactPrefix + 'é'.repeat(65532) + exactSuffix;
  assert.ok(multiBody.length < 131072 && Buffer.byteLength(multiBody, 'utf8') > 131072);
  assert.equal((await send('/agent/mcp', agentMcp(a, multiBody))).status, 413);

  const enc = new TextEncoder();
  const stream = new ReadableStream({
    start(controller) {
      controller.enqueue(enc.encode(exactPrefix));
      controller.enqueue(enc.encode('a'.repeat(70000)));
      controller.enqueue(enc.encode('a'.repeat(70000)));
      controller.enqueue(enc.encode(exactSuffix));
      controller.close();
    },
  });
  const streamRes = await send('/agent/mcp', { ...agentMcp(a, stream), duplex:'half' });
  assert.equal(streamRes.status, 413);

  // Make sure none of the rejected requests reached the WebSocket.
  const sentinelIn = next(x);
  const sentinelP = send('/agent/mcp', agentMcp(a, '{"sentinel":true}'));
  const sentinelFrame = await sentinelIn;
  assert.equal(sentinelFrame.body, '{"sentinel":true}');
  reply(x, sentinelFrame.id, '{"ok":true}');
  assert.equal((await sentinelP).status, 200);
  x.close();
});

test('agent mcp isolates devices, separates /mcp and /agent/mcp, handles offline and disconnect', {timeout:12000}, async t => {
  const { attach, send } = fixture(t);
  assert.equal((await send('/agent/mcp', agentMcp(a))).status, 503);
  const x = await attach(a), y = await attach(b);
  const mx = next(x), my = next(y);
  const one = send('/agent/mcp', agentMcp(a, '{"agent":1}'));
  const two = send('/mcp', mcp(b, '{"dot":2}'));
  const [p, q] = await Promise.all([mx, my]);
  assert.equal(p.path, '/agent/mcp'); assert.equal(p.device, a.id);
  assert.equal(p.headers.authorization, `Bearer ${a.agentSecret}`);
  assert.equal(q.path, '/mcp'); assert.equal(q.device, b.id);
  assert.equal(q.headers.authorization, `Bearer ${b.token}`);
  // Crossed replies are ignored.
  reply(y, p.id, 'crossed'); reply(x, q.id, 'crossed');
  reply(x, p.id, '{"from":"a"}'); reply(y, q.id, '', 401);
  assert.equal(await (await one).text(), '{"from":"a"}');
  const twoRes = await two;
  assert.equal(twoRes.status, 401);
  assert.equal(twoRes.headers.get('www-authenticate'), challenge);

  // Disconnect while pending returns 503 without www-authenticate.
  const incoming = next(x);
  const pending = send('/agent/mcp', agentMcp(a));
  assert.equal((await incoming).path, '/agent/mcp');
  x.close();
  const dropped = await pending;
  assert.equal(dropped.status, 503);
  assert.equal(dropped.headers.get('www-authenticate'), null);
  y.close();
});

test('agent mcp rejects empty Origin header directly and never logs sensitive data', async t => {
  const { default: worker } = await import('./worker.mjs');
  const logs = [];
  const orig = {};
  for (const method of ['log', 'info', 'warn', 'error', 'debug']) {
    orig[method] = console[method];
    console[method] = (...args) => logs.push([method, ...args]);
  }
  t.after(() => {
    for (const [method, fn] of Object.entries(orig)) console[method] = fn;
  });
  const env = {
    ENROLLMENT: 'open',
    LIMIT: { limit: async () => ({ success: true }) },
    DEVICES: { idFromName: () => { throw new Error('must not route'); } },
  };
  const makeReq = headers => {
    const map = new Map(Object.entries(headers));
    return {
      url: root + '/agent/mcp',
      method: 'POST',
      headers: { get: k => (map.has(k) ? map.get(k) : null), has: k => map.has(k) },
      body: null,
    };
  };
  const emptyOrigin = await worker.fetch(makeReq({
    'content-type': 'application/json',
    authorization: `Bearer ${a.id}.${a.agentSecret}`,
    origin: '',
  }), env);
  assert.equal(emptyOrigin.status, 403);
  assert.equal(emptyOrigin.headers.get('www-authenticate'), null);

  const badAuth = await worker.fetch(makeReq({
    'content-type': 'application/json',
    authorization: `Bearer ${a.id}.${a.key}`,
  }), env);
  assert.equal(badAuth.status, 401);
  assert.equal(badAuth.headers.get('www-authenticate'), null);
  const badUpgrade = await worker.fetch(makeReq({
    'content-type': 'application/json',
    authorization: `Bearer ${a.id}.${a.agentSecret}`,
    upgrade: 'websocket',
  }), env);
  assert.equal(badUpgrade.status, 400);
  assert.equal(badUpgrade.headers.get('www-authenticate'), null);

  assert.deepEqual(logs, []);
});
