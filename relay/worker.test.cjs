const { test } = require('node:test');
const assert = require('node:assert/strict');
const { createHash, randomBytes } = require('node:crypto');
const { Miniflare } = require('miniflare');
const path = require('node:path');
const root = 'https://dotway.arionkrstic.dev';
const device = () => {
  const key = randomBytes(32).toString('base64url');
  const id = createHash('sha256').update(key).digest('hex');
  return { key, id, token:randomBytes(32).toString('base64url'), path: `/d/${id}` };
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
