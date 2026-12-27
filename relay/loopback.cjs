// Only the test adapter rewrites loopback to the production origin. No outbound requests.
const { Miniflare } = require('miniflare');
const { spawn } = require('node:child_process');
const { readFileSync } = require('node:fs');
const path = require('node:path');
const options = {
  host: '127.0.0.1', port: 0, modules: true, compatibilityDate: '2026-03-01',
  script: readFileSync(path.join(__dirname, 'worker.mjs'), 'utf8').replace('export default {', 'const worker = {') + `
  export default {fetch(req,env){
    const url = new URL(req.url);
    return worker.fetch(new Request('https://dotway.arionkrstic.dev'+url.pathname+url.search,req), env);
  }};`,
  durableObjects: { DEVICES: { className: 'Device', useSQLite: true } },
  ratelimits: { LIMIT: { namespace_id:'1001', simple: { limit: 120, period: 60 } } },
  bindings: { ENROLLMENT: 'open' },
};

(async () => {
 const mf = new Miniflare(options);
 try {
   const {port} = await mf.ready;
   const child = spawn('cargo', ['test','--locked','-p','dotway-desktop','--features','relay','--lib','local_workerd','--','--ignored'],
     {stdio:'inherit',env:{...process.env,DOTWAY_TEST_PORT:port}});
   process.exitCode = await new Promise((resolve,reject)=>{
     child.once('error',reject);
     child.once('exit',code=>resolve(code ?? 1));
   });
 } finally { await mf.dispose(); }
})();
