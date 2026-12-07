import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

const env = process.env, origin = env.TEST_UI_URL;
assert.match(origin, /^http:\/\/127\.0\.0\.1:\d{1,5}$/);
assert.equal(env.ALLOW_DISPOSABLE_OPENWRT, 'yes');
assert.match(env.TEST_BOOT_ID, /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/);
const base = origin + '/cgi-bin/luci/admin/services/nginx-webui/';
const actual = method => JSON.parse(execFileSync(env.TEST_TRANSPORT, [
  `[ "$(cat /proc/sys/kernel/random/boot_id)" = '${env.TEST_BOOT_ID}' ] && /usr/libexec/rpcd/nginx-webui call ${method}`
], { input:'{}', stdio: ['pipe', 'pipe', 'ignore'] }));
const input = k => `document.querySelector('input[id$=".${k}"]')`;
const button = s => `[...document.querySelectorAll('button,a')].find(x=>x.offsetWidth && x.textContent.trim()===${JSON.stringify(s)})`;
const text = s => `document.body.innerText.includes(${JSON.stringify(s)})`;

async function withBrowser(role, run) {
  const dir = mkdtempSync(join(tmpdir(), 'nginx-webui-chrome-'));
  // agent-browser's native select action is used only on this disposable
  // operator profile. Its ephemeral DevTools port is bound only to loopback.
  const nativeSelect = role==='OPERATOR' && !!(env.TEST_TRAFFIC_INPUT || env.TEST_REPAIR_INPUT);
  const debug = nativeSelect ? ['--remote-debugging-address=127.0.0.1','--remote-debugging-port=0'] : [];
  const child = spawn(env.CHROME, ['--headless', '--remote-debugging-pipe', ...debug, '--disable-background-networking', '--disable-sync', '--disable-component-update', '--no-first-run', '--no-proxy-server', '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1', `--user-data-dir=${dir}`, 'about:blank'], {stdio:['ignore','ignore','ignore','pipe','pipe']});
  let driver;
  const closed = once(child, 'close'); let seq=0, sessionId, buffered=''; const pending=new Map();
  const send=(method, params={}, sid=sessionId)=>new Promise((resolve,reject)=>{
    const id=++seq; pending.set(id,{resolve,reject}); child.stdio[3].write(JSON.stringify({id, method,params,sessionId:sid})+'\0');
  });
  child.stdio[4].setEncoding('utf8'); child.stdio[4].on('data',s=>{
    const msgs=(buffered+s).split('\0'); buffered=msgs.pop();
    for(const part of msgs){const m=JSON.parse(part),p=pending.get(m.id);if(!p)continue; pending.delete(m.id); m.error?p.reject(Error(m.error.message)):p.resolve(m.result);}
  });
  child.once('close',()=>{for(const p of pending.values())p.reject(Error('Chromium closed'));});
  try {
    const {targetId}=await send('Target.createTarget',{url:'about:blank'}); ({sessionId}=await send('Target.attachToTarget',{targetId,flatten:true}));
    await send('Page.enable');await send('Page.bringToFront');
    const ua=await send('Browser.getVersion');
    const language=lang=>send('Network.setUserAgentOverride',{userAgent:ua.userAgent,acceptLanguage:lang});await language('en-US');
    const ev=async expression=>{const v=await send('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true});if(v.exceptionDetails)throw Error('Page evaluation failed');return v.result.value;};
    const wait=async expr=>{const end=Date.now()+45000; do{try{if(await ev(expr))return;}catch{}await sleep(140);}while(Date.now()<end);throw Error('Timed out waiting for '+expr);};
    const go=async path=>{await send('Page.navigate',{url:base+path});await wait(`location.pathname.endsWith('/${path}') && document.readyState==='complete'`);};
    const click=async expr=>{await wait(`!!(${expr})`);const pt=await ev(`(()=>{const x=${expr};x.scrollIntoView({block:'center'});const r=x.getBoundingClientRect();return {x:r.x+r.width/2,y:r.y+r.height/2}})()`);for(const type of ['mousePressed','mouseReleased'])await send('Input.dispatchMouseEvent',{type,...pt,button:'left',clickCount:1});};
    const key=async (k,params={})=>{for(const type of ['keyDown','keyUp'])await send('Input.dispatchKeyEvent',{type,key:k,...params});};
    const field=async(expr,value)=>{await wait(`(${expr})?.offsetWidth > 0`);await ev(`(()=>{const x=${expr};x.focus();x.select()})()`);await send('Input.insertText',{text:value});await key('Tab',{windowsVirtualKeyCode:9});};
    await go('settings'); const visible=name=>`[...document.querySelectorAll('[name=${name}]')].find(x=>x.offsetWidth)`, user=visible('luci_username'), pass=visible('luci_password');
    await field(user,env['TEST_'+role]); const password=readFileSync(env['TEST_'+role+'_PASSWORD_FILE'],'utf8').trim();await field(pass,password);
    assert.equal(await ev(`${user}.value`),env['TEST_'+role]);assert.ok(await ev(`${pass}.value.length === ${password.length}`));
    const select=async(expr,expected)=>{
      await wait(`(${expr})?.offsetWidth > 0 && !(${expr}).disabled && [...(${expr}).options].some(o=>o.value===${JSON.stringify(expected)})`);
      const selector=await ev(`'#'+CSS.escape((${expr}).id)`); assert.notEqual(selector,'#');
      if(!driver) {
        const port=readFileSync(join(dir,'DevToolsActivePort'),'utf8').split('\n')[0]; assert.match(port,/^[0-9]+$/);
        driver=(...args)=>execFileSync(env.TEST_AGENT_BROWSER,['--cdp',port,'--session',basename(dir),'--no-auto-dialog',...args],{encoding:'utf8',stdio:['ignore','pipe','pipe'],timeout:15000});
        const tab=driver('tab','list').split('\n').find(line=>line.includes(base));
        assert.ok(tab);driver('tab',tab.match(/\[(t\d+)\]/)[1]);
      }
      driver('select',selector,expected);assert.equal(await ev(`(${expr}).value`),expected);
    };
    async function confirmClick(expr, id) {
      await wait(`(${expr})?.offsetWidth > 0 && !(${expr}).matches(':disabled')`);
      assert.ok(!await ev(text('Session expired')), 'LuCI session expired before repair');
      const pressed = click(expr);
      const limit = Date.now() + 8000;
      for (;;) {
        await sleep(150);
        const state = driver('dialog', 'status');
        if (state.includes(id) && state.toLowerCase().includes('confirm')) break;
        if (Date.now() > limit) throw Error('No same-ID confirmation appeared');
      }
      driver('dialog', 'accept');
      await pressed;
    }
    await click(button('Log in'));await wait(text('Editing draft revision'));await run({go,ev,field,click,wait,language,select,confirmClick});
  } finally {try {if(driver)driver('close');} finally {child.kill('SIGTERM');await closed;rmSync(dir,{recursive:true,force:true});}}
}

// Focused mode: the pinned fixture already has a damaged production ID on a
// serving TLS site and an unrelated healthy ID. Neither login has visited the
// catalogue. A private input file supplies the host-generated replacement.
if (env.TEST_REPAIR_INPUT) {
  const f = JSON.parse(readFileSync(env.TEST_REPAIR_INPUT, 'utf8'));
  for (const id of [f.id, f.healthy]) assert.match(id, /^prd-[0-9a-f]{32}$/);
  const before = actual('getDraft');
  await withBrowser('READER', async ({go, wait, ev}) => {
    await go('certificates'); await wait(text('Published certificate material is unavailable.'));
    for (const id of [f.id, f.healthy]) assert.ok(await ev(text(id)));
    assert.equal(await ev(`document.querySelectorAll('#view textarea,#view select,#view input[type=password]').length`), 0);
    assert.equal(await ev(`!!(${button('Import PEM')})`), false);
    assert.ok(!await ev(text('Session expired')), 'reader session expired');
    const denied = await ev(`fetch('/ubus/',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:1,method:'call',params:[L.env.sessionid,'nginx-webui','importCert',{}]})}).then(r=>r.json()).then(m=>m.error?.code ?? m.result?.[0])`);
    assert.ok([-32002,6].includes(denied), 'reader importCert must be denied by rpcd');
    console.log('Fresh authenticated reader: damaged and healthy IDs visible; no repair/secret controls.');
  });
  await withBrowser('OPERATOR', async ({go, wait, ev, select, field, confirmClick}) => {
    await go('certificates'); await wait(text('Published certificate material is unavailable.'));
    const picker = `document.querySelector('select:has(option[value="${f.id}"])')`;
    await wait(`!!(${picker}) && [...(${picker}).options].some(o=>o.value===${JSON.stringify(f.healthy)})`);
    await select(picker, f.id);
    await field(`document.querySelectorAll('#view textarea')[0]`, f.chainPEM);
    await field(`document.querySelectorAll('#view textarea')[1]`, f.keyPEM);
    assert.equal(await ev(`(${picker}).value`), f.id);
    assert.equal(await ev(`document.querySelectorAll('#view textarea')[0].value.length`), f.chainPEM.length);
    assert.equal(await ev(`document.querySelectorAll('#view textarea')[1].value.length`), f.keyPEM.length);
    await confirmClick(button('Import PEM'), f.id);
    await wait(text('Operation confirmed: ' + f.id));
    await wait(`!(${text('Published certificate material is unavailable.')})`);
    assert.equal(await ev(`document.querySelectorAll('#view textarea')[1].value.length`), 0);
    assert.deepEqual(actual('getDraft'), before);
    console.log('Fresh certificate operator: confirmed same-ID repair, cleared PEM, unchanged draft and bindings.');
  });
  process.exit(0);
}

// A reader can load each view, but cannot trigger a privileged method even
// by issuing the JSON-RPC request directly through the authenticated gateway.
await withBrowser('READER',async({go,ev,wait,language})=>{
  await language('zh-CN');
  for(const [page,label] of [['settings','基本设置'],['sites','反向代理站点'],['streams','TCP / UDP 转发'],['certificates','证书管理']]) {
    await go(page);await wait(text(label));await wait(`document.documentElement.lang==='zh-cn' || document.documentElement.lang==='zh-CN'`);
    assert.ok(await ev(text('Nginx 代理')), 'localized service menu');
    if(page==='certificates')await wait(`document.querySelectorAll('#view fieldset h3').length || document.querySelector('#view').innerText.includes('没有证书') || document.querySelector('#view').innerText.includes('暂无证书')`);
    else await wait(text('正在编辑的草稿修订版'));
    assert.equal(await ev(`document.querySelectorAll('#view input:not(:disabled),#view textarea,#view select:not(:disabled)').length`),0);
    for(const action of ['保存草稿','应用已保存的修订版','添加站点','添加 Stream 规则','保存凭据','导入 PEM'])assert.equal(await ev(`!!(${button(action)})`),false);
    console.log('Chinese reader view:',page,label);
  }
  const call=(name,args)=>ev(`fetch('/ubus/',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:1,method:'call',params:[L.env.sessionid,'nginx-webui',${JSON.stringify(name)},${JSON.stringify(args)}]})}).then(r=>r.json()).then(m=>m.error?.code ?? m.result?.[0])`);
  assert.equal(await call('listCerts',{}),0);
  for(const [name,args] of [['apply',{revision:0}],['importCert',{}],['setCredentials',{}]])assert.ok([-32002,6].includes(await call(name,args)),name+' must be denied by rpcd');
  console.log('Authenticated reader: listCerts allowed; proxy and certificate methods denied.');
});
await withBrowser('OPERATOR',async({go,ev,field,click,wait,select})=>{
  const before=actual('getDraft'),old=actual('status');assert.ok(before.ok&&old.ok);
  const connections=before.config.basic.workerConnections===512?513:512;
  await field(input('workerConnections'),String(connections));
  await click(button('HTTP defaults')); const limit=before.config.http.uploadLimitMiB===27?28:27;
  await field(input('uploadLimitMiB'),String(limit));await click(button('Save draft'));await wait(text('Draft saved.'));
  const saved=actual('getDraft');assert.ok(saved.revision>before.revision);assert.equal(saved.config.http.uploadLimitMiB,limit);assert.equal(actual('status').activeGeneration,old.activeGeneration);
  assert.equal(saved.config.basic.workerConnections,connections);
  if (env.TEST_TRAFFIC_INPUT) {
    // This private host file came from the pinned guest's short-lived test
    // process. Never serialize PEM into a JavaScript expression or shell argv.
    const f=JSON.parse(readFileSync(env.TEST_TRAFFIC_INPUT,'utf8'));
    const last=selector=>`[...document.querySelectorAll(${JSON.stringify(selector)})].at(-1)`;
    const edit=(name,value)=>field(last(`input[id$=".${name}"]`),String(value));
    const flag=name=>click(last(`input[data-widget-id$=".${name}"]`));
    const chooseLast=(selector,expected)=>select(last(selector),expected);
    const save=async()=>{await click(button('Save draft'));await wait(text('Draft saved.'));};
    await go('certificates');
    await field(`document.querySelectorAll('#view textarea')[0]`,f.chain);
    await field(`document.querySelectorAll('#view textarea')[1]`,f.key);
    await click(button('Import PEM'));await wait(text('Operation confirmed: prd-'));
    const id=actual('listCerts').certificates[0].id;
    await go('sites');
    for(const [name,routes] of [['alpha',[['/',f.a],['/long',f.b]]],['beta',[['/',f.b]]]]) {
      await click(button('Add site'));await edit('id',name);await flag('enabled');
      await edit('domains',name+'.test');await edit('listenHost','127.0.0.1');await edit('listenPort',443);
      await flag('tls');await chooseLast('[data-cert-picker]',id);
      for(const [prefix,port] of routes) {
        await click(`[...document.querySelectorAll('button')].filter(x=>x.textContent.trim()==='Add path route').at(-1)`);
        await edit('prefix',prefix);await edit('backendHost','127.0.0.1');await edit('backendPort',port);await flag('webSocket');
      }
    }
    await save();const sites=actual('getDraft').config.sites;
    assert.deepEqual(sites.map(s=>[s.certificateId,s.paths.length]),[[id,2],[id,1]]);
    await go('streams');
    for(const proto of ['tcp','udp']) {
      await click(button('Add Stream rule'));await edit('id',proto);await flag('enabled');
      if(proto==='udp')await chooseLast('select[id$=".protocol"]',proto);
      await edit('listenHost','127.0.0.1');await edit('listenPort',28188);
      await edit('backendHost','127.0.0.1');await edit('backendPort',f[proto]);
    }
    await save();assert.deepEqual(actual('getDraft').config.streams.map(s=>s.protocol),['tcp','udp']);
    assert.equal(actual('status').activeGeneration,old.activeGeneration);
  }
  await click(button('Apply saved revision'));await wait(text('Saved revision applied.'));const active=actual('status');assert.ok(active.running&&active.masterPID>0&&active.activeGeneration!==old.activeGeneration);
  console.log('Authenticated operator saved and applied; new generation and procd master:',active.activeGeneration,active.masterPID);
});
