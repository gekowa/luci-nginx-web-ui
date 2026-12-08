import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

const env = process.env, origin = env.TEST_UI_URL;
assert.match(origin, /^http:\/\/127\.0\.0\.1:\d{1,5}$/);
assert.equal(env.ALLOW_DISPOSABLE_OPENWRT, 'yes');
assert.match(env.TEST_BOOT_ID, /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/);
const base = new URL('/cgi-bin/luci/admin/services/nginx-webui/',origin).href;
const actual = (method, args = {}) => JSON.parse(execFileSync(env.TEST_TRANSPORT, [
  `[ "$(cat /proc/sys/kernel/random/boot_id)" = '${env.TEST_BOOT_ID}' ] && /usr/libexec/rpcd/nginx-webui call ${method}`
], { input:JSON.stringify(args), stdio: ['pipe', 'pipe', 'ignore'] }));
const input = k => `document.querySelector('input[id$=".${k}"]')`;
const button = s => `[...(document.querySelector('body.modal-overlay-active .modal') || document).querySelectorAll('button,a')].find(x=>x.offsetWidth && x.textContent.trim()===${JSON.stringify(s)})`;
const control = label => `document.getElementById([...document.querySelectorAll('.modal label[for]')].find(x=>x.offsetWidth && x.textContent===${JSON.stringify(label)})?.htmlFor)`;
const summary = label => `[...document.querySelectorAll('.modal summary')].find(x=>x.offsetWidth && x.textContent===${JSON.stringify(label)})`;
const text = s => `document.body.innerText.includes(${JSON.stringify(s)})`;
const logPane = source => `document.querySelector('#view [data-tab-title][data-tab="${source}"]')`;
const logReady = source => `(${logPane(source)})?.getAttribute('data-tab-active')==='true' && !!(${logPane(source)}).querySelector('table,p')`;
const logTab = source => `document.querySelector('#view .cbi-tabmenu [data-tab="${source}"] a')`;
const logFilter = `(${logPane('renewal')})?.querySelector('input')`;

async function withBrowser(role, run) {
  const firewall = role === 'FIREWALL_OPERATOR';
  const pageBase = firewall ? origin + '/cgi-bin/luci/admin/network/firewall/' : base;
  const dir = mkdtempSync(join(tmpdir(), 'nginx-webui-chrome-'));
  // agent-browser's native select action is used only on this disposable
  // operator profile. Its ephemeral DevTools port is bound only to loopback.
  const nativeSelect = role === 'OPERATOR';
  const debug = nativeSelect ? ['--remote-debugging-address=127.0.0.1','--remote-debugging-port=0'] : [];
  const child = spawn(env.CHROME, ['--headless', '--remote-debugging-pipe', ...debug, '--disable-background-networking', '--disable-sync', '--disable-component-update', '--no-first-run', '--no-proxy-server', '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1', `--user-data-dir=${dir}`, 'about:blank'], {stdio:['ignore','ignore','ignore','pipe','pipe']});
  let driver;
  const closed = once(child, 'close'); let seq=0, sessionId, buffered=''; const pending=new Map();
  const send=(method, params={}, sid=sessionId)=>new Promise((resolve,reject)=>{
    const id=++seq; pending.set(id,{resolve,reject}); child.stdio[3].write(JSON.stringify({id, method,params,sessionId:sid})+'\0');
  });
  let rejectDiscovery=false, discoveryRequests=0;
  let pauseRequest;
  let logReads, heldLog;
  function inspectRPC({requestId,networkId,request}) {
    let calls=[];
    if(request.postData){try{calls=[].concat(JSON.parse(request.postData));}catch{/* Not a JSON RPC. */}}
    let delay=false;
    if(logReads)for(const c of calls){
      if(c?.method!=='call' || c.params?.[1]!=='nginx-webui' || c.params[2]!=='getLogs')continue;
      const args=c.params[3];
      logReads.push(Object.hasOwn(args,'id')?{source:args.source,id:args.id}:{source:args.source});
      if(heldLog?.source===args.source && !heldLog.requestId){
        Object.assign(heldLog,{requestId,networkId});delay=true;
        heldLog.captured.resolve(true);
      }
    }
    if(delay)return;
    const discovery=calls.some(c=>c?.method==='call' && c.params?.[1]==='nginx-webui' && c.params[2]==='addressChoices');
    if(discovery)discoveryRequests++;
    if(pauseRequest && calls.some(c=>c?.method==='call' && c.params?.[1]==='nginx-webui' && c.params[2]===pauseRequest.method)){
      const {capture}=pauseRequest;pauseRequest=null;capture(requestId);return;
    }
    return discovery && rejectDiscovery ? send('Fetch.failRequest',{requestId,errorReason:'Failed'}) : send('Fetch.continueRequest',{requestId});
  }
  child.stdio[4].setEncoding('utf8'); child.stdio[4].on('data',s=>{
    const msgs=(buffered+s).split('\0'); buffered=msgs.pop();
    for(const part of msgs){
      const m=JSON.parse(part);
      if(heldLog?.networkId && m.params?.requestId===heldLog.networkId && ['Network.loadingFinished','Network.loadingFailed'].includes(m.method))
        heldLog.finished.resolve(m.method==='Network.loadingFinished');
      if(m.method==='Fetch.requestPaused'){void inspectRPC(m.params);continue;}
      const p=pending.get(m.id);if(!p)continue; pending.delete(m.id); m.error?p.reject(Error(m.error.message)):p.resolve(m.result);
    }
  });
  child.once('close',()=>{for(const p of pending.values())p.reject(Error('Chromium closed'));});
  try {
    const {targetId}=await send('Target.createTarget',{url:'about:blank'}); ({sessionId}=await send('Target.attachToTarget',{targetId,flatten:true}));
    await send('Page.enable');await send('Page.bringToFront');
    const ua=await send('Browser.getVersion');
    const language=lang=>send('Network.setUserAgentOverride',{userAgent:ua.userAgent,acceptLanguage:lang});await language('en-US');
    const ev=async expression=>{const v=await send('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true});if(v.exceptionDetails)throw Error('Page evaluation failed');return v.result.value;};
    const wait=async expr=>{const end=Date.now()+45000; do{try{const result=await ev(expr);if(result)return result;}catch{}await sleep(140);}while(Date.now()<end);throw Error('Timed out waiting for '+expr);};
    const go=async path=>{const url=new URL(pageBase+path).href;await send('Page.navigate',{url});await wait(`location.href===${JSON.stringify(url)} && document.readyState==='complete'`);};
    const viewport=(width,height)=>send('Emulation.setDeviceMetricsOverride',{width,height,deviceScaleFactor:1,mobile:false});
    const hitPoint=async expr=>{
      const target=`(()=>{const x=${expr};return x?.type==='checkbox'?(x.labels[0]||x):x})()`;
      await wait(`!!(${target})`);await ev(`(${target}).scrollIntoView({block:'center'})`);
      const point=`(()=>{const x=${target},r=x.getBoundingClientRect(),px=r.x+r.width/2,py=r.y+r.height/2;return x.contains(document.elementFromPoint(px,py))?{x:px,y:py}:null})()`;
      // A LuCI dropdown animates and positions its menu after opening. A
      // non-zero rectangle alone may still point at the form underneath.
      return wait(point);
    };
    const click=async expr=>{
      const pt=await hitPoint(expr);
      for(const type of ['mousePressed','mouseReleased'])await send('Input.dispatchMouseEvent',{type,...pt,button:'left',clickCount:1});
    };
    const key=async (k,params={})=>{for(const type of ['keyDown','keyUp'])await send('Input.dispatchKeyEvent',{type,key:k,...params});};
    const field=async(expr,value)=>{
      await wait(`(${expr})?.offsetWidth > 0`);
      const combo=await ev(`(${expr}).matches('.cbi-dropdown')`);
      if(combo){await click(expr);expr=`(${expr}).querySelector('.create-item-input')`;await click(expr);}
      await ev(`(()=>{const x=${expr};x.focus();x.select()})()`);await send('Input.insertText',{text:value});
      if(combo)await key('Enter',{windowsVirtualKeyCode:13});else await key('Tab',{windowsVirtualKeyCode:9});
    };
    await go(firewall?'rules':'settings'); const visible=name=>`[...document.querySelectorAll('[name=${name}]')].find(x=>x.offsetWidth)`, user=visible('luci_username'), pass=visible('luci_password');
    await field(user,env['TEST_'+role]); const password=readFileSync(env['TEST_'+role+'_PASSWORD_FILE'],'utf8').trim();await field(pass,password);
    assert.ok(await ev(`${user}.value!=='' && ${pass}.value!==''`));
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
    async function confirmClick(expr, id, domain, accept = true) {
      await wait(`(${expr})?.offsetWidth > 0 && !(${expr}).matches(':disabled')`);
      assert.ok(!await ev(text('Session expired')), 'LuCI session expired before repair');
      const pressed = click(expr);
      const limit = Date.now() + 8000;
      for (;;) {
        await sleep(150);
        const state = driver('dialog', 'status');
        if (state.includes(id) && (!domain || state.includes(domain)) && state.toLowerCase().includes('confirm')) break;
        if (Date.now() > limit) throw Error('No same-ID confirmation appeared');
      }
      driver('dialog', accept ? 'accept' : 'dismiss');
      await pressed;
    }
    // Retain the widget, not its value, to also check discarded provider fields.
    async function checkCleared(expr, discarded = false) {
      const {result}=await send('Runtime.evaluate',{expression:`L.dom.findClassInstance(${expr})`});
      assert.ok(result.objectId,'expected a native LuCI widget');
      return async () => {
        const reply=await send('Runtime.callFunctionOn',{objectId:result.objectId,functionDeclaration:"function(){return this.getValue()===''}",returnByValue:true});
        assert.ok(reply.result.value,'discarded widget retained input');
        if(discarded){
          const released=await send('Runtime.callFunctionOn',{objectId:result.objectId,functionDeclaration:"function(){return !Object.hasOwn(L.dom.registry,this.node.getAttribute('data-idref'))}",returnByValue:true});
          assert.ok(released.result.value,'discarded credential widget remained registered');
        }
        await send('Runtime.releaseObject',{objectId:result.objectId});
      };
    }
    const accessible=async(name,role)=>{
      const {nodes}=await send('Accessibility.getFullAXTree');
      return nodes.find(n=>!n.ignored && n.name?.value===name && n.role?.value===role);
    };
    const observeDiscovery=()=>send('Fetch.enable',{patterns:[{urlPattern:'*ubus*',requestStage:'Request'}]});
    async function observeLogs(){
      logReads=[];
      await send('Network.enable');await observeDiscovery();
      return {reads:logReads,delayNext(source){
        assert.ok(!heldLog);
        const hold=heldLog={source,captured:Promise.withResolvers(),finished:Promise.withResolvers()};
        const captured=async()=>assert.ok(await Promise.race([hold.captured.promise,sleep(8000,false,{ref:false})]),'expected log request was not captured');
        async function release(){
          assert.ok(hold.requestId,'expected delayed log read');
          // Compare the active result in the page, without exporting log text.
          const {result}=await send('Runtime.evaluate',{expression:`(()=>{
            const pane=document.querySelector('#view [data-tab-title][data-tab-active=true]');
            const node=pane.querySelector('table,p'), text=pane.textContent;
            return ()=>pane.querySelector('table,p')===node && pane.textContent===text;
          })()`});
          await send('Fetch.continueRequest',{requestId:hold.requestId});
          assert.ok(await Promise.race([hold.finished.promise,sleep(8000,false,{ref:false})]),'delayed log read did not complete');
          heldLog=null;
          await ev(`new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(()=>resolve(true))))`);
          const check=await send('Runtime.callFunctionOn',{objectId:result.objectId,functionDeclaration:'function(){return this()}',returnByValue:true});
          assert.ok(check.result.value,'late log response replaced the active result');
          await send('Runtime.releaseObject',{objectId:result.objectId});
        }
        return {captured,release};
      }};
    }
    async function interceptRPC(method,timeoutMs=8000){
      await observeDiscovery();
      assert.ok(!pauseRequest,'RPC interceptor already waiting');
      const outcome=Promise.withResolvers();
      let held, fail;
      function capture(requestId){held=requestId;if(fail!==undefined)finish(null);}
      function browserClosed(){held=null;finish(Error('Chromium closed before RPC interception completed'));}
      function finish(error){
        clearTimeout(timer);
        child.off('close',browserClosed);
        if(pauseRequest?.capture===capture)pauseRequest=null;
        if(!held){outcome.resolve(error);return;}
        const requestId=held;held=null;
        // An abandoned hold must let the browser continue. Store the outcome
        // even if the test has not called its release function yet.
        const reply=!error && fail ? send('Fetch.failRequest',{requestId,errorReason:'Failed'}) : send('Fetch.continueRequest',{requestId});
        reply.then(()=>outcome.resolve(error),outcome.resolve);
      }
      const timer=setTimeout(()=>finish(Error((held ? 'Timed out releasing ' : 'Timed out waiting for ')+method)),timeoutMs);
      child.once('close',browserClosed);
      pauseRequest={method,capture};
      return async (rejectRequest=false)=>{
        fail ??= rejectRequest;
        if(held)finish(null);
        const error=await outcome.promise;
        if(error)throw error;
      };
    }
    async function inspectRefresh(expr,release,unchanged){
      const {result}=await send('Runtime.evaluate',{expression:`(()=>{const table=document.querySelector('#view table'),select=${expr},option=select.selectedOptions[0];select.focus();return ()=>[!table.isConnected,document.activeElement===select,select.selectedOptions[0]===option];})()`});
      await release();
      const until=Date.now()+8000;
      for(;;){
        const reply=await send('Runtime.callFunctionOn',{objectId:result.objectId,functionDeclaration:'function(){return this()}',returnByValue:true});
        const [refreshed,focused,sameOption]=reply.result.value;
        if(refreshed){
          assert.ok(focused,'catalogue refresh detached the focused replacement selector');
          if(unchanged)assert.ok(sameOption,'unchanged options were rebuilt under the picker');
          break;
        }
        if(Date.now()>until)throw Error('Certificate catalogue did not refresh');
        await sleep(100);
      }
      await send('Runtime.releaseObject',{objectId:result.objectId});
    }
    const blockDiscovery=async blocked=>{rejectDiscovery=blocked;await (blocked?observeDiscovery():send('Fetch.disable'));};
    await click(button('Log in'));await wait(firewall?button('Add'):text('Editing draft revision'));
    await run({go,ev,field,click,key,hitPoint,viewport,wait,language,select,confirmClick,checkCleared,interceptRPC,inspectRefresh,blockDiscovery,observeDiscovery,observeLogs,discoveryCount:()=>discoveryRequests,accessible});
  } finally {try {if(driver)driver('close');} finally {child.kill('SIGTERM');await closed;rmSync(dir,{recursive:true,force:true,maxRetries:5,retryDelay:100});}}
}

// The search text narrows a fixed native list; it is never a directive value.
const directiveRow = path => `document.querySelector('.modal [data-directive-row="${path}"]')`;
async function directive({click,ev,wait,field,key,select}, owner, path, name, args) {
  await click(`(${owner}).querySelector(':scope > button.cbi-button-add')`);
  const row=directiveRow(path), search=`(${row}).querySelector('input[type="text"]')`;
  await field(search,name);
  const picker=`(${row}).querySelector('.cbi-dropdown')`;
  assert.ok(await ev(`!(${picker}).hasAttribute('multiple') && !(${picker}).querySelector('.create-item-input')`));
  await click(picker);
  // The filtered list can still overflow (e.g. gzip). Select through LuCI's
  // keyboard handler rather than clicking a transient, clipped rectangle.
  const item=`(${picker}).querySelector('ul.dropdown li[data-value="${name}"][tabindex="0"]')`;
  // LuCI sizes the open list in requestAnimationFrame, then focuses its
  // initial option on transitionend. Check after that layout frame and CSS
  // event delivery. A zero-duration theme creates no transition to await.
  await wait(`new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(() => {
    const option=${item}, menu=option?.parentElement;
    resolve(!!menu && !menu.getAnimations().some(a => a instanceof CSSTransition));
  })))`);
  await ev(`(${item}).focus()`);await key('Enter',{windowsVirtualKeyCode:13});
  await wait(`(${row}).querySelector('a[href$="#${name}"]')`);
  if(args !== null){
    const value=`(${row}).querySelector(':is(select,input)[id$=".value"]')`;
    if(await ev(`(${value}).matches('select')`))await select(value,args);
    else await field(value,args);
  }
}
const siteDirectives = `document.querySelector('.modal details .directive-list')`;
const header = value => ({name:'proxy_set_header',value});

// Focused mode: the pinned fixture already has a damaged production ID on a
// serving TLS site and an unrelated healthy ID. Neither login has visited the
// catalogue. A private input file supplies the host-generated replacement.
if (env.TEST_REPAIR_INPUT) {
  const f = JSON.parse(readFileSync(env.TEST_REPAIR_INPUT, 'utf8'));
  for (const id of [f.id, f.healthy]) assert.match(id, /^prd-[0-9a-f]{32}$/);
  const before = actual('getDraft');
  await withBrowser('READER', async ({go, wait, ev, click}) => {
    await go('certificates'); await wait(text('Published certificate material is unavailable.'));
    const seen = new Set(), rows = `Array.from(document.querySelectorAll('#view tbody button'))`;
    for (let i=0,count=await ev(`${rows}.length`);i<count;i++) {
      await click(`${rows}[${i}]`);
      for (const id of [f.id,f.healthy]) if(await ev(`document.querySelector('.modal').innerText.includes(${JSON.stringify(id)})`))seen.add(id);
      await click(button('Close'));
    }
    assert.ok(seen.has(f.id) && seen.has(f.healthy));
    assert.equal(await ev(`document.querySelectorAll('#view textarea,#view select,#view input[type=password]').length`), 0);
    assert.equal(await ev(`!!(${button('Import PEM')})`), false);
    assert.ok(!await ev(text('Session expired')), 'reader session expired');
    const denied = await ev(`fetch('/ubus/',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:1,method:'call',params:[L.env.sessionid,'nginx-webui','importCert',{}]})}).then(r=>r.json()).then(m=>m.error?.code ?? m.result?.[0])`);
    assert.ok([-32002,6].includes(denied), 'reader importCert must be denied by rpcd');
    console.log('Fresh authenticated reader: damaged and healthy IDs visible; no repair/secret controls.');
  });
  await withBrowser('OPERATOR', async ({go, wait, ev, select, field, click, confirmClick}) => {
    await go('certificates'); await wait(text('Published certificate material is unavailable.'));
    await click(button('Import or replace certificate'));
    const picker = `document.querySelector('select:has(option[value="${f.id}"])')`;
    await wait(`!!(${picker}) && [...(${picker}).options].some(o=>o.value===${JSON.stringify(f.healthy)})`);
    await select(picker, f.id);
    await field(`document.querySelectorAll('.modal textarea')[0]`, f.chainPEM);
    await field(`document.querySelectorAll('.modal textarea')[1]`, f.keyPEM);
    assert.equal(await ev(`(${picker}).value`), f.id);
    assert.ok(await ev(`Array.from(document.querySelectorAll('.modal textarea')).every(el=>el.value!=='')`));
    await confirmClick(button('Import PEM'), f.id);
    await wait(text('Operation confirmed: ' + f.id));
    await wait(`!(${text('Published certificate material is unavailable.')})`);
    assert.ok(await ev(`Array.from(document.querySelectorAll('.modal textarea')).every(el=>el.value==='')`));
    assert.deepEqual(actual('getDraft'), before);
    console.log('Fresh certificate operator: confirmed same-ID repair, cleared PEM, unchanged draft and bindings.');
  });
  process.exit(0);
}

// Independent, short-lived leaves; import only on the pinned disposable guest.
// PEM travels over stdin, never through shell arguments, snapshots or assertions.
async function certificateSelection() {
  const privateDir = mkdtempSync(join(tmpdir(), 'nginx-webui-certs-'));
  const site = 'cert-test-' + randomUUID(), domain = site + '.test', wildcard = '*.' + domain;
  const ids = new Set(), remove = id => { assert.ok(actual('removeCert',{id}).ok);ids.delete(id); };
  const picker = control('Certificate'), target = control('Production certificate to replace');
  const editSite = `Array.from(document.querySelectorAll('#view tbody tr')).find(r=>r.cells[0].textContent===${JSON.stringify(site)})?.querySelector('button')`;
  try {
    const openssl = (...args) => execFileSync('openssl',args,{cwd:privateDir,stdio:'ignore'});
    openssl('req','-x509','-newkey','rsa:2048','-nodes','-days','2','-subj','/CN='+domain,
      '-addext','basicConstraints=critical,CA:FALSE','-addext',`subjectAltName=DNS:${domain},DNS:${wildcard}`,
      '-keyout','1.key','-out','1.crt');
    // Re-sign with an independent key and serial but the exact same validity
    // window, even if the runner crosses midnight between generating the leaves.
    openssl('genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048','-out','2.key');
    openssl('pkey','-in','2.key','-pubout','-out','2.pub');
    openssl('x509','-in','1.crt','-set_serial','2','-preserve_dates','-force_pubkey','2.pub','-signkey','2.key','-out','2.crt');
    const sans=Array.from({length:130},(_,i)=>'DNS:s'+i+'.'+domain).join(',');
    openssl('req','-x509','-key','1.key','-days','2','-subj','/CN='+domain,
      '-addext','basicConstraints=critical,CA:FALSE','-addext','subjectAltName='+sans,'-out','many.crt');
    const material = n => ({chainPEM:readFileSync(join(privateDir,n+'.crt'),'utf8'),keyPEM:readFileSync(join(privateDir,n+'.key'),'utf8')});
    function importTest(args){
      const r=actual('importCert',args);
      if(r.id){assert.match(r.id,/^prd-[0-9a-f]{32}$/);ids.add(r.id);}
      assert.ok(r.ok && r.id,'synthetic certificate import failed');
    }
    const before = actual('getDraft');
    await withBrowser('OPERATOR',async({go,ev,wait,click,key:press,field,select,confirmClick,checkCleared,interceptRPC,inspectRefresh,observeLogs,viewport})=>{
      // Settings never requests listCerts. A missing trigger must fail and
      // disarm itself; the subsequent real catalogue read must pass through.
      const noRequest=await interceptRPC('listCerts',20);
      await assert.rejects(Promise.race([noRequest(), sleep(1000).then(()=>{throw Error('Interception did not settle');})]),
        /Timed out waiting for listCerts/);
      await go('certificates');await wait(`!!document.querySelector('#view table')`);
      // A pending policy has no real leaf. Exercise its display/eligibility
      // contract without sending a DNS request or creating an ACME order.
      const policy=await ev(`L.require('nginx-webui.cert-labels').then(labels=>{
        const rows=[{id:'pending',policy:{domains:['*.pending.test'],environment:'production'}},
          {id:'staged',material:{names:['*.issued.test'],environment:'staging'},policy:{domains:['pending.test'],environment:'staging'}},
          {id:'damaged',unavailable:'production'}];
        return ['site','replace'].map(p=>Object.fromEntries(labels.options(rows,p)));
      })`);
      assert.deepEqual(policy[0],{'':'-- Please choose --',staged:'*.issued.test'});
      assert.deepEqual(policy[1],{'':'New certificate ID',pending:'Requested domains: *.pending.test',damaged:'damaged'});
      const ties=await ev(`L.require('nginx-webui.cert-labels').then(labels=>{
        const row=(id,names,environment,notAfter)=>({id,material:{names,environment,notAfter}});
        return Object.fromEntries(labels.options([row('early',['same.test','*.same.test'],'production','2030-01-01'),
          row('late',['*.same.test','same.test'],'production','2031-01-01'),row('test',['same.test','*.same.test'],'staging','2030-01-01')],'site'));
      })`);
      assert.ok(ties.early.includes('2030-01-01') && ties.late.includes('2031-01-01'),'SAN order is not certificate identity');
      assert.ok(ties.test.includes('Staging') && !ties.test.includes('2030-01-01'),'environment alone distinguishes this leaf');
      await click(button('Write-only DNS credentials'));
      const secrets = async (a,b,fill) => {
        for(const label of [a,b]){
          const expr=control(label);await wait(`(${expr})?.type==='password'`);
          assert.ok(await ev(`(${expr}).value===''`));if(fill)await field(expr,randomUUID());
        }
      };
      await secrets('SecretId','SecretKey',true);
      const discarded=await checkCleared(control('SecretKey'),true);
      await select(control('Provider'),'dnspod');await discarded();
      await secrets('Token ID','Token Key',true);await select(control('Provider'),'tencent');
      await secrets('SecretId','SecretKey',true);
      const closed=await checkCleared(control('SecretId'));await click(button('Close'));await closed();
      await click(button('Write-only DNS credentials'));await secrets('SecretId','SecretKey',false);await click(button('Close'));

      for (const n of [1,2]) importTest(material(n));
      assert.equal(ids.size,2);const [first,second]=ids;
      assert.equal(actual('getDraft').revision,before.revision,'certificate operations must not save a draft');
      await go('sites');await click(button('Add site'));
      await field(control('Site name'),site);await field(control('Exact domains (space separated)'),domain);
      await select(control('Listen IP address'),'127.0.0.1');await field(control('Listen port'),'28443');
      await field(control('Upstream host'),'127.0.0.1');await field(control('Upstream port'),'8080');
      await click(summary('HTTPS and site parameters'));await click(control('HTTPS listener'));
      await select(picker,second);
      for(const id of ids){
        const label=await ev(`Array.from((${picker}).options).find(o=>o.value===${JSON.stringify(id)}).textContent`);
        assert.ok(label.startsWith(domain) && label.includes(wildcard) && label.includes(id),'Same-domain certificates need distinct domain-first labels');
      }
      await click(button('Confirm'));await click(button('Refresh certificate list'));await click(editSite);
      await click(summary('HTTPS and site parameters'));assert.equal(await ev(`(${picker}).value`),second);
      await click(button('Confirm'));await click(button('Save draft'));await wait(text('Draft saved.'));
      const saved=actual('getDraft');
      assert.ok(saved.revision>before.revision);assert.equal(saved.config.sites.find(s=>s.id===site)?.certificateId,second);
      const failRead=await interceptRPC('listCerts');
      await go('sites');await click(editSite);await click(summary('HTTPS and site parameters'));
      assert.equal(await ev(`(${picker}).value`),second);
      assert.ok(!await ev(`(${picker}).selectedOptions[0].textContent.includes('Not in current list')`),'unread is not a missing certificate');
      await failRead(true);await wait(`document.querySelector('.modal').innerText.includes('Certificate list unavailable')`);
      await field(control('Listen port'),'28444');await click(button('Confirm'));
      await wait(text('127.0.0.1:28444'));
      await click(editSite);await click(summary('HTTPS and site parameters'));await field(control('Listen port'),'28445');
      await click(button('Refresh certificate list'));
      await wait(`(${picker}).selectedOptions[0].textContent.includes(${JSON.stringify(domain)})`);
      assert.equal(await ev(`(${control('Listen port')}).value`),'28445');assert.equal(await ev(`(${picker}).value`),second);
      await click(button('Cancel'));

      await go('certificates');await wait(`!!document.querySelector('#view table')`);
      const row=`Array.from(document.querySelectorAll('#view tbody tr')).find(r=>r.cells[0].textContent.startsWith(${JSON.stringify(domain)}) && r.cells[0].textContent.includes(${JSON.stringify(second)}))`;
      await click(`${row}?.querySelector('button')`);
      assert.ok(await ev(`document.querySelector('.modal h4').textContent.startsWith(${JSON.stringify(domain)}) && document.querySelector('.modal').innerText.includes(${JSON.stringify(second)})`));
      await confirmClick(button('Remove certificate'),second,domain,false);
      const logs=await observeLogs();
      await viewport(1280,850);await click(button('View renewal log'));
      await wait(`location.pathname.endsWith('/logs') && document.querySelector('#view input')`);
      assert.ok(await ev(`(${logFilter})?.value===${JSON.stringify(second)}`),'certificate detail must open its native renewal pane with the selected ID');
      await wait(logReady('renewal'));
      const access=logs.delayNext('access');
      await click(logTab('access'));await access.captured();
      await click(logTab('error'));await wait(logReady('error'));await access.release();
      assert.equal(await ev(`!!(${logPane('access')}).querySelector('table,p')`),false,'inactive access pane accepted a stale response');
      await click(logTab('renewal'));await wait(logReady('renewal'));
      assert.equal(await ev(`(${logFilter}).value`),second);
      const renewal=logs.delayNext('renewal'), enter=()=>press('Enter',{code:'Enter',windowsVirtualKeyCode:13,text:'\r'});
      await click(button('Refresh'));await renewal.captured();
      await click(button('Refresh'));await click(logFilter);await enter();
      await field(logFilter,first);await click(logFilter);await enter();await wait(logReady('renewal'));
      await renewal.release();
      await click(button('Refresh'));await wait(logReady('renewal'));
      assert.deepEqual(logs.reads,[{source:'renewal',id:second},{source:'access'},{source:'error'},
        {source:'renewal',id:second},{source:'renewal',id:second},{source:'renewal',id:first},{source:'renewal',id:first}],
        'coalesce only identical pending reads; a changed ID and a refresh after settlement must each fetch');
      assert.equal(actual('getDraft').revision,saved.revision,'viewing and refreshing logs must not save the proxy draft');
      await go('certificates');await wait(`!!document.querySelector('#view table')`);
      function catalogIDs(){
        const result=new Set();let cursor;
        do {
          const page=actual('listCerts',{cursor});assert.ok(page.ok);
          for(const row of page.certificates)result.add(row.id);
          cursor=page.nextCursor;
        } while(cursor);
        return result;
      }
      const initialCatalog=catalogIDs();
      for(const unchanged of [true,false]){
        const release=await interceptRPC('listCerts');
        await click(button('Refresh certificate list'));await click(button('Import or replace certificate'));
        await select(target,second);
        if(!unchanged){
          // Cross both the four-row page boundary and a SAN continuation. No
          // unrelated certificate, policy or reference is changed.
          for(const chain of ['many.crt','1.crt','1.crt','1.crt']){
            importTest({chainPEM:readFileSync(join(privateDir,chain),'utf8'),keyPEM:readFileSync(join(privateDir,'1.key'),'utf8')});
          }
        }
        await inspectRefresh(target,release,unchanged);
        if(!unchanged)assert.ok(await ev(`${JSON.stringify([...ids])}.every(id=>Array.from((${target}).options).some(o=>o.value===id))`));
        assert.equal(await ev(`(${target}).value`),second);await click(button('Close'));
      }
      await click(button('Import or replace certificate'));
      const pem=material(1), chain=control('Full certificate chain (PEM)'), key=control('Private key (PEM)');
      await field(chain,pem.chainPEM);await field(key,pem.keyPEM);
      const cleared=await checkCleared(key);await click(button('Close'));await cleared();
      await click(button('Import or replace certificate'));
      for(const expr of [chain,key])assert.ok(await ev(`(${expr}).value===''`));
      await select(target,first);
      assert.ok(await ev(`(${target}).selectedOptions[0].textContent.startsWith(${JSON.stringify(domain)})`));
      await field(chain,pem.chainPEM);await field(key,pem.keyPEM);
      await confirmClick(button('Import PEM'),first,domain);await wait(text('Operation confirmed: '+first));
      for(const expr of [chain,key])assert.ok(await ev(`(${expr}).value===''`));
      assert.equal(await ev(`(${target}).value`),first);
      // Another operator stages the same ID in a site without saving. Its
      // disappearance must not change the local binding or permit confirmation.
      await withBrowser('OPERATOR', async ({go,click,select,ev,wait})=>{
        await go('sites');await click(editSite);await click(summary('HTTPS and site parameters'));
        await select(picker,first);await click(button('Confirm'));remove(first);
        await click(button('Refresh certificate list'));await click(editSite);await click(summary('HTTPS and site parameters'));
        await wait(`(${picker}).selectedOptions[0].textContent.includes('Not in current list')`);
        await click(button('Confirm'));await wait(text('Choose a certificate with available material.'));
        assert.equal(await ev(`(${picker}).value`),first);await click(button('Cancel'));
        assert.equal(actual('getDraft').config.sites.find(s=>s.id===site)?.certificateId,second);
      });
      const remaining=catalogIDs(), expected=new Set([...initialCatalog,...ids]);expected.delete(first);
      assert.deepEqual(remaining,expected,'all certificate IDs including continued rows');
      await field(chain,pem.chainPEM);await field(key,pem.keyPEM);await click(button('Import PEM'));
      await wait(text('This replacement target is no longer available.'));
      await wait(`(${target}).selectedOptions[0].textContent.includes('Not in current list')`);
      assert.equal(await ev(`(${target}).value`),first);assert.ok(await ev(`(${button('Import PEM')}).matches(':disabled')`));
      assert.deepEqual(catalogIDs(),remaining);
      await select(target,'');assert.ok(await ev(`!(${button('Import PEM')}).matches(':disabled')`));await click(button('Close'));
      assert.equal(actual('getDraft').revision,saved.revision,'replacement must leave the saved draft untouched');
    });
    console.log('Certificate operator: distinct domain-first labels, second ID saved and reopened, stale replacement blocked, secret fields cleared.');
  } finally {
    rmSync(privateDir,{recursive:true,force:true});
    const draft=actual('getDraft');
    if(draft.config.sites?.some(s=>s.id===site)){
      draft.config.sites=draft.config.sites.filter(s=>s.id!==site);
      assert.ok(actual('saveDraft',{revision:draft.revision,config:draft.config}).ok);
    }
    for(const id of ids)remove(id);
  }
}
if(!env.TEST_TRAFFIC_INPUT)await certificateSelection(); // traffic.sh owns its separate, initially empty certificate store.

// A reader can load each view, but cannot trigger a privileged method even
// by issuing the JSON-RPC request directly through the authenticated gateway.
await withBrowser('READER',async({go,ev,wait,field,click,viewport,language,observeLogs,discoveryCount,accessible})=>{
  const {reads}=await observeLogs();
  await language('zh-CN');
  for(const [page,label] of [['settings','基本设置'],['sites','反向代理站点'],['streams','TCP / UDP 转发'],['certificates','证书管理'],['logs','证书续期']]) {
    await go(page);await wait(text(label));await wait(`document.documentElement.lang==='zh-cn' || document.documentElement.lang==='zh-CN'`);
    assert.ok(await ev(text('Nginx 代理')), 'localized service menu');
    if(page==='certificates')await wait("!!document.querySelector('#view table')");
    else if(page==='logs'){
      // A fresh reader window can filter, refresh, and view all three sources.
      const revision=actual('getDraft').revision;
      await viewport(390,850);await wait(logReady('renewal'));
      assert.equal(await ev(`(${logFilter}).value`),'');
      assert.ok(await accessible('证书 ID','textbox'));
      await field(logFilter,'reader-log-filter');await click(button('刷新'));await wait(logReady('renewal'));
      await click(logTab('access'));await wait(logReady('access'));assert.ok(!await accessible('证书 ID','textbox'));
      await click(logTab('error'));await wait(logReady('error'));
      await click(logTab('renewal'));await wait(logReady('renewal'));
      assert.equal(await ev(`(${logFilter}).value`),'reader-log-filter');
      assert.deepEqual(reads,[{source:'renewal'},{source:'renewal',id:'reader-log-filter'},{source:'access'},{source:'error'},{source:'renewal',id:'reader-log-filter'}]);
      assert.equal(actual('getDraft').revision,revision);
    }
    else await wait(text('正在编辑的草稿修订版'));
    if(page!=='logs')assert.equal(await ev(`document.querySelectorAll('#view input:not(:disabled),#view textarea,#view select:not(:disabled)').length`),0);
    for(const action of ['保存草稿','应用已保存的修订版','添加站点','添加 Stream 规则','保存凭据','导入 PEM'])assert.equal(await ev(`!!(${button(action)})`),false);
    console.log('Chinese reader view:',page,label);
  }
  assert.equal(discoveryCount(),0,'reader views must not enumerate local addresses');
  const call=(name,args)=>ev(`fetch('/ubus/',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:1,method:'call',params:[L.env.sessionid,'nginx-webui',${JSON.stringify(name)},${JSON.stringify(args)}]})}).then(r=>r.json()).then(m=>m.error?.code ?? m.result?.[0])`);
  assert.equal(await call('listCerts',{}),0);
  assert.equal(await call('getLogs',{source:'access',limit:1}),0);assert.ok([-32002,6].includes(await call('addressChoices',{})));
  for(const [name,args] of [['saveDraft',{}],['apply',{revision:0}],['importCert',{}],['setCredentials',{}]])assert.ok([-32002,6].includes(await call(name,args)),name+' must be denied by rpcd');
  console.log('Authenticated reader: listCerts allowed; proxy and certificate methods denied.');
});
if(env.TEST_CERT_OPERATOR)await withBrowser('CERT_OPERATOR',async({go,ev,wait})=>{
  await go('sites');await wait(text('Editing draft revision'));assert.equal(await ev(`!!(${button('Add site')})`),false);
  const denied=await ev(`fetch('/ubus/',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:1,method:'call',params:[L.env.sessionid,'nginx-webui','addressChoices',{}]})}).then(r=>r.json()).then(m=>m.error?.code??m.result?.[0])`);assert.ok([-32002,6].includes(denied));await go('certificates');await wait(text('Import or replace certificate'));console.log('Certificate-only operator cannot enumerate network candidates.');
});
// Compare the theme's actual firewall editor, never an assumed pixel width.
const references=[], modalMetrics=`(()=>{
  const modal=document.querySelector('body.modal-overlay-active .modal.cbi-modal'), overlay=modal.parentNode;
  return {width:modal.getBoundingClientRect().width,available:overlay.clientWidth,scrolls:overlay.scrollHeight>overlay.clientHeight};
})()`;
function checkModalWidth(name,product,stock,zone){
  const reference=product.scrolls===stock.scrolls?stock:zone;
  assert.equal(product.scrolls,reference.scrolls,`${name}: no stock reference with the same scroll state`);
  assert.equal(product.available,reference.available,`${name}: different available width from the matched stock editor`);
  assert.ok(Math.abs(product.width-reference.width)<=1,`${name}: wrong width for its scroll state`);
}
if(env.TEST_FIREWALL_OPERATOR)await withBrowser('FIREWALL_OPERATOR',async({go,viewport,ev,click,hitPoint,wait})=>{
  for(const [width,height] of [[1280,850],[390,850],[800,2200]]){
    await viewport(width,height);await go('rules');await click(button('Add'));
    await wait(`!!document.querySelector('body.modal-overlay-active .modal.cbi-modal')`);
    await hitPoint(button('Save'));const stock=await ev(modalMetrics);
    if(width===800)assert.equal(stock.scrolls,false,'tall viewport must fit the stock editor');
    await click(button('Dismiss'));
    // Second stock cbi-modal: a shorter editor on the identical theme,
    // viewport and scrollbar settings. Neither firewall form is saved.
    await go('zones');await click(button('Edit'));await click(button('Conntrack Settings'));
    await hitPoint(button('Dismiss'));const zone=await ev(modalMetrics);
    // A short form inheriting the long form's width must fail even though
    // that width belongs to a real stock modal at this very viewport.
    if(stock.scrolls!==zone.scrolls && Math.abs(stock.width-zone.width)>1)
      assert.throws(()=>checkModalWidth('mixed geometry',{...zone,width:stock.width},stock,zone),/wrong width for its scroll state/);
    console.log(`Stock firewall ${width}×${height}: rule ${stock.width} (scroll=${stock.scrolls}), zone conntrack ${zone.width} (scroll=${zone.scrolls})`);
    await click(button('Dismiss'));references.push({width,height,stock,zone});
  }
});
if(references.length)await withBrowser('OPERATOR',async({go,viewport,ev,click,hitPoint,wait})=>{
  for(const {width,height,stock,zone} of references){
    await viewport(width,height);
    async function measure(name,actions){
      for(const action of actions)await hitPoint(button(action));
      const product=await ev(modalMetrics);
      checkModalWidth(name,product,stock,zone);
      console.log(`Modal ${width}×${height}: ${name} ${product.width} (scroll=${product.scrolls})`);
    }
    await go('sites');await wait(button('Add site'));
    const gutter=`getComputedStyle(document.querySelector('#modal_overlay')).scrollbarGutter`;
    const previousGutter=await ev(gutter);
    await click(button('Add site'));await measure('site',['Cancel','Confirm']);
    assert.equal(await ev(gutter),previousGutter,'plugin must not override the shared overlay gutter');
    await click(button('Path configuration'));await click(button('Edit'));await measure('path',['Cancel','Confirm']);
    await click(button('Cancel'));await measure('restored site',['Cancel','Confirm']);
    await click(button('Cancel'));assert.equal(await ev(gutter),previousGutter);
    await go('streams');await click(button('Add Stream rule'));await measure('stream',['Cancel','Confirm']);await click(button('Cancel'));
    // The asynchronously populated catalogue sits above the form openers.
    // Wait for its layout before dispatching pointer clicks on a narrow page.
    await go('certificates');await wait(`!!document.querySelector('#view table')`);
    for(const [name,action] of [['Write-only DNS credentials','Save credentials'],['Request certificate','Start issuance'],['Import or replace certificate','Import PEM']]){
      await click(button(name));await measure(name,[action,'Close']);await click(button('Close'));
    }
  }
});
await withBrowser('OPERATOR',async({go,ev,field,click,key,wait,select,interceptRPC,blockDiscovery,accessible})=>{
  const before=actual('getDraft'),old=actual('status');assert.ok(before.ok&&old.ok);
  const connections=before.config.basic.workerConnections===512?513:512;
  await field(input('workerConnections'),String(connections));
  await click(button('HTTP defaults')); const limit=before.config.http.uploadLimitMiB===27?28:27;
  await field(input('uploadLimitMiB'),String(limit));await click(button('Save draft'));await wait(text('Draft saved.'));
  const saved=actual('getDraft');assert.ok(saved.revision>before.revision);assert.equal(saved.config.http.uploadLimitMiB,limit);assert.equal(actual('status').activeGeneration,old.activeGeneration);
  assert.equal(saved.config.basic.workerConnections,connections);
  // Both cancel levels and both views of / operate on a single unsaved transaction.
  await go('sites');await click(button('Add site'));await field(control('Upstream host'),'origin.example.test');await field(control('Upstream port'),'8080');
  assert.ok(await accessible('Site name','textbox'));assert.ok(!await accessible('Add path route','button'));
  await click(button('Path configuration'));await wait(text('http://origin.example.test:8080'));
  assert.ok(!await accessible('Site name','textbox'));assert.ok(await accessible('Add path route','button'));
  await key('Tab',{windowsVirtualKeyCode:9});
  assert.ok(await ev(`document.activeElement.closest('[data-tab-title]')?.getAttribute('data-tab-active')==='true'`),'Tab entered a clipped pane');
  await click(button('Edit'));
  assert.equal(await ev(`(${control('Upstream host')}).value`),'origin.example.test');
  await field(control('Upstream host'),'unused.example.test');await click(button('Cancel'));await wait(text('http://origin.example.test:8080'));
  assert.equal(await ev('document.activeElement.textContent'),'Edit');
  const activeTab=()=>ev("document.querySelector('.modal .cbi-tabmenu .cbi-tab a')?.textContent");
  assert.equal(await activeTab(),'Path configuration');
  await click(button('Edit'));await field(control('Upstream port'),'8088');await click(button('Confirm'));await wait(text('http://origin.example.test:8088'));
  await click(button('Quick configuration'));assert.equal(await ev(`(${control('Upstream port')}).value`),'8088');
  await click(button('Path configuration'));await click(button('Edit'));
  assert.equal(await ev(`(${control('Upstream host')}).value`),'origin.example.test');await click(button('Cancel'));
  await click(button('Add path route'));await field(control('Path prefix'),'/');await field(control('Upstream host'),'origin.example.test.');await field(control('Upstream port'),'8081');await click(button('Confirm'));await wait(text('Duplicate path prefix.'));
  await field(control('Path prefix'),'/api/');await click(button('Confirm'));await click(button('Quick configuration'));
  const toggle=control('Enable quick root path configuration');
  await click(toggle);await click(button('Path configuration'));assert.equal(await ev("document.querySelector('.modal tbody').rows.length"),1);await wait(text('http://origin.example.test.:8081'));
  await click(button('Quick configuration'));await click(toggle);assert.equal(await ev(`(${control('Upstream host')}).value`),'origin.example.test');
  const ids=new Set([...(saved.config.sites??[]),...(saved.config.streams??[])].map(row=>row.id));
  let n=0;while(ids.has('tabs-test-'+n))n++;
  await field(control('Site name'),'tabs-test-'+n);await field(control('Exact domains (space separated)'),'tabs.test');
  // Type ahead in the closed native select; mouse-opening it would route
  // subsequent keys to a separate platform popup, outside the CDP page.
  await ev(`(${control('Listen IP address')}).focus()`);await key('a',{code:'KeyA',windowsVirtualKeyCode:65,text:'a'});
  assert.equal(await ev(`(${control('Listen IP address')}).value`),'0.0.0.0');
  await field(control('Listen port'),'65536');await click(button('Path configuration'));await click(button('Confirm'));
  assert.equal(await activeTab(),'Quick configuration');assert.ok(await ev(`(${control('Listen port')})===document.activeElement`));
  assert.ok(await accessible('Site name','textbox'));assert.ok(!await accessible('Add path route','button'));
  await field(control('Listen port'),'8082');await click(summary('HTTPS and site parameters'));await click(control('HTTPS listener'));
  await click(summary('HTTPS and site parameters'));await click(button('Path configuration'));await click(button('Confirm'));
  assert.equal(await activeTab(),'Quick configuration');assert.ok(await ev(`(${control('Certificate')})===document.activeElement && document.activeElement.closest('details').open`));
  await click(button('Path configuration'));
  await click(button('Cancel'));assert.deepEqual(actual('getDraft'),saved);
  await click(button('Add site'));assert.equal(await activeTab(),'Quick configuration');await click(button('Cancel'));
  await go('streams');await click(button('Add Stream rule'));
  for(const host of ['origin.example.test.','::ffff:0:c000:201']){
    await field(control('Upstream host'),host);assert.equal(await ev(`(${control('Upstream host')}).value`),host);
  }
  await click(button('Cancel'));
  await go('certificates');await click(button('Import or replace certificate'));await click(button('Import PEM'));await wait(text('Both the full chain and private key are required.'));await click(button('Close'));assert.deepEqual(actual('getDraft'),saved);
  await go('settings');await wait(text('Editing draft revision'));
  if (env.TEST_TRAFFIC_INPUT) {
    // This private host file came from the pinned guest's short-lived test
    // process. Never serialize PEM into a JavaScript expression or shell argv.
    const f=JSON.parse(readFileSync(env.TEST_TRAFFIC_INPUT,'utf8'));
    const edit=(name,value)=>field(control(name),String(value));
    const flag=name=>click(control(name));
    const save=async()=>{await click(button('Save draft'));await wait(text('Draft saved.'));};
    const chosenIP='127.27.0.2', initialIP='127.0.0.1';
    const alias=action=>execFileSync(env.TEST_TRANSPORT,[`[ "$(cat /proc/sys/kernel/random/boot_id)" = '${env.TEST_BOOT_ID}' ] && ip addr ${action} ${chosenIP}/32 dev lo`],{stdio:'ignore'});
    async function listener(label,ip){
      const expr=control(label), choices=await ev(`Array.from((${expr}).options,o=>[o.value,o.textContent])`);
      assert.equal(await ev(`(${expr}).value`),'');
      assert.deepEqual(choices.filter(([v])=>v===initialIP || v===chosenIP),[[initialIP,'lo · '+initialIP],[chosenIP,'lo · '+chosenIP]]);
      assert.ok(['0.0.0.0','::'].every(ip=>choices.some(([v])=>v===ip)));
      await select(expr,ip);
    }
    await go('certificates');
    await click(button('Import or replace certificate'));
    await field(`document.querySelectorAll('.modal textarea')[0]`,f.chain);
    await field(`document.querySelectorAll('.modal textarea')[1]`,f.key);
    await click(button('Import PEM'));await wait(text('Operation confirmed: prd-'));
    const id=actual('listCerts').certificates[0].id;
    alias('add');
    try {
    await go('sites');
    for(const [name,routes] of [['alpha',[['/',f.a],['/long/',f.b]]],['beta',[['/',f.b]]]]) {
      await click(button('Add site'));await edit('Site name',name);await flag('Enabled');
      await edit('Exact domains (space separated)',name+'.test');await listener('Listen IP address',name==='alpha'?chosenIP:initialIP);await edit('Listen port',443);
      await click(summary('HTTPS and site parameters'));await flag('HTTPS listener');await select(control('Certificate'),id);
      if(name==='alpha'){await flag('Redirect HTTP to HTTPS');await listener('Redirect listen IP',chosenIP);await edit('Redirect listen port',28080);}
      if(name==='alpha'){
        const tools={click,ev,wait,field,key,select};
        await directive(tools,siteDirectives,'0','proxy_set_header','X-Scheme https');
        assert.equal(await ev(`(${directiveRow('0')}).querySelector('a').href`),'https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_set_header');
        assert.ok(await ev(`(${directiveRow('0')}).innerText.includes('proxy_set_header field value;')`));
        await directive(tools,siteDirectives,'1','proxy_set_header','X-Fixture "second header"');
        await directive(tools,siteDirectives,'2','types',null);
        const block=directiveRow('2');await click(`(${block}).querySelector('.directive-list > button.cbi-button-add')`);
        await field(control('MIME type'),'text/plain');await field(control('Extensions'),'fixture other');
        await click(`(${directiveRow('1')}).querySelector('button[aria-label="Move up"]')`);
      }
      async function upstream(port){await edit('Upstream host','127.0.0.1');await edit('Upstream port',port);await click(summary('Host, WebSocket and path parameters'));await flag('WebSocket');}
      await upstream(routes[0][1]);await click(button('Path configuration'));
      for(const [prefix,port] of routes.slice(1)){
        await click(button('Add path route'));await edit('Path prefix',prefix);await upstream(port);
        await directive({click,ev,wait,field,key,select},siteDirectives,'0','proxy_set_header','x-scheme path');await click(button('Confirm'));
      }
      await click(button('Confirm'));
    }
    await save();const sites=actual('getDraft').config.sites;
    assert.deepEqual(sites.map(s=>[s.certificateId,s.paths.length]),[[id,2],[id,1]]);
    assert.equal(sites[0].listen.host,chosenIP);assert.equal(sites[0].redirect.host,chosenIP);
    const defaults=[header('X-Fixture "second header"'),header('X-Scheme https'),{name:'types',value:'',children:[{name:'text/plain',value:'fixture other'}]}];
    assert.deepEqual(sites[0].extraParams,defaults);assert.deepEqual(sites[0].paths[1].extraParams,[header('x-scheme path')]);
    assert.ok(!sites[1].extraParams?.length);
    await click(button('Edit'));await click(summary('HTTPS and site parameters'));
    await click(`(${directiveRow('2')}).querySelector(':scope > .cbi-button-remove')`);await click(button('Cancel'));
    await click(button('Edit'));await click(summary('HTTPS and site parameters'));
    assert.equal(await ev(`(${control('Extensions')}).value`),'fixture other');await click(button('Cancel'));
    // Save errors must target the attempted draft, including unsaved nested rows.
    const tools={click,ev,wait,field,key,select};
    const parentEdit=async()=>{await click(button('Edit'));await click(summary('HTTPS and site parameters'));};
    await parentEdit();
    const firstPicker=`(${directiveRow('0')}).querySelector('.cbi-dropdown')`;
    const countChoices=()=>ev(`(${firstPicker}).querySelectorAll('ul li[data-value]').length`);
    const closedCount=await countChoices();
    await ev(`(${firstPicker}).focus()`);await key('Tab',{windowsVirtualKeyCode:9});
    assert.equal(await countChoices(),closedCount,'Tab traversing a closed picker populated its menu');
    await ev(`(${firstPicker}).focus()`);await key('ArrowDown',{windowsVirtualKeyCode:40});
    await wait(`(${firstPicker}).hasAttribute('open') && (${firstPicker}).querySelector('ul.dropdown li[data-value="gzip"]')`);
    await key('Escape',{windowsVirtualKeyCode:27});
    await directive(tools,siteDirectives,'3','gzip',null);
    const argumentAt=i=>`(${directiveRow(String(i))}).querySelector(':is(select,input)[id$=".value"]')`;
    assert.equal(await ev(`(${argumentAt(3)}).value`),'on');
    await directive(tools,siteDirectives,'4','grpc_ssl_trusted_certificate',null);
    assert.deepEqual(await ev(`Array.from((${argumentAt(4)}).options,o=>o.value)`),['@system-ca']);
    await directive(tools,siteDirectives,'5','proxy_ssl_protocols',null);await click(button('Confirm'));
    assert.ok(await ev(`document.activeElement===(${argumentAt(5)})`),'empty TLS protocol list must be rejected at Confirm');
    await field(argumentAt(5),'TLSv1.2');await click(button('Confirm'));await save();
    assert.deepEqual(actual('getDraft').config.sites[0].extraParams.slice(3),[
      {name:'gzip',value:'on'},{name:'grpc_ssl_trusted_certificate',value:'@system-ca'},{name:'proxy_ssl_protocols',value:'TLSv1.2'}]);
    await parentEdit();for(const i of ['5','4','3'])await click(`(${directiveRow(i)}).querySelector(':scope > .cbi-button-remove')`);
    await click(button('Confirm'));await save();
    const confirm=()=>click(button('Confirm'));
    const rowError=async(path,reason)=>{
      const target=directiveRow(path);
      await wait(`document.activeElement===(${target}) && (${target}).querySelector(':scope > [role="alert"]').textContent.includes(${JSON.stringify(reason)})`);
      assert.ok(!await ev(`(${target}).querySelector(':scope > [role="alert"]').textContent.includes('fixture-marker')`));
    };
    async function pendingAction(method,label){
      const release=await interceptRPC(method);await click(button(label));
      try {assert.ok(!await accessible('Edit','button'),'an overlapping site editor was available during '+method);}
      finally {await release();}
    }
    const revision=actual('getDraft').revision;
    await parentEdit();await directive(tools,siteDirectives,'3','proxy_set_header','x-SCHEME fixture-marker');await confirm();
    await pendingAction('saveDraft','Save draft');await rowError('3','Site 1, defaults, row 4');assert.equal(actual('getDraft').revision,revision);
    await field(`(${directiveRow('3')}).querySelector('input[id$=".value"]')`,'Host fixture-marker');await confirm();
    await click(button('Save draft'));await rowError('3','managed setting');await click(`(${directiveRow('3')}).querySelector(':scope > .cbi-button-remove')`);
    await confirm();await save();
    async function pathEdit(){await click(button('Edit'));await click(button('Path configuration'));
      await click("document.querySelector('.modal [data-tab-title][data-tab=paths] tbody tr:nth-child(2) button')");
      await click(summary('Host, WebSocket and path parameters'));}
    await pathEdit();await directive(tools,siteDirectives,'1','limit_except','GET');
    const children=`(${directiveRow('1')}).querySelector('.directive-list')`;
    await directive(tools,children,'1.0','include','fixture-marker');await confirm();await confirm();
    await click(button('Save draft'));await rowError('1.0','Site 1, path 2, row 2.1');await rowError('1.0','restricted resource');
    await click(`(${directiveRow('1')}).querySelector(':scope > .cbi-button-remove')`);
    const [missing,argument]=env.TEST_MISSING_FORM.split(' ');
    await directive(tools,siteDirectives,'1',missing,argument);await confirm();await confirm();await save();
    await pendingAction('apply','Apply saved revision');await rowError('1','required module is unavailable');
    assert.deepEqual(actual('status').lastDiagnostic,{siteIndex:0,pathIndex:1,rowPath:[1],code:'module-unavailable'});
    assert.equal(actual('status').activeGeneration,old.activeGeneration);
    await click(`(${directiveRow('1')}).querySelector(':scope > .cbi-button-remove')`);await confirm();await confirm();
    // The local edit has removed the row, but Apply still tests the saved revision.
    await click(button('Apply saved revision'));const link=`document.querySelector('#view a[href*="directive="]')`;
    await wait(link);const diagURL=new URL(await ev(`(${link}).href`));
    assert.deepEqual([...diagURL.searchParams],[['revision',String(actual('getDraft').revision)],['directive','0,1,1']]);
    assert.ok(!await ev("!!document.querySelector('body.modal-overlay-active')"));
    await withBrowser('READER',async({go,wait,ev})=>{
      await go('sites'+diagURL.search);await wait(`document.activeElement===(${directiveRow('1')}) && (${directiveRow('1')}).innerText.includes(${JSON.stringify(missing)})`);
      assert.ok(!await ev(`(${siteDirectives}).querySelector('button, .cbi-dropdown,input:not(:disabled)')`));
    });
    await save();
    // A persisted rejected generation must not target a newer draft when reopened.
    await go('sites'+diagURL.search);await wait(button('Edit'));await wait(text('Last failed deployment (may refer to an older draft):'));
    assert.ok(!await ev("!!document.querySelector('body.modal-overlay-active')"));
    assert.deepEqual(actual('getDraft').config.sites,sites);
    console.log('Save located duplicate, managed Host and nested resource; Apply located preflighted missing directive',missing,'without changing the active generation.');
    await go('streams');
    for(const proto of ['tcp','udp']) {
      await click(button('Add Stream rule'));await edit('Rule ID',proto);await flag('Enabled');
      if(proto==='udp')await select(control('Protocol'),proto);
      await listener('Listen IP address',proto==='tcp'?chosenIP:initialIP);
      await edit('Upstream host','127.0.0.1');await edit('Upstream port',f[proto]);
      if(proto==='tcp')for(const invalid of [0,65536]){
        await edit('Listen port',invalid);await click(button('Confirm'));
        await wait(`(${control('Listen port')})?.classList.contains('cbi-input-invalid')`);
      }
      await edit('Listen port',28188);await click(button('Confirm'));
    }
    await save();assert.deepEqual(actual('getDraft').config.streams.map(s=>s.protocol),['tcp','udp']);
    assert.equal(actual('getDraft').config.streams[0].listen.host,chosenIP);
    } finally { alias('del'); }
    await withBrowser('READER',async({go,ev,click,wait,accessible})=>{
      await go('sites');await click(button('Details'));
      const siteName=await accessible('Site name','textbox');
      assert.equal(siteName?.properties.find(p=>p.name==='disabled')?.value.value,true);
      await click(summary('HTTPS and site parameters'));
      assert.ok(await ev(`(${directiveRow('0')}).innerText.includes('proxy_set_header') && (${directiveRow('0')}).querySelector('input[id$=".value"]').value==='X-Fixture "second header"'`));
      assert.ok(await ev(`!(${siteDirectives}).querySelector('button, .cbi-dropdown,input:not(:disabled)')`));
      await click(button('Path configuration'));assert.ok(!await accessible('Site name','textbox'));
      await click(button('Details'));assert.ok(await accessible('Path prefix','textbox'));
      await click(button('Close'));assert.equal(await ev('document.activeElement.textContent'),'Details');
      await go('streams');await click(button('Details'));await wait(text('Stream rule'));
      const host=await accessible('Upstream host','textbox'),listen=await accessible('Listen IP address','combobox'),enabled=await accessible('Enabled','checkbox');
      assert.equal(host?.value?.value,'127.0.0.1');assert.ok(listen?.value?.value.includes(chosenIP));
      assert.equal(enabled?.properties.find(p=>p.name==='checked')?.value.value,'true');
      for(const n of [host,listen,enabled])assert.equal(n.properties.find(p=>p.name==='disabled')?.value.value,true);
    });
    // Lost address: distinguish a successful enumeration from an unavailable one.
    for(const failed of [true,false]){
      await blockDiscovery(failed);await go('sites');await click(button('Edit'));
      const picker=control('Listen IP address');assert.equal(await ev(`(${picker}).value`),chosenIP);
      const description=await ev(`(${picker}).selectedOptions[0].textContent`);
      assert.equal(description,chosenIP+' · '+(failed?'Saved address':'Currently unassigned'));
      if(failed){assert.ok(!description.includes('Currently unassigned'));await click(button('Cancel'));}
    }
    // Restore the traffic fixture's expected endpoints before its one real apply.
    await select(control('Listen IP address'),initialIP);await click(summary('HTTPS and site parameters'));
    await flag('Redirect HTTP to HTTPS');await click(button('Confirm'));await save();
    await go('streams');await click(button('Edit'));await select(control('Listen IP address'),initialIP);
    await click(button('Confirm'));await save();
    assert.ok(actual('getDraft').config.sites.every(s=>s.listen.host===initialIP&&!s.redirect));
    assert.ok(actual('getDraft').config.streams.every(s=>s.listen.host===initialIP));
    assert.equal(actual('status').activeGeneration,old.activeGeneration);
  }
  await click(button('Apply saved revision'));await wait(text('Saved revision applied.'));const active=actual('status');assert.ok(active.running&&active.masterPID>0&&active.activeGeneration!==old.activeGeneration);
  console.log('Authenticated operator saved and applied; new generation and procd master:',active.activeGeneration,active.masterPID);
});
