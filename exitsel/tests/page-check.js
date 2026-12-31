// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Joe Fernandez
// Real-browser check of www/index.html against a stub server that answers cgi-bin/exitsel.
// Usage: NODE_PATH=<node_modules holding playwright> node tests/page-check.js <exitsel-dir>
// Asserts: three buttons, configured one marked, light and dark at 390x844, a switch end to end
// (POST is application/x-exitsel with choice=<id>; a POST whose connection is dropped still polls to completion), a refused GET on load and during a switch,
// no click taken until the page has been in view for 1 s (a borrowed double-click from a popup included), a re-read on
// coming back into view, late answers dropped, status_error, a stalled answer body, a switch pressed right after a
// failed one.
// With EXITSEL_SCREENS=<directory>, also writes {light,dark}.png there at 2x.
const http = require('http'), fs = require('fs'), path = require('path');
const { chromium } = require('playwright');
const root = path.resolve(process.argv[2] || path.join(__dirname, '..'));
let pass = 0, fail = 0;
const ck = (n, c) => { if (c) pass++; else { fail++; console.log('FAIL: ' + n); } };

let choices = [{id:'off',label:'Off',ip:''},{id:'home',label:'exit-home',ip:'192.0.2.10'},{id:'proton',label:'exit-vpn',ip:'192.0.2.20'}];
let st = { configured:'home', configured_ip:'192.0.2.10', active_ip:'192.0.2.10', backend:'Running' };
let posts = [], pendingSince = 0, dropPost = false, gets = 0, hits = 0;
let postAnswer = null; // null = switch; { code, body } = answer that and change nothing
let refuse = null, refusedGets = 0; // refuse = { code, error, left }: the next `left` GETs are refused
let stall = { GET: 0, POST: 0 }; // the next n answers send their headers and half a body, and no more
let late = [], dead = false; // late: ms per GET, answered that late with the state as asked (ms < 0: not JSON, a failed read); dead: GETs dropped
const screens = process.env.EXITSEL_SCREENS;
function getJson() {
  // After a POST the stub reports a restart in progress for 1.5 s (backend NoState, a failed-poll-like state).
  const restarting = pendingSince && Date.now() - pendingSince < 1500;
  return { choices, configured: st.configured, configured_ip: st.configured_ip, enabled: st.enabled !== false, run_exit_node: false,
    backend: restarting ? 'Starting' : st.backend, active_ip: restarting ? '' : st.active_ip, active_online: !restarting && !!st.active_ip,
    conf_errors: st.conf_errors || [], status_error: st.status_error }; // undefined is left out, as an old CGI does
}
const server = http.createServer((req, res) => {
  if (req.url.startsWith('/cgi-bin/exitsel')) {
    res.setHeader('Content-Type', 'application/json'); res.setHeader('Cache-Control', 'no-store');
    hits++; if (req.method === 'GET') gets++;
    const stalled = () => { if (!(stall[req.method] > 0)) return false; stall[req.method]--; res.write('{"ok":'); return true; };
    if (req.method === 'POST') {
      let b = ''; req.on('data', d => b += d); req.on('end', () => {
        posts.push({ hdr: req.headers['content-type'], body: b });
        if (postAnswer) { res.statusCode = postAnswer.code; return res.end(postAnswer.body); }
        const c = choices.find(x => 'choice=' + x.id === b);
        if (!c) { res.statusCode = 400; return res.end('{"ok":false,"error":"unknown choice"}'); }
        st = { configured: c.id, configured_ip: c.ip, active_ip: c.ip, backend: 'Running' }; pendingSince = Date.now();
        if (dropPost) return req.socket.destroy();
        if (stalled()) return;
        res.end(JSON.stringify({ ok: true, configured: c.id }));
      });
    } else if (stalled()) {
      // left open: the page has to give up by itself
    } else if (dead) {
      req.socket.destroy();
    } else if (late.length) {
      const ms = late.shift(), body = JSON.stringify(getJson());
      setTimeout(() => res.end(ms < 0 ? 'not an answer' : body), Math.abs(ms));
    } else if (refuse && refuse.left > 0) {
      refuse.left--; refusedGets++; res.statusCode = refuse.code;
      res.end(JSON.stringify({ ok: false, error: refuse.error }));
    } else res.end(JSON.stringify(getJson()));
  } else if (req.url === '/' || req.url === '/index.html') {
    res.setHeader('Content-Type', 'text/html'); res.end(fs.readFileSync(path.join(root, 'www/index.html')));
  } else { res.statusCode = 404; res.end(); }
});

const sleep = ms => new Promise(r => setTimeout(r, ms));
async function until(f, ms) { // true once f() is truthy, false after ms: a failure, not an abort
  const end = Date.now() + (ms || 5000);
  for (;;) {
    try { if (await f()) return true; } catch (e) { /* page not ready */ }
    if (Date.now() > end) return false;
    await sleep(50);
  }
}

async function more(browser, url) {
  const errs = [], ipify = [];
  let ipifyFails = false;
  const ctx = await browser.newContext({ viewport: { width: 390, height: 844 } });
  await ctx.route('https://api.ipify.org/**', r => { ipify.push(1); return ipifyFails ? r.abort() : r.fulfill({ status: 200, contentType: 'application/json', body: '{"ip":"203.0.113.7"}' }); });
  // Date.now can be skewed by the test, to reach the 90 s timeout without waiting for it
  await ctx.addInitScript(() => { const now = Date.now.bind(Date); window.__skew = 0; Date.now = () => now() + window.__skew; });
  const page = await ctx.newPage(); page.on('pageerror', e => errs.push(String(e)));
  const btn = id => '#choices button[data-id="' + id + '"]';
  const text = id => page.textContent('#' + id, { timeout: 1000 });
  const cls = () => page.getAttribute('#status', 'class');
  const allEnabled = () => page.locator('#choices button').evaluateAll(bs => bs.length > 0 && bs.every(b => !b.disabled));
  const three = choices;
  const base = { configured: 'home', configured_ip: '192.0.2.10', active_ip: '192.0.2.10', backend: 'Running' };
  async function open(state) {
    st = Object.assign({}, base, state); pendingSince = 0; postAnswer = null; refuse = null; dropPost = false;
    await page.goto(url);
    await until(async () => (await text('status')) !== 'loading');
  }
  async function note(name, state, want) {
    await open(state);
    ck(name + ': note', await until(async () => (await text('note')) === want, 2000));
  }
  const offNote = 'Off: traffic and DNS lookups leave by the uplink.';
  const nothing = { configured: 'off', configured_ip: '', active_ip: '' };

  // conf errors, shown with any other note
  await note('one bad line', Object.assign({ conf_errors: [3] }, nothing), offNote + ' exitsel.conf: line 3 is not valid');
  await note('two bad lines', { conf_errors: [2, 5] }, 'exitsel.conf: lines 2, 5 are not valid');
  choices = [];
  await note('unreadable conf', { configured: 'other', configured_ip: '', active_ip: '', conf_errors: [0] },
    'No exit node is set. No button matches. exitsel.conf cannot be read');
  ck('unreadable conf: no buttons', await page.locator('#choices button').count() === 0);

  // off is the empty ip, whatever the id
  choices = [{ id: 'off', label: 'Not off', ip: '192.0.2.20' }, { id: 'direct', label: 'Direct', ip: '' }, { id: 'none', label: 'None', ip: '' }];
  await note('direct chosen', { configured: 'direct', configured_ip: '', active_ip: '' }, offNote);
  ck('direct chosen: status', (await text('status')) === 'no exit node');
  await open({ configured: 'off', configured_ip: '192.0.2.20', active_ip: '192.0.2.20' });
  ck('off with an address: status', (await text('status')) === 'node online');
  ck('off with an address: no note', (await text('note')) === '');
  await open({ configured: 'off', configured_ip: '192.0.2.20', active_ip: '' });
  ck('off with an address, not yet active: switching', (await text('status')) === 'switching');
  await note('other, nothing set', { configured: 'other', configured_ip: '', active_ip: '' }, 'No exit node is set. No button matches.');
  ck('other, nothing set: status', (await text('status')) === 'no exit node');
  await open({ configured: 'other', configured_ip: '203.0.113.9', active_ip: '192.0.2.20' });
  ck('other, another node active: offline', (await text('status')) === 'node offline' && (await cls()) === 'v bad');
  // the second empty-ip choice: the router answers with its stored ip, so the switch must still finish
  await open({ configured: 'off', configured_ip: '192.0.2.20', active_ip: '192.0.2.20' });
  if (await page.locator(btn('none')).count()) {
    const want = 'none'; st.conf_errors = [];
    await page.click(btn(want));
    await sleep(100); st.configured = 'direct'; // the CGI names the first empty-ip line
    ck('second empty-ip choice: switch completes', await until(async () => (await allEnabled()) && (await text('status')) === 'no exit node', 8000));
  } else ck('second empty-ip choice offered', false);
  choices = three;

  // a failure stays visible; the next switch clears it
  const refusedText = 'failed: Tailscale is not enabled';
  await open({});
  postAnswer = { code: 409, body: '{"ok":false,"error":"Tailscale is not enabled"}' };
  let before = gets;
  await page.click(btn('proton'));
  await until(() => gets > before); await sleep(300);
  ck('refused switch: status kept after reload', (await text('status')) === refusedText && (await cls()) === 'v bad');
  ck('refused switch: buttons usable', await until(allEnabled, 3000));
  postAnswer = null;
  await page.click(btn('proton'));
  ck('next switch clears the failure', await until(async () => (await text('status')) === 'node online' && (await allEnabled()), 10000));
  await open({});
  postAnswer = { code: 409, body: '{"ok":false,"error":"Tailscale is not enabled"}' };
  refuse = { code: 403, error: 'bad Host', left: 1 }; before = gets;
  await page.click(btn('proton'));
  await until(() => gets > before); await sleep(300);
  ck('refused switch, refused reload: status kept', (await text('status')) === refusedText);

  // timeout: the stub never settles; skew the clock past 90 s
  for (const reloadFails of [false, true]) {
    const n = reloadFails ? 'timeout, reload refused' : 'timeout';
    await open({});
    postAnswer = { code: 200, body: '{"ok":true,"configured":"proton"}' };
    before = gets;
    await page.click(btn('proton'));
    await until(() => gets > before, 8000);
    if (reloadFails) refuse = { code: 403, error: 'bad Host', left: 100 };
    before = gets;
    await page.evaluate(() => { window.__skew = 100000; });
    await until(async () => (await text('status')).startsWith('timed out'), 10000);
    await until(() => gets > before); await sleep(500);
    ck(n + ': status kept', (await text('status')) === 'timed out after 90 s' && (await cls()) === 'v bad');
    ck(n + ': buttons usable', await until(allEnabled, 3000));
  }

  ipifyFails = true;
  await open({});
  ck('ipify fails: could not check', await until(async () => (await text('leaving')) === 'could not check', 3000));
  ipifyFails = false;
  ck('later cases: no page errors', errs.length === 0);

  // framed by another origin: nothing to click, nothing asked
  await open({});
  const box = await page.locator(btn('proton')).boundingBox();
  const at = [box.x + box.width / 2, box.y + box.height / 2];
  let attrs = '';
  const framer = http.createServer((req, res) => {
    res.setHeader('Content-Type', 'text/html');
    res.end('<!doctype html><body style="margin:0"><iframe src="' + url + '" style="border:0;width:390px;height:844px" ' + attrs + '></iframe>');
  });
  await new Promise(r => framer.listen(0, '127.0.0.1', r));
  for (const [name, a] of [['plain iframe', ''], ['sandboxed iframe', 'sandbox="allow-scripts"']]) {
    attrs = a; st = Object.assign({}, base); refuse = null; postAnswer = null;
    await page.goto('about:blank');
    hits = 0; posts = []; ipify.length = 0;
    await page.goto('http://127.0.0.1:' + framer.address().port + '/', { waitUntil: 'load' });
    await sleep(1500);
    const f = page.frames()[1];
    ck(name + ': no button', !!f && await f.locator('#choices button').count() === 0);
    ck(name + ': no CGI request', hits === 0);
    ck(name + ': no ipify request', ipify.length === 0);
    await page.mouse.click(at[0], at[1]); await sleep(500);
    ck(name + ': no POST after a click', posts.length === 0);
    ck(name + ': says why', !!f && (await f.textContent('#status')) === 'refused: open this page directly, not inside another page' && (await f.getAttribute('#status', 'class')) === 'v bad');
  }
  framer.close();
  await ctx.close();
}

const onStub = { configured: 'home', configured_ip: '192.0.2.10', active_ip: '192.0.2.10', backend: 'Running' };
const onProton = { configured: 'proton', configured_ip: '192.0.2.20', active_ip: '192.0.2.20', backend: 'Running' };
const reset = state => { st = Object.assign({}, onStub, state); pendingSince = 0; posts = []; postAnswer = null; refuse = null; dropPost = false; late = []; dead = false; stall = { GET: 0, POST: 0 }; };

// arming, the re-read on return, late answers, status_error
async function back(browser, url) {
  const errs = [], ipify = [];
  let ipifyPlan = []; // { ip, ms } per request, then the default
  const ctx = await browser.newContext({ viewport: { width: 390, height: 844 } });
  await ctx.route('https://api.ipify.org/**', async r => {
    ipify.push(1);
    const p = ipifyPlan.shift() || { ip: '203.0.113.7', ms: 0 };
    await sleep(p.ms);
    await r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ip: p.ip }) }).catch(() => {});
  });
  const page = await ctx.newPage(); page.on('pageerror', e => errs.push(String(e)));
  const btn = id => '#choices button[data-id="' + id + '"]';
  const text = id => page.textContent('#' + id, { timeout: 1000 });
  const cls = () => page.getAttribute('#status', 'class');
  const buttons = () => page.locator('#choices button').evaluateAll(bs => bs.map(b => b.disabled));
  const allEnabled = async () => { const d = await buttons(); return d.length > 0 && d.every(x => !x); };
  const allDisabled = async () => { const d = await buttons(); return d.length > 0 && d.every(x => x); };
  const pressed = () => page.evaluate(() => (document.querySelector('#choices button[aria-pressed="true"]') || { dataset: {} }).dataset.id);
  // the page hears it is shown (or hidden); headless has no way to do it for real
  const show = state => page.evaluate(v => {
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => v });
    document.dispatchEvent(new Event('visibilitychange'));
  }, state || 'visible');
  const restored = persisted => page.evaluate(p => window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: p })), persisted);
  async function open(state) {
    reset(state); ipifyPlan = [];
    await page.goto(url);
    await until(async () => (await text('status')) !== 'loading' && (await text('leaving')) !== 'checking');
  }
  const settled = () => until(allEnabled, 3000);

  // a click in the first second is not taken
  reset({}); postAnswer = { code: 200, body: '{"ok":true}' };
  await page.goto(url);
  // in the page: clicked the first time the button is seen
  await page.waitForFunction(s => { const b = document.querySelector(s); if (!b) return false; window.__seen = performance.now(); b.dispatchEvent(new MouseEvent('click', { bubbles: true })); return true; }, btn('proton'), { timeout: 5000 });
  ck('just rendered: buttons disabled', await allDisabled());
  await sleep(300);
  ck('just rendered: a click sends no POST', posts.length === 0);
  ck('armed within a bound', await settled());
  ck('armed no sooner than about 1 s', await page.evaluate(() => performance.now() - window.__seen) >= 900);
  await page.evaluate(s => document.querySelector(s).dispatchEvent(new MouseEvent('click', { bubbles: true })), btn('proton'));
  ck('control: the same click after 1 s sends a POST', await until(() => posts.length === 1, 2000));

  // the handler checks for itself
  await open({}); postAnswer = { code: 200, body: '{"ok":true}' };
  await page.evaluate(s => { const b = document.querySelector(s); b.disabled = false; b.click(); }, btn('proton'));
  await sleep(300);
  ck('unarmed, disabled removed: no POST', posts.length === 0);

  // every way back into view restarts the clock
  for (const [name, fire] of [
    ['window focus', 'window.dispatchEvent(new Event("focus"))'],
    ['visibilitychange', 'document.dispatchEvent(new Event("visibilitychange"))'],
    ['pageshow', 'window.dispatchEvent(new PageTransitionEvent("pageshow"))']]) {
    await open({}); postAnswer = { code: 200, body: '{"ok":true}' };
    await settled();
    // measured first: a re-read on return rebuilds the buttons in the same places
    const box = await page.locator(btn('proton')).boundingBox();
    await page.evaluate(([f, s]) => { (0, eval)(f); document.querySelector(s).click(); }, [fire, btn('proton')]);
    await page.mouse.click(box.x + box.width / 2, box.y + box.height / 2);
    await sleep(300);
    ck(name + ': an immediate click sends no POST', posts.length === 0);
    await settled();
    await page.click(btn('proton'), { timeout: 3000 }).catch(() => {});
    ck(name + ': a later click does', await until(() => posts.length === 1, 2000));
  }

  // the arm timer never enables a button while a switch runs
  await open({}); await settled(); postAnswer = { code: 200, body: '{"ok":true}' };
  await page.click(btn('proton'));
  let early = 0;
  for (let i = 0; i < 50; i++) {
    if (i === 10) await page.evaluate(() => window.dispatchEvent(new Event('focus')));
    if ((await buttons()).some(x => !x)) early++;
    await sleep(50);
  }
  ck('switch longer than 1 s: no button enabled', early === 0);
  let before = gets;
  await show(); await restored(true);
  await sleep(200);
  ck('back in view during a switch: not "checking"', /^switching \d+ s$/.test(await text('status')) && (await text('leaving')) === 'switching');
  ck('switch still running: no button enabled', await allDisabled());
  Object.assign(st, onProton);
  ck('that switch ends and arms', await until(async () => (await pressed()) === 'proton' && (await allEnabled()), 10000));

  // state changed elsewhere, read again on return
  for (const [name, fire] of [['visible', () => show()], ['restored', () => restored(true)]]) {
    await open({});
    Object.assign(st, { configured: 'off', configured_ip: '', active_ip: '' });
    ipify.length = 0; ipifyPlan = [{ ip: '203.0.113.9', ms: 0 }];
    await fire();
    ck(name + ': status follows', await until(async () => (await text('status')) === 'no exit node', 2000));
    ck(name + ': pressed button follows', (await pressed()) === 'off');
    ck(name + ': ipify asked again', await until(async () => ipify.length === 1 && (await text('leaving')) === '203.0.113.9', 2000));
  }
  await open({});
  before = gets; ipify.length = 0;
  await show('hidden'); await restored(false); await page.evaluate(() => window.dispatchEvent(new Event('focus')));
  await sleep(400);
  ck('hidden, first pageshow, focus: nothing asked', gets === before && ipify.length === 0);
  late = [1000];
  await show();
  ck('while reading: checking, not green', await until(async () => (await text('status')) === 'checking' && (await cls()) === 'v ', 700));
  await until(async () => (await text('status')) === 'node online', 3000);
  dead = true;
  await show();
  ck('router gone: not answering, not green', await until(async () => (await text('status')) === 'router not answering' && (await cls()) === 'v bad', 3000));
  dead = false;
  await open({});
  refuse = { code: 500, error: 'x', left: 1 };
  await show();
  ck('router refuses: says so, not green', await until(async () => (await text('status')) === 'refused: x' && (await cls()) === 'v bad', 3000));
  // a failed switch keeps its text through a return
  await open({}); await settled();
  postAnswer = { code: 409, body: '{"ok":false,"error":"no"}' };
  await page.click(btn('proton'));
  await until(async () => (await text('status')) === 'failed: no');
  await sleep(300);
  dead = true; await show(); await sleep(500);
  ck('failure text kept, router gone', (await text('status')) === 'failed: no' && (await cls()) === 'v bad');
  dead = false;

  // an answer whose body stalls is a failed request
  for (const method of ['GET', 'POST']) {
    await open({}); await settled();
    stall[method] = 1;
    before = gets;
    await page.click(btn('proton'));
    ck('stalled ' + method + ' body: polling goes on', await until(() => gets >= before + (method === 'GET' ? 2 : 1), method === 'GET' ? 12000 : 20000));
    ck('stalled ' + method + ' body: the switch finishes, buttons back', await until(async () => (await pressed()) === 'proton' && (await allEnabled()), 10000));
    ck('stalled ' + method + ' body: it did stall', stall[method] === 0);
  }

  // a switch pressed while a failed one still reads the state
  await open({}); await settled();
  postAnswer = { code: 409, body: '{"ok":false,"error":"no"}' };
  late = [3000]; before = gets; ipify.length = 0;
  const failedAt = Date.now();
  await page.click(btn('proton'));
  await until(() => gets > before);
  await settled();
  postAnswer = { code: 200, body: '{"ok":true}' };
  await page.click(btn('proton'));
  ck('second switch pressed before the reload ended', Date.now() - failedAt < 2900 && posts.length === 2);
  await sleep(4000 - (Date.now() - failedAt));
  ck('after a failed switch: "Leaving by" keeps switching', (await text('leaving')) === 'switching' && /^switching \d+ s$/.test(await text('status')));
  ck('after a failed switch: ipify not asked', ipify.length === 0);

  // late answers
  for (const [name, ms] of [['old answer', 1500], ['old failure', -1500]]) {
    await open({});
    before = gets; late = [ms];
    await show();
    await until(() => gets > before);
    Object.assign(st, onProton);
    await show();
    await until(async () => (await pressed()) === 'proton', 2000);
    await sleep(2000);
    ck(name + ' lands after a newer one: ignored', (await pressed()) === 'proton' && (await text('status')) === 'node online');
  }
  // asked before a switch started, lands during it
  await open({});
  Object.assign(st, { configured: 'off', configured_ip: '', active_ip: '' });
  before = gets; late = [3000];
  const asked = Date.now();
  await show();
  await until(() => gets > before);
  Object.assign(st, onStub);
  await settled();
  postAnswer = { code: 200, body: '{"ok":true}' };
  await page.click(btn('proton'));
  const clickedAt = Date.now() - asked;
  await sleep(3500 - clickedAt);
  ck('old answer during a switch: ignored', clickedAt < 3000 && posts.length === 1 && (await pressed()) === 'home');

  await open({});
  ipify.length = 0; ipifyPlan = [{ ip: '198.51.100.1', ms: 1500 }, { ip: '203.0.113.9', ms: 0 }];
  await show();
  await until(() => ipify.length === 1);
  await show();
  await until(async () => (await text('leaving')) === '203.0.113.9', 2000);
  await sleep(2000);
  ck('old ipify answer lands after a newer one: ignored', (await text('leaving')) === '203.0.113.9');
  for (const [name, ip] of [['number', 123], ['object', { a: 1 }]]) {
    await open({});
    ipifyPlan = [{ ip, ms: 0 }];
    await show();
    ck('ipify ip is a ' + name + ': could not check', await until(async () => (await text('leaving')) === 'could not check', 2000));
  }

  // status_error
  const unread = { backend: '', active_ip: '', status_error: true };
  await open(unread);
  ck('status_error: text and class', (await text('status')) === 'status could not be read' && (await cls()) === 'v warn');
  await open(Object.assign({ enabled: false }, unread));
  ck('status_error, Tailscale off: not running', (await text('status')) === 'Tailscale not running' && (await cls()) === 'v bad');
  await open({}); await settled();
  postAnswer = { code: 200, body: '{"ok":true}' };
  before = gets;
  await page.click(btn('proton'));
  Object.assign(st, unread); // still the old configured_ip
  await until(() => gets >= before + 2, 8000);
  ck('status_error, not the wanted ip: still switching', /^switching/.test(await text('status')));
  Object.assign(st, { configured: 'proton', configured_ip: '192.0.2.20' });
  ck('status_error, wanted ip: switch ends', await until(async () => (await text('status')) === 'status could not be read' && (await cls()) === 'v warn', 8000));
  ck('status_error: buttons usable', await settled());
  ck('status_error: pressed follows', (await pressed()) === 'proton');

  ck('arming and re-read: no page errors', errs.length === 0);
  await ctx.close();
}

// harness.js of the 2026-12-31 audit (F1): a popup is sent to the page on the first press of a double-click
async function popup(browser, url) {
  let gap = 0;
  const evil = http.createServer((q, r) => {
    r.setHeader('Content-Type', 'text/html');
    if (q.url === '/pop') return r.end('<!doctype html><body style="height:100vh">Double-click to continue<script>onmousedown=()=>opener.go()</script>');
    r.end('<!doctype html><button onclick="w=open(\'/pop\',\'x\',\'width=500,height=600\')">start</button><script>function go(){w.location=\'' + url + '\'}</script>');
  });
  await new Promise(r => evil.listen(0, '127.0.0.1', r));
  // a mouse step on a navigating page can hang in the test tool
  const limit = (p, ms) => { let t; p.catch(() => {}); return Promise.race([p, new Promise((_, no) => { t = setTimeout(() => no(new Error('hung')), ms || 4000); })]).finally(() => clearTimeout(t)); };
  // quiet: the page hears no window focus, as when the popup already had it (here the second press brings it)
  async function run(wait, quiet, again) {
    reset({}); postAnswer = { code: 200, body: '{"ok":true}' };
    const x = await browser.newContext();
    await x.route('https://**', r => r.abort());
    if (quiet) await x.addInitScript(() => window.addEventListener('focus', e => e.stopImmediatePropagation(), true));
    let done = false;
    try {
      const p = await x.newPage();
      await limit(p.goto('http://localhost:' + evil.address().port + '/'));
      const [w] = await limit(Promise.all([p.waitForEvent('popup'), p.click('button')]));
      await limit(w.waitForLoadState());
      // (200, 90) is on the first button, Off
      await limit(w.mouse.move(200, 90)); await limit(w.mouse.down()); await limit(w.mouse.up());
      await sleep(wait);
      const on = await limit(w.evaluate(u => location.href === u && !!document.elementFromPoint(200, 90).closest('#choices button'), url));
      await limit(w.mouse.down()); await limit(w.mouse.up());
      if (again) { await sleep(wait); await limit(w.mouse.down()); await limit(w.mouse.up()); }
      await sleep(600);
      done = on;
    } catch (e) { /* not a completed run */ }
    const sent = posts.slice();
    await limit(x.close()).catch(() => {});
    return { done, sent };
  }
  for (const [name, quiet] of [['popup attack', false], ['popup attack, focus unheard', true]]) {
    // 5 runs, more if every one hung; POSTs are counted from hung runs too
    let completed = 0, sent = 0, runs = 0;
    for (; runs < 5 || (!completed && runs < 20); runs++) { const r = await run(350, quiet); if (r.done) completed++; sent += r.sent.length; }
    console.log(name + ': ' + completed + ' of ' + runs + ' runs completed, ' + sent + ' POSTs');
    ck(name + ': at least one run completed', completed >= 1);
    ck(name + ': no POST', sent === 0);
  }
  // the same steps, waited out (the first late press may only bring the focus), do reach the button
  let control = { done: false, sent: [] };
  for (let i = 0; i < 20 && !control.done; i++) control = await run(1600, false, true);
  ck('popup control: armed, the same point does POST', control.done && control.sent.length === 1 && control.sent[0].body === 'choice=off');
  evil.close();
}

(async () => {
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  const url = 'http://127.0.0.1:' + server.address().port + '/';
  const browser = await chromium.launch();
  const external = [];
  for (const scheme of ['light', 'dark']) {
    const ctx = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 2, colorScheme: scheme });
    const page = await ctx.newPage();
    const errs = []; page.on('pageerror', e => errs.push(String(e)));
    page.on('request', r => { if (!r.url().startsWith('http://127.0.0.1')) external.push(r.url()); });
    await page.route('https://api.ipify.org/**', r => r.fulfill({ status: 200, contentType: 'application/json', body: '{"ip":"203.0.113.7"}' }));
    st = { configured:'home', configured_ip:'192.0.2.10', active_ip:'192.0.2.10', backend:'Running' }; pendingSince = 0;
    await page.goto(url);
    await page.waitForSelector('#choices button');
    await page.waitForFunction(() => document.getElementById('leaving').textContent === '203.0.113.7');
    ck(scheme + ': 3 buttons', await page.locator('#choices button').count() === 3);
    ck(scheme + ': labels', (await page.locator('#choices button').allInnerTexts()).join('|').includes('exit-vpn'));
    const pressed = await page.locator('#choices button').evaluateAll(bs => bs.map(b => b.getAttribute('aria-pressed')));
    ck(scheme + ': only home marked', pressed.join() === 'false,true,false');
    ck(scheme + ': status text', (await page.textContent('#status')) === 'node online');
    ck(scheme + ': theme applied', await page.evaluate(() => matchMedia('(prefers-color-scheme: dark)').matches) === (scheme === 'dark'));
    ck(scheme + ': page bg', await page.evaluate(() => getComputedStyle(document.documentElement).backgroundColor) === (scheme === 'dark' ? 'rgb(20, 23, 27)' : 'rgb(253, 253, 252)'));
    ck(scheme + ': no horizontal scroll', await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    ck(scheme + ': buttons >= 44px', (await page.locator('#choices button').evaluateAll(bs => bs.map(b => b.getBoundingClientRect().height))).every(h => h >= 44));
    if (screens) {
      // armed, so the picture shows the buttons as they are used
      await until(() => page.locator('#choices button').evaluateAll(bs => bs.every(b => !b.disabled)), 3000);
      fs.mkdirSync(screens, { recursive: true });
      await page.screenshot({ path: path.join(screens, scheme + '.png') });
    }
    if (scheme === 'light') {
      posts = [];
      await page.click('#choices button[data-id="proton"]');
      ck('disabled while switching', await page.locator('#choices button').evaluateAll(bs => bs.every(b => b.disabled)));
      ck('status shows switching', /^switching/.test(await page.textContent('#status')));
      await page.waitForFunction(() => document.querySelector('#choices button[data-id="proton"]').getAttribute('aria-pressed') === 'true' && !document.querySelector('#choices button').disabled, null, { timeout: 15000 });
      ck('POST sent once with content type', posts.length === 1 && posts[0].hdr === 'application/x-exitsel' && posts[0].body === 'choice=proton');
      ck('online after switch', (await page.textContent('#status')) === 'node online');
      await page.click('#choices button[data-id="off"]');
      await page.waitForFunction(() => !document.querySelector('#choices button').disabled && document.getElementById('note').textContent.startsWith('Off:'), null, { timeout: 15000 });
      ck('off note', (await page.textContent('#note')) === 'Off: traffic and DNS lookups leave by the uplink.');
      // POST connection dropped by the router: the page must keep polling and finish
      dropPost = true; posts = [];
      await page.click('#choices button[data-id="home"]');
      await page.waitForFunction(() => document.querySelector('#choices button[data-id="home"]').getAttribute('aria-pressed') === 'true' && !document.querySelector('#choices button').disabled, null, { timeout: 15000 });
      ck('dropped POST: polled to completion', posts.length >= 1 && (await page.textContent('#status')) === 'node online' && !(await page.textContent('#status')).includes('failed'));
      dropPost = false;
      // "other"
      st = { configured:'other', configured_ip:'203.0.113.9', active_ip:'203.0.113.9', backend:'Running' };
      await page.reload(); await page.waitForSelector('#choices button');
      const p2 = await page.locator('#choices button').evaluateAll(bs => bs.map(b => b.getAttribute('aria-pressed')));
      ck('other: none marked', p2.every(x => x === 'false') && (await page.textContent('#note')).includes('203.0.113.9'));
      // a refused GET is not state
      for (const [code, error, want] of [
        [403, 'bad Host', "refused: bad Host; open this page by the router's IP address"],
        [500, '<b>x</b>', 'refused: <b>x</b>']]) {
        refuse = { code, error, left: 1 };
        await page.reload();
        await page.waitForFunction(() => document.getElementById('status').textContent !== 'loading', null, { timeout: 5000 });
        ck('refused ' + code + ': status text', (await page.textContent('#status')) === want);
        ck('refused ' + code + ': class bad', (await page.getAttribute('#status', 'class')) === 'v bad');
        ck('refused ' + code + ': no buttons', await page.locator('#choices button').count() === 0);
        ck('refused ' + code + ': text only', await page.locator('#status *').count() === 0);
      }
      // refused polls during a switch count as failed polls
      st = { configured:'home', configured_ip:'192.0.2.10', active_ip:'192.0.2.10', backend:'Running' }; pendingSince = 0; refuse = null;
      await page.reload(); await page.waitForSelector('#choices button');
      refuse = { code: 403, error: 'bad Host', left: 2 }; refusedGets = 0;
      await page.click('#choices button[data-id="proton"]');
      await page.waitForFunction(() => document.querySelector('#choices button[data-id="proton"]').getAttribute('aria-pressed') === 'true' && !document.querySelector('#choices button').disabled, null, { timeout: 15000 });
      ck('refused polls: kept polling', refusedGets === 2);
      ck('refused polls: switch completes', await page.locator('#choices button').count() === 3 && (await page.textContent('#status')) === 'node online');
    }
    ck(scheme + ': no page errors', errs.length === 0);
    await ctx.close();
  }
  await more(browser, url);
  await back(browser, url);
  await popup(browser, url);
  ck('only ipify leaves localhost', external.every(u => u.startsWith('https://api.ipify.org/')));
  await browser.close(); server.close();
  console.log('page check: passed ' + pass + ', failed ' + fail);
  process.exit(fail ? 1 : 0);
})().catch(e => { console.log(e); process.exit(1); });
