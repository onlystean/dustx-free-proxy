// DUSTX Free Proxy: whole-browser proxy from a public list (repo onlystean/dustx-free-proxy). The list is only a set of candidates:
// this browser checks by itself which of them answer from its own network, and the popup shows only those.
// State (chrome.storage.local): list {t,c,v}, listAt, listErr, st {on,busy,cc,px,ip,ms,msg,err,weak,since,keep},
//   direct {ip,cc,at,v4,v6}, alive {key: {p,cc,ms,gms,at,ok,bad,fat}} = servers that answered this browser, miss {key: ts} = did not,
//   (st.weak = the server in use answers only a part of new connections), scan {run,at,done,n,of,ok,cc,err,net}, sch {scheme: [answered, probed]}, recent, diag.
// Network: list from GitHub Pages (mirrors: raw.githubusercontent, jsDelivr); own ip + country: www.cloudflare.com/cdn-cgi/trace;
//   checks through the listed proxies, each on a new connection: /cdn-cgi/trace on a throwaway name of a Cloudflare wildcard domain
//   (exit ip + country) and /generate_204 on a throwaway *.appspot.com name or www.google.com (Google answers through the proxy);
//   popup "Update" click only: tab with the GitHub release zip. Nothing else, no telemetry.
const REPO = 'onlystean/dustx-free-proxy';
const ZIP = 'https://github.com/' + REPO + '/releases/latest/download/dustx-free-proxy.zip';
const LIST_URLS = ['https://onlystean.github.io/dustx-free-proxy/list.json',
  'https://raw.githubusercontent.com/' + REPO + '/gh-pages/list.json', 'https://cdn.jsdelivr.net/gh/' + REPO + '@gh-pages/list.json'];
const TRACE_HOST = 'www.cloudflare.com';
// every name under these serves /cdn-cgi/trace with CORS *: a new name per check = a new connection through the proxy
const DOM = ['cloudflareaccess.com', 'cloudflarestream.com', 'videodelivery.net', 'r2.dev', 'cloudflareworkers.com', 'encryptedsni.com'];
const GDOM = 'appspot.com', G204 = 'https://www.google.com/generate_204';
const PAC = { http: 'PROXY ', socks5: 'SOCKS5 ', socks4: 'SOCKS ' }, CODE = { http: 'h', socks5: 's', socks4: 'q' };
const BYPASS = ['<local>', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16'];
// scan: <= BUDGET candidates per run (a home router keeps every attempt in its tables for minutes), CONC at once
const T_PROBE = 5000, CONC = 60, BUDGET = 300, NEED = 3, MAX_FAIL = 8, SCAN_MAX = 80e3;
const T_BURST = 4500, BURST_N = 6, BURSTS = 3, T_VERIFY = 6000, VERIFY_MAX = 3, T_HEALTH = 6000;
const STEADY = 90, FRESH_MS = 30 * 60e3, RESCAN_MS = 10 * 60e3, KEEP_MS = 24 * 3600e3, MISS_MS = 2 * 3600e3, LIST_MS = 8 * 60e3, STALE_S = 2 * 3600;
const OPT = { cache: 'no-store', credentials: 'omit' };
const t = (k, ...a) => chrome.i18n.getMessage(k, a.map(String)) || k;
const get = async k => (await chrome.storage.local.get(k))[k];
const set = o => chrome.storage.local.set(o);
const sleep = ms => new Promise(r => setTimeout(r, ms));
const key = p => p[0] + ':' + p[1] + ':' + p[2];
const rnd = n => Array.from(crypto.getRandomValues(new Uint8Array(n)), b => (b % 36).toString(36)).join('');
const LOCAL = '(0|10|127|169\\.254|192\\.168|172\\.(1[6-9]|2\\d|3[01])|22[4-9]|2[3-5]\\d)\\.'; // never a proxy: own machine / LAN / multicast
const LOCAL_RE = new RegExp('^' + LOCAL);
const valid = p => Array.isArray(p) && typeof p[0] === 'string' && typeof p[1] === 'string' && PAC.hasOwnProperty(p[0]) && /^(\d{1,3}\.){3}\d{1,3}$/.test(p[1]) && p[1].split('.').every(o => +o < 256) &&
  !LOCAL_RE.test(p[1]) && Number.isInteger(p[2]) && p[2] > 0 && p[2] < 65536;
const net6 = ip => ip.split(':').slice(0, 4).join(':');
// exit address = this browser's own one (the proxy is not in the path)
const mine = (ip, d) => !!d && (ip === d.ip || ip === d.v4 || (ip.includes(':') && !!d.v6 && net6(ip) === net6(d.v6)));
let gen = 0, lastErrCheck = 0, base = null, hold = null, conn = 0, cut = null, hP = null, nonce = '', users = 0, seq = 0, applied, rtc, q = Promise.resolve(), nq = q, sq = q, scanning = false, memP = null, saveT = 0;

// local diagnostics (never sent anywhere): last 40 scan / connect / health results
function note(o) {
  return nq = nq.then(async () => { const d = (await get('diag') || []).slice(-39); d.push(Object.assign({ at: Date.now() }, o)); await set({ diag: d }); }).catch(() => {});
}

// state writes run one at a time; a patch from a connect / check that is no longer the current one (my != gen) is dropped
const stDo = f => (sq = sq.then(f).catch(() => {}));
const putSt = st => stDo(() => set({ st }));
const setSt = (patch, my) => stDo(async () => { if (my === undefined || my === gen) await set({ st: Object.assign(await get('st') || {}, patch) }); });

// ---- proxy settings: one owner. base = proxy all traffic goes through (null = direct); nonce = checks running:
// a check name "fp<nonce><h|s|q>-a-b-c-d-port-<n>.<domain>" goes through the proxy written in it, everything else as base says.
// The nonce is new for every round of checks, so a web page cannot make up such a name.
const pacData = (n, px) => 'function FindProxyForURL(u,h){' +
  (n ? 'var m=/^fp' + n + '([hsq])-(\\d+)-(\\d+)-(\\d+)-(\\d+)-(\\d+)[.-]/.exec(h);if(m){var a=m[2]+"."+m[3]+"."+m[4]+"."+m[5];' +
    'if(!/^' + LOCAL + '/.test(a))return({h:"PROXY ",s:"SOCKS5 ",q:"SOCKS "})[m[1]]+a+":"+m[6];}' : '') +
  (px ? 'if((h.indexOf(".")<0&&h.indexOf(":")<0)||/^((10|127)\\.\\d+|192\\.168|169\\.254|172\\.(1[6-9]|2\\d|3[01]))\\.\\d+\\.\\d+$/.test(h))return "DIRECT";' +
    'return "' + PAC[px[0]] + px[1] + ':' + px[2] + '";}' : 'return "DIRECT";}');
const want = () => base && !nonce ? { mode: 'fixed_servers', rules: { singleProxy: { scheme: base[0], host: base[1], port: base[2] }, bypassList: BYPASS } }
  : base || nonce ? { mode: 'pac_script', pacScript: { data: pacData(nonce, base), mandatory: true } } : null;
// apply what base + nonce ask for now; changes run one at a time, requests already in flight are not cut by a change
function sync() {
  q = q.then(async () => {
    const w = want(), s = JSON.stringify(w);
    if (s !== applied) {
      if (w) await chrome.proxy.settings.set({ scope: 'regular', value: w }); else await chrome.proxy.settings.clear({ scope: 'regular' });
      applied = s;
      await sleep(80); // the network process takes the new setting a moment later
    }
    if (!!base !== rtc) {
      rtc = !!base;
      try { if (rtc) await chrome.privacy.network.webRTCIPHandlingPolicy.set({ value: 'disable_non_proxied_udp' }); else await chrome.privacy.network.webRTCIPHandlingPolicy.clear({}); } catch (e) {}
    }
  }).catch(e => note({ ev: 'proxy', err: String(e.message || e) }));
  return q;
}
async function probeOn() { if (!users++) { nonce = rnd(8); seq = 0; } await sync(); }
async function probeOff() { if (!--users) nonce = ''; await sync(); }
const pHost = (p, dom) => 'fp' + nonce + CODE[p[0]] + '-' + p[1].replace(/\./g, '-') + '-' + p[2] + '-' + (seq++).toString(36) + '.' + dom; // through p
const fHost = dom => 'c' + rnd(10) + '.' + dom; // new name, usual route: a new connection through the proxy in use

const sig = (ms, s) => s ? AbortSignal.any([s, AbortSignal.timeout(ms)]) : AbortSignal.timeout(ms);
async function trace(host, ms, s) {
  const t0 = Date.now();
  const r = await fetch('https://' + host + '/cdn-cgi/trace?' + t0, Object.assign({ signal: sig(ms, s) }, OPT));
  if (!r.ok) throw new Error('http ' + r.status);
  const o = Object.fromEntries((await r.text()).trim().split('\n').map(l => l.split('=')));
  if (!o.ip || !/^[A-Z]{2}$/.test(o.loc || '') || o.loc === 'XX') throw new Error('bad trace');
  return { ip: o.ip, cc: o.loc, ms: Date.now() - t0 };
}
// Google front end through the proxy: any answer over verified TLS counts (opaque reply); -> ms
async function g204(url, ms, s) {
  const t0 = Date.now();
  await fetch(url, Object.assign({ mode: 'no-cors', signal: sig(ms, s) }, OPT));
  return Date.now() - t0;
}

// own address; while a proxy is in use the stored one is kept (every request would show the proxy)
async function measureDirect() {
  const old = await get('direct');
  if (base) return old;
  try {
    const d = await trace(TRACE_HOST, 6000);
    if (base) return old;
    const o = Object.assign({}, old, d, { at: Date.now() });
    o[d.ip.includes(':') ? 'v6' : 'v4'] = d.ip;
    await set({ direct: o });
    return o;
  } catch (e) { return null; }
}

async function refreshList(force) {
  const at = await get('listAt') || 0;
  if (!force && Date.now() - at < LIST_MS && await get('list')) return true;
  let best = null, err = '';
  for (const u of LIST_URLS) { // first fresh one wins; all stale -> the freshest
    try {
      const r = await fetch(u, Object.assign({ signal: AbortSignal.timeout(12000) }, OPT));
      if (!r.ok) throw new Error('http ' + r.status);
      const j = await r.json();
      if (!j || typeof j.t !== 'number' || !j.c || typeof j.c !== 'object' || Object.keys(j.c).length < 3) throw new Error('short list');
      if (!best || j.t > best.t) best = j;
      if (Date.now() / 1000 - j.t < STALE_S) break;
    } catch (e) { err = String(e.message || e); }
  }
  if (!best) { await set({ listErr: err }); return false; }
  const old = await get('list');
  await set({ list: old && old.t > best.t ? old : best, listAt: Date.now(), listErr: '' });
  return true;
}

function badge(text, color) {
  chrome.action.setBadgeText({ text: text || '' });
  if (color) chrome.action.setBadgeBackgroundColor({ color });
}

// ---- what this browser knows about the servers (one copy in memory, written back at most once a second)
const mem = () => memP || (memP = chrome.storage.local.get(['alive', 'miss']).then(o => ({ alive: o.alive || {}, miss: o.miss || {} })));
async function save() { clearTimeout(saveT); saveT = 0; const m = await mem(); await set({ alive: m.alive, miss: m.miss }); }
const later = () => { if (!saveT) saveT = setTimeout(save, 900); };
function markOk(m, p, cc, ms, gms) {
  const k = key(p), e = m.alive[k] || (m.alive[k] = { p: p.slice(0, 3), ok: 0 });
  Object.assign(e, { cc, ms, gms, at: Date.now(), ok: (e.ok || 0) + 1, bad: 0 });
  delete m.miss[k]; later();
}
function markBad(m, p) {
  const k = key(p), e = m.alive[k];
  if (e) { e.bad = (e.bad || 0) + 1; e.fat = Date.now(); } else m.miss[k] = Date.now();
  later();
}
// chance that a list entry answers this browser (measured 12-28: mark >= 90 -> nearly all answer, 40..89 -> a third, below -> one
// of eight; failed Google in the scanner's newest run -> less): the scanner's steadiness mark q (6th field, 0..100) and streak
// (5th), times what its scheme does on this network (sch: answered / probed here, 1 = as usual); did not answer lately -> low
const chance = (sch, p, miss) => { const v = sch[p[0]] || [0, 0], q = p[5] === undefined ? 30 : p[5];
  return (q >= STEADY ? 0.8 : q >= 40 ? 0.3 : 0.12) * (p[4] === 0 ? 0.6 : 1) * Math.min(2.5, (v[0] + 1) / (v[1] + 5) / 0.2) * (miss ? 0.2 : 1); };

// one candidate: exit address + country through it, then Google through it (two new connections)
async function check(p, direct) {
  let a;
  try { a = await trace(pHost(p, DOM[seq % DOM.length]), T_PROBE); } catch (e) { return null; }
  if (mine(a.ip, direct)) return null;
  try { return { cc: a.cc, ip: a.ip, ms: a.ms, gms: await g204('https://' + pHost(p, GDOM) + '/generate_204', T_PROBE) }; } catch (e) { return null; }
}

// Which servers answer this browser: own known ones first, then the list: every time the candidate with the best chance x need
// (first server of a country 1, second 1/2, third 1/4). Runs on popup open when the last run is older than RESCAN_MS or the
// network changed, and on "Check again"; never in the background.
async function scan(force) {
  if (scanning) return;
  scanning = true;
  let sc = await get('scan') || {}, tick = 0, on = false;
  const end = patch => set({ scan: sc = Object.assign(sc, { run: false, done: Date.now() }, patch) });
  const begin = now => set({ scan: sc = Object.assign(sc, { run: true, at: now, n: 0, ok: 0, cc: 0, of: BUDGET, err: '' }) });
  try {
    const now = Date.now(), fresh = !!sc.done && !sc.err && now - sc.done < RESCAN_MS;
    if (force && sc.done && now - sc.done < 15e3) return;
    if (force || !fresh) await begin(now);
    const d = base ? await get('direct') : (await measureDirect() || await measureDirect());
    const fam = d && (d.ip.includes(':') ? 'v6' : 'v4'), nk = d && (fam === 'v6' ? net6(d.ip) : d.ip);
    const moved = !!(d && !base && sc.net && sc.net[fam] && sc.net[fam] !== nk); // other network: nothing known holds
    if (!force && fresh && !moved) return;
    if (!sc.run) await begin(now);
    if (!d && !base) return await end({ err: 'net' });
    if (!/by_this_extension$/.test((await chrome.proxy.settings.get({})).levelOfControl)) return await end({ err: 'ctl' });
    if (await get('list')) await Promise.race([refreshList(false), sleep(4000)]); else await refreshList(true); // a slow mirror does not hold the check up
    const list = await get('list');
    if (!list || !list.c) return await end({ err: 'list' });
    const m = await mem(), sch = await get('sch') || {};
    for (const k in m.alive) {
      const e = m.alive[k];
      if (now - Math.max(e.at || 0, e.fat || 0) > KEEP_MS || (e.bad || 0) >= 6 || !valid(e.p)) delete m.alive[k];
      else if (moved) { e.at = 0; e.fat = now; }
    }
    for (const k in m.miss) if (moved || now - m.miss[k] > MISS_MS) delete m.miss[k];
    for (const s in sch) sch[s] = moved ? [0, 0] : [sch[s][0] / 2, sch[s][1] / 2];
    if (d) sc.net = Object.assign(moved ? {} : sc.net || {}, { [fam]: nk });
    const S = {}, cs = cc => S[cc] || (S[cc] = { good: 0, fly: 0, fail: 0, left: [] }), seen = new Set();
    const A = Object.values(m.alive).filter(e => (e.bad || 0) < 3).sort((a, b) => (a.bad || 0) - (b.bad || 0) || b.at - a.at).slice(0, BUDGET / 2);
    for (const e of A) { seen.add(key(e.p)); cs(e.cc); }
    let total = A.length;
    for (const cc in list.c) if (/^[A-Z]{2}$/.test(cc)) [].concat(list.c[cc] || []).forEach(p => {
      if (!valid(p) || seen.has(key(p))) return;
      seen.add(key(p)); cs(cc).left.push({ p, miss: !!m.miss[key(p)] }); total++;
    });
    const pick = () => {
      while (A.length) { const e = A.shift(), s = cs(e.cc); if (s.good < NEED) return { p: e.p, s, own: true }; }
      let bs = null, bi = 0, bv = 0;
      for (const cc in S) {
        const s = S[cc], have = s.good + s.fly;
        if (have >= NEED || s.fail >= MAX_FAIL) continue;
        s.left.forEach((c, i) => { const v = chance(sch, c.p, c.miss) / (1 << have) - i * 1e-6; if (v > bv) { bv = v; bs = s; bi = i; } });
      }
      return bs && { p: bs.left.splice(bi, 1)[0].p.slice(0, 3), s: bs };
    };
    let n = 0, okN = 0;
    const found = () => Object.values(S).filter(s => s.good).length;
    sc.of = Math.min(BUDGET, total);
    tick = setInterval(() => set({ scan: Object.assign(sc, { n, ok: okN, cc: found() }) }), 1000); // progress; also keeps the worker awake
    await probeOn(); on = true;
    await new Promise(done => {
      let fly = 0;
      const job = async c => {
        c.s.fly++;
        const r = await check(c.p, d);
        c.s.fly--;
        if (!c.own) { const v = sch[c.p[0]] || (sch[c.p[0]] = [0, 0]); v[1]++; if (r) v[0]++; }
        if (r) { cs(r.cc).good++; okN++; markOk(m, c.p, r.cc, r.ms, r.gms); } else { c.s.fail++; markBad(m, c.p); }
      };
      const pump = () => {
        while (fly < CONC && n < BUDGET && Date.now() - now < SCAN_MAX) {
          const c = pick();
          if (!c) break;
          n++; fly++;
          job(c).catch(() => {}).then(() => { fly--; pump(); });
        }
        if (!fly) done();
      };
      pump();
    });
    clearInterval(tick);
    await save();
    await set({ sch });
    await end({ n, ok: okN, cc: found(), err: '' });
    await note({ ev: 'scan', n, ok: okN, cc: sc.cc, ms: Date.now() - now, sch: Object.keys(sch).map(s => s + ' ' + sch[s].map(Math.round).join('/')).join(', ') });
  } catch (e) {
    await end({ err: 'x ' + String(e.message || e) });
  } finally {
    clearInterval(tick);
    if (on) await probeOff();
    scanning = false;
  }
}

async function off(err, alert) {
  ++gen; base = null; hold = null;
  if (cut) cut.abort();
  await sync();
  badge(alert ? '!' : '', '#c0392b');
  await putSt({ on: false, busy: false, err: err || '' });
  chrome.alarms.clear('tick'); chrome.alarms.clear('list');
}

// cands at once, three new connections each (exit address twice, Google once); done at the first one with all three, else at
// T_BURST or when another connect / "off" takes over (stop); -> those with two or more (the address among them), best first
function burst(my, cands, cc, direct, m, stop) {
  const ac = new AbortController(), R = cands.map(p => ({ p, n: 0, end: 0, tr: null, ms: 0, gms: 0, bad: false }));
  return new Promise(res => {
    let fin = false;
    const good = r => r.n >= 2 && r.tr && !r.bad;
    const finish = () => {
      if (fin) return;
      fin = true; clearTimeout(tm); stop.removeEventListener('abort', finish);
      for (const r of R) { if (good(r)) markOk(m, r.p, cc, r.tr.ms, r.gms || r.ms); else if (r.end === 3 || r.bad) markBad(m, r.p); }
      ac.abort();
      note({ ev: 'burst', cc, cut: my !== gen ? 1 : undefined, r: R.map(r => CODE[r.p[0]] + r.n + (r.bad ? '!' : '') + (r.n ? ' ' + r.ms : '')).join(',') });
      res(R.filter(good).sort((a, b) => b.n - a.n || a.ms - b.ms));
    };
    const tm = setTimeout(finish, T_BURST);
    stop.addEventListener('abort', finish);
    const step = r => { r.end++; if (my !== gen || R.some(x => x.n === 3 && !x.bad) || R.every(x => x.end === 3)) finish(); };
    R.forEach((r, i) => {
      const tr = dom => trace(pHost(r.p, dom), T_BURST, ac.signal).then(x => {
        if (x.cc === cc && !mine(x.ip, direct)) { r.n++; r.tr = r.tr || x; r.ms = Math.max(r.ms, x.ms); } else r.bad = true;
      }, () => {}).finally(() => step(r));
      tr(DOM[i % DOM.length]); tr(DOM[(i + 3) % DOM.length]);
      g204('https://' + pHost(r.p, GDOM) + '/generate_204', T_BURST, ac.signal).then(ms => { r.n++; r.gms = ms; r.ms = Math.max(r.ms, ms); }, () => {})
        .finally(() => step(r));
    });
  });
}

// real traffic through the proxy in use (base): exit country + www.google.com, each on a new connection; a server that answered
// all three connections of the burst gets one more try for each
async function verify(cc, direct, again, stop) {
  const twice = async (n, f) => { try { return await f(); } catch (e) { try { if (again && !stop.aborted) return await f(); } catch (e2) { e = e2; } throw new Error(n + ': ' + (e.message || e)); } };
  const tr = async () => { const r = await trace(fHost(DOM[seq++ % DOM.length]), T_VERIFY, stop); if (r.cc !== cc || mine(r.ip, direct)) throw new Error('exit ' + r.cc); return r; };
  const [r, gms] = await Promise.all([twice('trace', tr), twice('google', () => g204(G204 + '?' + Date.now(), T_VERIFY, stop))]);
  return Object.assign(r, { gms });
}

// connect to country cc. opt.skip = server to avoid ("another server", failover); opt.fo = failover (the server in use is dead:
// it stays the route until a new one is found, so nothing goes out directly meanwhile); opt.cur = that server, last resort.
// A working connection to another server stays if cc gives nothing. A newer connect / "off" stops this one's checks at once
// (cut): no stray checks, and the check script is not kept in the proxy setting for them.
async function connect(cc, opt = {}) {
  const my = ++gen, ac = new AbortController();
  if (cut) cut.abort();
  cut = ac;
  conn++; // from this line on no health check starts (st.busy is written a moment later)
  try { await connect0(my, cc, opt, ac.signal); } catch (e) {
    await note({ ev: 'connect', cc, err: 'x ' + String(e.message || e) });
    if (my === gen) await off(t('errDown'), !!opt.fo);
  } finally { conn--; if (cut === ac) cut = null; }
}
async function connect0(my, cc, opt, stop) {
  const was = await get('st') || {};
  if (my !== gen) return;
  const keep = opt.fo ? null : was.busy ? was.keep : was.on ? was : null, prev = keep && valid(keep.px) ? keep : null;
  // hold = dead server of a failover: it stays the route while the failover runs and also when another connect cuts it short
  if (opt.fo) hold = opt.cur || null; else if (!was.busy || prev) hold = null;
  if (was.busy) { base = prev ? prev.px : hold; await sync(); } // an unfinished connect may have left its candidate as the route
  if (my !== gen) return;
  await putSt({ on: false, busy: true, cc, msg: '', err: '', keep: prev });
  badge('…', '#888');
  const direct = (await measureDirect()) || await get('direct');
  refreshList(false);
  const m = await mem(), list = await get('list'), sch = await get('sch') || {}, now = Date.now();
  if (my !== gen) return;
  // servers that answered this browser first (never failed since, lately, steady by the list, fast), then the rest of the list
  const L = [].concat((list && list.c && list.c[cc]) || []).filter(valid), steady = new Set(L.filter(p => p[5] >= STEADY).map(key));
  const stale = e => now - e.at < FRESH_MS ? 0 : 1, shaky = e => steady.has(key(e.p)) ? 0 : 1;
  const own = Object.values(m.alive).filter(e => e.cc === cc && valid(e.p) && key(e.p) !== opt.skip)
    .sort((a, b) => (a.bad || 0) - (b.bad || 0) || stale(a) - stale(b) || shaky(a) - shaky(b) || Math.max(a.ms, a.gms) - Math.max(b.ms, b.gms)).map(e => e.p);
  const seen = new Set(own.map(key).concat(opt.skip || []));
  const rest = L.map((p, i) => ({ p, i })).filter(c => !seen.has(key(c.p)))
    .map(c => ({ p: c.p.slice(0, 3), v: chance(sch, c.p, m.miss[key(c.p)]) - c.i * 1e-6 })).sort((a, b) => b.v - a.v).map(c => c.p);
  const all = own.concat(rest), cand = opt.fo && opt.cur ? all.slice(0, BURSTS * BURST_N - 1).concat([opt.cur]) : all;
  let won = null;
  await probeOn();
  try {
    for (let i = 0, b = 0; b < BURSTS && i < cand.length && !won; b++, i += BURST_N) {
      const part = cand.slice(i, i + BURST_N);
      await setSt({ msg: t('stRace', part.length) }, my);
      if (my !== gen) return;
      const ranked = await burst(my, part, cc, direct, m, stop);
      for (const r of ranked.slice(0, VERIFY_MAX)) {
        await setSt({ msg: t('stVerify') }, my);
        if (my !== gen) return;
        base = r.p; await sync();
        let v = null, err = '';
        try { v = await verify(cc, direct, r.n === 3, stop); } catch (e) { err = String(e.message || e); }
        if (my !== gen) return;
        if (v) { won = { p: r.p, v, weak: r.n < 3 }; break; }
        markBad(m, r.p);
        await note({ ev: 'verify', cc, px: key(r.p), err });
      }
    }
    if (my !== gen) return;
    if (!won) { base = prev ? prev.px : hold; await sync(); }
  } finally { await probeOff(); }
  if (my !== gen) return;
  if (!won) {
    await note({ ev: 'connect', cc, n: cand.length, err: 'none' });
    for (const e of Object.values(m.alive)) if (e.cc === cc && key(e.p) !== opt.skip) { e.bad = Math.max(e.bad || 0, 2); e.fat = Date.now(); } // out of the popup until a check finds it again
    await save();
    if (my !== gen) return;
    if (!prev) return off(t(opt.fo ? 'errLost' : cand.length ? 'errDown' : 'errNone'), opt.fo);
    await putSt(Object.assign({}, prev, { busy: false, err: t('errSwitch') }));
    badge(prev.cc, '#1f9d55');
    return;
  }
  hold = null;
  markOk(m, won.p, cc, won.v.ms, won.v.gms);
  await putSt({ on: true, busy: false, cc, px: won.p, ip: won.v.ip, ms: won.v.ms, since: Date.now(), weak: won.weak, err: '' });
  badge(cc, '#1f9d55');
  chrome.alarms.create('tick', { periodInMinutes: 0.5 });
  chrome.alarms.create('list', { periodInMinutes: 10 }); // newer candidates for a failover while on; idle = no polling
  await set({ recent: [cc].concat((await get('recent') || []).filter(c => c !== cc)).slice(0, 4) });
}

// while on, every 30 s: three new connections through the proxy (exit address twice, Google once). Free proxies drop a part of
// new connections even when fine, so only a round with nothing at all counts; two such rounds in a row (or another exit
// country) -> another server of the same country
const health = () => hP || (hP = health0().catch(() => {}).finally(() => { hP = null; })); // one at a time (alarm + proxy error)
async function health0() {
  const st = await get('st');
  if (conn || !st || !st.on || st.busy) return;
  const my = gen, direct = await get('direct');
  for (let round = 0; ; round++) {
    const rs = await Promise.allSettled([trace(fHost(DOM[0]), T_HEALTH), trace(fHost(DOM[3]), T_HEALTH), g204('https://' + fHost(GDOM) + '/generate_204', T_HEALTH)]);
    if (my !== gen) return;
    const trs = rs.slice(0, 2).filter(x => x.status === 'fulfilled').map(x => x.value), okN = rs.filter(x => x.status === 'fulfilled').length;
    const wrong = trs.find(r => r.cc !== st.cc || mine(r.ip, direct));
    if (okN && !wrong) {
      const m = await mem(), e = m.alive[key(st.px)];
      if (e) { e.at = Date.now(); e.bad = 0; later(); }
      await setSt(Object.assign({ weak: okN < 2 || round > 0 }, trs[0] ? { ms: trs[0].ms, ip: trs[0].ip } : {}), my);
      return;
    }
    await note({ ev: 'health', cc: st.cc, px: key(st.px), ok: okN, wrong: wrong ? wrong.cc + ' ' + wrong.ip : '' });
    if (my !== gen) return;
    if (wrong && mine(wrong.ip, direct) && (await chrome.proxy.settings.get({})).levelOfControl !== 'controlled_by_this_extension') return off(t('ctlOther'), true);
    if (wrong || round) break;
    await setSt({ weak: true }, my);
    await sleep(3000);
    if (my !== gen) return;
  }
  if (my !== gen) return;
  await connect(st.cc, { skip: key(st.px), cur: st.px, fo: true });
}

// worker start: bring the proxy setting in line with the state (a worker killed mid-check leaves its check script behind)
async function init() {
  let st = await get('st') || {}, back = false;
  const sc = await get('scan') || {};
  if (sc.run) await set({ scan: Object.assign(sc, { run: false }) });
  // killed in the middle of a switch: the connection that was in use stays
  if (st.busy && st.keep && st.keep.on && valid(st.keep.px)) { st = Object.assign({}, st.keep, { busy: false }); await putSt(st); badge(st.cc, '#1f9d55'); back = true; }
  if (st.busy || (st.on && !valid(st.px))) return off('');
  base = st.on ? st.px : null;
  const cur = await chrome.proxy.settings.get({}), own = cur.levelOfControl === 'controlled_by_this_extension';
  if (back || (base ? !(own && cur.value.mode === 'fixed_servers') : own)) await sync(); else { applied = JSON.stringify(want()); rtc = !!base; }
  if (!base) { chrome.alarms.clear('tick'); chrome.alarms.clear('list'); return; }
  if (!await chrome.alarms.get('tick')) chrome.alarms.create('tick', { periodInMinutes: 0.5 });
  if (!await chrome.alarms.get('list')) chrome.alarms.create('list', { periodInMinutes: 10 });
}
const ready = init();

// one-off use: never keep a proxy across browser restarts
chrome.runtime.onStartup.addListener(async () => { await ready; await off(''); });
chrome.runtime.onInstalled.addListener(async () => { await ready; await off(''); chrome.storage.local.remove('bad'); refreshList(true); measureDirect(); });

chrome.alarms.onAlarm.addListener(async a => {
  await ready;
  if (a.name === 'tick') await health();
  if (a.name === 'list') await refreshList(true);
});

chrome.proxy.onProxyError.addListener(async () => {
  if (Date.now() - lastErrCheck < 20000) return;
  lastErrCheck = Date.now();
  await ready; await health();
});

chrome.runtime.onMessage.addListener((msg, from, reply) => {
  (async () => {
    await ready;
    const st = await get('st') || {};
    if (msg.cmd === 'connect') { if (/^[A-Z]{2}$/.test(msg.cc)) connect(msg.cc); }
    else if (msg.cmd === 'next') { if (st.on && !st.busy) connect(st.cc, { skip: key(st.px) }); }
    else if (msg.cmd === 'off') await off('');
    else if (msg.cmd === 'scan') scan(true);
    else if (msg.cmd === 'update') { // GitHub install = no auto-update: new zip + Extensions page, user drags it (same id -> replaced in place)
      await chrome.tabs.create({ url: 'chrome://extensions' });
      await chrome.tabs.create({ url: ZIP, active: false });
    }
    else if (msg.cmd === 'open') {
      if (!st.on && !st.busy) badge('');
      refreshList(false);
      scan(false);
    }
    const ctl = await chrome.proxy.settings.get({});
    reply({ ctl: ctl.levelOfControl });
  })().catch(e => { try { reply({ err: String(e && e.message || e) }); } catch (x) {} });
  return true;
});
