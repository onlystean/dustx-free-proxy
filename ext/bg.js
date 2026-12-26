// DUSTX Free Proxy: whole-browser proxy from a public list re-checked every 30 min by GitHub Actions (repo onlystean/dustx-free-proxy).
// State (chrome.storage.local): list {t,c,v}, listAt, st {on,cc,px,ip,ms,busy,msg,err,fails}, direct {ip,cc,at}, bad {key:ts}.
// Network: list from GitHub Pages (mirrors: raw.githubusercontent, jsDelivr), country check via www.cloudflare.com/cdn-cgi/trace,
// popup "Update" click only: tab with the GitHub release zip. Nothing else, no telemetry.
const REPO = 'onlystean/dustx-free-proxy';
const ZIP = 'https://github.com/' + REPO + '/releases/latest/download/dustx-free-proxy.zip';
const LIST_URLS = ['https://onlystean.github.io/dustx-free-proxy/list.json',
  'https://raw.githubusercontent.com/' + REPO + '/gh-pages/list.json', 'https://cdn.jsdelivr.net/gh/' + REPO + '@gh-pages/list.json'];
const TRACE = 'https://www.cloudflare.com/cdn-cgi/trace';
const BYPASS = ['<local>', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16'];
const TRIES = 8, T_TRY = 7000, BAD_MS = 20 * 60e3, LIST_MS = 8 * 60e3, STALE_S = 2 * 3600;
const t = (k, ...a) => chrome.i18n.getMessage(k, a.map(String)) || k;
const get = async k => (await chrome.storage.local.get(k))[k];
const set = o => chrome.storage.local.set(o);
const key = p => p[0] + ':' + p[1] + ':' + p[2];
let gen = 0, lastErrCheck = 0;

async function setSt(patch) { const st = Object.assign(await get('st') || {}, patch); await set({ st }); return st; }

async function trace(ms) {
  const t0 = Date.now();
  const r = await fetch(TRACE + '?' + t0, { cache: 'no-store', credentials: 'omit', signal: AbortSignal.timeout(ms) });
  if (!r.ok) throw new Error('http ' + r.status);
  const o = Object.fromEntries((await r.text()).trim().split('\n').map(l => l.split('=')));
  if (!o.ip || !o.loc) throw new Error('bad trace');
  return { ip: o.ip, cc: o.loc, ms: Date.now() - t0 };
}

async function refreshList(force) {
  const at = await get('listAt') || 0;
  if (!force && Date.now() - at < LIST_MS && await get('list')) return true;
  let best = null, err = '';
  for (const u of LIST_URLS) { // first fresh one wins; all stale -> the freshest
    try {
      const r = await fetch(u, { cache: 'no-store', credentials: 'omit', signal: AbortSignal.timeout(12000) });
      if (!r.ok) throw new Error('http ' + r.status);
      const j = await r.json();
      if (!j || !j.c || Object.keys(j.c).length < 3) throw new Error('short list');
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

async function proxyOff() {
  await chrome.proxy.settings.clear({ scope: 'regular' });
  try { await chrome.privacy.network.webRTCIPHandlingPolicy.clear({}); } catch (e) {}
}
async function proxyOn(p) {
  await chrome.proxy.settings.set({ scope: 'regular', value: { mode: 'fixed_servers',
    rules: { singleProxy: { scheme: p[0], host: p[1], port: p[2] }, bypassList: BYPASS } } });
  try { await chrome.privacy.network.webRTCIPHandlingPolicy.set({ value: 'disable_non_proxied_udp' }); } catch (e) {}
}

async function measureDirect() {
  try { const d = await trace(6000); d.at = Date.now(); await set({ direct: d }); return d; } catch (e) { return await get('direct'); }
}

async function off(err) {
  gen++;
  await proxyOff();
  badge('');
  await set({ st: { on: false, busy: false, err: err || '' } });
  chrome.alarms.clear('tick'); chrome.alarms.clear('list');
}

// connect to country cc; skip = proxy key to avoid (failover / "next server")
async function connect(cc, skip) {
  const my = ++gen;
  const was = await get('st') || {};
  await set({ st: { on: false, busy: true, cc, msg: t('stUpdating'), err: '' } });
  badge('…', '#888');
  if (was.on || was.busy) await proxyOff();
  await refreshList(false);
  const direct = await measureDirect();
  if (my !== gen) return;
  const list = await get('list'), now = Date.now();
  let bad = await get('bad') || {};
  for (const k in bad) if (now - bad[k] > BAD_MS) delete bad[k];
  if (skip) bad[skip] = now;
  const all = (list && list.c && list.c[cc]) || [];
  let cand = all.filter(p => !bad[key(p)]);
  if (!cand.length) cand = all.filter(p => key(p) !== skip);
  if (!cand.length) cand = all; // single server in the country: re-check it
  cand = cand.slice(0, TRIES);
  for (let i = 0; i < cand.length; i++) {
    const p = cand[i];
    await setSt({ msg: t('stChecking', i + 1, cand.length) });
    await proxyOn(p);
    let r = null;
    try { r = await trace(T_TRY); } catch (e) {}
    if (my !== gen) return;
    if (r && r.cc === cc && !(direct && direct.ip === r.ip)) {
      delete bad[key(p)];
      await set({ bad, st: { on: true, busy: false, cc, px: p, ip: r.ip, ms: r.ms, since: Date.now(), fails: 0, err: '' } });
      badge(cc, '#1f9d55');
      chrome.alarms.create('tick', { periodInMinutes: 1 });
      chrome.alarms.create('list', { periodInMinutes: 10 }); // fresh failover candidates while on; idle = no polling
      const rec = [cc].concat((await get('recent') || []).filter(c => c !== cc)).slice(0, 4);
      await set({ recent: rec });
      return;
    }
    bad[key(p)] = Date.now();
  }
  await set({ bad });
  await off(cand.length ? t('errDown') : t('errNone'));
}

async function health() {
  const st = await get('st');
  if (!st || !st.on || st.busy) return;
  const my = gen;
  let r = null;
  try { r = await trace(8000); } catch (e) {}
  if (my !== gen) return;
  const direct = await get('direct');
  if (r && !(direct && direct.ip === r.ip)) { await setSt({ fails: 0, ms: r.ms, ip: r.ip }); return; }
  const fails = (st.fails || 0) + 1;
  if (fails < 2) { await setSt({ fails }); return; }
  await connect(st.cc, key(st.px)); // auto failover inside the same country
}

async function init() {
  const st = await get('st');
  if (st && st.busy) await off('');          // worker died mid-connect
  else if (!(st && st.on)) chrome.alarms.clear('list');
}
const ready = init();

// one-off use: never keep a proxy across browser restarts
chrome.runtime.onStartup.addListener(async () => { await ready; await off(''); });
chrome.runtime.onInstalled.addListener(async () => { await ready; await off(''); refreshList(true); measureDirect(); });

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

chrome.runtime.onMessage.addListener((m, s, reply) => {
  (async () => {
    await ready;
    if (m.cmd === 'connect') connect(m.cc);
    else if (m.cmd === 'next') { const st = await get('st'); if (st && st.cc) connect(st.cc, st.px ? key(st.px) : undefined); }
    else if (m.cmd === 'off') await off('');
    else if (m.cmd === 'update') { // GitHub install = no auto-update: new zip + Extensions page, user drags it (same id -> replaced in place)
      await chrome.tabs.create({ url: 'chrome://extensions' });
      await chrome.tabs.create({ url: ZIP, active: false });
    }
    else if (m.cmd === 'open') {
      refreshList(false);
      const st = await get('st');
      if (!st || (!st.on && !st.busy)) measureDirect();
    }
    const ctl = await chrome.proxy.settings.get({});
    reply({ ctl: ctl.levelOfControl });
  })();
  return true;
});
