const $ = id => document.getElementById(id);
const t = (k, ...a) => chrome.i18n.getMessage(k, a.map(String)) || k;
const LANG = chrome.i18n.getUILanguage();
const names = new Intl.DisplayNames([LANG, 'en'], { type: 'region' });
const nm = cc => { try { return names.of(cc) || cc; } catch (e) { return cc; } };
const VER = chrome.runtime.getManifest().version;
const GH = !chrome.runtime.getManifest().update_url; // GitHub zip install (store installs update themselves)
const FRESH_MS = 30 * 60e3; // a server counts while its last answer to this browser is younger
const STEADY = 90;          // list mark (0..100) from which a server counts as steady: it passed all checks of the scanner for hours
// dotted version a > b ("1.10.0" > "1.9.2"); anything else -> false
function newer(a, b) {
  if (typeof a !== 'string' || !/^\d+(\.\d+){0,3}$/.test(a)) return false;
  const x = a.split('.').map(Number), y = b.split('.').map(Number);
  for (let i = 0; i < Math.max(x.length, y.length); i++) if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) > (y[i] || 0);
  return false;
}
let S = {}, drawn = '';
const txt = (el, s) => { if (el.textContent !== s) el.textContent = s; };
const pk = p => p[0] + ':' + p[1] + ':' + p[2];

// countries with a server that answered this browser lately (one miss in the newest check is forgiven) -> { cc: [fastest first] }
function shown() {
  const now = Date.now(), o = {};
  for (const k in S.alive || {}) { const e = S.alive[k]; if (now - e.at < FRESH_MS && (e.bad || 0) < 2) (o[e.cc] = o[e.cc] || []).push(e); }
  for (const cc in o) o[cc].sort((a, b) => Math.max(a.ms, a.gms) - Math.max(b.ms, b.gms));
  return o;
}

// list redraw in place by key: the check adds rows every second, a row under the pointer has to stay the same element to take a click
function paint(L, items) {
  const have = new Map([...L.children].map(el => [el.dataset.k, el]));
  let at = L.firstChild;
  for (const it of items) {
    let el = have.get(it.k);
    if (el) have.delete(it.k); else { el = it.make(); el.dataset.k = it.k; }
    it.upd(el);
    if (el === at) at = at.nextSibling; else L.insertBefore(el, at);
  }
  for (const el of have.values()) el.remove();
}
const div = (k, cls, s) => ({ k, make: () => { const d = document.createElement('div'); d.className = cls; return d; }, upd: d => txt(d, s) });
const row = (k, cc, arr, cur) => ({ k,
  make() {
    const b = document.createElement('button');
    b.innerHTML = '<span class="cc"></span><span class="nm"></span><span class="n"></span><i></i>';
    b.onclick = () => chrome.runtime.sendMessage({ cmd: 'connect', cc: b.dataset.cc });
    return b;
  },
  upd(b) {
    const ms = Math.max(arr[0].ms, arr[0].gms), cls = 'c' + (cur ? ' cur' : ''), ncls = 'n' + (ms <= 2000 ? ' f' : '');
    if (b.className !== cls) b.className = cls;
    b.dataset.cc = cc;
    txt(b.children[0], cc); txt(b.children[1], nm(cc)); txt(b.children[2], t('row', arr.length, ms));
    if (b.children[2].className !== ncls) b.children[2].className = ncls;
    const sd = arr.some(e => S.steady && S.steady.has(pk(e.p))) ? 'sd' : '';
    if (b.children[3].className !== sd) { b.children[3].className = sd; b.children[3].title = sd ? t('steady') : ''; }
  } });

function render() {
  const st = S.st || {}, list = S.list, sc = S.scan || {}, q = $('q').value.trim().toLowerCase(), sh = shown();
  if (S.steadyOf !== list) { // steady servers by the list, once per list
    S.steadyOf = list; S.steady = new Set();
    for (const cc in (list && list.c) || {}) for (const p of [].concat(list.c[cc] || [])) if (Array.isArray(p) && p[5] >= STEADY) S.steady.add(pk(p));
  }
  document.body.className = st.busy ? 'busy' : st.on ? st.weak ? 'on weak' : 'on' : '';
  $('off').hidden = !(st.on || st.busy);
  $('bar').hidden = !st.on || !!st.busy;
  if (st.busy) { txt($('title'), t('connecting', nm(st.cc))); txt($('sub'), st.msg || ''); }
  else if (st.on) {
    txt($('title'), nm(st.cc));
    txt($('sub'), (st.weak ? t('weak') + ' · ' : '') + t('ipMs', st.ip, st.ms));
    txt($('px'), st.px[0] + ' ' + st.px[1] + ':' + st.px[2]);
    const more = (sh[st.cc] || []).some(e => pk(e.p) !== pk(st.px)) || !!(list && list.c && list.c[st.cc] && list.c[st.cc].length > 1);
    $('next').disabled = !more; $('next').title = more ? '' : t('oneServer');
  } else {
    txt($('title'), t('off'));
    txt($('sub'), S.direct ? t('yourIp', S.direct.ip, nm(S.direct.cc)) : '');
  }
  let err = st.err || '';
  if (!err && !sc.run) err = sc.err === 'net' ? t('errNet') : sc.err === 'list' ? t('listErr', S.listErr || '') : sc.err && sc.err !== 'ctl' ? sc.err : '';
  if (S.ctl && S.ctl !== 'controllable_by_this_extension' && S.ctl !== 'controlled_by_this_extension') err = t('ctlOther');
  $('err').hidden = !err; txt($('err'), err);
  const nv = GH && list && newer(list.v, VER) ? list.v : ''; // list.v = newest GitHub release (scan workflow)
  $('upd').hidden = !nv; if (nv) txt($('updT'), t('upd', nv));
  const all = Object.keys(sh).sort((a, b) => nm(a).localeCompare(nm(b), LANG));
  $('scan').hidden = !sc.run;
  if (sc.run) { txt($('scanT'), t('scanRun', sc.n || 0, sc.of || 0)); $('scanI').style.width = Math.min(100, Math.round(100 * (sc.n || 0) / Math.max(1, sc.of || 1))) + '%'; }
  const hit = all.filter(cc => !q || cc.toLowerCase() === q || nm(cc).toLowerCase().includes(q));
  const cur = cc => !!(st.on || st.busy) && st.cc === cc, rec = (S.recent || []).filter(cc => sh[cc]), items = [];
  if (!q && rec.length) {
    items.push(div('s:r', 'sep', t('recent')));
    rec.forEach(cc => items.push(row('r:' + cc, cc, sh[cc], cur(cc))));
    items.push(div('s:a', 'sep', t('all')));
  }
  hit.forEach(cc => items.push(row('c:' + cc, cc, sh[cc], cur(cc))));
  if (!hit.length) items.push(div('s:e', 'empty', all.length ? t('nothing') : sc.run || !sc.done ? t('scanning') : t('none')));
  // rows come and go while the check runs: not under the pointer (a click would land on another country)
  const ks = items.map(it => it.k).join(' ');
  if (!(sc.run && ks !== drawn && $('list').matches(':hover'))) { paint($('list'), items); drawn = ks; }
  const tot = all.reduce((n, cc) => n + sh[cc].length, 0);
  txt($('info'), sc.done && !sc.run ? t('foot', all.length, tot, Math.max(0, Math.round((Date.now() - sc.done) / 60e3))) : '');
  $('re').hidden = !sc.run && !sc.done; $('re').disabled = !!sc.run;
}

async function load() {
  Object.assign(S, await chrome.storage.local.get(['st', 'list', 'direct', 'recent', 'listErr', 'alive', 'scan']));
  render();
}
chrome.storage.onChanged.addListener(ch => { for (const k in ch) S[k] = ch[k].newValue; render(); });
document.documentElement.lang = LANG;
$('off').textContent = t('disconnect'); $('next').textContent = t('next'); $('q').placeholder = t('search'); $('warn').textContent = t('warn');
$('updB').textContent = t('updBtn'); $('updH').textContent = t('updHint'); $('re').title = t('rescan');
$('updB').onclick = () => chrome.runtime.sendMessage({ cmd: 'update' }); // worker opens the tabs: the popup closes on focus loss
$('q').oninput = render; $('list').onmouseleave = render;
$('off').onclick = () => chrome.runtime.sendMessage({ cmd: 'off' });
$('next').onclick = () => chrome.runtime.sendMessage({ cmd: 'next' });
$('re').onclick = () => chrome.runtime.sendMessage({ cmd: 'scan' });
load();
chrome.runtime.sendMessage({ cmd: 'open' }, r => { if (r) { S.ctl = r.ctl; render(); } });
setInterval(render, 20000); // ages move on, old answers drop out
$('q').focus();
