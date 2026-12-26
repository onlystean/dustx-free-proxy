const $ = id => document.getElementById(id);
const t = (k, ...a) => chrome.i18n.getMessage(k, a.map(String)) || k;
const LANG = chrome.i18n.getUILanguage();
const names = new Intl.DisplayNames([LANG, 'en'], { type: 'region' });
const nm = cc => { try { return names.of(cc) || cc; } catch (e) { return cc; } };
const VER = chrome.runtime.getManifest().version;
const GH = !chrome.runtime.getManifest().update_url; // GitHub zip install (store installs update themselves)
// dotted version a > b ("1.10.0" > "1.9.2"); anything else -> false
function newer(a, b) {
  if (typeof a !== 'string' || !/^\d+(\.\d+){0,3}$/.test(a)) return false;
  const x = a.split('.').map(Number), y = b.split('.').map(Number);
  for (let i = 0; i < Math.max(x.length, y.length); i++) if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) > (y[i] || 0);
  return false;
}
let S = {};

function row(cc, arr, cur) {
  const b = document.createElement('button');
  b.className = 'c' + (cur ? ' cur' : '');
  b.dataset.cc = cc;
  const best = Math.min(...arr.map(p => p[3]));
  b.innerHTML = '<span class="cc"></span><span class="nm"></span><span class="n"></span>';
  b.children[0].textContent = cc;
  b.children[1].textContent = nm(cc);
  b.children[2].textContent = t('row', arr.length, best);
  b.onclick = () => chrome.runtime.sendMessage({ cmd: 'connect', cc });
  return b;
}

function render() {
  const st = S.st || {}, list = S.list, q = $('q').value.trim().toLowerCase();
  document.body.className = st.busy ? 'busy' : st.on ? 'on' : '';
  $('off').hidden = !(st.on || st.busy);
  $('bar').hidden = !st.on;
  if (st.busy) { $('title').textContent = t('connecting', nm(st.cc)); $('sub').textContent = st.msg || ''; }
  else if (st.on) {
    $('title').textContent = nm(st.cc);
    $('sub').textContent = t('ipMs', st.ip, st.ms);
    $('px').textContent = st.px[0] + ' ' + st.px[1] + ':' + st.px[2];
    const one = !(list && list.c && list.c[st.cc] && list.c[st.cc].length > 1);
    $('next').disabled = one; $('next').title = one ? t('oneServer') : '';
  } else {
    $('title').textContent = t('off');
    $('sub').textContent = S.direct ? t('yourIp', S.direct.ip, nm(S.direct.cc)) : '';
  }
  let err = st.err || '';
  if (S.ctl && S.ctl !== 'controllable_by_this_extension' && S.ctl !== 'controlled_by_this_extension')
    err = t('ctlOther');
  $('err').hidden = !err; $('err').textContent = err;
  const nv = GH && list && newer(list.v, VER) ? list.v : ''; // list.v = newest GitHub release (scan workflow)
  $('upd').hidden = !nv; if (nv) $('updT').textContent = t('upd', nv);
  const L = $('list'); L.textContent = '';
  if (!list || !list.c) { L.innerHTML = '<div class="empty"></div>'; L.firstChild.textContent = S.listErr ? t('listErr', S.listErr) : t('loading'); $('info').textContent = ''; return; }
  const all = Object.keys(list.c).filter(cc => list.c[cc].length).sort((a, b) => nm(a).localeCompare(nm(b), LANG));
  const hit = all.filter(cc => !q || cc.toLowerCase() === q || nm(cc).toLowerCase().includes(q));
  const rec = (S.recent || []).filter(cc => list.c[cc] && list.c[cc].length);
  if (!q && rec.length) {
    const s = document.createElement('div'); s.className = 'sep'; s.textContent = t('recent'); L.append(s);
    rec.forEach(cc => L.append(row(cc, list.c[cc], (st.on || st.busy) && st.cc === cc)));
    const s2 = document.createElement('div'); s2.className = 'sep'; s2.textContent = t('all'); L.append(s2);
  }
  hit.forEach(cc => L.append(row(cc, list.c[cc], (st.on || st.busy) && st.cc === cc)));
  if (!hit.length) { const e = document.createElement('div'); e.className = 'empty'; e.textContent = t('nothing'); L.append(e); }
  const tot = all.reduce((n, cc) => n + list.c[cc].length, 0);
  const age = Math.max(0, Math.round((Date.now() / 1000 - list.t) / 60));
  $('info').textContent = t('foot', all.length, tot, age);
}

async function load() {
  Object.assign(S, await chrome.storage.local.get(['st', 'list', 'direct', 'recent', 'listErr']));
  render();
}
chrome.storage.onChanged.addListener(ch => { for (const k in ch) S[k] = ch[k].newValue; render(); });
document.documentElement.lang = LANG;
$('off').textContent = t('disconnect'); $('next').textContent = t('next'); $('q').placeholder = t('search'); $('warn').textContent = t('warn');
$('updB').textContent = t('updBtn'); $('updH').textContent = t('updHint');
$('updB').onclick = () => chrome.runtime.sendMessage({ cmd: 'update' }); // worker opens the tabs: the popup closes on focus loss
$('q').oninput = render;
$('off').onclick = () => chrome.runtime.sendMessage({ cmd: 'off' });
$('next').onclick = () => chrome.runtime.sendMessage({ cmd: 'next' });
load();
chrome.runtime.sendMessage({ cmd: 'open' }, r => { if (r) { S.ctl = r.ctl; render(); } });
$('q').focus();
