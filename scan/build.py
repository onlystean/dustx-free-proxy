#!/usr/bin/env python3
# List builder (GitHub Actions cron): candidates = public source lists + previous hist -> scan.py check -> OUT/list.json + OUT/hist.json.
#   python3 -I scan/build.py PREV_DIR OUT_DIR [conc]     PREV_DIR = files of the previous run (may be empty)
# list.json {"t": epoch, "n": candidates, "ok": alive, "c": {CC: [[scheme, host, port, ms, streak], ...]}, "v": newest extension release}: per country stable first, then fast; <= PER_CC.
#   v = env EXT_V (workflow: GitHub releases/latest tag); missing/bad -> previous list's v. Popup shows "update available" when v > its version.
# hist.json {"scheme host port": {"n": passes in a row, "f": fails in a row}}: a failed proxy stays a candidate for DROP_F runs, unlisted.
import importlib.util, json, os, re, shutil, sys, time
D = os.path.dirname(os.path.abspath(__file__))
_sp = importlib.util.spec_from_file_location('scan', os.path.join(D, 'scan.py')); scan = importlib.util.module_from_spec(_sp); _sp.loader.exec_module(scan)
PER_CC, DROP_F, MIN_OK = 20, 6, 50


def load(p):
    try: return json.load(open(p))
    except Exception: return {}


def save(p, o):
    with open(p + '.new', 'w') as f: json.dump(o, f, separators=(',', ':'))
    os.replace(p + '.new', p)


def ext_v(prev):
    good = lambda v: isinstance(v, str) and re.fullmatch(r'\d+(\.\d+){0,3}', v)
    v = os.environ.get('EXT_V', '').strip()
    if not good(v): v = load(os.path.join(prev, 'list.json')).get('v')
    return v if good(v) else ''


def note(s):  # Actions log annotation + job summary
    print(s, flush=True)
    if os.environ.get('GITHUB_STEP_SUMMARY'): open(os.environ['GITHUB_STEP_SUMMARY'], 'a').write(s.split('::')[-1] + '\n\n')


def main():
    prev, out = sys.argv[1], sys.argv[2]; conc = int(sys.argv[3]) if len(sys.argv) > 3 else 500
    t0 = time.time(); os.makedirs(out, exist_ok=True)
    hist = load(os.path.join(prev, 'hist.json'))
    cand, src = scan.fetch()
    for k in hist:
        try: s, h, p = k.split(); cand.add((s, h, int(p)))
        except ValueError: pass
    bad = {u: v for u, v in src.items() if not isinstance(v, int) or v == 0}
    if bad: note('::warning::sources failed: ' + json.dumps(bad))
    ok = scan.run(cand, conc)
    was = sum(1 for v in hist.values() if v.get('n'))
    if len(ok) < MIN_OK and was >= 2 * MIN_OK:  # runner network trouble: keep the previous list
        for f in ('list.json', 'hist.json'): shutil.copy(os.path.join(prev, f), os.path.join(out, f))
        L, v = load(os.path.join(out, 'list.json')), ext_v(prev)
        if v and L.get('c') and L.get('v') != v: L['v'] = v; save(os.path.join(out, 'list.json'), L)
        note('::warning::only %d of %d alive (previous run %d), previous list kept' % (len(ok), len(cand), was)); return 0
    new, c = {}, {}
    for x in ok:
        k = '%s %s %d' % (x['s'], x['h'], x['p']); n = hist.get(k, {}).get('n', 0) + 1
        new[k] = {'n': n, 'f': 0}; c.setdefault(x['cc'], []).append([x['s'], x['h'], x['p'], x['ms'], n])
    for k, v in hist.items():
        if k not in new and v.get('f', 0) + 1 < DROP_F: new[k] = {'n': 0, 'f': v.get('f', 0) + 1}
    for cc in c: c[cc] = sorted(c[cc], key=lambda e: (-min(e[4], 12), e[3]))[:PER_CC]
    L, v = {'t': int(time.time()), 'n': len(cand), 'ok': len(ok), 'c': dict(sorted(c.items()))}, ext_v(prev)
    if v: L['v'] = v
    save(os.path.join(out, 'list.json'), L)
    save(os.path.join(out, 'hist.json'), new)
    note('alive %d of %d, countries %d, listed %d, %ds' % (len(ok), len(cand), len(c), sum(map(len, c.values())), time.time() - t0))
    return 0


if __name__ == '__main__': sys.exit(main())
