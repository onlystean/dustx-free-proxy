#!/usr/bin/env python3
# List builder (GitHub Actions): candidates = public source lists + previous hist -> scan.py check -> OUT/list.json + OUT/hist.json.
#   python3 -I scan/build.py PREV_DIR OUT_DIR [conc]     PREV_DIR = files of the previous run (may be empty)
# list.json {"t": epoch, "n": candidates, "ok": alive, "c": {CC: [[scheme, host, port, ms, streak, q], ...]}, "v": newest extension release}
#   per country: steady first (q), then answered in this run, then fast; <= PER_CC. Old clients read fields 0..3 of the first 8.
#   q 0..100 = how steady the proxy is: run mark (dead 0, trace only 1/3, + one Google pass 2/3, + both 1) averaged over runs (EWMA, A).
#   Listed: every proxy alive in this run (the ones that never reached Google sink to the end) + steady ones (q >= Q_KEEP) dead for <= F_KEEP runs:
#   a steady proxy that missed a run is still a better bet than a newcomer. The client checks each one itself anyway.
#   v = env EXT_V (workflow: GitHub releases/latest tag); missing/bad -> previous list's v. Popup shows "update available" when v > its version.
# hist.json {"scheme host port": {"n": runs in a row with Google, "f": dead runs in a row, "q": 0..1, "cc", "ms"}}: a dead proxy stays a candidate for DROP_F runs.
import importlib.util, json, os, re, shutil, sys, time
D = os.path.dirname(os.path.abspath(__file__))
_sp = importlib.util.spec_from_file_location('scan', os.path.join(D, 'scan.py')); scan = importlib.util.module_from_spec(_sp); _sp.loader.exec_module(scan)
PER_CC, DROP_F, MIN_OK, A, Q_KEEP, F_KEEP = 40, 6, 50, 0.25, 0.5, 2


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
    new, c, kept = {}, {}, 0
    q0 = lambda v: v['q'] if 'q' in v else 1 - (1 - A) ** v.get('n', 0)  # hist of the one-pass scanner had no q
    for x in ok:
        k = '%s %s %d' % (x['s'], x['h'], x['p']); v = hist.get(k, {}); g = len(x['g'])
        q = (1 - A) * q0(v) + A * (1 + g) / 3; n = v.get('n', 0) + 1 if g else 0; ms = max(x['ms'], min(x['g'])) if g else x['ms']
        new[k] = {'n': n, 'f': 0, 'q': round(q, 3), 'cc': x['cc'], 'ms': ms}
        c.setdefault(x['cc'], []).append([x['s'], x['h'], x['p'], ms, n, int(q * 100 + .5), g])
    for k, v in hist.items():
        f = v.get('f', 0) + 1
        if k in new or f >= DROP_F: continue
        q = (1 - A) * q0(v); new[k] = {'n': 0, 'f': f, 'q': round(q, 3)}
        if v.get('cc'):
            new[k].update(cc=v['cc'], ms=v.get('ms', 9999)); s_, h_, p_ = k.split()
            if q >= Q_KEEP and f <= F_KEEP: c.setdefault(v['cc'], []).append([s_, h_, int(p_), v.get('ms', 9999), 0, int(q * 100 + .5), -1]); kept += 1
    for cc in c: c[cc] = [e[:6] for e in sorted(c[cc], key=lambda e: (-(e[5] // 10), -e[6], e[3]))[:PER_CC]]
    L, v = {'t': int(time.time()), 'n': len(cand), 'ok': len(ok), 'c': dict(sorted(c.items()))}, ext_v(prev)
    if v: L['v'] = v
    save(os.path.join(out, 'list.json'), L)
    save(os.path.join(out, 'hist.json'), new)
    note('alive %d of %d (Google: twice %d, once %d), countries %d, listed %d (missed this run %d), %ds' % (len(ok), len(cand), sum(len(x['g']) == 2 for x in ok), sum(len(x['g']) == 1 for x in ok), len(c), sum(map(len, c.values())), kept, time.time() - t0))
    return 0


if __name__ == '__main__': sys.exit(main())
