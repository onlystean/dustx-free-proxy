#!/usr/bin/env python3
# Free proxy checker (stdlib only, Python >= 3.11).
# Pass 1 = proxy handshake + certificate-verified TLS to www.cloudflare.com + GET /cdn-cgi/trace -> exit ip, country, ms.
# Passes 2 and 3 = the alive ones again, each time a new connection, to www.google.com/generate_204 -> "g": [ms of each pass that answered].
#   Free proxies drop about every second connection (overload): three samples per run tell a steady one from a lucky one.
# A proxy that tampers with TLS (MITM) fails the check.
#   scan.py full [conc]          fetch the public source lists below, test every candidate
#   scan.py verify FILE [conc]   test "scheme host port" lines of FILE
# stdout: JSON {"n": candidates, "ok": [{"s","h","p","ip","cc","ms","g":[..]}], "src": {source: count | "err ..."}}
import asyncio, ipaddress, json, re, resource, socket, ssl, struct, sys, time, urllib.request
RAW = 'https://raw.githubusercontent.com/'
SRC = [('http', 'TheSpeedX/PROXY-List/master/http.txt'), ('socks5', 'TheSpeedX/PROXY-List/master/socks5.txt'), ('socks4', 'TheSpeedX/PROXY-List/master/socks4.txt'),
       ('http', 'monosans/proxy-list/main/proxies/http.txt'), ('socks5', 'monosans/proxy-list/main/proxies/socks5.txt'), ('socks4', 'monosans/proxy-list/main/proxies/socks4.txt'),
       ('', 'proxifly/free-proxy-list/main/proxies/all/data.txt'), ('socks5', 'hookzof/socks5_list/master/proxy.txt'),
       ('http', 'vakhov/fresh-proxy-list/master/https.txt'), ('http', 'vakhov/fresh-proxy-list/master/http.txt'), ('socks5', 'vakhov/fresh-proxy-list/master/socks5.txt'),
       ('socks5', 'zloi-user/hideip.me/main/socks5.txt'), ('http', 'zloi-user/hideip.me/main/https.txt'), ('http', 'zloi-user/hideip.me/main/http.txt'),
       ('http', 'mmpx12/proxy-list/master/http.txt'), ('socks5', 'mmpx12/proxy-list/master/socks5.txt'), ('http', 'roosterkid/openproxylist/main/HTTPS_RAW.txt'),
       ('socks5', 'roosterkid/openproxylist/main/SOCKS5_RAW.txt')]
HOST, GHOST, T_CONN, T_ALL, G_PASS = 'www.cloudflare.com', 'www.google.com', 4, 9, 2
IP4 = {}  # socks4 has no remote DNS
LINE = re.compile(r'^(?:(https?|socks[45])://)?(\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})\b')
CTX = ssl.create_default_context()

def fetch():
    cand, src = set(), {}
    for sch, u in SRC:
        try: txt = urllib.request.urlopen(RAW + u, timeout=25).read().decode('utf-8', 'replace')
        except Exception as e: src[u] = 'err %s' % type(e).__name__; continue
        n = 0
        for l in txt.splitlines():
            m = LINE.match(l.strip())
            if not m: continue
            s = (m.group(1) or sch or 'http').replace('https', 'http')
            try:
                ip = ipaddress.ip_address(m.group(2)); p = int(m.group(3))
            except ValueError: continue
            if not ip.is_global or not 0 < p < 65536: continue
            cand.add((s, str(ip), p)); n += 1
        src[u] = n
    return cand, src

async def rd(r, n): return await r.readexactly(n)

async def get(s, h, p, host, path):  # one GET through the proxy on a new connection -> start of the reply
    w = None
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(h, p), T_CONN)
        if s == 'http':
            w.write(('CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n' % (host, host)).encode())
            head = await r.readuntil(b'\r\n\r\n')
            if not re.match(rb'HTTP/1\.[01] 200', head): return ''
        elif s == 'socks5':
            w.write(b'\x05\x01\x00')
            if await rd(r, 2) != b'\x05\x00': return ''
            hb = host.encode(); w.write(b'\x05\x01\x00\x03' + bytes([len(hb)]) + hb + struct.pack('>H', 443))
            a = await rd(r, 4)
            if a[1] != 0: return ''
            await rd(r, {1: 4, 4: 16}.get(a[3]) or (await rd(r, 1))[0]); await rd(r, 2)
        else:
            w.write(b'\x04\x01' + struct.pack('>H', 443) + socket.inet_aton(IP4[host]) + b'\x00')
            a = await rd(r, 8)
            if a[1] != 0x5a: return ''
        await w.start_tls(CTX, server_hostname=host)
        w.write(('GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: curl/8\r\nConnection: close\r\n\r\n' % (path, host)).encode())
        return (await r.read(4096)).decode('latin1')
    finally:
        if w:
            try: w.transport.abort()
            except Exception: pass

async def one(s, h, p):
    t0 = time.monotonic(); body = await get(s, h, p, HOST, '/cdn-cgi/trace')
    ip = re.search(r'\nip=(\S+)', body); cc = re.search(r'\nloc=([A-Z]{2})', body)
    if not body.startswith('HTTP/1.1 200') or not ip or not cc: return None
    return {'s': s, 'h': h, 'p': p, 'ip': ip.group(1), 'cc': cc.group(1), 'ms': int((time.monotonic() - t0) * 1000), 'g': []}

async def two(x):
    t0 = time.monotonic(); body = await get(x['s'], x['h'], x['p'], GHOST, '/generate_204')
    if body.startswith('HTTP/1.1 204'): x['g'].append(int((time.monotonic() - t0) * 1000))

async def pool(jobs, conc):
    sem = asyncio.Semaphore(conc)
    async def job(c):
        async with sem:
            try: return await asyncio.wait_for(c, T_ALL)
            except Exception: return None
    return await asyncio.gather(*(job(c) for c in jobs))

async def main(cand, conc):
    for h in (HOST, GHOST): IP4[h] = socket.gethostbyname(h)
    ok = [x for x in await pool([one(*c) for c in cand], conc) if x]
    for _ in range(G_PASS): await pool([two(x) for x in ok], min(conc, 200))
    return ok

def run(cand, conc):
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE); resource.setrlimit(resource.RLIMIT_NOFILE, (min(hard, 8192), hard))
    conc = min(conc, max(20, resource.getrlimit(resource.RLIMIT_NOFILE)[0] - 100))
    return asyncio.run(main(sorted(cand), conc))

if __name__ == '__main__':
    mode = sys.argv[1] if len(sys.argv) > 1 else 'full'; src = {}
    if mode == 'full': cand, src = fetch(); conc = int(sys.argv[2]) if len(sys.argv) > 2 else 400
    else:
        cand = {(a, b, int(c)) for a, b, c in (l.split() for l in open(sys.argv[2]) if l.strip())}; conc = int(sys.argv[3]) if len(sys.argv) > 3 else 40
    ok = run(cand, conc)
    json.dump({'n': len(cand), 'ok': sorted(ok, key=lambda x: (x['cc'], x['ms'])), 'src': src}, sys.stdout)
