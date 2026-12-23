# HTTP proxies on 17001 and 17002, a SOCKS5 one on 17003, PAC files on 17004, and on 17020 an HTTP proxy that does what the file "mode" says.
import socket, threading, sys, struct, time
W = sys.argv[1]; T0 = time.time(); PORTS = sys.argv[2].split(',')
def log(*a): sys.stdout.write('%7.3f ' % (time.time() - T0) + ' '.join(map(str, a)) + '\n'); sys.stdout.flush()
def pump(a, b):
    try:
        while (d := a.recv(65536)): b.sendall(d)
    except OSError: pass
    for s in (a, b):
        try: s.shutdown(socket.SHUT_RDWR)
        except OSError: pass
def http(c, name, mode='good'):
    data = b''
    while b'\r\n\r\n' not in data:
        d = c.recv(4096)
        if not d: return
        data += d
    line = data.split(b'\r\n')[0].decode(); log(name, mode if name == 'GATEWAY' else '', line)
    if mode == 'close': c.close(); return
    if mode == 'mute':
        c.settimeout(200)
        try: d = c.recv(10)
        except OSError as e: d = e
        log(name, 'the client of the mute proxy says', d); c.close(); return
    if mode.startswith('hold'): time.sleep(int(mode[4:])); log(name, 'answers now')
    if mode.isdigit(): c.sendall(b'HTTP/1.1 %s No\r\nContent-Length: 0\r\nConnection: close\r\n\r\n' % mode.encode()); c.close(); return
    if mode.startswith('ok'):
        c.sendall(b'HTTP/1.1 200 OK\r\n\r\n')
        if mode == 'okrst': c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
        if mode == 'okread': c.recv(4096)
        if mode == 'okalert': c.recv(4096); c.sendall(b'\x15\x03\x03\x00\x02\x02\x28')
        if mode == 'okmute': time.sleep(30)
        c.close(); return
    if mode.startswith('cut'): cut(c, line, int(mode[3:])); return
    if line.startswith('CONNECT'):
        host, port = line.split()[1].rsplit(':', 1)
        u = socket.create_connection((host, int(port)), 8); c.sendall(b'HTTP/1.1 200 OK\r\n\r\n')
        threading.Thread(target=pump, args=(c, u), daemon=True).start(); pump(u, c)
    else: c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nplain'); c.close()
def cut(c, line, n):
    # 1: hangs up on the first encrypted record of the program, which ends the handshake. 2: on the second, its request.
    # 3: passes on all that, and hangs up on the next word of the site. 4: a second later.
    host, port = line.split()[1].rsplit(':', 1)
    u = socket.create_connection((host, int(port)), 8); c.sendall(b'HTTP/1.1 200 OK\r\n\r\n')
    st = dict(site=False, data=0, over=False)
    def end(why):
        if st['over']: return
        st['over'] = True; log('GATEWAY', 'cut%d' % n, why)
        for s in (c, u):
            try: s.shutdown(socket.SHUT_RDWR)
            except OSError: pass
            s.close()
    def exact(s, k):
        b = b''
        while len(b) < k:
            d = s.recv(k - len(b))
            if not d: raise OSError('eof')
            b += d
        return b
    def record(s): h = exact(s, 5); return h + exact(s, h[3] << 8 | h[4])
    def out():
        try:
            while True:
                r = record(c)
                if r[0] == 23 and st['site']:
                    st['data'] += 1
                    if n < 3 and st['data'] == n: end('at record %d of the program' % n); return
                u.sendall(r)
        except OSError as e: end('the program: %s' % e)
    threading.Thread(target=out, daemon=True).start()
    try:
        while True:
            r = record(u); st['site'] = True
            if n >= 3 and st['data'] >= 2:
                if n == 4: c.sendall(r); time.sleep(1)
                end('at a record of the site after the request'); return
            c.sendall(r)
    except OSError as e: end('the site: %s' % e)
def gateway(c, name): http(c, name, open(W + '/mode').read().strip())
def socks(c, name):
    n = c.recv(2)[1]; c.recv(n); c.sendall(b'\5\0'); h = c.recv(4)
    host = c.recv(c.recv(1)[0]).decode() if h[3] == 3 else socket.inet_ntoa(c.recv(4)) if h[3] == 1 else socket.inet_ntop(socket.AF_INET6, c.recv(16))
    port = struct.unpack('>H', c.recv(2))[0]; log(name, host, port)
    u = socket.create_connection((host, port), 8); c.sendall(b'\5\0\0\1\0\0\0\0\0\0')
    threading.Thread(target=pump, args=(c, u), daemon=True).start(); pump(u, c)
def pac(c, name):
    data = c.recv(4096); log(name, 'got', data[:60])
    if not data.startswith(b'GET '):
        if name == 'PAC-400': c.sendall(b'HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request')
        c.close(); log(name, 'closed'); return
    body = open(W + data.split(b' ')[1].decode().split('?')[0]).read().encode()
    c.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nContent-Length: %d\r\nConnection: close\r\n\r\n' % len(body) + body); c.close(); log(name, 'served')
def serve(port, f, name):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('127.0.0.1', port)); s.listen(50)
    def one(c):
        try: f(c, name)
        except Exception as e: log(name, 'error', e)
    while True:
        c, _ = s.accept(); threading.Thread(target=one, args=(c,), daemon=True).start()
KINDS = {'17001': (http, 'HTTP-A'), '17002': (http, 'HTTP-B'), '17003': (socks, 'SOCKS'), '17004': (pac, 'PAC-close'), '17005': (pac, 'PAC-400'), '17020': (gateway, 'GATEWAY')}
for p in PORTS: threading.Thread(target=serve, args=(int(p), *KINDS[p]), daemon=True).start()
log('ready', *PORTS); time.sleep(3600)
