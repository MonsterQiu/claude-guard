# An HTTP proxy on 17001 and 17002, a SOCKS5 one on 17003, and a server of PAC files on 17004. All log what they are asked for.
import socket, threading, sys, struct, time
def log(*a): print(time.strftime('%H:%M:%S'), *a, flush=True)
def pump(a, b):
    try:
        while (d := a.recv(65536)): b.sendall(d)
    except OSError: pass
    for s in (a, b):
        try: s.shutdown(socket.SHUT_RDWR)
        except OSError: pass
def join(c, host, port):
    u = socket.create_connection((host, port), 8)
    return u
def http(c, name):
    data = b''
    while b'\r\n\r\n' not in data:
        d = c.recv(4096)
        if not d: return
        data += d
    line = data.split(b'\r\n')[0].decode()
    log(name, line)
    if line.startswith('CONNECT'):
        host, port = line.split()[1].rsplit(':', 1)
        u = join(c, host, int(port)); c.sendall(b'HTTP/1.1 200 OK\r\n\r\n')
        threading.Thread(target=pump, args=(c, u), daemon=True).start(); pump(u, c)
    else: c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nplain'); c.close()
def socks(c, name):
    n = c.recv(2)[1]; c.recv(n); c.sendall(b'\5\0'); h = c.recv(4)
    host = c.recv(c.recv(1)[0]).decode() if h[3] == 3 else socket.inet_ntoa(c.recv(4)) if h[3] == 1 else socket.inet_ntop(socket.AF_INET6, c.recv(16))
    port = struct.unpack('>H', c.recv(2))[0]; log(name, host, port)
    u = join(c, host, port); c.sendall(b'\5\0\0\1\0\0\0\0\0\0')
    threading.Thread(target=pump, args=(c, u), daemon=True).start(); pump(u, c)
def pac(c, name):
    path = c.recv(4096).split(b' ')[1].decode(); log(name, path)
    body = open(sys.argv[1] + path).read().encode()
    c.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nContent-Length: %d\r\nConnection: close\r\n\r\n' % len(body) + body); c.close()
def refuse(c, name):
    line = c.recv(4096).split(b'\r\n')[0].decode(); log(name, line); c.sendall(b'HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'); c.close()
def mute(c, name):
    line = c.recv(4096).split(b'\r\n')[0].decode(errors='replace'); log(name, line); time.sleep(60); c.close()
def serve(port, f, name):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('127.0.0.1', port)); s.listen(50)
    def one(c):
        try: f(c, name)
        except Exception as e: log(name, 'error', e)
    while True:
        c, _ = s.accept(); threading.Thread(target=one, args=(c,), daemon=True).start()
for p, f, n in ((17001, http, 'HTTP-A'), (17002, http, 'HTTP-B'), (17003, socks, 'SOCKS'), (17004, pac, 'PAC'), (17005, refuse, 'REFUSES'), (17006, mute, 'MUTE')):
    threading.Thread(target=serve, args=(p, f, n), daemon=True).start()
log('ready'); time.sleep(3600)
