"""Run as root using unshare -n python3 tests/kill_switch_linux.py. No external traffic."""
from pathlib import Path
import re
import socket
import subprocess as sp

if socket.if_nameindex() != [(1, 'lo')]:
    raise SystemExit('Requires a fresh network namespace with only loopback')

source = (Path(__file__).resolve().parents[1] / 'app/internal/client/guard_linux.go').read_text()
script = source.split('const guardScript = `', 1)[1].split('`', 1)[0]


def ip(*args):
    sp.run(['/sbin/ip', *args], check=True)


def nft(*args):
    return sp.check_output(['/usr/sbin/nft', *args], text=True)


def device(name, address):
    ip('link', 'add', name, 'type', 'dummy')
    ip('link', 'set', name, 'up')
    ip('addr', 'add', address, 'dev', name)


def count():
    rules = nft('list', 'chain', 'inet', 'observer', 'out')
    return int(re.search(r'counter packets (\d+)', rules)[1])


def probe(addr, port, allowed, tcp=False, existing=None):
    before = count()
    sock = existing or socket.socket(socket.AF_INET6 if ':' in addr else socket.AF_INET,
                                     socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM)
    try:
        sock.setblocking(False)
        if tcp:
            sock.connect_ex((addr, port))
        else:
            sock.sendto(b'pp-test', (addr, port))
    except PermissionError:
        pass
    finally:
        if existing is None:
            sock.close()
    assert (count() > before) == allowed, (addr, port, tcp, allowed)


ip('link', 'set', 'lo', 'up')
device('uplink', '192.0.2.2/24')
ip('-6', 'addr', 'add', '2001:db8::2/64', 'dev', 'uplink', 'nodad')
ip('route', 'add', 'default', 'dev', 'uplink')
nft('add', 'table', 'inet', 'observer')
nft('add chain inet observer out { type filter hook output priority 50; policy accept; }')
nft('add rule inet observer out meta l4proto { tcp, udp } counter')
old = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
probe('192.0.2.10', 53, True, existing=old)
probe('2001:db8::1', 443, True)
probe('192.0.2.10', 443, True, tcp=True)
guard = sp.Popen(['/bin/sh', '-c', script, 'test', '192.0.2.1', '443'],
                 stdin=sp.PIPE, stdout=sp.PIPE, text=True)
try:
    assert guard.stdout.readline().strip() == 'ready'
    for up in (False, True, False, True):
        if up:
            device('pereprava0', '198.51.100.1/24')
        elif socket.if_nameindex()[-1][1] == 'pereprava0':
            ip('link', 'delete', 'pereprava0')
        probe('192.0.2.10', 53, False, existing=old)
        probe('192.0.2.10', 53, False, tcp=True)
        probe('192.0.2.10', 443, False, tcp=True)
        probe('192.0.2.1', 443, False)
        probe('192.0.2.1', 443, True, tcp=True)
        probe('192.0.2.1', 853, False, tcp=True)
        probe('2001:db8::1', 53, False)
        probe('2001:db8::1', 443, False, tcp=True)
        probe('198.51.100.2', 53, up)
        probe('127.0.0.1', 10880, True)
finally:
    guard.stdin.close()
    assert guard.wait(timeout=5) == 0
assert 'pereprava_' not in nft('list', 'tables')
probe('192.0.2.10', 53, True, existing=old)
old.close()
print('PASS Linux: DNS TCP/UDP, old socket, IPv6, TCP endpoint, TUN loss, recovery and release')
