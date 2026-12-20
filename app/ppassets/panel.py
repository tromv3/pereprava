#!/usr/bin/env python3
"""Root-only PP1 administration. stdout is a single JSON response, never a service log."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

ROOT = Path("/opt/pereprava-pp")
UNITS = Path("/etc/systemd/system")
WEB = "pereprava-pp"
CONFIG = ROOT / "private/config.json"
ACME = ROOT / "private/acme"


class Failure(Exception):
    pass


def run(*args, data=None, timeout=60, check=True):
    result = subprocess.run([str(x) for x in args], input=data, capture_output=True,
                            timeout=timeout, env=dict(os.environ, LC_ALL="C", DEBIAN_FRONTEND="noninteractive"))
    if check and result.returncode:
        raise Failure("Не удалось выполнить " + Path(args[0]).name + ". Проверьте состояние службы.")
    return result


def write(path, data, mode=0o600):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(data)
    try:
        os.chmod(f.name, mode)
        os.replace(f.name, path)
    finally:
        Path(f.name).unlink(missing_ok=True)


def state_path(user):
    return ROOT / "private" / (hashlib.sha256(user.encode()).hexdigest() + ".state")


def public_path(state):
    name = urlsplit(state["Source"]).path
    if not re.fullmatch(r"/[A-Za-z0-9_-]{32}\.pp", name):
        raise Failure("Неверное состояние подписки")
    return ROOT / "public" / name[1:]


def load(path):
    return json.loads(path.read_bytes())


def revoke(path):
    if path.exists():
        public_path(load(path)).unlink(missing_ok=True)
        path.unlink()


def report(cfg, exit_node):
    args = ["exit", "link"] if exit_node else ["user", "list"]
    return run("/usr/bin/python3", ROOT / "exitctl", *args, "--host", cfg["host"], "--json").stdout


def publish(cfg, user, action, data):
    path = state_path(user)
    old = load(path) if path.exists() else None
    if action == "issue" and old:
        raise Failure("Подписка уже существует. Откройте QR или перевыпустите ссылку.")
    if action != "issue" and not old:
        raise Failure("Подписка не найдена")
    replacing = action == "reissue"
    target = path.with_suffix(".next") if replacing else path
    if replacing:
        revoke(target)
    result = run(ROOT / "pp-sub", "-state", target, "-out", ROOT / "public",
                 "-user", user, "-base", cfg["base"], data=data, check=False)
    if result.returncode:
        if action == "sync" and old:
            public_path(old).unlink(missing_ok=True)
        raise Failure("Пользователь отключён, удалён или сменил UUID. Проверьте учётную запись.")
    new = load(target)
    if replacing:
        try:
            public_path(old).unlink(missing_ok=True)
            os.replace(target, path)
        except OSError:
            revoke(target)
            raise
    return new["Source"]


def sync(cfg):
    reports = {}
    failed = []
    paths = sorted((ROOT / "private").glob("*.state"))
    for path in paths:
        name = load(path)["Account"]
        kind = name == "@exit"
        try:
            if kind not in reports:
                reports[kind] = report(cfg, kind)
            publish(cfg, name, "sync", reports[kind])
        except (Failure, subprocess.TimeoutExpired):
            failed.append(name)
    check = ROOT / "private/sync.json"
    now = int(time.time())
    last_success = None
    if paths and not failed:
        last_success = now
    elif paths and check.exists():
        try:
            previous = load(check)
            last_success = previous.get("lastSuccess")
        except (OSError, ValueError, AttributeError):
            pass  # A damaged status file must not block publication.
    write(check, json.dumps({"checked": now, "failed": failed, "total": len(paths),
                             "lastSuccess": last_success}).encode())


def unit(name, text):
    write(UNITS / (WEB + name), text.encode(), 0o644)


def make_units(port):
    unit(".service", f"""[Unit]
Description=Pereprava encrypted subscription files
After=network.target
[Service]
DynamicUser=yes
NoNewPrivileges=yes
ProtectHome=yes
ProtectSystem=strict
PrivateTmp=yes
LoadCredential=chain:{ACME}/live/pp/fullchain.pem
LoadCredential=key:{ACME}/live/pp/privkey.pem
ExecStart={ROOT}/pp-sub serve {ROOT}/public {port}
Restart=on-failure
RestartSec=10
[Install]
WantedBy=multi-user.target
""")
    for action, interval in [("sync", "60s"), ("renew", "12h")]:
        unit("-" + action + ".service", f"""[Unit]
Description=Pereprava PP1 {action}
After=network-online.target
[Service]
Type=oneshot
TimeoutStartSec=300
ExecStart=/usr/bin/flock -w 30 {ROOT}/private/lock /usr/bin/python3 {ROOT}/panel.py {action}
""")
        unit("-" + action + ".timer", f"""[Unit]
Description=Pereprava PP1 {action} timer
[Timer]
OnBootSec=90s
OnUnitActiveSec={interval}
AccuracySec=5s
[Install]
WantedBy=timers.target
""")


def ufw(port, allow):
    rule = [str(port) + "/tcp", "comment", "pereprava-pp"]
    if allow:
        added = run("ufw", "show", "added").stdout.decode()
        if re.search(r"^ufw allow " + str(port) + r"(/tcp)?( |$)", added, re.M):
            return False
        run("ufw", "allow", *rule)
        return True
    if "pereprava-pp" in run("ufw", "show", "added").stdout.decode():
        added = run("ufw", "show", "added").stdout.decode()
        if re.search(r"^ufw allow " + str(port) + r"/tcp comment ['\"]?pereprava-pp['\"]?$", added, re.M):
            run("ufw", "--force", "delete", "allow", str(port) + "/tcp")
    return False


def is_ip(value):
    try:
        addr = ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return addr.is_global and not (addr.is_multicast or addr.is_reserved or addr.is_unspecified)


def certbot_supports_ip(binary):
    result = run(binary, "--version", check=False)
    match = re.search(rb"certbot\s+(\d+)\.(\d+)", result.stdout + result.stderr)
    return result.returncode == 0 and bool(match) and tuple(map(int, match.groups())) >= (5, 4)


def prepare_certbot(ip_mode):
    # Keep the distribution package and all unrelated certificate lineages intact.
    system = shutil.which("certbot")
    if not ip_mode:
        if not system:
            run("apt-get", "update", timeout=240)
            run("apt-get", "install", "-y", "--no-install-recommends", "certbot", timeout=300)
        return "certbot"
    if system and certbot_supports_ip(system):
        return system
    env = ROOT / "private/certbot-env"
    binary = env / "bin/certbot"
    if binary.is_file() and certbot_supports_ip(binary):
        return str(binary)
    if sys.version_info < (3, 10):
        raise Failure("Для сертификата на IP нужен Certbot 5.4+ или Python 3.10+. Доступна установка по домену.")
    run("apt-get", "update", timeout=240)
    run("apt-get", "install", "-y", "--no-install-recommends", "python3-venv", "ca-certificates", timeout=300)
    run("/usr/bin/python3", "-m", "venv", env, timeout=120)
    run(env / "bin/python", "-m", "pip", "--isolated", "install", "--disable-pip-version-check",
        "certbot>=5.4,<6", timeout=300)
    if not certbot_supports_ip(binary):
        raise Failure("Не удалось установить Certbot 5.4+ для сертификата на IP.")
    return str(binary)


def certbot_args(cfg, renew):
    binary = cfg.get("certbot", "certbot")
    ip_mode = is_ip(cfg["domain"])
    if renew:
        # The PP1 systemd service has a bounded timeout. Certbot otherwise
        # adds a random delay of its own when launched without a terminal.
        args = [binary, "renew", "--quiet", "--cert-name", "pp", "--no-random-sleep-on-renew"]
    else:
        args = [binary, "certonly", "--standalone", "--preferred-challenges", "http",
                "--agree-tos", "--register-unsafely-without-email", "--cert-name", "pp",
                "--keep-until-expiring"]
        args += ["--ip-address" if ip_mode else "-d", cfg["domain"]]
    if ip_mode:
        args += ["--required-profile", "shortlived"]
    return args


def certificate(cfg, renew=False):
    temporary = cfg["firewall"] and ufw(80, True)
    try:
        args = certbot_args(cfg, renew)
        live = ACME / "live/pp/fullchain.pem"
        previous = live.read_bytes() if live.exists() else None
        result = run(*args, "--non-interactive", "--config-dir", ACME,
                     "--work-dir", ROOT / "private/work", "--logs-dir", ROOT / "private/log",
                     timeout=210, check=False)
        pending = ROOT / "private/reload.pending"
        if renew and live.exists() and previous != live.read_bytes():
            pending.touch()
        if result.returncode or not live.exists():
            hint = "публичный IPv4" if is_ip(cfg["domain"]) else "DNS"
            raise Failure(f"Сертификат не получен. Проверьте {hint}, доступность TCP 80 и лимиты Let's Encrypt.")
        if renew and pending.exists():
            run("systemctl", "restart", WEB)
            pending.unlink()
    finally:
        if temporary:
            ufw(80, False)


def renew_certificate(cfg):
    record = {"time": int(time.time()), "ok": False}
    try:
        certificate(cfg, True)
        record["ok"] = True
    finally:
        write(ROOT / "private/renewal.json", json.dumps(record).encode())


def preflight(domain, port):
    if not 1024 <= port <= 65535 or len(domain)>253 or (not is_ip(domain) and not re.fullmatch(
            r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", domain)):
        raise Failure("Укажите публичный IPv4 или домен и допустимый порт HTTPS.")
    if not Path("/run/systemd/system").is_dir() or int(run("systemctl","--version").stdout.split()[1]) < 247:
        raise Failure("Требуется Linux с systemd 247 или новее.")
    if not is_ip(domain):
        try:
            addresses = socket.getaddrinfo(domain, 80, type=socket.SOCK_STREAM)
            if not any(ipaddress.ip_address(row[4][0]).is_global for row in addresses):
                raise Failure("Домен должен указывать на публичный адрес VPS.")
        except socket.gaierror:
            raise Failure("Не удалось разрешить домен. Проверьте DNS-записи.")
    for number in [80, port]:
        try:
            with socket.socket() as sock:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind(("", number))
                sock.listen(1)
        except OSError:
            raise Failure(f"Порт {number} занят. Другие службы не остановлены.")

SERVICES = [WEB + ".service", WEB + "-sync.timer", WEB + "-renew.timer"]
SUFFIXES = [".service","-sync.service","-sync.timer","-renew.service","-renew.timer"]


def uninstall(cfg):
    run("systemctl", "disable", "--now", *SERVICES)
    if cfg.get("opened"):
        ufw(cfg["port"],False)
    for path in (ROOT / "private").glob("*.state"):
        revoke(path)
    for path in (ROOT / "private").glob("*.next"):
        revoke(path)
    for suffix in SUFFIXES:
        (UNITS / (WEB + suffix)).unlink(missing_ok=True)
    run("systemctl","daemon-reload")
    for name in ("sync.json", "renewal.json", "reload.pending"):
        (ROOT / "private" / name).unlink(missing_ok=True)
    CONFIG.unlink()
    for name in ("pp-sub","exitctl","panel.py"):
        (ROOT / name).unlink(missing_ok=True)


def verify(cfg):
    context = ssl.create_default_context()
    with socket.create_connection(("127.0.0.1",cfg["port"]),timeout=3) as sock:
        with context.wrap_socket(sock,server_hostname=cfg["domain"]) as secure:
            return secure.getpeercert()["notAfter"]


def install(domain, port, host, firewall, staging):
    if CONFIG.exists():
        raise Failure("Сервис уже установлен.")
    preflight(domain, port)
    cfg = {"certbot":prepare_certbot(is_ip(domain)), "domain":domain, "host":host, "port":port, "base":f"https://{domain}:{port}",
           "firewall":firewall and bool(shutil.which("ufw")) and
                      run("ufw","status").stdout.startswith(b"Status: active")}
    if any((UNITS / (WEB + suffix)).exists() for suffix in SUFFIXES):
        raise Failure("Обнаружены существующие службы PP1. Установка остановлена.")
    (ROOT / "public").mkdir(mode=0o755,exist_ok=True)
    (ROOT / "public").chmod(0o755)
    certificate(cfg)
    for name in ["pp-sub","panel.py","exitctl"]:
        write(ROOT / name, (staging / name).read_bytes(),0o755)
    try:
        make_units(port)
        run("systemctl","daemon-reload")
        run("systemctl","enable","--now",SERVICES[0])
        for i in range(10):
            try:
                verify(cfg)
                break
            except OSError:
                time.sleep(0.5)
        else:
            raise Failure("Сертификат или запуск HTTPS не прошёл проверку.")
        cfg["opened"] = cfg["firewall"] and ufw(port, True)
        write(CONFIG,json.dumps(cfg).encode())
        run("systemctl","enable","--now",*SERVICES[1:])
    except Exception:
        run("systemctl","disable","--now",*SERVICES,check=False)
        if cfg.get("opened"):
            ufw(port,False)
        CONFIG.unlink(missing_ok=True)
        for suffix in SUFFIXES:
            (UNITS / (WEB + suffix)).unlink(missing_ok=True)
        run("systemctl","daemon-reload",check=False)
        raise


def status(cfg):
    info = {"installed":True,"base":cfg["base"],"host":cfg["host"],"users":{}}
    renewal = ROOT / "private/renewal.json"
    if renewal.exists():
        info["renewal"] = load(renewal)
    info["ipMode"] = is_ip(cfg["domain"])
    for path in (ROOT / "private").glob("*.state"):
        st = load(path)
        info["users"][st["Account"]] = public_path(st).is_file()
    check = ROOT / "private/sync.json"
    if check.exists():
        info.update(load(check))
    try:
        info["expires"] = verify(cfg)
    except OSError:
        info["expires"] = ""
    info["active"] = all(run("systemctl","is-active","--quiet",service,check=False).returncode==0
                         for service in SERVICES)
    return info


def main(args):
    action = args[0]
    if action == "install":
        install(args[1],int(args[2]),args[3],args[4]=="yes",Path(__file__).parent)
    if not CONFIG.exists():
        if action in ("status","sync","host"):
            return {"installed":False}
        raise Failure("Сначала настройте сервис подписок.")
    cfg = load(CONFIG)
    if action == "uninstall":
        uninstall(cfg)
        return {"removed":True}
    if action == "renew":
        renew_certificate(cfg)
        return {}
    if action == "restart":
        run("systemctl","restart",*SERVICES)
        time.sleep(1)
    if action == "host":
        cfg["host"] = args[1]
        write(CONFIG,json.dumps(cfg).encode())
    if action in ("host","sync","restart"):
        sync(cfg)
        if len(args)==1 and action=="sync":
            return {}
    if action in ("issue","show","reissue","revoke"):
        user = args[1]
        path = state_path(user)
        if action == "revoke":
            revoke(path)
        else:
            if action == "show":
                publish(cfg,user,"sync",report(cfg,user=="@exit"))
                source = load(path)["Source"]
            else:
                source = publish(cfg,user,action,report(cfg,user=="@exit"))
            return {"source":source}
    return status(cfg)


if __name__ == "__main__":
    try:
        print(json.dumps(main(sys.argv[1:])))
    except Failure as err:
        print(json.dumps({"error":str(err)}))
        sys.exit(1)
    except Exception:
        print(json.dumps({"error":"Сбой PP1. Проверьте права, доступность пакетов, systemd и конфигурацию Xray."}))
        sys.exit(1)
