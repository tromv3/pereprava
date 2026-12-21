"""Check a clean emulator with Pereprava in the foreground. No profile needed."""
import itertools
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

adb, serial = sys.argv[1:]
if not re.fullmatch(r"emulator-\d+", serial):
    raise SystemExit("Use an emulator")


def shell(*args):
    return subprocess.check_output([adb, "-s", serial, "shell", *map(str, args)])


def bounds(node):
    return tuple(map(int, re.findall(r"-?\d+", node.get("bounds"))))


def screen():
    time.sleep(.5)
    shell("uiautomator", "dump", "/sdcard/pp-layout.xml")
    root = ET.fromstring(shell("cat", "/sdcard/pp-layout.xml"))
    nodes = [n for n in root.iter("node") if n.get("package") == "org.pereprava.mobile" and n.get("text")]
    assert nodes, "No application window"
    for a,b in itertools.combinations(nodes,2):
        x,y,r,d = bounds(a)
        i,j,k,l = bounds(b)
        assert min(r,k) <= max(x,i) or min(d,l) <= max(y,j), (bounds(a),bounds(b))
    return nodes


def tap(nodes, label):
    button = next(n for n in nodes if n.get("text") == label and n.get("clickable") == "true")
    x,y,r,d = bounds(button)
    shell("input", "tap", (x+r)//2, (y+d)//2)


tabs = ["VPN", "Профиль", "Тесты", "Настройки"]
nodes = screen()
for tab in tabs:
    tap(nodes,tab)
    nodes = screen()
    nav = [n for n in nodes if n.get("text") in tabs and n.get("clickable") == "true"]
    assert len(nav) == 4 and any(n.get("selected")=="true" and n.get("text")==tab for n in nav), tab
    print(tab, "nav rows",len({bounds(n)[1] for n in nav}),"visible labels",len(nodes))
    top = min(bounds(n)[1] for n in nav)
    width = max(bounds(n)[2] for n in nav)
    for _ in range(6):
        if tab=="VPN" and any(n.get("text")=="История подключений" and bounds(n)[3]-bounds(n)[1]>60 for n in nodes):
            tap(nodes,"История подключений")
            dialog = screen()
            assert any(n.get("text").lower()=="закрыть" for n in dialog)
            shell("input","keyevent","BACK")
            nodes = screen()
            break
        previous = [bounds(n) for n in nodes]
        shell("input","swipe",width//2,int(top*.85),width//2,int(top*.25),380)
        nodes = screen()
        if [bounds(n) for n in nodes] == previous:
            assert tab!="VPN", "History unreachable"
            break
    else:
        assert tab!="VPN", "History not opened"
print("PASS Android layout")
