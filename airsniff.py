#!/usr/bin/env python3
import argparse, asyncio, base64, json, os, re, select, signal, socket, struct, subprocess, sys, threading, time, traceback
from dataclasses import dataclass, field
from pathlib import Path

NEAR_DBM = -55
MEDIUM_DBM = -75
STALE_SECS = 120
NAME_CACHE = Path.home() / ".cache" / "shadow-monitor" / "names.json"
CONFIG_PATH = Path.home() / ".config" / "shadow-monitor" / "config.json"
LOG_PATH = Path.home() / ".cache" / "shadow-monitor" / "shadow-monitor.log"
LOG_LOCK = threading.Lock()

def log_event(msg, exc=None):
    try:
        LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        line = f"[{ts}] {msg}"
        if exc is not None:
            line += f" | {exc}\n{traceback.format_exc()}"
        with LOG_LOCK:
            with LOG_PATH.open("a", encoding="utf-8") as f:
                f.write(line.rstrip() + "\n")
    except Exception:
        pass

def load_config():
    try:
        if CONFIG_PATH.exists():
            return json.loads(CONFIG_PATH.read_text())
    except Exception:
        pass
    return {}

def save_config(cfg):
    try:
        CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
        CONFIG_PATH.write_text(json.dumps(cfg, indent=2))
    except Exception:
        pass

def list_wifi_ifaces():
    rc,out,_ = run(["nmcli","-t","-f","DEVICE,TYPE,STATE","dev"], timeout=8)
    res=[]
    for line in out.splitlines():
        parts=line.split(":")
        if len(parts)>=3 and parts[1]=="wifi":
            res.append({"device":parts[0],"state":parts[2]})
    return res

def detect_monitor_phy():
    best = None
    for p in sorted(Path("/sys/class/ieee80211").glob("phy*")):
        phy = p.name
        rc,out,_ = run(["iw","phy",phy,"info"], timeout=8)
        if rc != 0 or "monitor" not in out.lower():
            continue
        cand = {"phy": phy, "managed": None, "is_usb": "usb" in str((p/"device").resolve()) if (p/"device").exists() else False}
        try:
            rc2,out2,_ = run(["iw","dev"], timeout=8)
            cur = None
            for line in out2.splitlines():
                line=line.rstrip()
                m=re.match(r"^\s*Interface\s+(\S+)", line)
                if m: cur=m.group(1)
                if cur and f"phy#{phy.replace('phy','')}" in line:
                    pass
            # map phy->managed iface
            rc3,out3,_ = run(["iw","dev"], timeout=8)
            blocks = re.split(r"\n(?=phy#)", out3)
            for b in blocks:
                if not b.startswith(f"phy#{phy.replace('phy','')}"):
                    continue
                ifaces=re.findall(r"Interface\s+(\S+)", b)
                types=re.findall(r"type\s+(\S+)", b)
                for i,t in zip(ifaces,types):
                    if t=="managed": cand["managed"]=i
        except Exception:
            pass
        best = cand
        if cand["is_usb"]: return cand
    return best

def list_bt_adapters():
    res=[]
    rc,out,_ = run(["bluetoothctl","list"], timeout=8)
    for line in out.splitlines():
        parts=line.split()
        if len(parts)>=3 and parts[0]=="Controller":
            addr=parts[1]
            name=" ".join(parts[2:]).replace("[default]","").strip()
            res.append({"addr":addr,"name":name,"default":"[default]" in line,"source":"bluez"})
    # also include system bluetooth devices (e.g. hci0 down/rfkill-blocked but present)
    try:
        for p in sorted(Path("/sys/class/bluetooth").glob("hci*")):
            dev=p.name
            if any(a.get("addr")==dev or a.get("name")==dev for a in res): 
                continue
            addr=dev
            try:
                addr=(p/"address").read_text().strip().upper()
            except Exception:
                pass
            if any(a.get("addr","").upper()==addr.upper() for a in res):
                for a in res:
                    if a.get("addr","").upper()==addr.upper(): a["dev"]=dev
                continue
            res.append({"addr":addr,"name":dev,"default":False,"source":"sys","dev":dev})
    except Exception:
        pass
    # enrich/dedupe by resolved dev
    dedup=[]; seen=set()
    for a in res:
        dev=a.get("dev") or hci_dev_for_adapter(a.get("addr",""))
        if dev: a["dev"]=dev
        k=dev or a.get("addr","").upper()
        if not k: continue
        if k in seen:
            for d in dedup:
                dk=d.get("dev") or hci_dev_for_adapter(d.get("addr","")) or d.get("addr","").upper()
                if dk==k:
                    for kk,vv in a.items():
                        if vv and not d.get(kk): d[kk]=vv
                    if a.get("default"): d["default"]=True
            continue
        seen.add(k); dedup.append(a)
    return dedup

def _run_bt(cmd, timeout=8):
    rc,out,err = run(cmd, timeout=timeout)
    if rc != 0:
        rc2,out2,err2 = run(["sudo","-n"]+cmd, timeout=timeout)
        if rc2 == 0: return rc2,out2,err2
    return rc,out,err

def hci_dev_for_adapter(adapter):
    if not adapter: return None
    a=adapter.strip()
    au=a.upper()
    if au.startswith("HCI") and au[3:].isdigit(): return a.lower()
    # sysfs address
    try:
        for p in sorted(Path("/sys/class/bluetooth").glob("hci*")):
            try: mac=(p/"address").read_text().strip().upper()
            except Exception: mac=""
            if mac==au: return p.name
    except Exception:
        pass
    # hciconfig fallback
    rc,out,_ = run(["hciconfig","-a"], timeout=8)
    dev=None
    for line in out.splitlines():
        m=re.match(r'^(hci\d+):', line.strip())
        if m: dev=m.group(1)
        if dev and 'BD Address:' in line:
            mac=line.split('BD Address:')[1].strip().split()[0].upper()
            if mac==au: return dev
    return None

def ensure_bt_adapter_ready(adapter):
    dev=hci_dev_for_adapter(adapter)
    if not dev:
        # last resort: first hci device
        devs=sorted(Path("/sys/class/bluetooth").glob("hci*"))
        dev=devs[0].name if devs else None
    if not dev: return False, f"no device for {adapter}"
    _run_bt(["rfkill","unblock","all"], timeout=8)
    _run_bt(["rfkill","unblock","bluetooth"], timeout=8)
    _run_bt(["hciconfig",dev,"up"], timeout=8)
    _run_bt(["bluetoothctl","power","on"], timeout=8)
    if adapter: _run_bt(["bluetoothctl","select",adapter], timeout=8)
    time.sleep(1)
    rc,out,_=_run_bt(["hciconfig",dev], timeout=8)
    ready=("UP RUNNING" in out) or ("UP" in out)
    return ready, out.splitlines()[0] if out else dev

def zone_for(rssi):
    if rssi >= NEAR_DBM: return "NEAR"
    if rssi >= MEDIUM_DBM: return "MEDIUM"
    return "FAR"

@dataclass
class Entry:
    addr: str
    kind: str  # WIFI, BLE, NETWORK
    name: str = ""
    rssi: int = -127
    max_rssi: int = -127
    prev_rssi: int = -127
    channel: str = ""
    security: str = ""
    info: str = ""
    ssid: str = ""
    first_seen: float = 0.0
    last_seen: float = 0.0
    seen_count: int = 0
    user_name: str = ""

    @property
    def zone(self): return zone_for(self.rssi)
    @property
    def ago(self): return max(0, int(time.time() - self.last_seen))
    @property
    def trend(self):
        if self.prev_rssi <= -127 or self.seen_count < 2: return "STEADY"
        d = self.rssi - self.prev_rssi
        if d >= 3: return "CLOSER"
        if d <= -3: return "FARTHER"
        return "STEADY"
    @property
    def display_name(self):
        return self.user_name or self.name or self.ssid or ("(hidden)" if self.kind=="NETWORK" else "")

class Store:
    def __init__(self):
        self.lock = threading.Lock()
        self.items = {}
        self.peak = 0
        self.names = {}
        self.load_names()
    def load_names(self):
        try:
            NAME_CACHE.parent.mkdir(parents=True, exist_ok=True)
            if NAME_CACHE.exists():
                self.names = json.loads(NAME_CACHE.read_text())
        except Exception:
            self.names = {}
    def save_names(self):
        try:
            NAME_CACHE.parent.mkdir(parents=True, exist_ok=True)
            NAME_CACHE.write_text(json.dumps(self.names, indent=2))
        except Exception:
            pass
    def set_user_name(self, kind, addr, name):
        k = (kind, addr.upper())
        with self.lock:
            self.names[f"{kind}:{addr.upper()}"] = name
            if k in self.items: self.items[k].user_name = name
        self.save_names()
    def forget(self, kind, addr):
        k = (kind, addr.upper())
        with self.lock:
            self.items.pop(k, None)
            self.names.pop(f"{kind}:{addr.upper()}", None)
        self.save_names()
    def upsert(self, **kw):
        kind = kw["kind"]; addr = kw["addr"].upper()
        key = (kind, addr)
        now = kw.get("last_seen", time.time())
        with self.lock:
            e = self.items.get(key)
            if not e:
                e = Entry(addr=addr, kind=kind, first_seen=now, last_seen=now)
                e.user_name = self.names.get(f"{kind}:{addr}", "")
                self.items[key] = e
            e.prev_rssi = e.rssi if e.seen_count else kw.get("rssi", e.rssi)
            for f in ("name","channel","security","info","ssid"):
                v = kw.get(f)
                if v: setattr(e, f, v)
            if "rssi" in kw and kw["rssi"] is not None:
                e.rssi = int(kw["rssi"])
                if e.rssi > e.max_rssi: e.max_rssi = e.rssi
            e.last_seen = now
            e.seen_count += 1
            active = sum(1 for v in self.items.values() if now - v.last_seen <= STALE_SECS)
            if active > self.peak: self.peak = active
    def snapshot(self, sort_mode="newest"):
        now = time.time()
        with self.lock:
            stale = [k for k,v in self.items.items() if now - v.last_seen > STALE_SECS]
            for k in stale: del self.items[k]
            vals = list(self.items.values())
            peak = self.peak
        nets = [e for e in vals if e.kind == "NETWORK"]
        wifi = [e for e in vals if e.kind == "WIFI"]
        ble  = [e for e in vals if e.kind == "BLE"]
        def sort_key(e):
            if sort_mode == "strongest": return (-e.rssi, -e.last_seen)
            return (-e.last_seen, -e.rssi)
        nets.sort(key=sort_key); wifi.sort(key=sort_key); ble.sort(key=sort_key)
        def counts(arr):
            return {"total":len(arr),"near":sum(1 for x in arr if x.zone=="NEAR"),"medium":sum(1 for x in arr if x.zone=="MEDIUM"),"far":sum(1 for x in arr if x.zone=="FAR")}
        return {
            "ts": int(now), "peak": peak, "sort": sort_mode,
            "counts": {"devices": len(wifi)+len(ble), "wifi": counts(wifi), "ble": counts(ble), "networks": len(nets)},
            "networks": nets, "wifi": wifi, "ble": ble,
        }

store = Store()

def run(cmd, timeout=20):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except Exception as e:
        return 1, "", str(e)

def nmcli_scan(ifname=None, rescan=True):
    cmd = ["nmcli","-t","-f","BSSID,SSID,CHAN,FREQ,SIGNAL,SECURITY","dev","wifi","list"]
    cmd += ["--rescan", "yes" if rescan else "no"]
    if ifname: cmd += ["ifname", ifname]
    rc,out,err = run(cmd, timeout=25)
    if rc != 0 and rescan:
        rc,out,err = run(cmd[:-3] + ["--rescan","no"] + cmd[-2:], timeout=20)
    rows=[]
    for line in out.splitlines():
        parts=[]; cur=""; esc=False
        for ch in line:
            if esc: cur+=ch; esc=False
            elif ch=="\\": esc=True
            elif ch==":": parts.append(cur); cur=""
            else: cur+=ch
        parts.append(cur)
        if len(parts) < 6: continue
        bssid,ssid,chan,freq,signal,sec = parts[:6]
        if not bssid: continue
        try: sig=int(signal)
        except: sig=0
        rssi = int(sig/2 - 100)
        rows.append({"addr":bssid,"ssid":ssid,"channel":chan,"freq":freq,"rssi":rssi,"security":sec})
    return rows

def wifi_scan_worker(ifname, stop):
    i = 0
    log_event(f"wifi_scan_worker start iface={ifname}")
    while not stop.is_set():
        try:
            rows = nmcli_scan(ifname, rescan=(i % 3 == 0))
            for r in rows:
                name = r["ssid"] or "(hidden)"
                store.upsert(kind="NETWORK", addr=r["addr"], ssid=r["ssid"], name=name,
                             rssi=r["rssi"], channel=r["channel"], info=r["freq"], security=r["security"])
                # NETWORKS = access points; WIFI DEVICES = non-AP clients/stations seen in monitor mode
        except Exception as e:
            log_event(f"wifi_scan_worker error iface={ifname}", e)
        i += 1
        stop.wait(12)
    log_event(f"wifi_scan_worker stop iface={ifname}")

def ble_scan_worker(adapter, stop):
    async def scan_loop():
        try:
            from bleak import BleakScanner
        except Exception as e:
            log_event("ble_scan_worker missing bleak", e)
            return
        def cb(device, adv):
            name = device.name or getattr(adv, "local_name", None) or ""
            rssi = getattr(adv, "rssi", None)
            if rssi is None: rssi = getattr(device, "rssi", -127)
            info=[]
            try:
                uuids = adv.service_uuids or []
                if uuids: info.append("svc:"+",".join(u.split('-')[0] for u in uuids[:2]))
                mfg = adv.manufacturer_data or {}
                if mfg:
                    info.append("mfg:"+",".join(hex(k) for k in list(mfg.keys())[:2]))
            except Exception:
                pass
            store.upsert(kind="BLE", addr=device.address, name=name, rssi=int(rssi), info=" ".join(info))
        log_event(f"ble_scan_worker start adapter={adapter}")
        ensure_bt_adapter_ready(adapter)
        err_count = 0
        while not stop.is_set():
            try:
                dev = hci_dev_for_adapter(adapter) if adapter else None
                kwargs = {}
                if dev:
                    kwargs["adapter"] = dev
                try:
                    scanner = BleakScanner(detection_callback=cb, **kwargs)
                except TypeError:
                    # older bleak used bluez={"adapter":...}
                    if dev:
                        scanner = BleakScanner(detection_callback=cb, bluez={"adapter": dev})
                    else:
                        scanner = BleakScanner(detection_callback=cb)
                await scanner.start()
                await asyncio.sleep(8)
                await scanner.stop()
                err_count = 0
            except Exception as e:
                err_count += 1
                log_event(f"ble_scan_worker error adapter={adapter} err_count={err_count}", e)
                ensure_bt_adapter_ready(adapter)
                await asyncio.sleep(min(15, 3 + err_count))
            await asyncio.sleep(2)
        log_event(f"ble_scan_worker stop adapter={adapter}")
    try:
        asyncio.run(scan_loop())
    except Exception as e:
        log_event(f"ble_scan_worker fatal adapter={adapter}", e)

# Optional monitor-mode WiFi device observer (best-effort, passive-ish)
class MonitorSniffer:
    def __init__(self, phy="phy0", mon_if="shadowmon0"):
        self.phy=phy; self.mon_if=mon_if; self.sock=None; self.created=False; self.error=""
    def start(self):
        cmds = [
            ["iw","dev",self.mon_if,"info"],
            ["iw","phy",self.phy,"interface","add",self.mon_if,"type","monitor"],
            ["ip","link","set",self.mon_if,"up"],
        ]
        rc,_,_ = self._cmd(cmds[0])
        if rc != 0:
            rc,_,err = self._cmd(cmds[1])
            if rc != 0:
                msg = (err or "monitor add failed").strip()
                if "(-95)" in msg or "Operation not supported" in msg:
                    msg = f"{self.phy} lacks monitor mode; use monitor-capable adapter"
                elif "Operation not permitted" in msg or "EPERM" in msg or rc == 1:
                    msg = f"monitor setup failed: {msg} (run Shadow Monitor with sudo or grant CAP_NET_RAW+CAP_NET_ADMIN)"
                self.error = msg
                return False
            self.created=True
        rc,_,err = self._cmd(cmds[2])
        if rc != 0:
            msg = (err or "monitor interface up failed").strip()
            if "Operation not permitted" in msg or "EPERM" in msg:
                msg = f"{msg} (run as sudo or grant CAP_NET_ADMIN)"
            self.error = msg
            return False
        try:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
            s.bind((self.mon_if, 0))
            s.settimeout(1.0)
            self.sock=s
            return True
        except PermissionError as e:
            # Interface may be up but process cannot capture; worker can fallback to sudo helper.
            self.error = f"AF_PACKET capture denied: {e} (run as sudo or grant CAP_NET_RAW)"
            self.sock = None
            return True
        except Exception as e:
            self.error = str(e)
            return False

    def _cmd(self, cmd):
        rc,out,err = run(["sudo","-n"]+cmd, timeout=10)
        if rc == 0:
            return rc,out,err
        # If already root or sudo unavailable, try direct.
        if os.geteuid() == 0:
            return run(cmd, timeout=10)
        msg = (err or out or "").lower()
        if "password is required" in msg or "a password is required" in msg or "sudo:" in msg:
            rc2,out2,err2 = run(cmd, timeout=10)
            if rc2 == 0:
                return rc2,out2,err2
            if err2 or out2:
                err = f"{err}\n{err2 or out2}".strip()
        return rc,out,err
    def stop(self):
        try:
            if self.sock: self.sock.close()
        except Exception: pass
        if self.created:
            run(["sudo","-n","ip","link","set",self.mon_if,"down"])
            run(["sudo","-n","iw","dev",self.mon_if,"del"])
    def loop(self, stop):
        if not self.sock: return
        while not stop.is_set():
            try:
                pkt, _ = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except Exception:
                break
            self.parse(pkt)
    def parse(self, pkt):
        rec = self.parse_record(pkt)
        if rec:
            self.on_device(rec["addr"], rec["rssi"])

    def on_device(self, addr, rssi):
        store.upsert(kind="WIFI", addr=addr, rssi=rssi if rssi is not None else -80, info="")

    def parse_record(self, pkt):
        # radiotap: parse minimally for dBm and 802.11 source addr
        if len(pkt) < 8: return None
        try:
            rt_len = struct.unpack_from('<H', pkt, 2)[0]
            if rt_len >= len(pkt) or rt_len < 8: return None
            rssi = self.parse_rssi(pkt, rt_len)
            dot11 = pkt[rt_len:]
            if len(dot11) < 24: return None
            fc = struct.unpack_from('<H', dot11, 0)[0]
            to_ds = (fc >> 8) & 1; from_ds = (fc >> 9) & 1
            ftype = (fc >> 2) & 0x3
            # data or mgmt frames give useful source addresses
            if ftype not in (0,2): return None
            a1=dot11[4:10]; a2=dot11[10:16]; a3=dot11[16:22]; a4=dot11[24:30] if len(dot11)>=30 else None
            def mac(b): return ':'.join(f'{x:02X}' for x in b)
            src=None
            if to_ds==0 and from_ds==0: src=a2
            elif to_ds==0 and from_ds==1: src=a3
            elif to_ds==1 and from_ds==0: src=a2
            elif to_ds==1 and from_ds==1 and a4: src=a4
            if not src: return None
            addr=mac(src)
            if addr.startswith('33:33') or addr.startswith('01:00:5E') or addr=='FF:FF:FF:FF:FF:FF': return None
            return {"addr": addr, "rssi": rssi if rssi is not None else -80}
        except Exception:
            return None
    def parse_rssi(self, pkt, rt_len):
        # radiotap header: version,len,present
        try:
            present = struct.unpack_from('<I', pkt, 4)[0]
            off = 8
            # handle extended present
            while present & (1<<31):
                if off+4 > rt_len: return None
                present = struct.unpack_from('<I', pkt, off)[0]
                off += 4
            # walk known fields in order; we only care about dBm Antenna Signal (5)
            # Alignment rules: TSFT 8, Flags 1, Rate 1, Channel 2, FHSS 1, dBmAntSignal 1
            fields = [(0,8,8),(1,1,1),(2,1,1),(3,2,2),(4,1,2),(5,1,1)]
            val=None
            for bit,align,size in fields:
                if present & (1<<bit):
                    off = (off + align - 1) & ~(align-1)
                    if off+size > rt_len: return val
                    if bit==5:
                        val = struct.unpack_from('<b', pkt, off)[0]
                    off += size
            return val
        except Exception:
            return None

monitor_status = {"ok": False, "error": "", "iface": "", "phy": ""}

HELPER_CMD_PREFIX = "SHADOW_MONITOR_HELPER"


class MonitorCaptureHelper:
    def __init__(self, mon_if):
        self.mon_if = mon_if
        self.proc = None
        self.error = ""

    def start(self):
        try:
            script = (
                "import base64,json,os,signal,socket,sys;"
                "s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.ntohs(0x0003));"
                "s.bind((sys.argv[1],0));s.settimeout(1.0);"
                "signal.signal(signal.SIGTERM,lambda *_: sys.exit(0));"
                "print(json.dumps({'ready':True}),flush=True);"
                "\n"
                "while True:\n"
                " try:\n"
                "  pkt,_=s.recvfrom(65535)\n"
                " except socket.timeout:\n"
                "  continue\n"
                " except Exception:\n"
                "  break\n"
                " sys.stdout.buffer.write(b'PKT '+base64.b64encode(pkt)+b'\\n')\n"
                " sys.stdout.flush()\n"
            )
            cmd = ["sudo", "-n", sys.executable, "-u", "-c", script, self.mon_if]
            self.proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                bufsize=0,
            )
        except Exception as e:
            self.error = str(e)
            return False

        deadline = time.time() + 5
        buf = b""
        fd = self.proc.stdout.fileno()
        while time.time() < deadline:
            if self.proc.poll() is not None:
                err = self._stderr()
                self.error = err or "capture helper exited"
                return False
            r, _, _ = select.select([fd], [], [], 0.2)
            if not r:
                continue
            chunk = os.read(fd, 4096)
            if not chunk:
                continue
            buf += chunk
            if b"\n" in buf:
                line, rest = buf.split(b"\n", 1)
                # push back rest by using internal buffer
                self._buf = rest
                txt = line.decode("utf-8", "ignore").strip()
                try:
                    msg = json.loads(txt)
                    if msg.get("ready"):
                        return True
                except Exception:
                    pass
                self.error = txt or self._stderr() or "capture helper failed"
                self.stop()
                return False
        self.error = self._stderr() or "capture helper timeout"
        self.stop()
        return False

    def _stderr(self):
        if not self.proc or not self.proc.stderr:
            return ""
        try:
            r, _, _ = select.select([self.proc.stderr.fileno()], [], [], 0)
            if not r:
                return ""
            return os.read(self.proc.stderr.fileno(), 4096).decode("utf-8", "ignore").strip()
        except Exception:
            return ""

    def read_packet(self, timeout=1.0):
        if not self.proc or not self.proc.stdout:
            return None, "capture helper not running"
        fd = self.proc.stdout.fileno()
        buf = getattr(self, "_buf", b"")
        deadline = time.time() + timeout
        while time.time() < deadline:
            if b"\n" in buf:
                line, self._buf = buf.split(b"\n", 1)
                if line.startswith(b"PKT "):
                    try:
                        return base64.b64decode(line[4:].strip()), ""
                    except Exception:
                        return None, "bad capture packet"
                continue
            if self.proc.poll() is not None:
                return None, self._stderr() or "capture helper exited"
            r, _, _ = select.select([fd], [], [], min(0.2, max(0, deadline - time.time())))
            if not r:
                continue
            chunk = os.read(fd, 65535)
            if not chunk:
                if self.proc.poll() is not None:
                    return None, self._stderr() or "capture helper exited"
                continue
            buf += chunk
        self._buf = buf
        return None, ""

    def stop(self):
        p = self.proc
        self.proc = None
        if not p:
            return
        try:
            p.terminate()
            p.wait(timeout=2)
        except Exception:
            try:
                p.kill()
            except Exception:
                pass


def monitor_worker(phy, mon_if, stop):
    log_event(f"monitor_worker start phy={phy} if={mon_if}")
    sn = MonitorSniffer(phy=phy, mon_if=mon_if)
    monitor_status["iface"] = mon_if
    monitor_status["phy"] = phy
    monitor_status["error"] = ""
    if not sn.start():
        monitor_status["ok"] = False
        monitor_status["error"] = sn.error or "monitor start failed"
        log_event(f"monitor_worker start failed phy={phy} if={mon_if}: {monitor_status['error']}")
        return

    use_helper = False
    helper = None
    if sn.sock is not None:
        try:
            sn.sock.setblocking(False)
            # Probe: some configs allow socket creation/bind but deny recv on AF_PACKET.
            try:
                sn.sock.recvfrom(4096)
            except BlockingIOError:
                pass
            except PermissionError as e:
                use_helper = True
                sn.sock.close()
                sn.sock = None
                monitor_status["error"] = f"AF_PACKET recv denied in-process ({e}); using sudo capture helper"
                log_event(f"monitor_worker fallback helper phy={phy} if={mon_if}: {e}")
            finally:
                if sn.sock is not None:
                    sn.sock.settimeout(1.0)
        except Exception as e:
            log_event(f"monitor_worker socket probe error phy={phy} if={mon_if}", e)
            try:
                if sn.sock is not None:
                    sn.sock.settimeout(1.0)
            except Exception:
                pass

    if sn.sock is None:
        helper = MonitorCaptureHelper(mon_if)
        if not helper.start():
            err = helper.error or sn.error or "AF_PACKET capture denied"
            monitor_status["ok"] = False
            monitor_status["error"] = f"AF_PACKET capture denied: {err} (run as sudo or grant CAP_NET_RAW)"
            log_event(f"monitor_worker helper failed phy={phy} if={mon_if}: {monitor_status['error']}")
            sn.stop()
            return
        use_helper = True

    monitor_status["ok"] = True
    if not use_helper:
        monitor_status["error"] = ""
    log_event(f"monitor_worker running phy={phy} if={mon_if} helper={use_helper}")

    try:
        if use_helper:
            while not stop.is_set():
                pkt, err = helper.read_packet(timeout=1.0)
                if err:
                    monitor_status["ok"] = False
                    monitor_status["error"] = err
                    log_event(f"monitor_worker helper error phy={phy} if={mon_if}: {err}")
                    break
                if pkt:
                    sn.parse(pkt)
        else:
            sn.loop(stop)
    except Exception as e:
        monitor_status["ok"] = False
        monitor_status["error"] = f"monitor capture error: {e}"
        log_event(f"monitor_worker capture exception phy={phy} if={mon_if}", e)
    finally:
        if helper:
            helper.stop()
        sn.stop()
        monitor_status["ok"] = False
        log_event(f"monitor_worker stop phy={phy} if={mon_if} err={monitor_status.get('error','')}")

# ---------------- GUI ----------------
def format_ago(secs):
    if secs < 60: return f"{secs}s"
    if secs < 3600: return f"{secs//60}m"
    return f"{secs//3600}h"

def trend_arrow(t):
    return {'CLOSER':'▲ CLOSER','FARTHER':'▼ FARTHER','STEADY':'● STEADY'}.get(t,t)

class ShadowApp:
    def __init__(self, root, ifname=None, ble_adapter=None, monitor=False):
        self.root = root
        self.config = load_config()
        self.ifname = ifname or self.config.get("wifi_iface") or "wlan0"
        cfg_bt = ble_adapter or os.environ.get("SHADOW_BLE_ADAPTER") or self.config.get("ble_adapter")
        adapters = list_bt_adapters()
        if not cfg_bt:
            for a in adapters:
                if a.get("default"): cfg_bt=a.get("addr") or a.get("dev"); break
            if not cfg_bt and adapters: cfg_bt=adapters[0].get("addr") or adapters[0].get("dev")
        # if configured adapter not present, fallback to available
        if cfg_bt and adapters:
            present=False
            for a in adapters:
                if cfg_bt.upper() in (str(a.get("addr","")).upper(), str(a.get("dev","")).upper()):
                    present=True; cfg_bt=a.get("addr") or a.get("dev"); break
            if not present:
                cfg_bt=adapters[0].get("addr") or adapters[0].get("dev")
        self.ble_adapter = cfg_bt
        self.available_bt_adapters = adapters
        # Default off on startup; only explicit --monitor enables at launch.
        self.monitor_enabled = bool(monitor)
        default_phy = "phy1" if os.path.exists("/sys/class/ieee80211/phy1") else ("phy0" if os.path.exists("/sys/class/ieee80211/phy0") else "phy1")
        self.monitor_phy = self.config.get("monitor_phy") or os.environ.get("SHADOW_MONITOR_PHY") or default_phy
        self.monitor_if = self.config.get("monitor_if") or "shadowmon0"
        if self.monitor_enabled:
            self.config["monitor"] = True
        else:
            self.config["monitor"] = False
        save_config(self.config)
        self.sort_mode = "newest"
        self.stop = threading.Event()
        self.worker_threads = []
        self.selected = None  # (kind, addr)
        self.status_msg = "SCANNING"
        self.root.title("Shadow Monitor")
        self.root.geometry("1024x600")
        self.root.minsize(900, 520)
        self._apply_fullscreen(True)
        self.root.bind('<F11>', self.toggle_fullscreen)
        self.root.bind('<Escape>', self.on_escape)
        self.colors = {
            'bg':'#0b1014','panel':'#121b21','panel2':'#18242c','fg':'#e7f0f4','muted':'#8aa0ad',
            'line':'#22303a','near':'#66d9a3','medium':'#ffb347','far':'#ff5d5d','accent':'#53b6ff','sel':'#234055'
        }
        self.build_ui()
        self.start_workers()
        self.refresh()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.root.bind('<Escape>', self.on_escape)
        self.root.bind('<F5>', lambda e: self.force_rescan())
        self.root.bind('<F2>', lambda e: self.rename_selected())
        self.root.bind('r', lambda e: self.rename_selected())

    def build_ui(self):
        c=self.colors
        self.root.configure(bg=c['bg'])
        top = tk.Frame(self.root, bg=c['bg'])
        top.pack(fill='x', padx=14, pady=(12,8))
        left = tk.Frame(top, bg=c['bg'])
        left.pack(side='left', fill='x', expand=True)
        tk.Label(left, text='Shadow Monitor', font=('DejaVu Sans', 24, 'bold'), fg=c['fg'], bg=c['bg']).pack(anchor='w')
        self.sub_lbl = tk.Label(left, text=self.subtitle_text(), font=('DejaVu Sans', 10), fg=c['muted'], bg=c['bg'])
        self.sub_lbl.pack(anchor='w')

        self.stats_frame = tk.Frame(top, bg=c['bg'])
        self.stats_frame.pack(side='right')
        self.stat_vars = {}
        for key,label in [('devices','DEVICES'),('wifi','WIFI'),('ble','BLE'),('networks','NETWORKS'),('peak','PEAK')]:
            f=tk.Frame(self.stats_frame, bg=c['panel'], padx=10, pady=6)
            f.pack(side='left', padx=4)
            tk.Label(f,text=label,font=('DejaVu Sans',8,'bold'),fg=c['muted'],bg=c['panel']).pack(anchor='w')
            v=tk.Label(f,text='0',font=('DejaVu Sans',16,'bold'),fg=c['fg'],bg=c['panel'])
            v.pack(anchor='w')
            self.stat_vars[key]=v

        bar = tk.Frame(self.root, bg=c['bg'])
        bar.pack(fill='x', padx=14, pady=(0,4))
        bar_top = tk.Frame(bar, bg=c['bg'])
        bar_top.pack(fill='x')
        self.status_lbl = tk.Label(bar_top, text='SCANNING', font=('DejaVu Sans',10,'bold'), fg=c['accent'], bg=c['bg'])
        self.status_lbl.pack(side='left')
        self.sort_lbl = tk.Label(bar_top, text='sort: newest', font=('DejaVu Sans',10), fg=c['muted'], bg=c['bg'])
        self.sort_lbl.pack(side='left', padx=12)
        btns = tk.Frame(bar, bg=c['bg'])
        btns.pack(fill='x', pady=(4,0))
        self.mon_btn = self.mk_btn(btns,'Monitor: Off', self.toggle_monitor)
        self.mon_btn.pack(side='left', padx=2)
        self.mon_btn.config(text=f"Monitor: {'On' if self.monitor_enabled else 'Off'}")
        self.mk_btn(btns,'Adapters', self.open_adapters).pack(side='left', padx=2)
        self.mk_btn(btns,'Newest', lambda:self.set_sort('newest')).pack(side='left', padx=2)
        self.mk_btn(btns,'Strongest', lambda:self.set_sort('strongest')).pack(side='left', padx=2)
        self.mk_btn(btns,'Rescan', self.force_rescan).pack(side='left', padx=2)
        self.mk_btn(btns,'Rename', self.rename_selected).pack(side='left', padx=2)
        self.mk_btn(btns,'Hunt', self.open_hunt).pack(side='left', padx=2)
        self.mk_btn(btns,'Forget', self.forget_selected).pack(side='left', padx=2)

        body = tk.Frame(self.root, bg=c['bg'])
        body.pack(fill='both', expand=True, padx=14, pady=(0,10))
        body.grid_columnconfigure(0, weight=3)
        body.grid_columnconfigure(1, weight=2)
        body.grid_rowconfigure(0, weight=1)

        leftp = tk.Frame(body, bg=c['panel'])
        leftp.grid(row=0, column=0, sticky='nsew', padx=(0,8))
        rightp = tk.Frame(body, bg=c['bg'])
        rightp.grid(row=0, column=1, sticky='nsew')
        rightp.grid_rowconfigure(0, weight=5)
        rightp.grid_rowconfigure(1, weight=2, minsize=170)
        rightp.grid_columnconfigure(0, weight=1)

        self.net24_hdr = tk.Label(leftp, text='NETWORKS 2.4 GHz   0', font=('DejaVu Sans',10,'bold'), fg=c['muted'], bg=c['panel'])
        self.net24_hdr.pack(anchor='w', padx=10, pady=(10,4))
        self.net24_tree = self.make_tree(leftp, [('ssid','SSID/BSSID',170),('rssi','RSSI',55),('zone','ZONE',65),('ch','CH',50),('sec','SEC',80),('ago','AGO',50)])
        self.net5_hdr = tk.Label(leftp, text='NETWORKS 5 GHz   0', font=('DejaVu Sans',10,'bold'), fg=c['muted'], bg=c['panel'])
        self.net5_hdr.pack(anchor='w', padx=10, pady=(8,4))
        self.net5_tree = self.make_tree(leftp, [('ssid','SSID/BSSID',170),('rssi','RSSI',55),('zone','ZONE',65),('ch','CH',50),('sec','SEC',80),('ago','AGO',50)])

        devf = tk.Frame(rightp, bg=c['panel'])
        devf.grid(row=0, column=0, sticky='nsew', pady=(0,8))
        devf.grid_rowconfigure(1, weight=1)
        devf.grid_rowconfigure(3, weight=1)
        devf.grid_columnconfigure(0, weight=1)
        detf = tk.Frame(rightp, bg=c['panel'])
        detf.grid(row=1, column=0, sticky='nsew')
        self.wifi_hdr = tk.Label(devf, text='WIFI DEVICES   0', font=('DejaVu Sans',10,'bold'), fg=c['muted'], bg=c['panel'])
        self.wifi_hdr.grid(row=0, column=0, sticky='w', padx=10, pady=(10,4))
        wifi_wrap = tk.Frame(devf, bg=c['panel'])
        wifi_wrap.grid(row=1, column=0, sticky='nsew', padx=8, pady=(0,8))
        self.wifi_tree = self.make_tree_into(wifi_wrap, [('addr','ADDRESS',150),('name','NAME / INFO',230),('rssi','RSSI',60),('max','MAX',55),('zone','ZONE',75),('ago','AGO',55)])
        self.ble_hdr = tk.Label(devf, text='BLE DEVICES   0', font=('DejaVu Sans',10,'bold'), fg=c['muted'], bg=c['panel'])
        self.ble_hdr.grid(row=2, column=0, sticky='w', padx=10, pady=(8,4))
        ble_wrap = tk.Frame(devf, bg=c['panel'])
        ble_wrap.grid(row=3, column=0, sticky='nsew', padx=8, pady=(0,8))
        self.ble_tree = self.make_tree_into(ble_wrap, [('addr','ADDRESS',150),('name','NAME / INFO',230),('rssi','RSSI',60),('max','MAX',55),('zone','ZONE',75),('ago','AGO',55)])
        tk.Label(detf, text='DETAIL / STATUS', font=('DejaVu Sans',10,'bold'), fg=c['muted'], bg=c['panel']).pack(anchor='w', padx=10, pady=(10,4))
        detail_wrap = tk.Frame(detf, bg=c['panel'])
        detail_wrap.pack(fill='both', expand=True, padx=10, pady=(0,10))
        detail_wrap.grid_rowconfigure(0, weight=1)
        detail_wrap.grid_columnconfigure(0, weight=1)
        detail_scroll = ttk.Scrollbar(detail_wrap, orient='vertical')
        self.detail_box = tk.Text(detail_wrap, height=6, wrap='word', bg=c['panel'], fg=c['fg'], bd=0, highlightthickness=0, font=('DejaVu Sans', 10), yscrollcommand=detail_scroll.set)
        detail_scroll.config(command=self.detail_box.yview)
        self.detail_box.grid(row=0, column=0, sticky='nsew')
        detail_scroll.grid(row=0, column=1, sticky='ns')
        self.detail_box.insert('1.0', 'Select a device or network.\nNETWORKS = APs by frequency.\nWIFI DEVICES = monitor-mode clients (requires monitor-capable adapter).\nBLE DEVICES = Bluetooth LE devices.\nZones: NEAR > -55 dBm, MEDIUM > -75 dBm, else FAR.')
        self.detail_box.config(state='disabled')

        bottom = tk.Frame(self.root, bg=c['panel2'])
        bottom.pack(fill='x', padx=14, pady=(0,12))
        self.footer_lbl = tk.Label(bottom, text='WIFI DEVICES=monitor-mode clients  ·  NETWORKS=APs  ·  BLE DEVICES=Bluetooth LE  ·  NEAR>-55dBm MEDIUM>-75dBm', font=('DejaVu Sans', 9), fg=c['muted'], bg=c['panel2'], anchor='w')
        self.footer_lbl.pack(fill='x', padx=10, pady=8)

    def mk_btn(self, parent, text, cmd):
        c=self.colors
        b=tk.Button(parent,text=text,command=cmd,font=('DejaVu Sans',9,'bold'),fg=c['fg'],bg=c['panel2'],activebackground=c['sel'],activeforeground=c['fg'],bd=0,padx=10,pady=6,highlightthickness=0)
        return b

    def make_tree(self, parent, cols):
        c=self.colors
        wrap=tk.Frame(parent,bg=c['panel'])
        wrap.pack(fill='both',expand=True,padx=8,pady=(0,8))
        return self.make_tree_into(wrap, cols)

    def make_tree_into(self, wrap, cols):
        c=self.colors
        style = ttk.Style()
        try: style.theme_use('clam')
        except Exception: pass
        style.configure('Air.Treeview', background=c['panel'], fieldbackground=c['panel'], foreground=c['fg'], rowheight=28, borderwidth=0, font=('DejaVu Sans', 10))
        style.configure('Air.Treeview.Heading', background=c['panel2'], foreground=c['muted'], font=('DejaVu Sans', 9, 'bold'), relief='flat')
        style.map('Air.Treeview', background=[('selected', c['sel'])], foreground=[('selected', c['fg'])])
        tree = ttk.Treeview(wrap, columns=[k for k,_ ,_ in cols], show='headings', style='Air.Treeview', selectmode='browse')
        for k,label,w in cols:
            tree.heading(k,text=label)
            tree.column(k,width=w,anchor='w',stretch=(k in ('name','ssid','addr','info')))
        vs = ttk.Scrollbar(wrap, orient='vertical', command=tree.yview)
        tree.configure(yscrollcommand=vs.set)
        tree.pack(side='left', fill='both', expand=True)
        vs.pack(side='right', fill='y')
        tree.tag_configure('NEAR', foreground=c['near'])
        tree.tag_configure('MEDIUM', foreground=c['medium'])
        tree.tag_configure('FAR', foreground=c['far'])
        tree.bind('<<TreeviewSelect>>', self.on_select)
        tree.bind('<Double-1>', lambda e: self.rename_selected())
        return tree

    def _phy_managed_ifaces(self, phy):
        rc,out,_ = run(["iw","dev"], timeout=8)
        if rc != 0: return []
        blocks = re.split(r"\n(?=phy#\d)", out)
        want = f"phy#{phy.replace('phy','')}"
        ifaces=[]
        for b in blocks:
            if not b.startswith(want): continue
            cur=None; cur_type=None
            for line in b.splitlines():
                m=re.match(r"^\s*Interface\s+(\S+)", line)
                if m:
                    if cur and cur_type=="managed": ifaces.append(cur)
                    cur=m.group(1); cur_type=None
                m=re.match(r"^\s*type\s+(\S+)", line)
                if m and cur: cur_type=m.group(1)
            if cur and cur_type=="managed": ifaces.append(cur)
        return ifaces

    def _iface_connected(self, iface):
        rc,out,_ = run(["nmcli","-t","-f","DEVICE,STATE,CONNECTION","dev","status"], timeout=8)
        if rc != 0: return False
        for line in out.splitlines():
            parts=line.split(":")
            if len(parts)>=2 and parts[0]==iface:
                state=parts[1]
                conn=parts[2] if len(parts)>2 else ""
                return state=="connected" and conn not in ("", "--")
        return False

    def find_monitor_capable(self, avoid_primary_iface=None):
        cands=[]
        for p in sorted(Path("/sys/class/ieee80211").glob("phy*")):
            phy=p.name
            rc,out,_ = run(["iw","phy",phy,"info"], timeout=8)
            if rc!=0 or not re.search(r"\bmonitor\b", out):
                continue
            managed=self._phy_managed_ifaces(phy)
            connected_any=any(self._iface_connected(i) for i in managed)
            primary_on_phy = bool(avoid_primary_iface and avoid_primary_iface in managed)
            is_usb="usb" in str((p/"device").resolve()) if (p/"device").exists() else False
            cands.append({"phy":phy,"managed":managed,"connected":connected_any,"primary_on_phy":primary_on_phy,"is_usb":is_usb})
        self._monitor_phy_candidates = cands
        if not cands: return None
        # Never disrupt primary interface; prefer non-primary, non-connected, USB.
        pool=[c for c in cands if not c["primary_on_phy"]]
        if not pool:
            return None
        pool.sort(key=lambda c:(0 if not c["connected"] else 1, 0 if c["is_usb"] else 1, c["phy"]))
        return pool[0]["phy"]

    def start_workers(self):
        self.stop.clear()
        self.worker_threads = []
        log_event(f"start_workers wifi={self.ifname} ble={self.ble_adapter} monitor={self.monitor_enabled}")
        t = threading.Thread(target=wifi_scan_worker, args=(self.ifname,self.stop), daemon=True)
        t.start(); self.worker_threads.append(t)
        t = threading.Thread(target=ble_scan_worker, args=(self.ble_adapter,self.stop), daemon=True)
        t.start(); self.worker_threads.append(t)
        if self.monitor_enabled:
            phy = self.monitor_phy
            phy_exists = bool(phy and Path(f"/sys/class/ieee80211/{phy}").exists())
            phy_ok = False
            if phy_exists:
                rc,out,_ = run(["iw","phy",phy,"info"], timeout=8)
                phy_ok = rc==0 and bool(re.search(r"\bmonitor\b", out))
            if not phy_ok:
                phy = self.find_monitor_capable(avoid_primary_iface=self.ifname or "wlan0")
            if not phy:
                monitor_status["ok"]=False
                monitor_status["phy"]=""; monitor_status["iface"]=""
                monitor_status["error"]="no non-primary monitor-capable WiFi adapter found"
                self.monitor_enabled=False
                self.config["monitor"]=False
                save_config(self.config)
                log_event(f"monitor unavailable: {monitor_status['error']}")
                try: self.mon_btn.config(text='Monitor: Off')
                except Exception: pass
                return
            self.monitor_phy = phy
            self.monitor_if = f"shadowmon{phy.replace('phy','')}"
            self.config["monitor"]=True
            self.config["monitor_phy"] = phy
            self.config["monitor_if"] = self.monitor_if
            save_config(self.config)
            t = threading.Thread(target=monitor_worker, args=(self.monitor_phy,self.monitor_if,self.stop), daemon=True)
            t.start(); self.worker_threads.append(t)

    def restart_workers(self):
        log_event("restart_workers requested")
        self.stop.set()
        self.stop = threading.Event()
        self.status_msg = "SCANNING"
        self.start_workers()
        self.force_rescan()

    def toggle_monitor(self):
        if not self.monitor_enabled:
            phy = self.find_monitor_capable(avoid_primary_iface=self.ifname or "wlan0")
            if not phy:
                cands=getattr(self,"_monitor_phy_candidates",[])
                monitor_status["ok"]=False
                monitor_status["phy"]=""; monitor_status["iface"]=""
                self.monitor_enabled=False
                self.mon_btn.config(text='Monitor: Off')
                self.config["monitor"]=False
                save_config(self.config)
                primary=self.ifname or "wlan0"
                only_primary=all(c.get("primary_on_phy") for c in cands) if cands else False
                if only_primary:
                    monitor_status["error"]=f"monitor-capable adapter is primary ({primary})"
                    messagebox.showwarning('Monitor mode unavailable', f"Monitor-capable adapter is on primary interface {primary}. Shadow Monitor will not use primary WiFi for monitor mode.", parent=self.root)
                else:
                    monitor_status["error"]="no non-primary monitor-capable WiFi adapter found"
                    messagebox.showwarning('Monitor mode unavailable', 'No non-primary monitor-capable WiFi adapter detected.', parent=self.root)
                self.refresh_now()
                return
            self.monitor_enabled = True
            self.monitor_phy = phy
            self.monitor_if = f"shadowmon{phy.replace('phy','')}"
            self.config["monitor"]=True
            self.config["monitor_phy"]=self.monitor_phy
            self.config["monitor_if"]=self.monitor_if
            save_config(self.config)
            self.mon_btn.config(text='Monitor: On')
            self.restart_workers()
            return
        self.monitor_enabled = False
        self.mon_btn.config(text='Monitor: Off')
        self.config["monitor"] = False
        save_config(self.config)
        self.restart_workers()

    def open_hunt(self):
        item = self.selected or self.selected_item()
        if not item:
            messagebox.showinfo('Hunt', 'Select a WiFi/BLE device or network first.', parent=self.root)
            return
        kind, addr = item
        c=self.colors
        win = tk.Toplevel(self.root)
        win.title(f"Hunt {kind} {addr}")
        win.configure(bg=c['bg'])
        win.geometry("860x620")
        win.transient(self.root)
        tk.Label(win, text='HUNT PROXIMITY', font=('DejaVu Sans',22,'bold'), fg=c['fg'], bg=c['bg']).pack(anchor='w', padx=16, pady=(12,2))
        info = tk.Label(win, text=f"{kind} {addr}", font=('DejaVu Sans',11), fg=c['muted'], bg=c['bg'])
        info.pack(anchor='w', padx=16)
        stats = tk.Label(win, text='RSSI -- dBm', font=('DejaVu Sans',13,'bold'), fg=c['accent'], bg=c['bg'])
        stats.pack(anchor='w', padx=16, pady=(4,2))
        verdict = tk.Label(win, text='Move around slowly; direction is inferred from signal change.', font=('DejaVu Sans',12,'bold'), fg=c['fg'], bg=c['bg'])
        verdict.pack(anchor='w', padx=16, pady=(0,8))
        canvas = tk.Canvas(win, bg='#071018', highlightthickness=0)
        canvas.pack(fill='both', expand=True, padx=16, pady=8)
        hint_txt = 'Single-receiver RSSI cannot give true direction. Use HOTTER/COLDER + signal trend while moving.'
        if kind != 'BLE':
            hint_txt += ' Distance is a rough estimate (hunt only).'
        hint = tk.Label(win, text=hint_txt, font=('DejaVu Sans',9), fg=c['muted'], bg=c['bg'], wraplength=820, justify='left')
        hint.pack(anchor='w', padx=16)
        state={'raw':[], 'smooth':None, 'hist':[], 'last_t':None}
        def rssi_to_m(dbm, n=2.2, tx=-59):
            try:
                return max(0.1, min(120.0, 10 ** ((tx - float(dbm)) / (10.0 * n))))
            except Exception:
                return None
        def tick():
            if not win.winfo_exists(): return
            try:
                snap=store.snapshot(self.sort_mode)
                found = next((e for e in snap['wifi']+snap['ble']+snap['networks'] if e.kind==kind and e.addr==addr), None)
                w=max(canvas.winfo_width(),300); h=max(canvas.winfo_height(),260)
                canvas.delete('all')
                canvas.create_rectangle(0,0,w,h,fill='#071018',outline='')
                pad=24; meter_h=44; graph_y=pad+meter_h+70; graph_h=max(80,h-graph_y-90)
                # meter background
                canvas.create_text(pad, pad-2, text='FAR', fill=c['muted'], anchor='nw', font=('DejaVu Sans',9,'bold'))
                canvas.create_text(w-pad, pad-2, text='NEAR', fill=c['muted'], anchor='ne', font=('DejaVu Sans',9,'bold'))
                mx0,my0,mx1,my1=pad,pad+18,w-pad,pad+18+meter_h
                canvas.create_rectangle(mx0,my0,mx1,my1,fill='#10212b',outline='#355f77')
                for i,frac in enumerate((0.25,0.5,0.75)):
                    x=mx0+int((mx1-mx0)*frac)
                    canvas.create_line(x,my0,x,my1,fill='#1f3b4d')
                if found and found.rssi is not None:
                    rssi=int(found.rssi)
                    now=time.time()
                    state['raw'].append(rssi)
                    if len(state['raw'])>24: del state['raw'][:-24]
                    # median prefilter + EMA smoothing
                    window=sorted(state['raw'][-7:])
                    med=window[len(window)//2]
                    alpha=0.25
                    state['smooth']=med if state['smooth'] is None else (alpha*med + (1-alpha)*state['smooth'])
                    sm=state['smooth']
                    state['hist'].append((now, sm))
                    if len(state['hist'])>120: del state['hist'][:-120]
                    # trend over recent interval
                    recent=[v for t,v in state['hist'] if now-t<=12]
                    older=[v for t,v in state['hist'] if 12<now-t<=24]
                    trend_db=0.0
                    if older and recent:
                        trend_db=(sum(recent)/len(recent)) - (sum(older)/len(older))
                    elif len(recent)>=4:
                        trend_db=(sum(recent[-2:])/2) - (sum(recent[:2])/2)
                    d = rssi_to_m(sm) if kind != 'BLE' else None
                    conf=max(0.0, min(1.0, 1.0 - (max(state['raw'][-7:])-min(state['raw'][-7:]))/35.0))
                    norm=max(0.0,min(1.0,(sm - (-95.0))/((-35.0)-(-95.0))))
                    fill_x=mx0+int((mx1-mx0)*norm)
                    col=c['near'] if sm>=-55 else c['medium'] if sm>=-75 else c['far']
                    canvas.create_rectangle(mx0+1,my0+1,fill_x,my1-1,fill=col,outline='')
                    canvas.create_line(fill_x,my0-6,fill_x,my1+6,fill=c['fg'],width=2)
                    canvas.create_text(fill_x,my1+14,text=f"{sm:.0f} dBm",fill=c['fg'],font=('DejaVu Sans',10,'bold'))
                    # verdict
                    if abs(trend_db) < 1.5:
                        vtxt='STEADY - move slowly and watch trend'; vcol=c['medium']
                    elif trend_db > 0:
                        vtxt=f'HOTTER by {trend_db:+.1f} dB'; vcol=c['near']
                    else:
                        vtxt=f'COLDER by {trend_db:+.1f} dB'; vcol=c['far']
                    verdict.config(text=vtxt, fg=vcol)
                    info.config(text=f"{kind} {addr}  {found.display_name or ''}")
                    age=format_ago(found.ago)
                    est = f"  EST ~{d:.1f}m" if d is not None else ""
                    stats.config(text=f"RSSI {rssi} dBm  SMOOTH {sm:.1f} dBm{est}  CONF {int(conf*100)}%  MAX {found.max_rssi} dBm  {age} ago", fg=col)
                    # graph
                    canvas.create_text(pad, graph_y-14, text='Recent smoothed RSSI (higher = closer)', fill=c['muted'], anchor='nw', font=('DejaVu Sans',9,'bold'))
                    gx0,gy0,gx1,gy1=pad,graph_y,w-pad,graph_y+graph_h
                    canvas.create_rectangle(gx0,gy0,gx1,gy1,outline='#355f77',fill='#08141c')
                    for db in (-90,-75,-60,-45):
                        yy=gy1-int(((db - (-95))/60)*(gy1-gy0))
                        canvas.create_line(gx0,yy,gx1,yy,fill='#1f3b4d')
                        canvas.create_text(gx0+4,yy-8,text=str(db),fill='#355f77',anchor='nw',font=('DejaVu Sans',7))
                    pts=[]
                    hist=state['hist'][-80:]
                    for i,(t,v) in enumerate(hist):
                        x=gx0 + int(i/max(1,len(hist)-1)*(gx1-gx0))
                        y=gy1-int(((max(-95,min(-35,v)) - (-95))/60)*(gy1-gy0))
                        pts.extend([x,y])
                    if len(pts)>=4:
                        canvas.create_line(*pts, fill=col, width=3, smooth=True)
                    guide = "Very close" if sm>=-50 else "Close" if sm>=-60 else "Nearby" if sm>=-70 else "Far" if sm>=-82 else "Very far"
                    est_txt = f"  ~{d:.1f}m (rough)" if d is not None else ""
                    canvas.create_text(pad, gy1+16, text=f"Signal: {guide}{est_txt}. Trend window: 12s vs previous 12s. Samples: {len(state['raw'])}", fill=c['muted'], anchor='nw', font=('DejaVu Sans',9))
                else:
                    state['raw'].clear(); state['hist'].clear(); state['smooth']=None
                    info.config(text=f"{kind} {addr}  not seen")
                    stats.config(text='RSSI -- dBm  target not currently visible', fg=c['muted'])
                    verdict.config(text='Target not visible - keep scanning/moving', fg=c['muted'])
                    canvas.create_text(w//2,h//2,text='No recent RSSI samples',fill=c['muted'],font=('DejaVu Sans',14,'bold'))
            except Exception as e:
                try:
                    verdict.config(text=f'Hunt error: {e}', fg=c['far'])
                except Exception:
                    pass
            if win.winfo_exists():
                win.after(700, tick)
        tk.Button(win, text='Close', command=win.destroy, font=('DejaVu Sans',10,'bold'), fg=c['fg'], bg=c['panel2'], bd=0, padx=14, pady=8).pack(anchor='e', padx=16, pady=(0,12))
        tick()

    def open_adapters(self):
        c=self.colors
        win = tk.Toplevel(self.root)
        win.title("Adapters")
        win.configure(bg=c['bg'])
        win.geometry("620x380")
        win.transient(self.root)
        win.grab_set()
        win.focus_force()
        tk.Label(win, text="Select scan adapters", font=('DejaVu Sans',14,'bold'), fg=c['fg'], bg=c['bg']).pack(anchor='w', padx=14, pady=(12,8))
        frm = tk.Frame(win, bg=c['bg'])
        frm.pack(fill='both', expand=True, padx=14, pady=6)

        tk.Label(frm, text="WiFi interface (nmcli)", font=('DejaVu Sans',10,'bold'), fg=c['muted'], bg=c['bg']).grid(row=0,column=0,sticky='w')
        wifi_ifaces = list_wifi_ifaces()
        wifi_vals = ["auto"] + [f"{i['device']} ({i['state']})" for i in wifi_ifaces]
        wifi_var = tk.StringVar(value="auto")
        cur_wifi = self.ifname or "auto"
        for v in wifi_vals:
            if v.startswith(cur_wifi+" ") or v==cur_wifi: wifi_var.set(v)
        style = ttk.Style()
        try: style.theme_use('clam')
        except Exception: pass
        style.configure('Shadow.TCombobox', fieldbackground=c['panel2'], background=c['panel2'], foreground=c['fg'], arrowcolor=c['fg'])
        wifi_cb = ttk.Combobox(frm, textvariable=wifi_var, values=wifi_vals, state='readonly', width=44, style='Shadow.TCombobox')
        wifi_cb.grid(row=1,column=0,sticky='we', pady=(4,14))
        frm.grid_columnconfigure(0, weight=1)

        tk.Label(frm, text="Bluetooth adapter", font=('DejaVu Sans',10,'bold'), fg=c['muted'], bg=c['bg']).grid(row=2,column=0,sticky='w')
        bt_adapters = list_bt_adapters()
        bt_vals = ["none"]
        bt_map = {}
        for a in bt_adapters:
            dev = a.get('dev') or hci_dev_for_adapter(a.get('addr','')) or ''
            label = f"{a.get('addr','')} {a.get('name','')}".strip()
            if dev and dev.lower() not in label.lower(): label += f" ({dev})"
            bt_vals.append(label)
            bt_map[label] = a.get('addr') or dev or a.get('addr')
        bt_var = tk.StringVar(value="none")
        cur_bt = (self.ble_adapter or "none").upper()
        for v in bt_vals:
            if cur_bt != 'NONE' and (cur_bt in v.upper()): bt_var.set(v)
        if bt_var.get()=="none" and len(bt_vals)>1 and self.ble_adapter:
            bt_var.set(bt_vals[1])
        bt_cb = ttk.Combobox(frm, textvariable=bt_var, values=bt_vals, state='readonly', width=44, style='Shadow.TCombobox')
        bt_cb.grid(row=3,column=0,sticky='we', pady=(4,14))
        win.option_add('*TCombobox*Listbox.background', c['panel2'])
        win.option_add('*TCombobox*Listbox.foreground', c['fg'])
        win.option_add('*TCombobox*Listbox.selectBackground', c['sel'])
        win.option_add('*TCombobox*Listbox.selectForeground', c['fg'])

        status = tk.Label(frm, text=f"Current: wifi={self.ifname or 'auto'}  ble={self.ble_adapter or 'none'}", font=('DejaVu Sans',9), fg=c['muted'], bg=c['bg'])
        status.grid(row=4,column=0,sticky='w', pady=(4,8))

        def apply():
            w = wifi_var.get()
            b = bt_var.get()
            self.ifname = None if w == "auto" else w.split()[0]
            self.ble_adapter = None if b == "none" else bt_map.get(b, b.split()[0])
            self.config["wifi_iface"] = self.ifname
            self.config["ble_adapter"] = self.ble_adapter
            save_config(self.config)
            win.destroy()
            self.restart_workers()

        btnf = tk.Frame(win, bg=c['bg'])
        btnf.pack(fill='x', padx=14, pady=(0,14))
        tk.Button(btnf, text='Apply', command=apply, font=('DejaVu Sans',10,'bold'), fg=c['fg'], bg=c['accent'], activebackground=c['sel'], activeforeground=c['fg'], bd=0, padx=14, pady=8).pack(side='right', padx=4)
        tk.Button(btnf, text='Cancel', command=win.destroy, font=('DejaVu Sans',10,'bold'), fg=c['fg'], bg=c['panel2'], activebackground=c['sel'], activeforeground=c['fg'], bd=0, padx=14, pady=8).pack(side='right', padx=4)

    def force_rescan(self):
        self.status_msg = 'SCANNING'
        def one():
            try:
                for r in nmcli_scan(self.ifname):
                    store.upsert(kind='NETWORK', addr=r['addr'], ssid=r['ssid'], name=r['ssid'] or '(hidden)', rssi=r['rssi'], channel=r['channel'], info=r['freq'], security=r['security'])
            except Exception as e:
                self.status_msg = f'WIFI ERR'
        threading.Thread(target=one, daemon=True).start()

    def set_sort(self, mode):
        self.sort_mode = mode
        self.sort_lbl.config(text=f'sort: {mode}')
        self.refresh_now()

    def selected_item(self):
        for kind, tree in (('WIFI', self.wifi_tree), ('BLE', self.ble_tree)):
            sel = tree.selection()
            if sel:
                iid = sel[0]
                if iid.startswith(kind+'|'): return kind, iid.split('|',1)[1]
        for t in (getattr(self,'net24_tree',None), getattr(self,'net5_tree',None)):
            if not t: continue
            sel = t.selection()
            if sel:
                iid = sel[0]
                if iid.startswith('NETWORK|'): return 'NETWORK', iid.split('|',1)[1]
        return None

    def set_detail(self, text):
        self.detail_box.config(state='normal')
        self.detail_box.delete('1.0','end')
        self.detail_box.insert('1.0', text)
        self.detail_box.config(state='disabled')

    def on_select(self, _evt=None):
        item = self.selected_item()
        if not item: return
        kind, addr = item
        snap = store.snapshot(self.sort_mode)
        all_items = snap['wifi'] + snap['ble'] + snap['networks']
        found = next((e for e in all_items if e.kind==kind and e.addr==addr), None)
        if not found: return
        self.selected = (kind, addr)
        name = found.display_name or found.addr
        lines = [
            f"{kind}  {found.addr}",
            f"Name: {name}",
            f"RSSI: {found.rssi} dBm   MAX: {found.max_rssi} dBm   ZONE: {found.zone}",
            f"Seen: {format_ago(found.ago)} ago   Count: {found.seen_count}",
        ]
        if found.channel: lines.append(f"Channel: {found.channel}")
        if found.security: lines.append(f"Security: {found.security}")
        if found.info: lines.append(f"Info: {found.info}")
        if found.ssid: lines.append(f"SSID: {found.ssid}")
        self.set_detail('\n'.join(lines))

    def rename_selected(self):
        item = self.selected or self.selected_item()
        if not item: return
        kind, addr = item
        snap = store.snapshot(self.sort_mode)
        found = next((e for e in snap['wifi']+snap['ble']+snap['networks'] if e.kind==kind and e.addr==addr), None)
        cur = found.user_name if found else ""
        label = "network/AP" if kind=="NETWORK" else "device"
        try:
            new = simpledialog.askstring('Rename', f'Name for {label}\n{kind} {addr}', initialvalue=cur, parent=self.root)
        except Exception as e:
            messagebox.showerror('Rename failed', str(e), parent=self.root)
            return
        if new is None: return
        name = new.strip()
        store.set_user_name(kind, addr, name)
        for k2 in ("NETWORK","WIFI","BLE"):
            if k2 != kind:
                store.set_user_name(k2, addr, name)
        self.refresh_now()

    def forget_selected(self):
        item = self.selected or self.selected_item()
        if not item: return
        kind, addr = item
        if messagebox.askyesno('Forget device', f'Forget {kind} {addr}?', parent=self.root):
            store.forget(kind, addr)
            self.selected = None

    def subtitle_text(self):
        mon = "on" if self.monitor_enabled else "off"
        return f"WiFi & BLE monitor · wifi={self.ifname or 'auto'} · ble={self.ble_adapter or 'none'} · monitor={mon}"

    def refresh_now(self):
        if hasattr(self, 'sub_lbl'):
            self.sub_lbl.config(text=self.subtitle_text())
        snap = store.snapshot(self.sort_mode)
        c=snap['counts']
        self.stat_vars['devices'].config(text=str(c['devices']))
        self.stat_vars['wifi'].config(text=f"{c['wifi']['total']}")
        self.stat_vars['ble'].config(text=f"{c['ble']['total']}")
        self.stat_vars['networks'].config(text=str(c['networks']))
        self.stat_vars['peak'].config(text=str(snap['peak']))
        near = c['wifi']['near'] + c['ble']['near']
        bt = f"  ·  bt {self.ble_adapter or 'none'}"
        self.status_lbl.config(text=f"SCANNING  ·  {c['devices']} devices  ·  {near} NEAR  ·  peak {snap['peak']}{bt}")
        mon_note = "" if self.monitor_enabled else "  (monitor mode off)"
        if self.monitor_enabled and not monitor_status.get("ok"):
            err = monitor_status.get("error") or "starting..."
            mon_note = f"  (monitor: {err[:55]})"
        self.wifi_hdr.config(text=f"WIFI DEVICES   {c['wifi']['total']}   ({self.sort_mode}){mon_note}")
        self.ble_hdr.config(text=f"BLE DEVICES   {c['ble']['total']}   ({self.sort_mode})")
        n24=sum(1 for e in snap['networks'] if str(e.info).startswith('24'))
        n5=sum(1 for e in snap['networks'] if str(e.info).startswith('5'))
        n24 += len(snap['networks']) - n24 - n5
        self.net24_hdr.config(text=f"NETWORKS 2.4 GHz   {n24}")
        self.net5_hdr.config(text=f"NETWORKS 5 GHz   {n5}")

        wifi_rows=[]; ble_rows=[]; net_rows=[]
        for e in snap['wifi']:
            nm = e.display_name or ''
            wifi_rows.append((f"WIFI|{e.addr}", (e.addr, nm, f"{e.rssi}", f"{e.max_rssi}", e.zone, format_ago(e.ago)), e.zone))
        for e in snap['ble']:
            nm = e.display_name or e.info or ''
            ble_rows.append((f"BLE|{e.addr}", (e.addr, nm, f"{e.rssi}", f"{e.max_rssi}", e.zone, format_ago(e.ago)), e.zone))
        def band_for(e):
            f=e.info or ""
            try: mhz=int(re.search(r'(\d+)', f).group(1))
            except Exception: mhz=0
            if 2400<=mhz<2500: return "2.4G"
            if 5000<=mhz<5900: return "5G"
            if 5925<=mhz<7200: return "6G"
            return ""
        net24=[]; net5=[]; neto=[]
        for e in snap['networks']:
            nm = e.display_name or '(hidden)'
            b = band_for(e)
            row=(f"NETWORK|{e.addr}", (nm, f"{e.rssi}", e.zone, e.channel or "", e.security, format_ago(e.ago)), e.zone)
            if b=="2.4G": net24.append(row)
            elif b=="5G": net5.append(row)
            else: neto.append(row)
        net24 += neto
        self.fill_tree(self.wifi_tree, wifi_rows)
        self.fill_tree(self.ble_tree, ble_rows)
        self.fill_tree(self.net24_tree, net24)
        self.fill_tree(self.net5_tree, net5)

    def fill_tree(self, tree, rows):
        selected = tree.selection()
        selected_iid = selected[0] if selected else None
        existing = set(tree.get_children())
        wanted = []
        for iid, vals, tag in rows:
            wanted.append(iid)
            if iid in existing:
                tree.item(iid, values=vals, tags=(tag,))
            else:
                tree.insert('', 'end', iid=iid, values=vals, tags=(tag,))
        for iid in existing:
            if iid not in wanted:
                tree.delete(iid)
        # preserve order
        for idx, iid in enumerate(wanted):
            tree.move(iid, '', idx)
        if selected_iid and selected_iid in wanted:
            tree.selection_set(selected_iid)

    def refresh(self):
        try:
            self.refresh_now()
        except Exception as e:
            log_event("refresh_now error", e)
        if not self.stop.is_set():
            self.root.after(2000, self.refresh)

    def _apply_fullscreen(self, on=True):
        try:
            self.root.attributes('-fullscreen', bool(on))
            if on:
                self.root.update_idletasks()
                self.root.after(120, lambda: self._apply_fullscreen(True) if not self._is_fullscreen() else None)
                self.root.after(500, lambda: self._apply_fullscreen(True) if not self._is_fullscreen() else None)
            return
        except Exception:
            pass
        try:
            if on: self.root.state('zoomed')
            else: self.root.state('normal')
        except Exception:
            pass

    def _is_fullscreen(self):
        try: return bool(self.root.attributes('-fullscreen'))
        except Exception: return False

    def toggle_fullscreen(self, _e=None):
        self._apply_fullscreen(not self._is_fullscreen())

    def on_escape(self, _e=None):
        if self._is_fullscreen():
            self._apply_fullscreen(False)
            return
        self.on_close()

    def on_close(self):
        self.stop.set()
        self.root.after(100, self.root.destroy)

def main():
    ap = argparse.ArgumentParser(description='Shadow Monitor - Linux native desktop app')
    ap.add_argument('--wifi-iface', default=None, help='WiFi interface for nmcli scanning')
    ap.add_argument('--ble-adapter', default=None, help='BLE adapter, e.g. hci1')
    ap.add_argument('--monitor', action='store_true', help='Enable optional monitor-mode WiFi device observation (requires sudo, may disrupt WiFi)')
    ap.add_argument('--monitor-phy', default=None)
    ap.add_argument('--monitor-if', default=None)
    ap.add_argument('--cli', action='store_true', help='Run CLI snapshot output instead of GUI')
    args = ap.parse_args()
    if args.cli:
        stop=threading.Event()
        threading.Thread(target=wifi_scan_worker,args=(args.wifi_iface,stop),daemon=True).start()
        threading.Thread(target=ble_scan_worker,args=(args.ble_adapter,stop),daemon=True).start()
        time.sleep(10)
        snap = store.snapshot()
        def enc(o):
            if hasattr(o, "__dict__"): return o.__dict__
            raise TypeError
        print(json.dumps(snap, default=enc, indent=2))
        stop.set(); return

    global tk, ttk, simpledialog, messagebox
    import tkinter as tk
    from tkinter import ttk, simpledialog, messagebox
    root = tk.Tk()
    app=ShadowApp(root, ifname=args.wifi_iface, ble_adapter=args.ble_adapter, monitor=args.monitor)
    if args.monitor_phy: app.monitor_phy=args.monitor_phy
    if args.monitor_if: app.monitor_if=args.monitor_if
    root.mainloop()

if __name__ == '__main__':
    main()
