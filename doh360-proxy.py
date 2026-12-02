#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""doh360-proxy —— 本地 DNS 转发器

   多 DoH 并发查询 → 结果比对仲裁 → 可信结果进缓存白名单 → 明文 DNS 兜底

设计要点（对应 README 的原理章节）：

1. 自举：查 DoH 服务商的 IP 一律走明文 DNS 直连，不经过系统解析器，
   因此不会出现“代理问自己”的死循环。
2. 仲裁：一次查询同时打 N 家 DoH，按应答内容聚类投票；
   两家以上一致才写入“可信白名单”，单家应答或互相冲突的只做短缓存。
3. 缓存：存整包 wire（保留 DNS 名字压缩），命中时只改 txid 和 TTL。
4. 白名单：可信条目才参与快速命中；条目一旦被后续仲裁判定冲突，
   累计 2 次即剔除并把该域名关进隔离区，强制回源重新仲裁。
5. 兜底：DoH 全挂 → 明文 DNS → SERVFAIL（快速失败，不静默丢包）。

零第三方依赖，Python 3.9+。
"""

import http.client
import json
import os
import queue
import random
import socket
import ssl
import struct
import sys
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlsplit

# ---------------------------------------------------------------- 0. 配置与常量

HOME = os.path.expanduser("~")
CONFIG_PATH = os.environ.get("DOH360_CONFIG") or os.path.join(HOME, ".config", "doh360", "config.json")

DEFAULTS = {
    "listen": "127.0.0.1",
    "port": 5353,
    "log_level": "info",            # info | quiet
    "providers": [
        {"name": "360", "url": "https://doh.360.cn/dns-query",
         "seeds": ["101.91.111.153", "36.99.170.86", "106.63.24.74"]},
        {"name": "alidns", "url": "https://dns.alidns.com/dns-query",
         "seeds": ["223.5.5.5", "223.6.6.6"]},
        {"name": "dnspod", "url": "https://doh.pub/dns-query", "seeds": []},
        {"name": "cloudflare", "url": "https://cloudflare-dns.com/dns-query",
         "seeds": ["1.1.1.1", "1.0.0.1"]},
    ],
    "bootstrap_dns": ["223.5.5.5", "119.29.29.29", "114.114.114.114"],
    "fallback_dns": ["223.5.5.5", "119.29.29.29", "114.114.114.114"],
    "arbitration": {
        "providers_per_query": 3,   # 每次查询并发打几家
        "min_agree": 2,             # 至少几家一致才算可信
        "verify_with_plain": True,  # 单家/冲突时用明文 DNS 做第三方仲裁
        "promote_score": 2,         # 仲裁胜出加分
        "demote_score": 3,          # 仲裁落败扣分
        "fail_score": 2,            # 查询失败扣分
        "min_score": 25,            # 低于此分数线降权（排到队尾）
    },
    "cache": {
        "max_entries": 20000,
        "max_ttl": 3600,
        "min_ttl": 30,
        "untrusted_ttl": 60,        # 非白名单条目的封顶 TTL
        "negative_ttl": 60,
        "conflict_threshold": 2,    # 冲突几次剔除白名单
        "quarantine": 300,          # 剔除后隔离多久（期间强制定向回源）
    },
    "timeouts": {"doh": 1.2, "plain": 1.5, "probe_budget": 2.6},
    "pool": {"per_endpoint": 3},
}

CFG = DEFAULTS
LOG_QUIET = False
DEBUG = os.environ.get("DOH360_DEBUG") == "1"
FORCE_DOH_FAIL = False
VERDICTS = {"trusted": 0, "verified": 0, "unverified": 0, "none": 0, "fallback": 0}


LOG_LOCK = threading.Lock()


def log(msg, level="info"):
    if LOG_QUIET and level == "info":
        return
    with LOG_LOCK:
        print(f"{time.strftime('%H:%M:%S')} {msg}", file=sys.stderr, flush=True)


def deep_merge(base, override):
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            deep_merge(base[k], v)
        else:
            base[k] = v


def load_config():
    cfg = json.loads(json.dumps(DEFAULTS))
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            deep_merge(cfg, json.load(f))
    except FileNotFoundError:
        pass
    except Exception as e:
        log(f"配置文件读取失败（使用默认配置）：{e}")
    return cfg


# ------------------------------------------------------------ 1. DNS 报文工具


def read_name(w, p):
    """读取域名，支持压缩指针。返回 (name, 下一个字段偏移)。"""
    labels = []
    end = None
    hops = 0
    while True:
        if p >= len(w):
            raise ValueError("name out of range")
        n = w[p]
        if n == 0:
            p += 1
            if end is None:
                end = p
            break
        if n & 0xC0 == 0xC0:
            if p + 1 >= len(w):
                raise ValueError("bad pointer")
            if end is None:
                end = p + 2
            p = ((n & 0x3F) << 8) | w[p + 1]
            hops += 1
            if hops > 32:
                raise ValueError("pointer loop")
        elif n & 0xC0:
            raise ValueError("reserved label type")
        else:
            labels.append(w[p + 1:p + 1 + n].decode("latin-1"))
            p += 1 + n
    return ".".join(labels), end


def question_end(w):
    if len(w) < 12:
        return 12
    qd = struct.unpack("!H", w[4:6])[0]
    p = 12
    for _ in range(qd):
        _, p = read_name(w, p)
        p += 4
    return p


def parse_message(w):
    if len(w) < 12:
        raise ValueError("short message")
    tid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", w[:12])
    p = 12
    questions = []
    for _ in range(qd):
        name, p = read_name(w, p)
        if p + 4 > len(w):
            raise ValueError("short question")
        qtype, qclass = struct.unpack("!HH", w[p:p + 4])
        p += 4
        questions.append((name, qtype, qclass))
    recs = []
    for section, count in (("an", an), ("ns", ns), ("ar", ar)):
        for _ in range(count):
            name, p = read_name(w, p)
            if p + 10 > len(w):
                raise ValueError("short rr")
            ttl_off = p + 4
            rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", w[p:p + 10])
            p += 10
            if p + rdlen > len(w):
                raise ValueError("short rdata")
            recs.append({"s": section, "name": name, "type": rtype, "class": rclass,
                         "ttl": ttl, "ttl_off": ttl_off, "off": p, "rdlen": rdlen})
            p += rdlen
    return {"tid": tid, "flags": flags, "questions": questions, "recs": recs, "end": p}


def canon_rdata(w, rtype, off, rdlen):
    """把 rdata 归一化成可比较的字符串（名字统一小写、解压）。"""
    end = off + rdlen
    if rtype == 1:
        return socket.inet_ntop(socket.AF_INET, w[off:off + 4]) if rdlen == 4 else w[off:end].hex()
    if rtype == 28:
        return socket.inet_ntop(socket.AF_INET6, w[off:off + 16]) if rdlen == 16 else w[off:end].hex()
    if rtype in (2, 5, 12):                       # NS / CNAME / PTR
        name, _ = read_name(w, off)
        return name.rstrip(".").lower()
    if rtype == 15:                               # MX: preference + exchange
        pref = struct.unpack("!H", w[off:off + 2])[0]
        name, _ = read_name(w, off + 2)
        return f"{pref} {name.rstrip('.').lower()}"
    if rtype == 33:                               # SRV: prio weight port target
        prio, weight, port = struct.unpack("!HHH", w[off:off + 6])
        name, _ = read_name(w, off + 6)
        return f"{prio} {weight} {port} {name.rstrip('.').lower()}"
    if rtype == 6:                                # SOA
        mname, p = read_name(w, off)
        rname, _ = read_name(w, p)
        return f"{mname.rstrip('.').lower()} {rname.rstrip('.').lower()}"
    return w[off:end].hex()


def signature(w):
    """提取一个应答的“内容指纹”，供仲裁比对。"""
    m = parse_message(w)
    qtype = m["questions"][0][1] if m["questions"] else 0
    ans = [r for r in m["recs"] if r["s"] == "an"]
    rrs = tuple(sorted((r["name"].rstrip(".").lower(), r["type"],
                        canon_rdata(w, r["type"], r["off"], r["rdlen"])) for r in ans))
    ips = frozenset(canon_rdata(w, r["type"], r["off"], r["rdlen"])
                    for r in ans if r["type"] == qtype and r["type"] in (1, 28))
    soa_min = None
    if m["flags"] & 0x0F == 3 or not ans:
        for r in m["recs"]:
            if r["s"] == "ns" and r["type"] == 6 and r["rdlen"] >= 22:
                soa_min = struct.unpack("!I", w[r["off"] + r["rdlen"] - 4:r["off"] + r["rdlen"]])[0]
                break
    return {"rcode": m["flags"] & 0x0F, "rrs": rrs, "ips": ips, "soa_min": soa_min}


def compatible(a, b):
    """两个应答是否“说的是同一件事”。

    地址类问题只要有交集就算一致（CDN 各家返回的 IP 集合常常只有部分重合）；
    其它类型要求 rdata 完全一致。
    """
    if a["rcode"] != b["rcode"]:
        return False
    if a["ips"] and b["ips"]:
        return bool(a["ips"] & b["ips"])
    if not a["ips"] and not b["ips"]:
        return a["rrs"] == b["rrs"]
    return False


def cluster(items):
    """单链聚类：把互相一致的应答归到一组。"""
    groups = []
    for it in items:
        for g in groups:
            if any(compatible(it["feat"], m["feat"]) for m in g):
                g.append(it)
                break
        else:
            groups.append([it])
    return groups


def min_ttl_of(w):
    m = parse_message(w)
    ttls = [r["ttl"] for r in m["recs"] if r["type"] != 41]
    return min(ttls) if ttls else 0


def edns_do(w):
    try:
        m = parse_message(w)
    except Exception:
        return False
    for r in m["recs"]:
        if r["type"] == 41:
            return bool(r["ttl"] & 0x8000)
    return False


def cache_key(query):
    m = parse_message(query)
    if len(m["questions"]) != 1:
        raise ValueError("only single-question queries are cached")
    name, qtype, qclass = m["questions"][0]
    return (name.rstrip(".").lower(), qtype, qclass, edns_do(query))


def make_query(name, qtype):
    tid = random.randint(0, 0xFFFF)
    hdr = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 1)
    body = b"".join(struct.pack("B", len(l)) + l.encode("ascii")
                    for l in name.rstrip(".").split(".")) + b"\x00"
    opt = b"\x00" + struct.pack("!HHIH", 41, 4096, 0, 0)
    return hdr + body + struct.pack("!HH", qtype, 1) + opt


def servfail(query):
    """构造 SERVFAIL：保留问题段，置 QR/RD/RA，回显 EDNS0。"""
    if len(query) < 12:
        return None
    qd = struct.unpack("!H", query[4:6])[0]
    try:
        qend = question_end(query)
    except Exception:
        return None
    body = bytearray(query[:qend])
    body[2] = (query[2] & 0x01) | 0x80 | 0x04    # QR=1, RD 继承, RA=1
    body[3] = (query[3] & 0xF0) | 0x02           # 保留 opcode，RCODE=SERVFAIL
    ar = 0
    try:
        if any(r["type"] == 41 for r in parse_message(query)["recs"]):
            body += b"\x00" + struct.pack("!HHIH", 41, 4096, 0, 0)
            ar = 1
    except Exception:
        pass
    body[10:12] = struct.pack("!H", ar)
    return bytes(body)


def check_reply(query, data):
    """校验应答确实是这个查询的应答（防串包 / 防投毒）。"""
    if len(data) < 12:
        raise ValueError("short reply")
    if data[0:2] != query[0:2]:
        raise ValueError("txid mismatch")
    if not data[2] & 0x80:
        raise ValueError("not a response")
    qd_q = struct.unpack("!H", query[4:6])[0]
    qd_d = struct.unpack("!H", data[4:6])[0]
    if qd_q != qd_d:
        raise ValueError("qdcount mismatch")
    qs = query[12:question_end(query)].lower()
    ds = data[12:question_end(data)].lower()
    if qs != ds:
        raise ValueError("question mismatch")


# ------------------------------------------------------------- 2. 上游 DoH


class SNIConnection(http.client.HTTPSConnection):
    def __init__(self, host_ip, sni, timeout):
        super().__init__(host_ip, 443, timeout=timeout, context=TLS_CTX)
        self.sni = sni

    def connect(self):
        sock = socket.create_connection((self.host, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.sni)


TLS_CTX = ssl.create_default_context()


class Pool(object):
    """到某个 (DoH 服务商, IP) 的 keep-alive 连接池。"""

    def __init__(self, host_ip, sni, timeout, size):
        self.host_ip = host_ip
        self.sni = sni
        self.timeout = timeout
        self.size = size
        self._idle = queue.LifoQueue(maxsize=size)
        self._live = 0
        self._lock = threading.Lock()

    def _new(self):
        c = SNIConnection(self.host_ip, self.sni, self.timeout)
        c.connect()
        return c

    def _checkout(self):
        try:
            return self._idle.get_nowait()
        except queue.Empty:
            pass
        with self._lock:
            if self._live < self.size:
                self._live += 1
                try:
                    return self._new()
                except Exception:
                    self._live -= 1
                    raise
        return self._idle.get(timeout=self.timeout)

    def _checkin(self, c):
        try:
            self._idle.put_nowait(c)
        except queue.Full:
            self._drop(c)

    def _drop(self, c):
        try:
            c.close()
        except Exception:
            pass
        with self._lock:
            self._live -= 1

    def post(self, path, body, timeout=None):
        c = self._checkout()
        try:
            c.request("POST", path, body=body, headers={
                "Host": self.sni,
                "Content-Type": "application/dns-message",
                "Accept": "application/dns-message",
            })
            resp = c.getresponse()
            data = resp.read()
            status = resp.status
            if resp.will_close:
                self._drop(c)
            else:
                self._checkin(c)
            if status != 200:
                raise RuntimeError(f"HTTP {status}")
            return data
        except Exception:
            try:
                self._drop(c)
            except Exception:
                pass
            raise


class Provider(object):
    def __init__(self, cfg):
        self.name = cfg["name"]
        u = urlsplit(cfg["url"])
        self.host = u.hostname
        self.path = u.path or "/dns-query"
        self.seeds = list(cfg.get("seeds") or [])
        self.score = 50.0
        self.lat = 0.15          # 延迟 EWMA（秒），初始按 150ms 估
        self.down_until = 0.0
        self.ok = 0
        self.bad = 0
        self._ips = list(self.seeds)
        self._ips_at = 0.0
        self._pools = {}
        self._lock = threading.Lock()
        self._last_ip = None

    def candidates(self):
        self.refresh()
        ips = list(self._ips)
        if self._last_ip in ips:
            ips.remove(self._last_ip)
            ips.insert(0, self._last_ip)
        return ips[:2]

    def refresh(self, force=False):
        if not force and self._ips and time.monotonic() - self._ips_at < BOOTSTRAP_TTL:
            return
        found = []
        for qtype in (1, 28):
            ips = plain_lookup(self.host, qtype)
            for ip in ips:
                if ip not in found:
                    found.append(ip)
        with self._lock:
            if found:
                self._ips = found[:4]
            elif not self._ips:
                self._ips = list(self.seeds)
            self._ips_at = time.monotonic()

    def pool(self, ip):
        with self._lock:
            p = self._pools.get(ip)
            if p is None:
                p = Pool(ip, self.host, CFG["timeouts"]["doh"], CFG["pool"]["per_endpoint"])
                self._pools[ip] = p
            return p

    def note_ok(self, elapsed=None):
        self.ok += 1
        self.down_until = 0.0
        if elapsed is not None:
            self.lat = self.lat * 0.7 + elapsed * 0.3

    def note_fail(self, why):
        self.bad += 1
        self.score = max(0.0, self.score - CFG["arbitration"]["fail_score"])
        # 指数退避：连续失败就把这家暂时踢出候选，别让它每次查询都吃掉 1.2s
        backoff = min(120.0, 15.0 * (2 ** min(3, self.bad - 1)))
        self.down_until = time.monotonic() + backoff
        log(f"[{self.name}] 查询失败（退避 {int(backoff)}s）：{why}", "warn")

    def bump(self, delta):
        self.score = min(100.0, max(0.0, self.score + delta))


BOOTSTRAP_TTL = 600.0


def addr_pair(ip):
    if ":" in ip:
        return socket.AF_INET6, (ip, 53, 0, 0)
    return socket.AF_INET, (ip, 53)


def plain_udp(query, server, timeout):
    fam, sa = addr_pair(server)
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(query, sa)
        data, _ = s.recvfrom(65535)
    finally:
        s.close()
    check_reply(query, data)
    if data[2] & 0x02:              # TC 置位，改走 TCP
        return plain_tcp(query, server, timeout)
    return data


def plain_tcp(query, server, timeout):
    fam, sa = addr_pair(server)
    with socket.socket(fam, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect(sa)
        s.sendall(struct.pack("!H", len(query)) + query)
        hdr = s.recv(2)
        if len(hdr) < 2:
            raise ValueError("short TCP response")
        length = struct.unpack("!H", hdr)[0]
        buf = b""
        while len(buf) < length:
            chunk = s.recv(length - len(buf))
            if not chunk:
                raise ValueError("short TCP response")
            buf += chunk
    check_reply(query, buf)
    return buf


def plain_lookup(name, qtype, servers=None):
    """只用明文 DNS 解析，绝不经过系统解析器（自举用）。"""
    q = make_query(name, qtype)
    for srv in (servers or CFG["bootstrap_dns"]):
        try:
            data = plain_udp(q, srv, CFG["timeouts"]["plain"])
            sig = signature(data)
            out = [x for x in sig["ips"] if (qtype == 1 and "." in x) or (qtype == 28 and ":" in x)]
            if out:
                return out
        except Exception:
            continue
    return []


def plain_query(query, servers=None):
    for srv in (servers or CFG["fallback_dns"]):
        try:
            return plain_udp(query, srv, CFG["timeouts"]["plain"])
        except Exception:
            continue
    raise RuntimeError("全部明文 DNS 不可用")


PROVIDERS = []


def ask_provider(p, query):
    if FORCE_DOH_FAIL:
        raise RuntimeError("DoH 强制故障（测试模式）")
    last = None
    for ip in p.candidates():
        t0 = time.monotonic()
        try:
            data = p.pool(ip).post(p.path, query)
            check_reply(query, data)
            p._last_ip = ip
            p.note_ok(time.monotonic() - t0)
            return data
        except Exception as e:
            last = e
    raise RuntimeError(str(last) if last else "no address")


# ---------------------------------------------------------------- 3. 缓存


class Entry(object):
    __slots__ = ("key", "wire", "stored", "ttl", "expires", "trusted",
                 "ttls", "hits", "last_sig")

    def __init__(self, key, wire, ttl, trusted, last_sig):
        self.key = key
        self.wire = wire
        self.stored = time.monotonic()
        self.ttl = ttl
        self.expires = self.stored + ttl
        self.trusted = trusted
        self.hits = 0
        self.last_sig = last_sig
        self.ttls = self._scan_ttls(wire)

    @staticmethod
    def _scan_ttls(wire):
        out = []
        try:
            m = parse_message(wire)
        except Exception:
            return out
        for r in m["recs"]:
            if r["type"] != 41:                 # OPT 的 TTL 字段不是 TTL
                out.append((r["ttl_off"], r["ttl"]))
        return out

    def render(self, query):
        buf = bytearray(self.wire)
        buf[0:2] = query[0:2]
        elapsed = int(time.monotonic() - self.stored)
        for off, ttl in self.ttls:
            struct.pack_into("!I", buf, off, max(0, ttl - elapsed))
        self.hits += 1
        return bytes(buf)


class Cache(object):
    def __init__(self, max_entries):
        self.max = max_entries
        self.data = OrderedDict()
        self.seen = OrderedDict()      # key -> {"rrs":…, "bad": n}，比缓存活得久
        self.lock = threading.Lock()
        self.hits = 0
        self.misses = 0
        self.conflicts = 0

    def observe(self, key, sig):
        """以首次可信答案为基准，连续出现不同答案就累计冲突次数。

        重新一致则计数清零；达阈值后由 remember_conflict 剔除白名单。
        """
        with self.lock:
            prev = self.seen.get(key)
            if prev is None:
                self.seen[key] = {"rrs": sig["rrs"], "bad": 0}
                return 0
            if prev["rrs"] != sig["rrs"]:
                prev["bad"] += 1
                self.conflicts += 1
                bad = prev["bad"]
            else:
                prev["bad"] = 0
                bad = 0
            self.seen.move_to_end(key)
            return bad

    def reset_seen(self, key):
        with self.lock:
            self.seen.pop(key, None)

    def get(self, key):
        with self.lock:
            e = self.data.get(key)
            if e is None:
                self.misses += 1
                return None
            if time.monotonic() >= e.expires:
                del self.data[key]
                self.misses += 1
                return None
            self.data.move_to_end(key)
            self.hits += 1
            return e

    def put(self, key, wire, ttl, trusted, sig):
        ttl = max(CFG["cache"]["min_ttl"], min(ttl, CFG["cache"]["max_ttl"]))
        if not trusted:
            ttl = min(ttl, CFG["cache"]["untrusted_ttl"])
        with self.lock:
            old = self.data.get(key)
            if old is not None:
                e = Entry(key, wire, ttl, trusted, sig)
                e.hits = old.hits
            else:
                e = Entry(key, wire, ttl, trusted, sig)
            self.data[key] = e
            self.data.move_to_end(key)
            while len(self.data) > self.max:
                self.data.popitem(last=False)
            return e

    def drop(self, key):
        with self.lock:
            self.data.pop(key, None)


CACHE = None
QUARANTINE = {}
Q_LOCK = threading.Lock()


def quarantined(name):
    with Q_LOCK:
        until = QUARANTINE.get(name)
        if until is None:
            return False
        if time.monotonic() > until:
            del QUARANTINE[name]
            return False
        return True


def quarantine(name, seconds):
    with Q_LOCK:
        QUARANTINE[name] = time.monotonic() + seconds
    log(f"隔离域名 {name} {seconds}s（缓存条目已被判定不可信）", "warn")


# ---------------------------------------------------------------- 4. 仲裁

CLIENT_EXEC = None
PROBE_EXEC = None


def pick_providers():
    n = CFG["arbitration"]["providers_per_query"]
    now = time.monotonic()
    healthy = [p for p in PROVIDERS
               if now >= p.down_until and p.score >= CFG["arbitration"]["min_score"]]
    backup = [p for p in PROVIDERS if p not in healthy and now >= p.down_until]
    ranked = sorted(healthy, key=lambda p: (-p.score, p.lat)) + \
             sorted(backup, key=lambda p: (-p.score, p.lat))
    return ranked[:n]


def collect(providers, query):
    if not providers:
        return []
    fut_map = {PROBE_EXEC.submit(ask_provider, p, query): p for p in providers}
    budget = CFG["timeouts"]["probe_budget"]
    deadline = time.monotonic() + budget
    replies = []
    pending = set(fut_map)
    try:
        for fut in as_completed(fut_map, timeout=max(0.2, deadline - time.monotonic())):
            p = fut_map[fut]
            pending.discard(fut)
            try:
                wire = fut.result()
            except Exception as e:
                p.note_fail(str(e))
                continue
            p.note_ok()
            replies.append({"p": p, "wire": wire, "feat": signature(wire)})
            groups = cluster(replies)
            if groups and len(max(groups, key=len)) >= CFG["arbitration"]["min_agree"]:
                break
    except Exception:
        pass
    for f in pending:
        f.cancel()
    return replies


def decide(query, key):
    """返回 (wire, verdict)。verdict ∈ trusted / verified / unverified / none"""
    arb = CFG["arbitration"]
    replies = collect(pick_providers(), query)
    if not replies:
        return None, "none"
    if DEBUG:
        log("[仲裁] " + " / ".join(f"{m['p'].name}:{m['feat']['rcode']}:{len(m['feat']['ips'])}ip"
                                  for m in replies), "warn")

    groups = cluster(replies)
    best = max(groups, key=lambda g: (len(g), max(m["p"].score for m in g)))
    winner = best[0]
    min_agree = arb["min_agree"]

    if len(best) >= min_agree:
        for m in replies:
            m["p"].bump(arb["promote_score"] if m in best else -arb["demote_score"])
        return winner["wire"], "trusted"

    # 单家应答 / 各家互相冲突 —— 拉明文 DNS 进来做第三方仲裁
    if arb["verify_with_plain"]:
        plain_replies = []
        srv_list = CFG["fallback_dns"][:2]
        futs = {PROBE_EXEC.submit(plain_udp, query, srv, CFG["timeouts"]["plain"]): srv
                for srv in srv_list}
        for fut in as_completed(futs, timeout=CFG["timeouts"]["probe_budget"]):
            try:
                w = fut.result()
            except Exception:
                continue
            plain_replies.append({"p": None, "wire": w, "feat": signature(w)})
        if plain_replies:
            groups = cluster(replies + plain_replies)
            best = max(groups, key=lambda g: (len(g), max((m["p"].score if m["p"] else 60) for m in g)))
            # 必须有一家 DoH 也在这一组里，否则只是明文服务器自己互相印证
            if len(best) >= 2 and any(m["p"] is not None for m in best):
                for m in replies:
                    m["p"].bump(arb["promote_score"] if any(m is x for x in best)
                                else -arb["demote_score"])
                return best[0]["wire"], "verified"

    for m in replies:
        if m is not winner:
            m["p"].bump(-arb["demote_score"])
    return winner["wire"], "unverified"


def remember_conflict(key, sig):
    """缓存条目与最新仲裁结果不一致时累计冲突，够了就剔除 + 拉隔离。"""
    name = key[0]
    bad = CACHE.observe(key, sig)
    if bad < CFG["cache"]["conflict_threshold"]:
        return
    entry = None
    with CACHE.lock:
        entry = CACHE.data.get(key)
    if entry is not None and entry.trusted:
        CACHE.drop(key)
        CACHE.reset_seen(key)
        quarantine(name, CFG["cache"]["quarantine"])
        log(f"[仲裁] {name} 连续 {bad} 次与白名单记录不一致，已移出白名单并隔离", "warn")


# ---------------------------------------------------------------- 5. 主流程


def resolve(query):
    try:
        key = cache_key(query)
    except Exception:
        return _fallback(query)

    if not quarantined(key[0]):
        e = CACHE.get(key)
        if e is not None:
            return e.render(query)

    wire, verdict = decide(query, key)
    VERDICTS[verdict] = VERDICTS.get(verdict, 0) + 1
    if wire is None:
        VERDICTS["fallback"] += 1
        return _fallback(query)

    ttl = min_ttl_of(wire) or CFG["cache"]["min_ttl"]
    sig = signature(wire)
    remember_conflict(key, sig)

    if verdict in ("trusted", "verified"):
        CACHE.put(key, _norm_tid(wire, query), ttl, True, sig)
    elif verdict == "unverified":
        CACHE.put(key, _norm_tid(wire, query), ttl, False, sig)
    else:
        CACHE.put(key, _norm_tid(wire, query), ttl, False, sig)

    buf = bytearray(wire)
    buf[0:2] = query[0:2]
    return bytes(buf)


def _norm_tid(wire, query):
    """存缓存时把 txid 归零，避免多客户端串包。"""
    buf = bytearray(wire)
    buf[0:2] = b"\x00\x00"
    return bytes(buf)


def _fallback(query):
    try:
        data = plain_query(query)
        sig = signature(data)
        try:
            key = cache_key(query)
            CACHE.put(key, _norm_tid(data, query), min_ttl_of(data), False, sig)
        except Exception:
            pass
        buf = bytearray(data)
        buf[0:2] = query[0:2]
        return bytes(buf)
    except Exception as e:
        log(f"明文 DNS 也不可用：{e}", "warn")
        return servfail(query)


# ---------------------------------------------------------------- 6. 服务循环


def handle_udp(sock, data, addr):
    try:
        answer = resolve(data)
    except Exception as e:
        log(f"解析异常：{e}", "warn")
        answer = servfail(data)
    if answer is None:
        return
    try:
        sock.sendto(answer, addr)
    except Exception as e:
        log(f"UDP 回包失败：{e}", "warn")


def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def handle_tcp(conn):
    with conn:
        conn.settimeout(CFG["timeouts"]["probe_budget"] + 2)
        while True:
            try:
                hdr = recv_exact(conn, 2)
                if hdr is None:
                    return
                length = struct.unpack("!H", hdr)[0]
                q = recv_exact(conn, length)
                if q is None:
                    return
                ans = resolve(q)
                if ans is None:
                    return
                conn.sendall(struct.pack("!H", len(ans)) + ans)
            except Exception as e:
                log(f"TCP 处理异常：{e}", "warn")
                return


def udp_loop():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((CFG["listen"], CFG["port"]))
    log(f"UDP 监听 {CFG['listen']}:{CFG['port']}")
    while True:
        try:
            data, addr = s.recvfrom(65535)
        except Exception as e:
            log(f"UDP 收包异常：{e}", "warn")
            continue
        try:
            CLIENT_EXEC.submit(handle_udp, s, data, addr)
        except RuntimeError:
            pass


def tcp_loop():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((CFG["listen"], CFG["port"]))
    s.listen(64)
    log(f"TCP 监听 {CFG['listen']}:{CFG['port']}")
    while True:
        conn, _ = s.accept()
        try:
            CLIENT_EXEC.submit(handle_tcp, conn)
        except RuntimeError:
            conn.close()


def stats_loop():
    while True:
        time.sleep(60)
        hits, miss, conf = CACHE.hits, CACHE.misses, CACHE.conflicts
        total = hits + miss
        ratio = (hits / total * 100) if total else 0.0
        log(f"缓存命中 {hits}/{total} ({ratio:.1f}%)，条目 {len(CACHE.data)}，冲突 {conf}，"
            f"隔离 {len(QUARANTINE)}，仲裁 " + " ".join(f"{k}={v}" for k, v in VERDICTS.items())
            + " | 上游 " + " ".join(f"{p.name}:{p.score:.0f}" for p in PROVIDERS))


def main():
    global CFG, CACHE, LOG_QUIET, CLIENT_EXEC, PROBE_EXEC, PROVIDERS
    CFG = load_config()
    if os.environ.get("DOH360_PORT"):
        CFG["port"] = int(os.environ["DOH360_PORT"])
    if os.environ.get("DOH360_LISTEN"):
        CFG["listen"] = os.environ["DOH360_LISTEN"]
    if os.environ.get("DOH360_LOG_LEVEL"):
        CFG["log_level"] = os.environ["DOH360_LOG_LEVEL"]
    if os.environ.get("DOH360_FORCE") == "fallback":
        CFG["providers"] = []          # 只用明文，用来演示/验证兜底链路
    if os.environ.get("DOH360_FORCE") == "dohfail":
        global FORCE_DOH_FAIL
        FORCE_DOH_FAIL = True          # 上游全挂，用来验证回退与 SERVFAIL
    if os.environ.get("DOH360_NO_PLAIN") == "1":
        CFG["arbitration"]["verify_with_plain"] = False
        CFG["fallback_dns"] = []
    LOG_QUIET = CFG.get("log_level") == "quiet"
    CACHE = Cache(int(CFG["cache"]["max_entries"]))
    PROVIDERS = [Provider(c) for c in CFG["providers"]]
    CLIENT_EXEC = ThreadPoolExecutor(max_workers=32, thread_name_prefix="cli")
    PROBE_EXEC = ThreadPoolExecutor(max_workers=48, thread_name_prefix="doh")

    for p in PROVIDERS:
        try:
            p.refresh(force=True)
        except Exception as e:
            log(f"[{p.name}] 自举失败：{e}", "warn")

    log("启动 doh360-proxy v2：多 DoH 仲裁 + 缓存白名单 + 明文兜底")
    for p in PROVIDERS:
        log(f"  上游 {p.name:<12} {p.host:<22} seeds={','.join(p.seeds[:2]) or '-'} score={p.score:.0f}")

    threading.Thread(target=stats_loop, daemon=True).start()
    threading.Thread(target=udp_loop, daemon=True).start()
    tcp_loop()


if __name__ == "__main__":
    main()
