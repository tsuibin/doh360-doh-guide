#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""向本地 doh360-proxy 发一个 DNS 查询，打印结果与耗时（用于人工验证与脚本自检）。

用法：
    python3 scripts/query.py www.qq.com            # 默认 A，指向 127.0.0.1:5353
    python3 scripts/query.py www.qq.com AAAA 15353
"""
import random
import socket
import struct
import sys
import time

HOST = "127.0.0.1"
QTYPES = {"A": 1, "AAAA": 28, "CNAME": 5, "MX": 15, "TXT": 16, "NS": 2}


def build(name, qtype):
    tid = random.randint(0, 0xFFFF)
    hdr = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 1)
    q = b"".join(struct.pack("B", len(l)) + l.encode() for l in name.rstrip(".").split(".")) + b"\x00"
    q += struct.pack("!HH", qtype, 1) + b"\x00" + struct.pack("!HHIH", 41, 4096, 0, 0)
    return tid, hdr + q


def read_name(w, p):
    labels, end, hops = [], None, 0
    while True:
        n = w[p]
        if n == 0:
            p += 1
            end = end or p
            break
        if n & 0xC0 == 0xC0:
            end = end or p + 2
            p = ((n & 0x3F) << 8) | w[p + 1]
            hops += 1
            if hops > 32:
                raise ValueError("loop")
        else:
            labels.append(w[p + 1:p + 1 + n].decode("latin-1"))
            p += 1 + n
    return ".".join(labels), end


def parse(w):
    _, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", w[:12])
    p, out = 12, []
    for _ in range(qd):
        _, p = read_name(w, p)
        p += 4
    for _ in range(an):
        name, p = read_name(w, p)
        typ, cls, ttl, rdlen = struct.unpack("!HHIH", w[p:p + 10])
        p += 10
        rd = w[p:p + rdlen]
        p += rdlen
        if typ == 1:
            val = socket.inet_ntop(socket.AF_INET, rd)
        elif typ == 28:
            val = socket.inet_ntop(socket.AF_INET6, rd)
        elif typ in (2, 5, 12):
            val, _ = read_name(w, p - rdlen)
        else:
            val = rd.hex()
        out.append((name, typ, ttl, val))
    return flags & 0xF, out


def main():
    name = sys.argv[1] if len(sys.argv) > 1 else "www.qq.com"
    qtype = QTYPES.get((sys.argv[2] if len(sys.argv) > 2 else "A").upper(), 1)
    port = int(sys.argv[3]) if len(sys.argv) > 3 else 5353
    tid, q = build(name, qtype)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(6)
    t = time.time()
    s.sendto(q, (HOST, port))
    data, _ = s.recvfrom(65535)
    ms = (time.time() - t) * 1000
    s.close()
    rcode, rrs = parse(data)
    print(f"{name}  qtype={qtype}  rcode={rcode}  {ms:.0f}ms  records={len(rrs)}")
    for r in rrs:
        print(f"  {r[0]}  type={r[1]}  ttl={r[2]}  {r[3]}")
    return 0 if rcode == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
