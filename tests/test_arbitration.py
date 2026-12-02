#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""doh360-proxy 单元测试：仲裁、缓存白名单、冲突剔除、兜底。

不依赖外网：所有 DoH / 明文上游都由桩函数伪造。
    python3 tests/test_arbitration.py
"""
import importlib.util
import json
import os
import struct
import sys
import time
import unittest
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location("doh360_proxy", os.path.join(ROOT, "doh360-proxy.py"))
P = importlib.util.module_from_spec(spec)
spec.loader.exec_module(P)


def build_response(query, ips=(), rcode=0, ttl=120):
    """用查询的问题段拼一个应答，A 记录指向 0xC00C。"""
    qend = P.question_end(query)
    hdr = struct.pack("!HHHHHH", struct.unpack("!H", query[0:2])[0],
                      0x8180 | rcode, 1, len(ips), 0, 0)
    out = hdr + query[12:qend]
    for ip in ips:
        raw = P.socket.inet_pton(P.socket.AF_INET, ip) if "." in ip else P.socket.inet_pton(P.socket.AF_INET6, ip)
        rtype = 1 if "." in ip else 28
        out += b"\xc0\x0c" + struct.pack("!HHIH", rtype, 1, ttl, len(raw)) + raw
    return out


def q(name, qtype=1):
    return P.make_query(name, qtype)


ANSWER = {}          # (provider_name, qname) -> (ips, rcode, ttl)
PLAIN = {}           # qname -> (ips, rcode, ttl)
CALLS = {"doh": 0, "plain": 0}


def fake_ask(provider, query):
    CALLS["doh"] += 1
    m = P.parse_message(query)
    key = (provider.name, m["questions"][0][0].lower())
    if key not in ANSWER:
        raise RuntimeError("upstream down")
    ips, rcode, ttl = ANSWER[key]
    return build_response(query, ips, rcode, ttl)


def fake_plain_udp(query, server, timeout):
    CALLS["plain"] += 1
    m = P.parse_message(query)
    name = m["questions"][0][0].lower()
    if name not in PLAIN:
        raise RuntimeError("plain down")
    ips, rcode, ttl = PLAIN[name]
    return build_response(query, ips, rcode, ttl)


class Base(unittest.TestCase):
    def setUp(self):
        ANSWER.clear()
        PLAIN.clear()
        CALLS.update({"doh": 0, "plain": 0})
        P.CFG = json.loads(json.dumps(P.DEFAULTS))
        P.CFG["cache"]["conflict_threshold"] = 2
        P.CACHE = P.Cache(500)
        P.QUARANTINE.clear()
        P.VERDICTS.update({k: 0 for k in P.VERDICTS})
        P.PROBE_EXEC = ThreadPoolExecutor(max_workers=8)
        P.PROVIDERS = [self._mk(n) for n in ("pa", "pb", "pc")]
        P.ask_provider = fake_ask
        P.plain_udp = fake_plain_udp

    def tearDown(self):
        P.PROBE_EXEC.shutdown(wait=False)

    @staticmethod
    def _mk(name):
        p = P.Provider({"name": name, "url": f"https://{name}.example/dns-query", "seeds": ["127.0.0.1"]})
        p._ips = ["127.0.0.1"]
        p._ips_at = time.monotonic()
        return p

    def resolve_name(self, name="a.example"):
        return P.resolve(q(name))


class TestArbitration(Base):
    def test_two_agree_is_trusted_and_cached(self):
        ANSWER[("pa", "a.example")] = (["1.1.1.1"], 0, 300)
        ANSWER[("pb", "a.example")] = (["1.1.1.1"], 0, 300)
        ANSWER[("pc", "a.example")] = (["9.9.9.9"], 0, 300)
        wire = self.resolve_name()
        sig = P.signature(wire)
        self.assertIn("1.1.1.1", sig["ips"])
        entry = P.CACHE.get(P.cache_key(q("a.example")))
        self.assertIsNotNone(entry)
        self.assertTrue(entry.trusted)

        before = CALLS["doh"]
        self.resolve_name()
        self.assertEqual(CALLS["doh"], before, "第二次应命中缓存，不再打上游")

    def test_disjoint_uses_plain_tiebreak(self):
        ANSWER[("pa", "b.example")] = (["1.1.1.1"], 0, 300)
        ANSWER[("pb", "b.example")] = (["2.2.2.2"], 0, 300)
        PLAIN["b.example"] = (["2.2.2.2"], 0, 300)
        wire = self.resolve_name("b.example")
        self.assertEqual(P.signature(wire)["ips"], {"2.2.2.2"})
        self.assertTrue(P.CACHE.get(P.cache_key(q("b.example"))).trusted)

    def test_nxdomain_consensus_is_cached_as_negative(self):
        ANSWER[("pa", "c.example")] = ([], 3, 30)
        ANSWER[("pb", "c.example")] = ([], 3, 30)
        wire = self.resolve_name("c.example")
        self.assertEqual(P.signature(wire)["rcode"], 3)
        e = P.CACHE.get(P.cache_key(q("c.example")))
        self.assertIsNotNone(e)
        self.assertLessEqual(e.ttl, P.CFG["cache"]["max_ttl"])

    def test_provider_score_moves(self):
        ANSWER[("pa", "d.example")] = (["1.1.1.1"], 0, 300)
        ANSWER[("pb", "d.example")] = (["1.1.1.1"], 0, 300)
        self.resolve_name("d.example")
        by_name = {p.name: p.score for p in P.PROVIDERS}
        self.assertGreater(by_name["pa"], 50)
        self.assertGreater(by_name["pb"], 50)

    def test_loser_is_demoted(self):
        # 只留两家且答案相反：凑不出多数派，不会提前退出，落败方必然被扣分
        P.PROVIDERS = P.PROVIDERS[:2]
        ANSWER[("pa", "z.example")] = (["1.1.1.1"], 0, 300)
        ANSWER[("pb", "z.example")] = (["2.2.2.2"], 0, 300)
        PLAIN.clear()
        self.resolve_name("z.example")
        self.assertLess(min(p.score for p in P.PROVIDERS), 50)


class TestFallback(Base):
    def test_all_doh_down_uses_plain(self):
        PLAIN["e.example"] = (["3.3.3.3"], 0, 300)
        wire = self.resolve_name("e.example")
        self.assertEqual(P.signature(wire)["ips"], {"3.3.3.3"})
        self.assertFalse(P.CACHE.get(P.cache_key(q("e.example"))).trusted)

    def test_total_failure_is_servfail(self):
        wire = P.resolve(q("f.example"))
        self.assertEqual(P.signature(wire)["rcode"], 2, "全挂时应返回 SERVFAIL 而不是丢包")
        self.assertEqual(struct.unpack("!H", wire[4:6])[0], 1, "问题段要保留")
        self.assertTrue(wire[2] & 0x80 and wire[2] & 0x04)


class TestWhitelist(Base):
    def test_ttl_counts_down_on_cache_hit(self):
        ANSWER[("pa", "g.example")] = (["4.4.4.4"], 0, 60)
        ANSWER[("pb", "g.example")] = (["4.4.4.4"], 0, 60)
        P.CFG["cache"]["min_ttl"] = 1
        self.resolve_name("g.example")
        key = P.cache_key(q("g.example"))
        e = P.CACHE.get(key)
        first = [t for (_o, t) in e.ttls][0]
        time.sleep(1.2)
        buf = e.render(q("g.example"))
        m = P.parse_message(buf)
        ttl_now = [r["ttl"] for r in m["recs"] if r["type"] == 1][0]
        self.assertLess(ttl_now, first, "TTL 应随时间递减")

    def test_conflict_twice_evicts_whitelist(self):
        ANSWER[("pa", "h.example")] = (["5.5.5.5"], 0, 300)
        ANSWER[("pb", "h.example")] = (["5.5.5.5"], 0, 300)
        self.resolve_name("h.example")
        key = P.cache_key(q("h.example"))
        self.assertTrue(P.CACHE.get(key).trusted)

        bad_sig = P.signature(build_response(q("h.example"), ["6.6.6.6"]))
        self.assertEqual(P.remember_conflict(key, bad_sig), None)
        self.assertIsNotNone(P.CACHE.get(key), "第一次冲突不移除")
        P.remember_conflict(key, bad_sig)
        self.assertIsNone(P.CACHE.data.get(key), "第二次冲突应移出白名单")
        self.assertTrue(P.quarantined("h.example"))

    def test_unverified_gets_short_ttl(self):
        ANSWER[("pa", "i.example")] = (["7.7.7.7"], 0, 600)
        ANSWER[("pb", "i.example")] = (["8.8.8.8"], 0, 600)
        ANSWER[("pc", "i.example")] = (["9.8.8.8"], 0, 600)
        PLAIN["i.example"] = (["10.8.8.8"], 0, 600)
        self.resolve_name("i.example")
        e = P.CACHE.get(P.cache_key(q("i.example")))
        self.assertFalse(e.trusted)
        self.assertLessEqual(e.ttl, P.CFG["cache"]["untrusted_ttl"])


class TestWire(Base):
    def test_check_reply_rejects_wrong_txid(self):
        a = q("j.example")
        b = bytearray(build_response(a, ["1.2.3.4"]))
        b[0:2] = b"\xff\xff"
        with self.assertRaises(ValueError):
            P.check_reply(a, bytes(b))

    def test_check_reply_accepts_good_reply(self):
        a = q("k.example")
        P.check_reply(a, build_response(a, ["1.2.3.4"]))

    def test_servfail_keeps_question_and_edns(self):
        a = q("l.example")
        s = P.servfail(a)
        self.assertEqual(struct.unpack("!H", s[4:6])[0], 1)
        self.assertEqual(struct.unpack("!H", s[10:12])[0], 1, "应回显 EDNS0 OPT")
        self.assertEqual(s[12:P.question_end(s)], a[12:P.question_end(a)])


if __name__ == "__main__":
    unittest.main(verbosity=2)
