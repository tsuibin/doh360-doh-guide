# doh360-doh-guide

在龙芯 / AOSC OS 这类 systemd 环境里，把系统 DNS 接到 **多路 DoH** 上：
并发查询、结果投票仲裁、可信答案进缓存白名单、断网自动回退明文 DNS，
并且**一条命令装好、一条命令还原**。

> 这是 v1 教材 [`doh360-loongarch64-guide`](https://github.com/tsuibin/doh360-loongarch64-guide) 的演进版。
> v1 讲的是“原理 + 单上游 + 明文兜底”，v2 解决的是“单一 DoH 说错话怎么办、上游全挂怎么办、装完怎么干净卸掉”。

## 文档

| 文档 | 看什么 |
|---|---|
| **README**（本文） | 它解决什么问题、怎么装、怎么排查 |
| [docs/技术文档.md](docs/技术文档.md) | 软件说明、功能清单、原理细节（自举/仲裁/缓存白名单）、实测数据、还没解决的问题 |
| [docs/升级说明.md](docs/升级说明.md) | 与 v1 的差异、八条评审问题的逐条落地、后续路线 |

---

## 它解决什么问题

1. **自举难题**：DoH 把查询塞进 HTTPS，而连 HTTPS 又需要先解析域名。代理一旦用系统解析器查 `doh.360.cn`，
   就会绕回自己，日志刷 `Temporary failure in name resolution`，整机断网。
   → 本项目的做法是：DoH 域名一律用明文 DNS 直连查 IP，再按 SNI 直连，永不经过系统解析器。

2. **单一上游不可信**：一家 DoH 返回被污染、被劫持或临时出错的答案，客户端无法分辨。
   → 同时问 3 家，按应答内容聚类投票，≥2 家一致才算“可信”。

3. **配置改完不生效**：只改 `resolv.conf` 不改 `nsswitch.conf`，会出现
   “`resolvectl query` 正常但 `getent` 不走 DoH”的怪现象。
   → v2 的脚本两处一起改，并且用 `resolve` 在 `dns` 之前的顺序校验兜住。

4. **装完不敢卸**：手改 `/etc` 之后没有回滚路径。
   → 每次改动写进备份清单，`restore` 逐条还原，软链接/普通文件/原本不存在三种情况都记。

---

## 架构

```
应用 (getaddrinfo)
  │  nsswitch:  files → resolve → dns
  ▼
systemd-resolved  127.0.0.53:53
  │  DNS=127.0.0.1:5353
  ▼
doh360-proxy
  ├─ 缓存命中（白名单条目，0 RTT）
  ├─ 并发仲裁：360 / 阿里 / DNSPod / Cloudflare 取 3 家
  │     ├─ ≥2 家一致        → trusted，进白名单
  │     ├─ 单家 / 互相冲突  → 拉明文 DNS 并行做第三方仲裁
  │     └─ 判定不了         → 短缓存 60s，不进白名单
  ├─ 全部失败              → 明文 DNS
  └─ 明文也失败            → SERVFAIL（快速失败，不静默丢包）
```

---

## 一键上手

```bash
git clone https://github.com/tsuibin/doh360-doh-guide.git
cd doh360-doh-guide

sudo ./doh360.sh install     # 装代理、起服务、改 nsswitch/resolv.conf、自检
./doh360.sh status           # 上游分数、缓存命中率、隔离域名
./doh360.sh verify           # 三条路径验证
./doh360.sh test             # 单元测试 + 备用端口故障演练
sudo ./doh360.sh restore     # 一键还原
```

只想装用户级、系统侧自己动手：

```bash
./doh360.sh install --no-root
# 然后按提示执行：sudo ./scripts/root-fix.sh
```

环境要求：systemd（247 以上才能用 `DNS=` 带端口，248 以上才有原生 `DNSOverHTTPS`）、
Python 3.9+、NetworkManager（可选，用 networkd 的机器会自动跳过那一步）。

---

## 配置

`~/.config/doh360/config.json`，改完 `systemctl --user restart doh360-proxy`。

```json
{
  "providers": [
    {"name": "360", "url": "https://doh.360.cn/dns-query",
     "seeds": ["101.91.111.153", "36.99.170.86", "106.63.24.74"]},
    {"name": "alidns", "url": "https://dns.alidns.com/dns-query", "seeds": ["223.5.5.5"]}
  ],
  "arbitration": {"providers_per_query": 3, "min_agree": 2, "verify_with_plain": true},
  "cache": {"max_entries": 20000, "max_ttl": 3600, "untrusted_ttl": 60,
            "conflict_threshold": 2, "quarantine": 300},
  "timeouts": {"doh": 1.2, "plain": 1.5, "probe_budget": 2.6}
}
```

常用调整：

| 想要的效果 | 改哪里 |
|---|---|
| 少打点流量（移动网络） | `providers_per_query: 2` |
| 更相信某一家（例如以 360 为准） | 把该家的 `score` 起点调高，或改 `promote_score`/`demote_score` |
| CDN 域名不想被判冲突 | `min_agree` 保持 2 即可（A 记录有交集就算一致） |
| 更快的首包 | 调小 `timeouts.doh`，代价是弱网更容易超时 |

---

## 缓存白名单怎么工作

| 仲裁结果 | 进缓存 | 白名单 | TTL |
|---|---|---|---|
| 多家一致（trusted） | 是 | **是** | 应答 TTL，夹在 30s~3600s |
| 明文仲裁确认（verified） | 是 | **是** | 同上 |
| 单家 / 互相冲突（unverified） | 是 | 否 | 封顶 60s |
| 明文兜底 | 是 | 否 | 封顶 60s |

- 缓存存的是**整包应答的原始字节**（保留 DNS 名字压缩），命中只改 txid 和 TTL 字段，没有解析开销。
- 每个域名记一条“基准指纹”：与基准不一致计数 +1（基准不变），**连续 2 次**不一致就删条目、
  移出白名单、隔离 300 秒；隔离期内每次强制重新多方仲裁，过期自动恢复。
- NXDOMAIN 只在多家一致时进白名单，TTL 取 SOA 最小值且不超过 60 秒。
- 上游信用分低于 25 的沉底，连续失败进指数退避（15s 起，上限 120s）。

---

## 验证

`./doh360.sh verify` 会查六件事：代理端口、resolved stub、`getent`、nsswitch 顺序、
`resolv.conf` 指向、日志里有没有自举循环。

手工版：

```bash
python3 scripts/query.py www.qq.com A 5353    # 只测代理（不依赖 dig）
resolvectl query www.qq.com                   # 测 resolved
getent hosts www.qq.com                       # 测 glibc/NSS
journalctl --user -u doh360-proxy -f
```

判定标准：三条路径都返回 IP；日志每 60 秒一行统计，形如

```
缓存命中 137/240 (57.1%)，条目 92，冲突 0，隔离 0，仲裁 trusted=228 verified=9 unverified=3 none=0 fallback=0 | 上游 360:47 alidns:73 dnspod:78 cloudflare:48
```

---

## 故障排查

| 现象 | 原因 | 处理 |
|---|---|---|
| 日志刷 `Temporary failure in name resolution` | 自举走了系统解析器，绕回代理自身 | 确认用的是 v2；`refresh_doh_ips()` 必须直连明文 DNS |
| `resolvectl` 正常但 `getent` 不走 DoH | nsswitch 里 `dns` 排在 `resolve` 之前 | `./doh360.sh verify` 第 4 步会直接点出来 |
| `resolv.conf` 开机被覆盖 | NetworkManager 接管了 DNS | 确认 `/etc/NetworkManager/conf.d/99-doh360.conf` 里有 `dns=none` |
| 端口起不来 | 5353 与 mDNS 冲突 | 改 `port` 并同步改 resolved drop-in 的 `DNS=` |
| DoH 一直失败、明文可用 | 443 出口被拦或证书链问题 | 回退已生效；`curl -v https://doh.360.cn/dns-query` 自查 |
| 大量 `unverified` | 各家答案确实不一致（CDN 就近调度） | 正常，60 秒短缓存兜住；或用 `--debug` 看是哪家在说不同答案 |

排查时务必分清三条路径：`query.py --port 5353` 只测代理，`resolvectl` 测 resolved，`getent` 测 glibc。
**不要用 `resolvectl query` 的结果判断 DoH 是否正常**——它默认读 `/etc/hosts`，可能返回合成答案。

---

## 从 v1 迁移

```bash
sudo ./scripts/uninstall.sh                 # 先按 v1 自己的方式回滚（若装过）
git clone https://github.com/tsuibin/doh360-doh-guide.git
cd doh360-doh-guide && sudo ./doh360.sh install
```

v1 的 `doh360-proxy.py`、`doh360-proxy.service`、`resolved.conf.d/360-doh.conf` 已被 v2 取代，
配置项兼容（v1 的 `DOH360_PORT` 等环境变量仍可用）。

---

## 文件清单

| 文件 | 用途 |
|---|---|
| `doh360-proxy.py` | 主程序：多 DoH 仲裁 + 缓存白名单 + 明文回退，零第三方依赖 |
| `config.example.json` | 默认配置（四家上游） |
| `doh360.sh` | 一键入口：install / status / verify / test / restore |
| `scripts/install.sh` | 用户级安装 + 起服务 + 调系统侧 + 自检 |
| `scripts/root-fix.sh` | 系统侧：resolved drop-in、nsswitch、resolv.conf、NM，写备份清单 |
| `scripts/uninstall.sh` | 一键还原（用户级 + 系统侧） |
| `scripts/restore-root.sh` | 按清单逐条回滚系统文件 |
| `scripts/verify.sh` | 三条路径 + 链路配置验证 |
| `scripts/test-fallback.sh` | 备用端口故障演练（强制明文 / 强制 DoH 全挂） |
| `scripts/query.py` | 不依赖 dig 的查询客户端 |
| `tests/test_arbitration.py` | 13 个单元测试，全部离线可跑 |
| `docs/技术文档.md` | 软件说明、功能、原理、实测结果、未解决问题（完整技术版） |
| `docs/升级说明.md` | 设计取舍、与 v1 的差异、后续路线 |

```bash
python3 tests/test_arbitration.py     # 离线跑，覆盖仲裁/缓存/冲突剔除/SERVFAIL
```

---

## 还没做

- 纯 IPv6 出口：自举会查 AAAA，但回退列表若全是 v4 仍会挂，需要在配置里显式写 v6 服务器。
- DNSSEC 验证：当前按 `DNSSEC=no` 处理。
- 指标端点：现在只有日志，下一步可以加 Prometheus 文本格式的 `/metrics`。

详细现状见 [docs/技术文档.md](docs/技术文档.md) 第五节。

许可：MIT。
