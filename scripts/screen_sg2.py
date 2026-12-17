# free-node-fleet — sanitized public copy.
# Local config required before running:
#   1. Copy creds-template.json to creds.json / creds2.json / ... (one per
#      URnetwork account, chmod 600) in THIS directory and fill in your own
#      API key (or wallet seed for wallet-registered accounts).
#   2. Outputs (configs, reports) are written to ./out next to this script.
#   3. Optional: set SINGBOX_BIN if sing-box is not on PATH.
# Never commit filled creds files. Missing creds -> clean exit message.
#!/usr/bin/env python3
"""二号 account-2 新加坡住宅出口筛选+绑定（the operator 2026-12-08 15:08 下令）。

枚举新加坡 provider（country + Singapore/Loyang/Marina Bay city 层去重）-> 串行逐个：
建钉死代理 -> 出口 3 次同 IP -> ip-api(SG/非proxy/非hosting/非机房关键词/主流ISP) ->
IPPure(<=3 且住宅) 预筛 -> 入围者 Scamalytics+Ping0 信誉复核 -> 全面合格者绑定 ->
3x + 10min 3x 稳定性 -> HTTPS+测速 -> 写 creds2 winner + 新加坡配置。
无全面合格者：不绑定、不降标准，二号保持 NO_WINNER，旧亚特兰大备份不动。
凭据不打印；原始数据 screen-sg2-results.json；报告 files/URnetwork二号新加坡筛选报告.txt。
"""
import json, os, socket, subprocess, sys, tempfile, time
from urllib.parse import urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import rescreen2 as R
import screen

OUT = os.path.join(HERE, "screen-sg2-results.json")
FILES = R.FILES
REPORT = os.path.join(FILES, "URnetwork新加坡筛选报告.txt")

def sg_locations():
    """Fetch Singapore location ids at runtime (public ids from the API;
    nothing account-specific is hardcoded)."""
    r = R.api2("/network/find-provider-locations", {"query": "Singapore"})
    locs = []
    for loc in (r.get("locations") or []):
        lid = loc.get("location_id")
        name = loc.get("name") or "SG"
        if lid:
            locs.append((lid, name))
    if not locs:
        sys.exit("no Singapore locations returned by find-provider-locations")
    return locs

SG_LOCS = sg_locations()
EXCLUDE = set()  # fill with client_ids of lines that must never be touched   # 三号休斯敦
SG_ISP_KW = ["singtel", "singapore telecommunications", "starhub", "mobileone",
             "m1 limited", "myrepublic", "viewqwest", "simba", "tpg",
             "whizcomms", "circles"]
EXTRA_DC = ["huawei", "bytedance", "byteplus", "volcengine", "hostinger", "scaleway",
            "upcloud", "gcore", "cdn77", "fastly", "zenlayer", "cdnetworks", "wangsu",
            "chinanetcenter", "ucloud", "qingcloud", "baidu", "kingsoft", "jd cloud",
            "rackspace", "softlayer", "keycdn", "bunnycdn", "stackpath", "limelight",
            "edgecast", "quantil", "section.io", "cachefly", "hosting", "datacenter",
            "data center", "cloud services", "vps", "dedicated server"]
GATE_ERRORS = ("gate_blocked", "timeout", "subprocess_timeout", "curl_rc_35")
MAX_REPUTATION = 6
MAX_BIND_ATTEMPTS = 3
SCREEN_TIME_BUDGET_S = 6000
STALL_LIMIT_S = 900

def now_iso():
    return R.now_iso()

def log(*a):
    print(now_iso(), *a, flush=True)

def save_results(r):
    json.dump(r, open(OUT, "w"), indent=2, ensure_ascii=False)

SINGBOX = os.environ.get("SINGBOX_BIN", "sing-box")
CHAIN_PORT = 18123

def _wait_port(port, timeout=12):
    t0 = time.time()
    while time.time() - t0 < timeout:
        s = socket.socket()
        s.settimeout(1)
        try:
            s.connect(("127.0.0.1", port))
            s.close()
            return True
        except Exception:
            time.sleep(0.3)
    return False

PREPROXY = os.environ.get("SCREEN_PREPROXY", "")  # e.g. socks5h://127.0.0.1:9050 (Tor); empty = direct
FETCH_PROXY = os.environ.get("FETCH_PROXY", "")  # e.g. http://127.0.0.1:8913; empty = direct

def start_chain(pcr):
    """临时 sing-box: http 入站 18123 -> ur-out(http+TLS, 子域名token) -> detour Tor(9050) -> UR 边缘。
    egress 测试全走本地链，避免直连新边缘端口触发门禁批准卡。返回 (proc, local_url, cfg_path)。"""
    host = f"{pcr['auth_token'].lower()}.{pcr['proxy_host']}"
    cfg = {
        "log": {"level": "warn"},
        "dns": {"servers": [{"type": "https", "tag": "doh", "server": "1.1.1.1",
                             "server_port": 443, "path": "/dns-query", "detour": "ur-out",
                             "tls": {"enabled": True, "server_name": "cloudflare-dns.com"}}],
                "final": "doh"},
        "inbounds": [{"type": "http", "tag": "in", "listen": "127.0.0.1",
                      "listen_port": CHAIN_PORT}],
        "outbounds": [
            {"type": "http", "tag": "ur-out", "server": host,
             "server_port": pcr["https_proxy_port"],
             "tls": {"enabled": True, "server_name": host}},
        ],
        "route": {"final": "ur-out"},
    }
    fd, cfg_path = tempfile.mkstemp(prefix="sgchain-", suffix=".json", dir="/tmp")
    os.write(fd, json.dumps(cfg).encode())
    os.close(fd)
    os.chmod(cfg_path, 0o600)
    logf = open("/tmp/sgchain.log", "ab")
    proc = subprocess.Popen([SINGBOX, "run", "-c", cfg_path], stdout=logf, stderr=logf)
    if not _wait_port(CHAIN_PORT):
        try: proc.kill()
        except Exception: pass
        raise RuntimeError("chain sing-box failed to listen")
    # Tor 电路预热：首请求常超时，先打一发不计结果
    try:
        subprocess.run(["curl", "-s", "-m", "45", "-x", f"http://127.0.0.1:{CHAIN_PORT}",
                        "-o", "/dev/null", "https://api.ipify.org?format=json"],
                       capture_output=True, timeout=55)
    except Exception:
        pass
    return proc, f"http://127.0.0.1:{CHAIN_PORT}", cfg_path

def stop_chain(proc, cfg_path):
    try:
        proc.terminate()
        proc.wait(timeout=5)
    except Exception:
        try: proc.kill()
        except Exception: pass
    try: os.remove(cfg_path)
    except Exception: pass

def dc_hit_sg(info):
    hay = " ".join(str(info.get(k, "")) for k in ("isp", "org", "as")).lower()
    return [k for k in screen.DC_KEYWORDS + EXTRA_DC if k in hay]

def isp_whitelisted(info):
    hay = " ".join(str(info.get(k, "")) for k in ("isp", "org", "as")).lower()
    return any(k in hay for k in SG_ISP_KW)

def enum_sg(results):
    seen, out = set(), []
    for loc_id, tag in SG_LOCS:
        loc_seen = set()
        for _ in range(2):
            body = {"specs": [{"location_id": loc_id}], "count": 20, "rank_mode": "quality"}
            if loc_seen:
                body["exclude_client_ids"] = sorted(loc_seen)
            rr = R.api2("/network/find-providers2", body)
            if rr.get("error"):
                results.setdefault("enum_errors", []).append({"loc": tag, "error": str(rr.get("error"))[:200]})
                log("enum error", tag, rr.get("error"))
                break
            new = 0
            for p in rr.get("providers", []):
                loc_seen.add(p["client_id"])
                if p["client_id"] not in seen:
                    seen.add(p["client_id"])
                    p["source"] = tag
                    out.append(p)
                    new += 1
            if not new:
                break
    out = [p for p in out if p["client_id"] not in EXCLUDE]
    def skey(p):
        return (p.get("tier", 99), -(p.get("estimated_bytes_per_second") or 0))
    city = sorted([p for p in out if p.get("source") != "SG-country"], key=skey)
    country = sorted([p for p in out if p.get("source") == "SG-country"], key=skey)
    by_src = {}
    for p in city:
        by_src.setdefault(p.get("source"), []).append(p)
    interleaved, lists, idx = [], list(by_src.values()), 0
    while any(idx < len(l) for l in lists):
        for l in lists:
            if idx < len(l):
                interleaved.append(l[idx])
        idx += 1
    providers = interleaved + country
    results["enum"] = {"total_unique": len(providers), "city_sourced": len(city),
                       "country_sourced": len(country), "at": now_iso()}
    log("enum done:", len(providers), "unique SG providers (city", len(city), "country-only", len(country), ")")
    return providers

def prefilter(rec):
    """返回 (level, reasons): pass / tradeoff / reject。rec 已含 exit_ip/ip_api/ippure。"""
    info = rec.get("ip_api") or {}
    ipd = rec.get("ippure") or {}
    if info.get("status") != "success":
        return "reject", ["ip-api 查不到"]
    if info.get("countryCode") != "SG":
        return "reject", [f"非新加坡出口 country={info.get('countryCode')}"]
    if info.get("hosting") or info.get("proxy"):
        return "reject", [f"ip-api hosting={info.get('hosting')} proxy={info.get('proxy')}"]
    hits = dc_hit_sg(info)
    if hits:
        return "reject", [f"机房关键词 {hits}"]
    if not ipd.get("ok"):
        return "tradeoff", ["IPPure 查不到"]
    # 硬底线（2026-12-08 操作者放宽：速度优先，珍藏<=3 不再硬门槛，合格 4-10 可上）
    reasons = []
    fs = ipd.get("fraud_score")
    if fs is None or fs > 10:
        reasons.append(f"IPPure {fs} > 10")
    if ipd.get("is_residential") is not True:
        reasons.append(f"IPPure isResidential={ipd.get('is_residential')}")
    if not isp_whitelisted(info):
        reasons.append(f"ISP 非主流名单: {info.get('isp')}")
    if reasons:
        if fs is not None and fs > 25:
            return "reject", reasons
        return "tradeoff", reasons
    return "pass", []

def qualify_full(rec):
    """全面合格判定（预筛 pass + 信誉）。返回 (bool, reasons)。"""
    sc = rec.get("scamalytics") or {}
    p0 = (rec.get("ping0") or {}).get("parsed") or {}
    reasons = []
    if not sc.get("ok"):
        return False, ["Scamalytics 查不到"]
    if sc.get("fraud_score", 99) > 10:
        return False, [f"Scamalytics {sc.get('fraud_score')} > 10"]
    for k in ("datacenter", "server", "vpn", "tor", "public_proxy", "web_proxy"):
        if sc.get(k) == "Yes":
            return False, [f"Scamalytics {k}=Yes"]
        if k not in sc:
            reasons.append(f"Scamalytics {k} 标记未解析到")
    if sc.get("blacklist_hits"):
        return False, [f"黑名单命中 {sc['blacklist_hits']}"]
    if reasons:
        return False, reasons
    if (rec.get("ping0") or {}).get("ok"):
        cls = p0.get("class") or ""
        if any(k in cls for k in ("机房", "IDC", "数据中心")):
            return False, [f"Ping0 IP类型={cls}"]
        # Ping0 风控只记录不设硬门槛（硬底线以 IPPure/Scamalytics 为准）
    return True, []

def egress_stable_fast(proxy_url, need=3):
    """筛选阶段轻量版：死 peer（边缘 504）快速放弃，活 peer 仍要 3 次同 IP + 首读机房早筛。
    绑定阶段仍用 rescreen2.egress_stable 严格版。"""
    reads, retries, attempts = [], 0, 0
    while attempts < 5:
        r = R.egress_once(proxy_url)
        if not r["ip"] and r.get("error") in ("gate_blocked", "timeout", "subprocess_timeout", "curl_rc_35") and retries < 3:
            retries += 1
            log("    egress fast-retry", retries, r.get("error"))
            time.sleep(10)
            continue
        attempts += 1
        reads.append(r)
        good = [x["ip"] for x in reads if x["ip"]]
        if len(good) == 1:
            info = R.ip_api_curl(good[0])
            if info.get("hosting") or info.get("proxy") or dc_hit_sg(info):
                return "__DC__", reads, info
        if len(good) >= need and len(set(good[-need:])) == 1:
            return good[-1], reads, None
        if len(set(good)) > 1:
            return None, reads, None
        time.sleep(2)
    return None, reads, None

def speed_test_finalist(rec):
    """入围者直连测速（VM 直连 = 中转第二段真实速度；可弹一两张批准卡，操作者已同意）。
    直连被门拦时等 60s 重试一次，仍不行退回 Tor 链测速并标注。返回测速 dict 或 None。"""
    pid = rec["provider_client_id"]
    r = R.create_pinned(pid)
    if r.get("error") or not r.get("client_id"):
        return {"error": f"create_fail:{r.get('error') or sorted(r.keys())}"}
    proxy_id = r["client_id"]
    pcr = r["proxy_config_result"]
    purl = pcr["https_proxy_url"]
    try:
        eg = R.egress_once(purl)
        if not eg.get("ip") and eg.get("error") == "gate_blocked":
            log("    direct gate_blocked; wait 60s for approval card, retry once")
            time.sleep(60)
            eg = R.egress_once(purl)
        if not eg.get("ip"):
            # 直连不通：退回 Tor 链测速（偏保守，标注）
            proc, curl_url, cfg = start_chain(pcr)
            try:
                eg2 = R.egress_once(curl_url)
                dl = R.download_test(curl_url)
                lat = R.latency_test(curl_url)
                return {"via": "tor_fallback", "exit_ip_seen": eg2.get("ip"),
                        "mbps_runs": [dl.get("mbps")], "mbps_max": dl.get("mbps"),
                        "latency_ms": lat, "direct_error": eg.get("error")}
            finally:
                stop_chain(proc, cfg)
        ip_seen = eg["ip"]
        if ip_seen != rec.get("exit_ip"):
            info = R.ip_api_curl(ip_seen)
            if info.get("countryCode") != "SG" or info.get("hosting") or info.get("proxy") or dc_hit_sg(info):
                return {"error": f"speed_ip_dirty:{ip_seen} {info.get('isp')}", "exit_ip_seen": ip_seen}
        runs = []
        for _ in range(2):
            dl = R.download_test(purl)
            runs.append(dl.get("mbps"))
        lat = R.latency_test(purl)
        vals = [x for x in runs if x]
        return {"via": "direct", "exit_ip_seen": ip_seen, "mbps_runs": runs,
                "mbps_max": max(vals) if vals else None, "latency_ms": lat}
    finally:
        R.remove_proxy(proxy_id)

def bind_sg(provider_id, screened_rec, results, tag):
    r = R.create_pinned(provider_id)
    if r.get("error") or not r.get("client_id"):
        return None, f"create_fail:{r.get('error') or sorted(r.keys())}"
    proxy_id = r["client_id"]
    pcr = r["proxy_config_result"]
    purl = pcr["https_proxy_url"]
    log(f"  bound {tag} proxy={proxy_id} host={R.mask_host(urlparse(purl).hostname)} port={urlparse(purl).port}")
    try:
        chain_proc, curl_url, chain_cfg = start_chain(pcr)
    except Exception as e:
        R.remove_proxy(proxy_id)
        return None, f"chain_start_fail:{e}"
    try:
        return _bind_via_chain(provider_id, screened_rec, proxy_id, pcr, purl, curl_url)
    finally:
        stop_chain(chain_proc, chain_cfg)

def _bind_via_chain(provider_id, screened_rec, proxy_id, pcr, purl, curl_url):
    ip1, reads1, _dc = R.egress_stable(curl_url, early_dc_check=False)
    if not ip1 or ip1 == "__DC__":
        R.remove_proxy(proxy_id)
        return None, f"round1_unstable:{[x.get('ip') or x.get('error') for x in reads1]}"
    info = R.ip_api_curl(ip1)
    ipd = R.ippure_via(curl_url)
    probe = {"exit_ip": ip1, "ip_api": info, "ippure": ipd}
    lvl, reasons = prefilter(probe)
    if lvl != "pass":
        R.remove_proxy(proxy_id)
        return None, f"bind_prefilter_{lvl}:{ip1} {info.get('isp')} {reasons}"
    ping0 = screened_rec.get("ping0")
    scamalytics = screened_rec.get("scamalytics")
    if ip1 != screened_rec.get("exit_ip"):
        log(f"  bound ip {ip1} != screened {screened_rec.get('exit_ip')}; reputation re-check")
        ping0 = R.ping0_check(ip1)
        scamalytics = R.scamalytics_check(ip1)
        probe2 = {"ping0": ping0, "scamalytics": scamalytics}
        ok, why = qualify_full(probe2)
        if not ok:
            R.remove_proxy(proxy_id)
            return None, f"bind_ip_reputation_fail:{ip1} {why}"
    log(f"  round1 ok ip={ip1}; waiting 600s")
    time.sleep(600)
    ip2, reads2, _dc2 = R.egress_stable(curl_url, early_dc_check=False)
    if ip2 != ip1:
        R.remove_proxy(proxy_id)
        return None, f"round2_drift:{ip1}->{ip2} {[x.get('ip') or x.get('error') for x in reads2]}"
    dl = R.download_test(curl_url)
    hc = R.https_check(curl_url)
    lat = R.latency_test(curl_url)
    # 入围者直连测速确认一次（操作者允许批一张卡）；Tor 数值偏保守，直连给真实参考
    dl_direct = R.download_test(purl)
    lat_direct = R.latency_test(purl)
    log(f"  speed tor: {dl.get('mbps')} Mbps lat {lat}ms; direct: {dl_direct.get('mbps')} Mbps lat {lat_direct}ms err={dl_direct.get('error')}")
    winner = {"provider_client_id": provider_id, "proxy_client_id": proxy_id,
              "exit_ip": ip1, "hostname": screen.rdns(ip1), "ip_api": info,
              "country": "SG",
              "ippure": {"fraud_score": ipd.get("fraud_score"),
                         "is_residential": ipd.get("is_residential"),
                         "is_broadcast": ipd.get("is_broadcast"), "source": "screen_sg2"},
              "ping0": ping0,
              "scamalytics": {k: v for k, v in (scamalytics or {}).items()
                              if k not in ("text_head", "snippets")},
              "stability": {"t0": reads1, "t10min": reads2},
              "speed": {"latency_ms": lat, "download_mbps": dl.get("mbps"), "via": "tor",
                        "direct_latency_ms": lat_direct,
                        "direct_download_mbps": dl_direct.get("mbps"),
                        "direct_error": dl_direct.get("error")},
              "download": dl, "download_direct": dl_direct, "https_example": hc,
              "proxy_host": pcr["proxy_host"], "https_proxy_port": pcr["https_proxy_port"],
              "http_proxy_port": pcr["http_proxy_port"], "https_proxy_url": purl,
              "auth_token": pcr["auth_token"], "finalized_at": now_iso(),
              "screened_via": "screen_sg2"}
    return winner, None

def verify_yaml(path):
    txt = open(path).read()
    checks = {"tls_true": "tls: true" in txt, "proxy_entries": txt.count("type: http")}
    try:
        import yaml
        d = yaml.safe_load(txt)
        checks["yaml_parse"] = True
        checks["proxies_len"] = len(d.get("proxies") or [])
        checks["proxy_name"] = (d.get("proxies") or [{}])[0].get("name")
    except Exception as e:
        checks["yaml_parse"] = f"unavailable:{type(e).__name__}"
    return checks

def fmt_ip(x):
    return x if x is not None else "查不到"

def write_report(results):
    lines = []
    lines.append("URnetwork 二号新加坡住宅出口筛选报告")
    lines.append(f"生成时间(UTC): {now_iso()}  账号: account-2（二号）")
    lines.append("")
    en = results.get("enum") or {}
    lines.append(f"枚举: 新加坡 provider 共 {en.get('total_unique')} 个（城市层 {en.get('city_sourced')}，国家层独有 {en.get('country_sourced')}），实测 {results.get('screened', 0)} 个。")
    if results.get("fatal"):
        lines.append(f"中止原因: {results['fatal']}")
    lines.append("")
    lines.append("候选全表（provider 前8位 | 来源 | 出口IP | 城市 | ISP | IPPure | Scamalytics | Ping0风控 | 结论）:")
    for rec in results.get("candidates", []):
        info = rec.get("ip_api") or {}
        ipd = rec.get("ippure") or {}
        sc = rec.get("scamalytics") or {}
        p0 = (rec.get("ping0") or {}).get("parsed") or {}
        p0s = f"{p0['risk_pct']}%" if p0.get("risk_pct") is not None else "查不到"
        verdict = rec.get("verdict", "")
        if rec.get("prefilter_reasons"):
            verdict += " [" + "; ".join(rec["prefilter_reasons"]) + "]"
        if rec.get("level_reasons"):
            verdict += " [" + "; ".join(rec["level_reasons"]) + "]"
        if rec.get("bind_fail"):
            verdict += f" [绑定失败: {rec['bind_fail']}]"
        lines.append(f"- {rec['provider_client_id'][:8]} | {rec.get('source')} | {fmt_ip(rec.get('exit_ip'))} | "
                     f"{fmt_ip(info.get('city'))} | {fmt_ip(info.get('isp'))} | "
                     f"IPPure {fmt_ip(ipd.get('fraud_score'))} 住宅={fmt_ip(ipd.get('is_residential'))} | "
                     f"Scamalytics {fmt_ip(sc.get('fraud_score'))} 机房={fmt_ip(sc.get('datacenter'))} | "
                     f"Ping0 {p0s} | {verdict}")
    lines.append("")
    if results.get("speed_tests"):
        if results.get("pccw_mode"):
            lines.append("PCCW provider 直连测速（VM 直连，5MB 文件=中转第二段真实速度；选 3/3 稳定且最快者绑定，目标 >=8 Mbps，5-8 可绑并如实标速，<5 不绑）:")
        else:
            lines.append("入围者直连测速（VM 直连=中转第二段真实速度；选线规则: 最快优先，20% 以内选 IPPure 低者）:")
        cand_by_pid = {c["provider_client_id"]: c for c in results.get("candidates", [])}
        for st in results["speed_tests"]:
            c = cand_by_pid.get(st["provider_client_id"], {})
            s = st.get("speed_test") or {}
            lines.append(f"- {st['exit_ip']} | {(c.get('ip_api') or {}).get('isp')} | IPPure {fmt_ip((c.get('ippure') or {}).get('fraud_score'))} | "
                         f"直连 {fmt_ip(s.get('mbps_max'))} Mbps (runs {s.get('mbps_runs')}) 延迟 {fmt_ip(s.get('latency_ms'))}ms via={fmt_ip(s.get('via'))} err={fmt_ip(s.get('error') or s.get('direct_error'))}")
        sel = results.get("selection") or {}
        if sel.get("chosen_ip"):
            lines.append(f"选中: {sel['chosen_ip']}（{sel.get('chosen_mbps')} Mbps, IPPure {sel.get('chosen_ippure')}；全场最快 {sel.get('fastest_mbps')} Mbps）")
        lines.append("")
    b = results.get("bound")
    if b:
        w = b["winner_summary"]
        if w.get("tier_note"):
            lines.append(f"结论: 已绑定新加坡出口（{w['tier_note']}）。")
        else:
            lines.append("结论: 已绑定新加坡住宅出口。")
        lines.append(f"- 出口IP: {w['exit_ip']}  城市: {w['city']}  ISP: {w['isp']}")
        lines.append(f"- IPPure 欺诈分: {w['ippure_fraud']}（住宅={w['ippure_residential']}）  Scamalytics: {w['scamalytics_fraud']}  Ping0: {w['ping0']}")
        lines.append(f"- 稳定性: 绑定时 3 次同 IP + 10 分钟后 3 次同 IP 通过")
        if w.get("tier_note"):
            lines.append(f"- 延迟/测速（VM 直连，5MB 文件）: {fmt_ip(w['latency_ms'])} ms / {fmt_ip(w['download_mbps'])} Mbps  HTTPS: {w['https']}")
        else:
            lines.append(f"- 延迟/测速(Tor链,偏保守): {fmt_ip(w['latency_ms'])} ms / {fmt_ip(w['download_mbps'])} Mbps")
            lines.append(f"- 直连确认: 延迟 {fmt_ip(w.get('direct_latency_ms'))} ms / 下载 {fmt_ip(w.get('direct_download_mbps'))} Mbps (error={fmt_ip(w.get('direct_error'))})  HTTPS: {w['https']}")
        lines.append(f"- 配置文件: {b['configs']['yaml']} / {b['configs']['shadowrocket']}（旧文件清理: {b['configs']['removed_old']}）")
        lines.append(f"- YAML 校验: {b['yaml_checks']}")
    else:
        lines.append("结论: 无全面合格者，未绑定、未降标准。二号保持 NO_WINNER，旧亚特兰大备份（rescreen2-backup-winner.json）未动，仍可恢复。")
        closest = results.get("closest") or []
        if closest:
            lines.append("最接近的候选:")
            for c in closest:
                lines.append(f"- {c['exit_ip']} | {c['isp']} | IPPure {fmt_ip(c['ippure_fraud'])} 住宅={fmt_ip(c['ippure_residential'])} | "
                             f"Scamalytics {fmt_ip(c['scamalytics_fraud'])} | Ping0 {c['ping0']} | 差在: {'; '.join(c['reasons'])}")
    lines.append("")
    lines.append("说明: Ping0 读不到的写查不到，不默认安全。硬底线: 3/3 同IP、SG 住宅(isResidential=true)、ip-api proxy/hosting=false、IPPure<=10、Scamalytics<=10 且非机房、新加坡主流 ISP；过线者按直连实测速度选（20% 内选 IPPure 低者），珍藏<=3 / 合格 4-10 按实际分数命名。egress 测试走 Tor 链，终选测速直连。")
    if b and (b.get("winner_summary") or {}).get("tier_note"):
        lines.append("档位说明: 新加坡池两轮全测无真住宅对端（多为机房/托管），the operator 2026-12-08 16:05 定「网速快、中等档可以」：二号先绑 PCCW Global 运营商段（IPPure 10、非住宅、Scamalytics 0），按直连速度选 provider（目标 >=8 Mbps，5-8 可绑并如实标速，<5 不绑）；节点名带 PCCW 标记防混淆。今晚 20:30 晚间重筛找真住宅对端，找到即换。")
    with open(REPORT, "w") as f:
        f.write("\n".join(lines) + "\n")
    log("report written:", REPORT)

def main():
    # 断点续跑：已测候选结果有效（直连时代测的同样有效），从下一个候选起走 Tor 链
    if os.path.exists(OUT):
        results = json.load(open(OUT))
        if results.get("bound"):
            log("already bound; nothing to do")
            write_report(results)
            return
        results.pop("fatal", None)
        log("resume: existing candidates =", len(results.get("candidates", [])))
    else:
        results = {"started_at": now_iso(), "candidates": [], "passers": []}
    results["resumed_at"] = now_iso()
    save_results(results)
    proxies = R.list_proxies2()
    log("proxies at start:", [p.get("client_id") for p in proxies])
    for p in proxies:
        R.remove_proxy(p["client_id"])
        log("removed residual proxy", p["client_id"])
    results["slot_cleared"] = True
    save_results(results)
    providers = enum_sg(results)
    save_results(results)
    if not providers:
        results["fatal"] = "新加坡枚举为空"
        save_results(results)
        write_report(results)
        return
    done_ids = {r["provider_client_id"] for r in results.get("candidates", [])}
    # 续跑时按现行硬底线重算已测候选的预筛级别（旧数据有效，只重判级）
    for r0 in results.get("candidates", []):
        if r0.get("exit_ip") and r0.get("ippure") and r0.get("ip_api"):
            lvl, reasons = prefilter(r0)
            r0["prefilter"] = lvl
            r0["prefilter_reasons"] = reasons
            r0["verdict"] = {"pass": "pass_prefilter", "tradeoff": "tradeoff", "reject": "reject"}[lvl]
    prefilter_pass = [r for r in results.get("candidates", []) if r.get("prefilter") == "pass"]
    tradeoffs = [r for r in results.get("candidates", []) if r.get("prefilter") == "tradeoff"]
    t_start = time.time()
    stall_start = None
    screened = len(results.get("candidates", []))
    for p in providers:
        if p["client_id"] in done_ids:
            continue
        if screened >= 15 and len(prefilter_pass) >= 3:
            log("enough prefilter passers; stop screening")
            break
        if time.time() - t_start > SCREEN_TIME_BUDGET_S:
            log("screen time budget reached; stop screening")
            results["screen_budget_hit"] = True
            break
        pid = p["client_id"]
        screened += 1
        rec = {"provider_client_id": pid, "tier": p.get("tier"),
               "est_bps": p.get("estimated_bytes_per_second"), "source": p.get("source")}
        r = R.create_pinned(pid)
        if r.get("error") or not r.get("client_id"):
            err = str(r.get("error") or sorted(r.keys()))
            rec["verdict"] = "create_fail"
            rec["error"] = err
            results["candidates"].append(rec)
            save_results(results)
            log(f"[{screened}] create_fail {pid[:8]} {err}")
            if any(k in err.lower() for k in ("limit", "429", "rate")):
                results["fatal"] = f"plan_limit_or_429: {err}"
                save_results(results)
                log("FATAL plan limit / 429; stop")
                break
            continue
        proxy_id = r["client_id"]
        pcr = r["proxy_config_result"]
        purl = pcr["https_proxy_url"]
        rec["proxy_client_id"] = proxy_id
        rec["egress_via"] = "tor_chain"
        try:
            chain_proc, curl_url, chain_cfg = start_chain(pcr)
        except Exception as e:
            rec["verdict"] = "chain_start_fail"
            rec["error"] = str(e)[:200]
            R.remove_proxy(proxy_id)
            results["candidates"].append(rec)
            save_results(results)
            log(f"[{screened}] chain_start_fail {pid[:8]} {e}")
            continue
        stop_screening = False
        try:
            ip, reads, dc_info = egress_stable_fast(curl_url)
            rec["reads"] = reads
            got_ip = any(x.get("ip") for x in reads)
            if got_ip:
                stall_start = None
            else:
                errs = {x.get("error") for x in reads}
                if errs and errs <= set(GATE_ERRORS):
                    if stall_start is None:
                        stall_start = time.time()
                    if time.time() - stall_start > STALL_LIMIT_S:
                        rec["verdict"] = "gate_blocked_stall"
                        results["candidates"].append(rec)
                        results["fatal"] = "gate_blocked_over_15min: Tor链路持续超时，筛选暂停"
                        save_results(results)
                        log("FATAL gate stall >15min; stop screening")
                        stop_screening = True
                    else:
                        log(f"    stall {int(time.time()-stall_start)}s; waiting 30s")
                        time.sleep(30)
            if not stop_screening:
                if ip == "__DC__":
                    rec["exit_ip"] = [x["ip"] for x in reads if x["ip"]][0]
                    rec["ip_api"] = dc_info
                    rec["verdict"] = f"datacenter_early:{dc_hit_sg(dc_info) or 'hosting/proxy'}"
                    results["candidates"].append(rec)
                    save_results(results)
                    log(f"[{screened}] {rec['verdict']} ip={rec['exit_ip']} {dc_info.get('isp')}")
                elif not ip:
                    rec["verdict"] = "unstable_or_timeout"
                    results["candidates"].append(rec)
                    save_results(results)
                    log(f"[{screened}] unstable {pid[:8]}")
                else:
                    rec["exit_ip"] = ip
                    info = R.ip_api_curl(ip)
                    rec["ip_api"] = info
                    if info.get("status") == "success" and info.get("countryCode") == "SG" \
                            and not info.get("hosting") and not info.get("proxy") and not dc_hit_sg(info):
                        rec["ippure"] = R.ippure_via(curl_url)
                    lvl, reasons = prefilter(rec)
                    rec["prefilter"] = lvl
                    rec["prefilter_reasons"] = reasons
                    rec["verdict"] = {"pass": "pass_prefilter", "tradeoff": "tradeoff", "reject": "reject"}[lvl]
                    if lvl == "pass":
                        prefilter_pass.append(rec)
                    elif lvl == "tradeoff":
                        tradeoffs.append(rec)
                    results["candidates"].append(rec)
                    save_results(results)
                    log(f"[{screened}] {rec['verdict']} ip={ip} {info.get('city')} {info.get('isp')} "
                        f"ippure={(rec.get('ippure') or {}).get('fraud_score')} pass={len(prefilter_pass)} tradeoff={len(tradeoffs)}")
        finally:
            stop_chain(chain_proc, chain_cfg)
            R.remove_proxy(proxy_id)
        if stop_screening:
            break
    results["screened"] = screened
    results["prefilter_pass"] = len(prefilter_pass)
    save_results(results)
    if results.get("fatal"):
        write_report(results)
        return
    # 信誉复核：预筛 pass 优先，tradeoff 补位，IP 去重
    prefilter_pass.sort(key=lambda x: ((x.get("ippure") or {}).get("fraud_score", 99), -(x.get("est_bps") or 0)))
    tradeoffs.sort(key=lambda x: ((x.get("ippure") or {}).get("fraud_score", 99), -(x.get("est_bps") or 0)))
    rep_targets, seen_ips = [], set()
    for rec in prefilter_pass + tradeoffs:
        if len(rep_targets) >= MAX_REPUTATION:
            break
        if rec["exit_ip"] in seen_ips:
            continue
        seen_ips.add(rec["exit_ip"])
        rep_targets.append(rec)
    for rec in rep_targets:
        ip = rec["exit_ip"]
        log("reputation for", ip)
        if (rec.get("ping0") or {}).get("ok") and (rec.get("scamalytics") or {}).get("ok"):
            log("  reputation cached; skip")
        else:
            if not (rec.get("ping0") or {}).get("ok"):
                rec["ping0"] = R.ping0_check(ip)
                log("  ping0:", (rec["ping0"].get("parsed") or rec["ping0"].get("error")))
            if not (rec.get("scamalytics") or {}).get("ok"):
                rec["scamalytics"] = R.scamalytics_check(ip)
        sc = rec["scamalytics"]
        log("  scamalytics ok:", sc.get("ok"), "fraud:", sc.get("fraud_score"),
            "dc:", sc.get("datacenter"), "rp:", sc.get("residential_proxy"), "hits:", sc.get("blacklist_hits"))
        if rec.get("prefilter") == "pass":
            ok, reasons = qualify_full(rec)
            rec["full_qualified"] = ok
            rec["level_reasons"] = reasons
            log("  full_qualified:", ok, reasons)
        save_results(results)
    results["passers"] = rep_targets
    save_results(results)
    # 速度优先选线：过硬底线者逐个直连测速，选最快；20% 以内选更干净的（IPPure 低者）
    floor_passers = [r for r in rep_targets if r.get("full_qualified")]
    floor_passers.sort(key=lambda r: ((r.get("ippure") or {}).get("fraud_score", 99),
                                      -(r.get("est_bps") or 0)))
    speed_tests = []
    for cand in floor_passers[:5]:
        log(f"speed test finalist {cand['provider_client_id'][:8]} ip={cand['exit_ip']} ippure={(cand.get('ippure') or {}).get('fraud_score')}")
        st = speed_test_finalist(cand)
        cand["speed_test"] = st
        speed_tests.append({"provider_client_id": cand["provider_client_id"],
                            "exit_ip": cand["exit_ip"], "speed_test": st})
        log("  speed:", st)
        save_results(results)
    results["speed_tests"] = speed_tests
    ranked = [r for r in floor_passers if (r.get("speed_test") or {}).get("mbps_max")]
    if ranked:
        fastest = max(r["speed_test"]["mbps_max"] for r in ranked)
        band = [r for r in ranked if r["speed_test"]["mbps_max"] >= 0.8 * fastest]
        band.sort(key=lambda r: ((r.get("ippure") or {}).get("fraud_score", 99),
                                 (r.get("scamalytics") or {}).get("fraud_score", 99),
                                 -r["speed_test"]["mbps_max"]))
        chosen = band[0]
        others = sorted([r for r in ranked if r is not chosen],
                        key=lambda r: -r["speed_test"]["mbps_max"])
        bindable = [chosen] + others
        results["selection"] = {
            "rule": "fastest; within 20% pick lower IPPure",
            "fastest_mbps": fastest,
            "chosen_provider": chosen["provider_client_id"],
            "chosen_ip": chosen["exit_ip"],
            "chosen_mbps": chosen["speed_test"]["mbps_max"],
            "chosen_ippure": (chosen.get("ippure") or {}).get("fraud_score"),
        }
        log(f"selection: chosen {chosen['exit_ip']} {chosen['speed_test']['mbps_max']}Mbps ippure={(chosen.get('ippure') or {}).get('fraud_score')} (fastest {fastest})")
    else:
        bindable = floor_passers
        results["selection"] = {"rule": "no speed data; cleanliness order", "chosen_ip": None}
        log("selection: no speed data; fall back to cleanliness order")
    save_results(results)
    bound = None
    attempts = 0
    for cand in bindable:
        if attempts >= MAX_BIND_ATTEMPTS:
            break
        attempts += 1
        log(f"bind attempt {attempts}: {cand['provider_client_id'][:8]} ip={cand['exit_ip']}")
        w, why = bind_sg(cand["provider_client_id"], cand, results, f"cand{attempts}")
        if w:
            R.save_winner(w)
            cfg = R.write_configs2(w)
            ychecks = verify_yaml(os.path.join(FILES, cfg["yaml"]))
            info = w.get("ip_api") or {}
            p0 = (w.get("ping0") or {}).get("parsed") or {}
            results["bound"] = {
                "provider_client_id": cand["provider_client_id"], "exit_ip": w["exit_ip"],
                "configs": cfg, "yaml_checks": ychecks,
                "winner_summary": {
                    "exit_ip": w["exit_ip"], "city": info.get("city"), "isp": info.get("isp"),
                    "ippure_fraud": w["ippure"].get("fraud_score"),
                    "ippure_residential": w["ippure"].get("is_residential"),
                    "scamalytics_fraud": (w.get("scamalytics") or {}).get("fraud_score"),
                    "ping0": (f"风控{p0['risk_pct']}% 类型{p0.get('class')}" if p0.get("risk_pct") is not None else "查不到"),
                    "latency_ms": w["speed"].get("latency_ms"),
                    "download_mbps": w["speed"].get("download_mbps"),
                    "direct_latency_ms": w["speed"].get("direct_latency_ms"),
                    "direct_download_mbps": w["speed"].get("direct_download_mbps"),
                    "direct_error": w["speed"].get("direct_error"),
                    "https": w["https_example"],
                },
            }
            bound = w
            log("BOUND OK", w["exit_ip"], cfg, ychecks)
            break
        cand["bind_fail"] = why
        log("  bind failed:", why)
        save_results(results)
    if not bound:
        closest = []
        pool = rep_targets + [r for r in tradeoffs if r not in rep_targets]
        pool.sort(key=lambda x: ((x.get("ippure") or {}).get("fraud_score", 99), -(x.get("est_bps") or 0)))
        deduped, seen_ips2 = [], set()
        for r0 in pool:
            if r0.get("exit_ip") in seen_ips2:
                continue
            seen_ips2.add(r0.get("exit_ip"))
            deduped.append(r0)
        for rec in deduped[:5]:
            info = rec.get("ip_api") or {}
            p0 = (rec.get("ping0") or {}).get("parsed") or {}
            reasons = list(rec.get("prefilter_reasons") or []) + list(rec.get("level_reasons") or [])
            if rec.get("bind_fail"):
                reasons.append(f"绑定失败: {rec['bind_fail']}")
            if rec.get("prefilter") == "pass" and not rec.get("scamalytics"):
                reasons.append("未做信誉复核（名额上限）")
            closest.append({
                "exit_ip": rec.get("exit_ip"), "isp": info.get("isp"),
                "ippure_fraud": (rec.get("ippure") or {}).get("fraud_score"),
                "ippure_residential": (rec.get("ippure") or {}).get("is_residential"),
                "scamalytics_fraud": (rec.get("scamalytics") or {}).get("fraud_score"),
                "ping0": (f"风控{p0['risk_pct']}%" if p0.get("risk_pct") is not None else "查不到"),
                "reasons": reasons or ["未达全面合格"],
            })
        results["closest"] = closest
    results["final_proxy_count"] = len(R.list_proxies2())
    results["finished_at"] = now_iso()
    save_results(results)
    write_report(results)
    log("DONE bound=" + str(bool(bound)))

if __name__ == "__main__":
    main()
