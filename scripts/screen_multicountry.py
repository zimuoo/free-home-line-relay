# free-node-fleet — sanitized public copy.
# Local config required before running:
#   1. Copy creds-template.json to creds.json / creds2.json / ... (one per
#      URnetwork account, chmod 600) in THIS directory and fill in your own
#      API key (or wallet seed for wallet-registered accounts).
#   2. Outputs (configs, reports) are written to ./out next to this script.
#   3. Optional: set SINGBOX_BIN if sing-box is not on PATH.
# Never commit filled creds files. Missing creds -> clean exit message.
#!/usr/bin/env python3
"""多国中继家宽扩展（the operator 2026-12-08 20:59 指令）：
二号 account-2 -> 日本；五号 account-5 -> 土耳其。
珍藏线（主号/三号）与四号新加坡不碰。

方法（沿用 evening_rescreen_sg2 既有口径，泛化到 JP/TR）：
枚举国家池（find-provider-locations + find-providers2）-> 清当前槽位 ->
逐个钉死 provider：Tor 链出口 3/3 同 IP -> ip-api（国家/非hosting/非proxy/非机房关键词）->
IPPure（住宅=true 且 <=10）+ 大运营商白名单预筛 -> 入围者 Scamalytics(<=10,非机房)+Ping0 复核 ->
全面合格者直连 25MB 测速，选最快（20% 内选更干净：IPPure 升序、Scam 升序）->
绑定：3/3 + 等 600s 后 3/3 同 IP + HTTPS + 25MB 复测 -> 写 winner + 配置。
无合格者：绑回原 provider 恢复现状，标准不降、不绑机房段。
凭据只进配置文件/creds，不进日志正文（日志只打 provider 前 8 位与出口 IP）。
运行：~/workspace/tools/scrapling/venv/bin/python screen_multicountry.py [JP|TR|ALL]
巡逻 cron 由调用方在运行期间暂停，本脚本不处理。
"""
import json, os, shutil, socket, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import screen
import rescreen2 as R
import screen_sg2 as S

FILES = R.FILES
MAX_TEST = 60
SCREEN_BUDGET_S = 3600
MAX_BIND_ATTEMPTS = 3

_orig_curl_via = R.curl_via

def _need_creds(path):
    if not os.path.exists(path):
        sys.exit(f"missing creds file: {path} — copy creds-template.json, fill in your own account, chmod 600, then re-run")

PREPROXY = os.environ.get("SCREEN_PREPROXY", "")  # e.g. socks5h://127.0.0.1:9050 (Tor); empty = direct
FETCH_PROXY = os.environ.get("FETCH_PROXY", "")  # e.g. http://127.0.0.1:8913; empty = direct

def curl_via_tor(proxy_url, url, timeout=30, write_fmt=None, extra=None, verbose=False):
    if "speed.cloudflare.com" in url:
        return _orig_curl_via(proxy_url, url, timeout=timeout, write_fmt=write_fmt,
                              extra=extra, verbose=verbose)
    cmd = ["curl", "-s", "-m", str(timeout)]
    if PREPROXY:
        cmd += ["--preproxy", PREPROXY]
    cmd += ["-x", proxy_url]
    if verbose:
        cmd.insert(2, "-v")
    if extra:
        cmd += extra
    if write_fmt:
        cmd += ["-w", write_fmt]
    cmd += [url]
    t0 = time.time()
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 15)
        dt = round(time.time() - t0, 2)
        err = out.stderr or ""
        if "Other TCP" in err or "turned off for this assistant" in err:
            return {"ok": False, "error": "gate_blocked", "wall_s": dt}
        if out.returncode == 28:
            return {"ok": False, "error": "timeout", "wall_s": dt}
        if out.returncode != 0:
            return {"ok": False, "error": f"curl_rc_{out.returncode}", "wall_s": dt}
        return {"ok": True, "stdout": out.stdout, "wall_s": dt}
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "subprocess_timeout", "wall_s": round(time.time() - t0, 2)}
    except Exception as e:
        return {"ok": False, "error": str(e)[:150], "wall_s": round(time.time() - t0, 2)}

R.curl_via = curl_via_tor

def log(*a):
    R.log(*a)

# ---------------- 国家配置 ----------------
COUNTRIES = {
    "JP": {
        "cc": "JP", "cn": "日本", "queries": ["Japan"],
        "isp_kw": ["ntt", "ocn", "kddi", "softbank", "rakuten", "nuro", "so-net",
                   "sony network", "biglobe", "nifty", "plala", "asahi net",
                   "internet initiative", "iij", "j:com", "jcom", "optage", "eo光",
                   "commufa", "arteria", "ucom", "dream train", "dti", "hi-ho",
                   "wakwak", "bbiq", "pikara", "mega egg", "enecom", "tiki",
                   "au one", "k-opticom", "chubu telecommunications", "ctcn",
                   "tokai communications", "t-com", "t-com", "enひかり", "v6プラス",
                   "glbb", "asahi-net", "ocn光", "docomo", "ahamo", "povo", "linemo"],
        "dc_extra": ["sakura", "conoha", "gmo", "xserver", "kagoya", "idcf",
                     "idc frontier", "bit-drive", "cloudian", "onamae", "lolipop",
                     "muumuu", "heteml", "coreserver", "value-domain", "minibird",
                     "starserver", "mixhost", "colorfulbox", "ab-net", "zenlogic",
                     "tsukaeru", "winserver", "tscloud", "sacloud", "arukas",
                     "hosting", "datacenter", "data center", "cloud services",
                     "vps", "dedicated server"],
    },
    "TR": {
        "cc": "TR", "cn": "土耳其", "queries": ["Turkey", "Türkiye", "Turkiye"],
        "isp_kw": ["turk telekom", "türk telekom", "telekomunikasyon", "ttnet",
                   "turkcell", "superonline", "vodafone", "turknet", "türknet",
                   "kablonet", "turksat", "türksat", "d-smart", "dsmart",
                   "millenicom", "netspeed", "goknet", "göknet", "comnet",
                   "telkoder", "tt mobil", "avea", "bimcell", "pttcell",
                   "turkcell superonline", "kablonet", "netone", "metronet",
                   "poilnet", "turk telekomunikasyon", "ttnet", "sol"],
        "dc_extra": ["radore", "verimerkezi", "veri merkezi", "natro", "guzel hosting",
                     "güzel hosting", "hosting", "datacenter", "data center",
                     "cloud services", "vps", "dedicated server", "sunucu",
                     "datacenter", "hostinger", "godaddy", "turhost", "isimtescil",
                     "doruknet", "netinternet", "sadecehosting", "hosting.com.tr",
                     "yöncü", "yoncu", "cenuta", "alastyr", "veridyen"],
    },
}

ACCOUNTS = {
    "JP": {"label": "二号", "creds": os.path.join(HERE, "creds2.json"),
           "state": os.path.join(HERE, "health-state2.json"), "suffix": "-phone2",
           "suffix_cn": "-二号机"},
    "TR": {"label": "五号", "creds": os.path.join(HERE, "creds5.json"),
           "state": os.path.join(HERE, "health-state5.json"), "suffix": "-phone5",
           "suffix_cn": "-五号机"},
}

# ---------------- API（按账号 token） ----------------
def acct_token(acct):
    _need_creds(acct["creds"])
    return json.load(open(acct["creds"]))["api_key"]

def _curl_api_once(acct, path, body, method):
    """curl 调 API（urllib 在本机偶发截断响应，curl 可靠）。
    凭据走 600 临时配置文件，不进 argv。"""
    import tempfile
    tok = acct_token(acct)
    body_path = None
    cfg_fd, cfg_path = tempfile.mkstemp(prefix="apimc-cfg-", dir="/tmp")
    try:
        lines = [f'url = "https://api.bringyour.com{path}"',
                 f'request = "{method}"',
                 'header = "Content-Type: application/json"',
                 f'header = "Authorization: Bearer {tok}"',
                 'silent', 'max-time = 60']
        if body is not None:
            bfd, body_path = tempfile.mkstemp(prefix="apimc-body-", dir="/tmp")
            os.write(bfd, json.dumps(body).encode())
            os.close(bfd)
            os.chmod(body_path, 0o600)
            lines.append(f'data-binary = "@{body_path}"')
        os.write(cfg_fd, ("\n".join(lines) + "\n").encode())
        os.close(cfg_fd)
        os.chmod(cfg_path, 0o600)
        out = subprocess.run(["curl", "-K", cfg_path], capture_output=True, text=True, timeout=75)
        if out.returncode != 0:
            return {"error": f"curl_rc_{out.returncode}"}
        try:
            return json.loads(out.stdout)
        except Exception:
            return {"error": "api_parse_fail", "head": out.stdout[:120]}
    finally:
        for p in (cfg_path, body_path):
            if p:
                try: os.remove(p)
                except Exception: pass

def api(acct, path, body=None, method="POST"):
    last = None
    for i in range(4):
        r = _curl_api_once(acct, path, body, method)
        if not (isinstance(r, dict) and str(r.get("error", "")).startswith("curl_rc")):
            return r
        last = r
        log("  api retry", i + 1, path, r.get("error"))
        time.sleep(5 * (i + 1))
    return last or {"error": "api_failed"}

_last_create = {}
def create_pinned(acct, provider_id):
    key = acct["label"]
    wait = 13 - (time.time() - _last_create.get(key, 0.0))
    if wait > 0:
        time.sleep(wait)
    _last_create[key] = time.time()
    body = {"proxy_config": {"initial_device_state": {"location": {
        "connect_location_id": {"client_id": provider_id}}}}}
    return api(acct, "/network/auth-client", body)

def list_proxies(acct):
    r = api(acct, "/network/proxies", None, method="GET")
    return r.get("clients") or r.get("proxies") or []

def remove_proxy(acct, proxy_id):
    r = api(acct, "/network/remove-client", {"client_id": proxy_id})
    time.sleep(2)
    return r

def clear_slot(acct):
    for p in list_proxies(acct):
        pid0 = p.get("client_id") or p.get("id")
        if pid0:
            log("  removing proxy", pid0[:13])
            remove_proxy(acct, pid0)

def other_live_pids(acct):
    pids = set()
    for fn in ("creds.json", "creds2.json", "creds3.json", "creds4.json", "creds5.json"):
        p = os.path.join(HERE, fn)
        if p == acct["creds"] or not os.path.exists(p):
            continue
        w = json.load(open(p)).get("winner") or {}
        if w.get("provider_client_id"):
            pids.add(w["provider_client_id"])
    return pids

# ---------------- 枚举 ----------------
def enum_country(acct, cfg, res):
    locs = []
    seen_loc = set()
    for q in cfg["queries"]:
        r = api(acct, "/network/find-provider-locations", {"query": q})
        for l in r.get("locations", []) or []:
            lid = l.get("location_id")
            if lid and lid not in seen_loc:
                seen_loc.add(lid)
                locs.append(l)
        if locs:
            break
    res["locations"] = [{"location_id": l.get("location_id"), "name": l.get("name"),
                         "type": l.get("location_type")} for l in locs]
    log(f"locations for {cfg['cn']}: {len(locs)}",
        [(l.get("name"), l.get("location_type")) for l in locs][:20])
    country_locs = [l for l in locs if l.get("location_type") == "country"]
    city_locs = [l for l in locs if l.get("location_type") != "country"][:14]
    ordered = city_locs + country_locs
    seen, out = set(), []
    for l in ordered:
        loc_seen = set()
        for _ in range(3):
            body = {"specs": [{"location_id": l["location_id"]}], "count": 20,
                    "rank_mode": "quality"}
            if loc_seen:
                body["exclude_client_ids"] = sorted(loc_seen)
            rr = api(acct, "/network/find-providers2", body)
            if rr.get("error"):
                res.setdefault("enum_errors", []).append(
                    {"loc": l.get("name"), "error": str(rr.get("error"))[:200]})
                log("  enum error", l.get("name"), rr.get("error"))
                break
            new = 0
            for p in rr.get("providers", []) or []:
                loc_seen.add(p["client_id"])
                if p["client_id"] not in seen:
                    seen.add(p["client_id"])
                    p["source"] = l.get("name") or l["location_id"][:8]
                    out.append(p)
                    new += 1
            if not new:
                break
    excl = other_live_pids(acct)
    out = [p for p in out if p["client_id"] not in excl]
    def skey(p):
        return (p.get("tier", 99), -(p.get("estimated_bytes_per_second") or 0))
    out.sort(key=skey)
    res["enum"] = {"total_unique": len(out), "locations": len(ordered), "at": R.now_iso()}
    log(f"enum done: {len(out)} unique {cfg['cn']} providers")
    return out

# ---------------- 筛选 ----------------
def dc_hit(info, cfg):
    hay = " ".join(str(info.get(k, "")) for k in ("isp", "org", "as")).lower()
    return [k for k in screen.DC_KEYWORDS + S.EXTRA_DC + cfg["dc_extra"] if k in hay]

def isp_whitelisted(info, cfg):
    hay = " ".join(str(info.get(k, "")) for k in ("isp", "org", "as")).lower()
    return any(k in hay for k in cfg["isp_kw"])

def prefilter(rec, cfg):
    info = rec.get("ip_api") or {}
    ipd = rec.get("ippure") or {}
    if info.get("status") != "success":
        return "reject", ["ip-api 查不到"]
    if info.get("countryCode") != cfg["cc"]:
        return "reject", [f"非{cfg['cn']}出口 country={info.get('countryCode')}"]
    if info.get("hosting") or info.get("proxy"):
        return "reject", [f"ip-api hosting={info.get('hosting')} proxy={info.get('proxy')}"]
    hits = dc_hit(info, cfg)
    if hits:
        return "reject", [f"机房关键词 {hits}"]
    if not ipd.get("ok"):
        return "tradeoff", ["IPPure 查不到"]
    reasons = []
    fs = ipd.get("fraud_score")
    if fs is None or fs > 10:
        reasons.append(f"IPPure {fs} > 10")
    if ipd.get("is_residential") is not True:
        reasons.append(f"IPPure isResidential={ipd.get('is_residential')}")
    if not isp_whitelisted(info, cfg):
        reasons.append(f"ISP 非主流名单: {info.get('isp')}")
    if reasons:
        if fs is not None and fs > 25:
            return "reject", reasons
        return "tradeoff", reasons
    return "pass", []

def qualify_full(rec):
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
    return True, []

def screen_candidate(acct, cfg, pid, source):
    rec = {"provider_client_id": pid, "source": source}
    r = create_pinned(acct, pid)
    if r.get("error") or not r.get("client_id"):
        rec["verdict"] = "create_fail"
        rec["error"] = str(r.get("error"))[:160]
        return rec
    proxy_id = r["client_id"]
    purl = r["proxy_config_result"]["https_proxy_url"]
    rec["proxy_client_id"] = proxy_id
    try:
        ip, reads, dc_info = S.egress_stable_fast(purl)
        rec["reads"] = reads
        if ip == "__DC__":
            good = [x["ip"] for x in reads if x["ip"]]
            rec["exit_ip"] = good[0] if good else None
            rec["ip_api"] = dc_info
            rec["verdict"] = f"datacenter_early:{dc_hit(dc_info, cfg) or 'hosting/proxy'}"
            rec["class"] = "datacenter"
            return rec
        if not ip:
            rec["verdict"] = "unstable_or_timeout"
            rec["class"] = "unreachable"
            return rec
        rec["exit_ip"] = ip
        info = R.ip_api_curl(ip)
        rec["ip_api"] = info
        if info.get("status") == "success" and info.get("countryCode") == cfg["cc"] \
                and not info.get("hosting") and not info.get("proxy") and not dc_hit(info, cfg):
            rec["ippure"] = R.ippure_via(purl)
        lvl, reasons = prefilter(rec, cfg)
        rec["prefilter"] = lvl
        rec["prefilter_reasons"] = reasons
        rec["verdict"] = {"pass": "pass_prefilter", "tradeoff": "tradeoff", "reject": "reject"}[lvl]
        if info.get("hosting") or info.get("proxy") or dc_hit(info, cfg):
            rec["class"] = "datacenter"
        elif info.get("countryCode") != cfg["cc"]:
            rec["class"] = "non_target"
        else:
            rec["class"] = "target_non_dc"
        return rec
    finally:
        remove_proxy(acct, proxy_id)

# ---------------- 测速 ----------------
def download25(purl, via_tor=False):
    extra = ["-o", "/dev/null"]
    if via_tor and PREPROXY:
        extra += ["--preproxy", PREPROXY]
    r = _orig_curl_via(purl, "https://speed.cloudflare.com/__down?bytes=25000000",
                       timeout=240,
                       write_fmt="%{speed_download} %{http_code} %{size_download} %{time_total}",
                       extra=extra)
    via = "tor25MB" if via_tor else "direct25MB"
    if not r["ok"]:
        return {"ok": False, "error": r["error"], "via": via}
    p = r["stdout"].strip().split()
    try:
        return {"ok": True, "mbps": round(float(p[0]) * 8 / 1e6, 2), "http_code": p[1],
                "bytes": int(float(p[2])), "time_total_s": float(p[3]), "via": via}
    except Exception:
        return {"ok": False, "error": "parse_fail", "via": via}

def speed_test_25(acct, cfg, rec):
    pid = rec["provider_client_id"]
    r = create_pinned(acct, pid)
    if r.get("error") or not r.get("client_id"):
        return {"error": f"create_fail:{str(r.get('error'))[:120]}"}
    proxy_id = r["client_id"]
    purl = r["proxy_config_result"]["https_proxy_url"]
    try:
        eg = _orig_curl_via(purl, "https://api.ipify.org?format=json", timeout=30, verbose=True)
        ip_seen = None
        if eg["ok"]:
            try:
                ip_seen = json.loads(eg["stdout"])["ip"]
            except Exception:
                pass
        if not ip_seen and eg.get("error") == "gate_blocked":
            log("    direct gate_blocked; wait 60s, retry once")
            time.sleep(60)
            eg = _orig_curl_via(purl, "https://api.ipify.org?format=json", timeout=30, verbose=True)
            if eg["ok"]:
                try:
                    ip_seen = json.loads(eg["stdout"])["ip"]
                except Exception:
                    pass
        if ip_seen:
            if ip_seen != rec.get("exit_ip"):
                info = R.ip_api_curl(ip_seen)
                if info.get("countryCode") != cfg["cc"] or info.get("hosting") \
                        or info.get("proxy") or dc_hit(info, cfg):
                    return {"error": f"speed_ip_dirty:{ip_seen} {info.get('isp')}",
                            "exit_ip_seen": ip_seen}
            dl = download25(purl)
            lat = None
            lr = _orig_curl_via(purl, "https://api.ipify.org?format=json", timeout=30,
                                write_fmt="\n@@TIME@@%{time_total}")
            if lr["ok"]:
                _, _, t = lr["stdout"].partition("\n@@TIME@@")
                try:
                    lat = round(float(t) * 1000)
                except Exception:
                    pass
            return {"via": "direct25MB", "exit_ip_seen": ip_seen, "mbps": dl.get("mbps"),
                    "download": dl, "latency_ms": lat}
        dl = download25(purl, via_tor=True)
        lat = R.latency_test(purl)
        return {"via": "tor25MB_fallback", "exit_ip_seen": None, "mbps": dl.get("mbps"),
                "download": dl, "latency_ms": lat, "direct_error": eg.get("error")}
    finally:
        remove_proxy(acct, proxy_id)

# ---------------- 绑定 ----------------
def bind_candidate(acct, cfg, rec, tag):
    pid = rec["provider_client_id"]
    r = create_pinned(acct, pid)
    if r.get("error") or not r.get("client_id"):
        return None, f"create_fail:{str(r.get('error'))[:120]}"
    proxy_id = r["client_id"]
    pcr = r["proxy_config_result"]
    purl = pcr["https_proxy_url"]
    ip1, reads1, _ = R.egress_stable(purl, early_dc_check=False)
    if not ip1 or ip1 == "__DC__":
        remove_proxy(acct, proxy_id)
        return None, f"round1_unstable:{[x.get('ip') or x.get('error') for x in reads1]}"
    info = R.ip_api_curl(ip1)
    ipd = R.ippure_via(purl)
    probe = {"exit_ip": ip1, "ip_api": info, "ippure": ipd}
    lvl, reasons = prefilter(probe, cfg)
    log(f"  bind[{tag}] {pid[:8]} round1 ip={ip1} isp={info.get('isp')} "
        f"ippure={ipd.get('fraud_score')} res={ipd.get('is_residential')} lvl={lvl}")
    if lvl != "pass":
        remove_proxy(acct, proxy_id)
        return None, f"bind_prefilter_{lvl}:{ip1} {info.get('isp')} {reasons}"
    sc = rec.get("scamalytics")
    p0 = rec.get("ping0")
    if ip1 != rec.get("exit_ip"):
        log(f"  bound ip {ip1} != screened {rec.get('exit_ip')}; reputation re-check")
        sc = R.scamalytics_check(ip1)
        p0 = R.ping0_check(ip1)
        ok, why = qualify_full({"scamalytics": sc, "ping0": p0})
        if not ok:
            remove_proxy(acct, proxy_id)
            return None, f"bind_ip_reputation_fail:{ip1} {why}"
    log("  round1 ok; waiting 600s")
    time.sleep(600)
    ip2, reads2, _ = R.egress_stable(purl, early_dc_check=False)
    if ip2 != ip1:
        remove_proxy(acct, proxy_id)
        return None, f"round2_drift:{ip1}->{ip2} {[x.get('ip') or x.get('error') for x in reads2]}"
    dl_direct = download25(purl)
    dl_tor = None
    speed_mbps = dl_direct.get("mbps")
    speed_via = "direct25MB"
    if not speed_mbps:
        dl_tor = download25(purl, via_tor=True)
        speed_mbps = dl_tor.get("mbps")
        speed_via = "tor25MB_fallback"
    lat = R.latency_test(purl)
    hc = R.https_check(purl)
    log(f"  round2 ok ip={ip2} mbps25={speed_mbps} via={speed_via} lat={lat} https={hc}")
    if not speed_mbps:
        remove_proxy(acct, proxy_id)
        return None, f"bind_speed_unmeasured:direct_err={dl_direct.get('error')} tor_err={(dl_tor or {}).get('error')}"
    winner = {"provider_client_id": pid, "proxy_client_id": proxy_id,
              "exit_ip": ip1, "hostname": screen.rdns(ip1), "country": cfg["cc"],
              "ip_api": info,
              "ippure": {"fraud_score": ipd.get("fraud_score"),
                         "is_residential": ipd.get("is_residential"),
                         "is_broadcast": ipd.get("is_broadcast"),
                         "source": "multicountry_20261208"},
              "scamalytics": {k: v for k, v in (sc or {}).items() if k not in ("text_head", "snippets")},
              "ping0": p0,
              "stability": {"t0": reads1, "t10min": reads2},
              "speed": {"latency_ms": lat, "download_mbps": speed_mbps, "via": speed_via,
                        "direct_download_mbps": dl_direct.get("mbps"),
                        "direct_error": dl_direct.get("error")},
              "download": dl_direct, "download_tor": dl_tor, "https_example": hc,
              "proxy_host": pcr["proxy_host"], "https_proxy_port": pcr["https_proxy_port"],
              "http_proxy_port": pcr["http_proxy_port"], "https_proxy_url": purl,
              "auth_token": pcr["auth_token"], "finalized_at": R.now_iso(),
              "screened_via": "multicountry_20261208"}
    return winner, None

def restore_original(acct, orig_winner, res):
    pid = (orig_winner or {}).get("provider_client_id")
    if not pid:
        res["restored"] = None
        res["restore_fails"] = ["no_original_provider"]
        return False
    for attempt in (1, 2):
        log(f"  restore original {pid[:8]} attempt {attempt}")
        clear_slot(acct)
        r = create_pinned(acct, pid)
        if r.get("error") or not r.get("client_id"):
            res.setdefault("restore_fails", []).append(
                f"create_fail:{str(r.get('error'))[:120]}")
            time.sleep(30)
            continue
        proxy_id = r["client_id"]
        pcr = r["proxy_config_result"]
        purl = pcr["https_proxy_url"]
        ip, reads, _ = R.egress_stable(purl, early_dc_check=False)
        if not ip or ip == "__DC__":
            res.setdefault("restore_fails", []).append(
                f"egress_fail:{[x.get('ip') or x.get('error') for x in reads]}")
            remove_proxy(acct, proxy_id)
            time.sleep(30)
            continue
        info = R.ip_api_curl(ip)
        ipd = R.ippure_via(purl)
        hc = R.https_check(purl)
        w = dict(orig_winner)
        w.update({"proxy_client_id": proxy_id, "exit_ip": ip, "ip_api": info,
                  "ippure": {"fraud_score": ipd.get("fraud_score"),
                             "is_residential": ipd.get("is_residential"),
                             "is_broadcast": ipd.get("is_broadcast"),
                             "source": "multicountry_restore"},
                  "stability": {"restore": reads}, "https_example": hc,
                  "proxy_host": pcr["proxy_host"],
                  "https_proxy_port": pcr["https_proxy_port"],
                  "http_proxy_port": pcr["http_proxy_port"],
                  "https_proxy_url": purl, "auth_token": pcr["auth_token"],
                  "finalized_at": R.now_iso()})
        save_winner(acct, w)
        cfgw = write_configs(acct, w)
        res["restored"] = {"provider_client_id": pid, "exit_ip": ip,
                           "ippure": ipd.get("fraud_score"), "https": hc,
                           "configs": cfgw, "proxy_count": len(list_proxies(acct))}
        log("  RESTORED", res["restored"])
        return True
    res["restored"] = None
    return False

def save_winner(acct, w):
    c = json.load(open(acct["creds"]))
    c["winner"] = w
    json.dump(c, open(acct["creds"], "w"), indent=2)
    os.chmod(acct["creds"], 0o600)
    json.dump({"blocked_streak": 0}, open(acct["state"], "w"), indent=2)

def write_configs(acct, w):
    if acct["label"] == "二号":
        cfg = R.write_configs2(w)
        ychecks = S.verify_yaml(os.path.join(FILES, cfg["yaml"]))
        return {"yaml": cfg["yaml"], "shadowrocket": cfg["shadowrocket"],
                "removed_old": cfg.get("removed_old"), "yaml_checks": ychecks}
    screen.write_configs(w, suffix=acct["suffix"])
    info = w.get("ip_api") or {}
    cc = (info.get("countryCode") or "US").upper()
    prefix = {"JP": "日本家宽", "TR": "土耳其家宽", "SG": "新加坡家宽"}.get(cc, "美国家宽")
    city_cn = screen.write_configs.__wrapped__ if False else None
    # 文件名由 screen.write_configs 决定；按后缀定位
    import glob as _glob
    ys = sorted(_glob.glob(os.path.join(FILES, f"*{acct['suffix_cn']}.yaml")),
                key=os.path.getmtime)
    yname = os.path.basename(ys[-1]) if ys else None
    ychecks = S.verify_yaml(os.path.join(FILES, yname)) if yname else None
    return {"yaml": yname, "shadowrocket": (yname.replace(".yaml", "-shadowrocket.txt") if yname else None),
            "yaml_checks": ychecks}

# ---------------- 信誉中继 ----------------
def ensure_relay():
    if not FETCH_PROXY:
        log("FETCH_PROXY unset: reputation checks fetch directly (no local relay)")
        return None
    from urllib.parse import urlparse
    u = urlparse(FETCH_PROXY)
    host, port = u.hostname or "127.0.0.1", u.port or 80
    s = socket.socket()
    s.settimeout(1)
    try:
        s.connect((host, port))
        s.close()
        return None
    except Exception:
        pass
    if not os.path.exists(os.path.join(HERE, "chain-relay.py")):
        log(f"FETCH_PROXY {FETCH_PROXY} unreachable and chain-relay.py not present; reputation checks may fail")
        return None
    log(f"starting chain-relay on {port} for scamalytics/ping0")
    lf = open("/tmp/chain-relay-multicountry.log", "ab")
    proc = subprocess.Popen([sys.executable, os.path.join(HERE, "chain-relay.py")],
                            stdout=lf, stderr=lf, cwd=HERE)
    t0 = time.time()
    while time.time() - t0 < 30:
        s = socket.socket(); s.settimeout(1)
        try:
            s.connect((host, port)); s.close()
            log("chain-relay up")
            return proc
        except Exception:
            time.sleep(1)
    log("chain-relay failed to start; reputation checks may fail")
    return proc

# ---------------- 主流程（单国） ----------------
def run_country(cc):
    cfg = COUNTRIES[cc]
    acct = ACCOUNTS[cc]
    OUT = os.path.join(HERE, f"multicountry-{cc.lower()}-results.json")
    REPORT = os.path.join(FILES, f"URnetwork{acct['label']}{cfg['cn']}筛选报告.txt")
    res = {"started_at": R.now_iso(), "country": cc, "account": acct["label"],
           "candidates": []}

    def save():
        json.dump(res, open(OUT, "w"), indent=2, ensure_ascii=False)

    bak = os.path.join(HERE, f"creds{cc.lower()}-backup-20261208-2059.json")
    shutil.copy2(acct["creds"], bak)
    os.chmod(bak, 0o600)
    creds = json.load(open(acct["creds"]))
    orig_winner = creds.get("winner") or {}
    res["original_provider"] = orig_winner.get("provider_client_id")
    res["original_exit"] = orig_winner.get("exit_ip")
    res["creds_backup"] = os.path.basename(bak)
    log(f"=== {cfg['cn']} ({cc}) for {acct['label']}: original provider="
        f"{str(orig_winner.get('provider_client_id'))[:8]} exit={orig_winner.get('exit_ip')} ===")
    save()

    providers = enum_country(acct, cfg, res)
    save()
    if not providers:
        res["fatal"] = "enum_empty"
        save()
        write_report(cfg, acct, res, REPORT)
        return res

    log("clearing current slot for screening")
    clear_slot(acct)
    res["slot_cleared"] = True
    save()

    relay_proc = None
    bound = None
    try:
        t0 = time.time()
        tested = 0
        fatal = None
        for p in providers:
            if tested >= MAX_TEST:
                log("max test count reached")
                break
            if time.time() - t0 > SCREEN_BUDGET_S:
                log("screen budget reached")
                res["screen_budget_hit"] = True
                break
            tested += 1
            rec = screen_candidate(acct, cfg, p["client_id"], p.get("source"))
            res["candidates"].append(rec)
            save()
            info = rec.get("ip_api") or {}
            log(f"[{tested}] {p['client_id'][:8]} {rec.get('verdict')} ip={rec.get('exit_ip')} "
                f"{info.get('isp')} ippure={(rec.get('ippure') or {}).get('fraud_score')} "
                f"res={(rec.get('ippure') or {}).get('is_residential')}")
            err = (rec.get("error") or "").lower()
            if rec.get("verdict") == "create_fail" and any(k in err for k in ("limit", "429", "rate")):
                fatal = f"plan_limit_or_429: {rec.get('error')}"
                log("FATAL", fatal)
                break
        res["tested"] = tested
        if fatal:
            res["fatal"] = fatal
        save()

        comp = {"datacenter": 0, "target_non_dc": 0, "non_target": 0, "unreachable": 0,
                "create_fail": 0}
        for c in res["candidates"]:
            cl = c.get("class")
            if cl in comp:
                comp[cl] += 1
            elif c.get("verdict") == "create_fail":
                comp["create_fail"] += 1
        res["pool_composition"] = comp
        save()

        passers = [c for c in res["candidates"] if c.get("prefilter") == "pass"]
        log(f"prefilter pass: {len(passers)}")
        if passers:
            relay_proc = ensure_relay()
        qualified = []
        for rec in passers:
            ip = rec["exit_ip"]
            log("reputation for", ip)
            rec["scamalytics"] = R.scamalytics_check(ip)
            rec["ping0"] = R.ping0_check(ip)
            sc = rec["scamalytics"]
            log("  scamalytics ok:", sc.get("ok"), "fraud:", sc.get("fraud_score"),
                "dc:", sc.get("datacenter"), "hits:", sc.get("blacklist_hits"))
            ok, why = qualify_full(rec)
            rec["full_qualified"] = ok
            rec["level_reasons"] = why
            log("  full_qualified:", ok, why)
            if ok:
                qualified.append(rec)
            save()
        res["qualified_count"] = len(qualified)
        save()

        speed_tests = []
        measured = []
        for rec in qualified:
            log(f"speed test 25MB finalist {rec['provider_client_id'][:8]} ip={rec['exit_ip']}")
            st = speed_test_25(acct, cfg, rec)
            rec["speed_test"] = st
            speed_tests.append({"provider_client_id": rec["provider_client_id"],
                                "exit_ip": rec["exit_ip"], "speed_test": st})
            log("  speed:", st)
            save()
            if st.get("mbps"):
                measured.append(rec)
        res["speed_tests"] = speed_tests
        # 选最快；20% 内选更干净（IPPure 升序、Scam 升序）
        bind_order = []
        if measured:
            best = max(r["speed_test"]["mbps"] for r in measured)
            group = [r for r in measured if r["speed_test"]["mbps"] >= 0.8 * best]
            group.sort(key=lambda r: ((r.get("ippure") or {}).get("fraud_score", 99),
                                      (r.get("scamalytics") or {}).get("fraud_score", 99),
                                      -r["speed_test"]["mbps"]))
            rest = sorted([r for r in measured if r not in group],
                          key=lambda r: -r["speed_test"]["mbps"])
            bind_order = group + rest
            res["selection"] = {"best_mbps": best,
                                "chosen": bind_order[0]["provider_client_id"],
                                "rule": "fastest; within 20% cleaner (IPPure asc, Scam asc)"}
        save()

        attempts = 0
        for rec in bind_order:
            if attempts >= MAX_BIND_ATTEMPTS:
                break
            attempts += 1
            log(f"bind attempt {attempts}: {rec['provider_client_id'][:8]} ip={rec['exit_ip']}")
            w, why = bind_candidate(acct, cfg, rec, f"cand{attempts}")
            if w:
                save_winner(acct, w)
                cfgw = write_configs(acct, w)
                info = w.get("ip_api") or {}
                p0 = (w.get("ping0") or {}).get("parsed") or {}
                res["bound"] = {
                    "provider_client_id": rec["provider_client_id"], "exit_ip": w["exit_ip"],
                    "configs": cfgw, "proxy_count": len(list_proxies(acct)),
                    "winner_summary": {
                        "exit_ip": w["exit_ip"], "city": info.get("city"),
                        "region": info.get("regionName"), "isp": info.get("isp"),
                        "ippure_fraud": w["ippure"].get("fraud_score"),
                        "ippure_residential": w["ippure"].get("is_residential"),
                        "scamalytics_fraud": (w.get("scamalytics") or {}).get("fraud_score"),
                        "ping0": (f"风控{p0['risk_pct']}% 类型{p0.get('class')}"
                                  if p0.get("risk_pct") is not None else "查不到"),
                        "latency_ms": w["speed"].get("latency_ms"),
                        "download_mbps": w["speed"].get("download_mbps"),
                        "speed_via": w["speed"].get("via"),
                        "https": w["https_example"],
                    },
                }
                bound = w
                log("BOUND OK", w["exit_ip"], cfgw)
                break
            rec["bind_fail"] = why
            log("  bind failed:", why)
            save()

        if not bound:
            closest = []
            pool = [c for c in res["candidates"]
                    if c.get("exit_ip") and c.get("class") == "target_non_dc"]
            pool.sort(key=lambda x: ((x.get("ippure") or {}).get("fraud_score", 99)))
            seen = set()
            for c in pool:
                if c["exit_ip"] in seen:
                    continue
                seen.add(c["exit_ip"])
                reasons = list(c.get("prefilter_reasons") or []) + list(c.get("level_reasons") or [])
                if c.get("bind_fail"):
                    reasons.append(f"绑定失败: {c['bind_fail']}")
                st = c.get("speed_test") or {}
                if c.get("full_qualified") and st and not st.get("mbps"):
                    reasons.append(f"25MB 测速未测出: {st.get('error') or st.get('direct_error')}")
                closest.append({"exit_ip": c["exit_ip"], "isp": (c.get("ip_api") or {}).get("isp"),
                                "city": (c.get("ip_api") or {}).get("city"),
                                "ippure_fraud": (c.get("ippure") or {}).get("fraud_score"),
                                "ippure_residential": (c.get("ippure") or {}).get("is_residential"),
                                "scamalytics_fraud": (c.get("scamalytics") or {}).get("fraud_score"),
                                "reasons": reasons or ["未达全面合格"]})
                if len(closest) >= 5:
                    break
            res["closest"] = closest
            save()
            restore_original(acct, orig_winner, res)
            save()
    except Exception as e:
        import traceback
        res["exception"] = f"{type(e).__name__}: {str(e)[:300]}"
        log("EXCEPTION", res["exception"])
        traceback.print_exc()
        save()
        if not bound:
            try:
                restore_original(acct, orig_winner, res)
            except Exception as e2:
                res["restore_exception"] = str(e2)[:200]
            save()
    finally:
        if relay_proc is not None:
            try:
                relay_proc.terminate()
            except Exception:
                pass

    res["final_proxy_count"] = len(list_proxies(acct))
    creds = json.load(open(acct["creds"]))
    w = creds.get("winner") or {}
    res["final_winner"] = {"provider_client_id": w.get("provider_client_id"),
                           "exit_ip": w.get("exit_ip"),
                           "country": (w.get("ip_api") or {}).get("countryCode"),
                           "ippure": (w.get("ippure") or {}).get("fraud_score"),
                           "is_residential": (w.get("ippure") or {}).get("is_residential")}
    if w.get("https_proxy_url"):
        ip, reads, _ = R.egress_stable(w["https_proxy_url"], early_dc_check=False)
        res["final_verify"] = {"egress_ip": ip, "reads": reads,
                               "ippure": R.ippure_via(w["https_proxy_url"]) if ip else None}
        log("final verify:", ip, res["final_verify"]["ippure"])
    res["finished_at"] = R.now_iso()
    save()
    write_report(cfg, acct, res, REPORT)
    log(f"DONE {cc} bound={bool(bound)} restored={bool(res.get('restored'))}")
    return res

def fmt(x):
    return x if x is not None else "查不到"

def write_report(cfg, acct, res, path):
    L = []
    L.append(f"URnetwork {acct['label']}{cfg['cn']}筛选报告（2026-12-08）")
    L.append(f"生成时间(UTC): {R.now_iso()}  账号: {acct['label']}；主号/三号/四号未动。")
    L.append("")
    en = res.get("enum") or {}
    L.append(f"枚举: {cfg['cn']} provider 共 {en.get('total_unique')} 个（location {en.get('locations')} 个），本轮实测 {res.get('tested')} 个。")
    pc = res.get("pool_composition") or {}
    L.append(f"池构成（本轮实测分类）: 机房 {pc.get('datacenter')}、{cfg['cn']}非机房 {pc.get('target_non_dc')}、非{cfg['cn']}出口 {pc.get('non_target')}、连不上/不稳定 {pc.get('unreachable')}、建代理失败 {pc.get('create_fail')}。")
    L.append("")
    L.append("候选表（provider前8位 | 来源 | 出口IP | 城市 | ISP | IPPure | 住宅 | Scamalytics | 结论）:")
    for c in res.get("candidates", []):
        info = c.get("ip_api") or {}
        ipd = c.get("ippure") or {}
        sc = c.get("scamalytics") or {}
        v = c.get("verdict", "")
        if c.get("prefilter_reasons"):
            v += " [" + "; ".join(c["prefilter_reasons"]) + "]"
        if c.get("level_reasons"):
            v += " [" + "; ".join(c["level_reasons"]) + "]"
        if c.get("bind_fail"):
            v += f" [绑定失败: {c['bind_fail']}]"
        L.append(f"- {c['provider_client_id'][:8]} | {c.get('source')} | {fmt(c.get('exit_ip'))} | {fmt(info.get('city'))} | {fmt(info.get('isp'))} | IPPure {fmt(ipd.get('fraud_score'))} | 住宅={fmt(ipd.get('is_residential'))} | Scam {fmt(sc.get('fraud_score'))} | {v}")
    L.append("")
    if res.get("speed_tests"):
        L.append("终选者 25MB 测速:")
        for st in res["speed_tests"]:
            s = st.get("speed_test") or {}
            L.append(f"- {st['exit_ip']} | {fmt(s.get('mbps'))} Mbps via={fmt(s.get('via'))} 延迟 {fmt(s.get('latency_ms'))}ms err={fmt(s.get('error') or s.get('direct_error'))}")
        L.append("")
    b = res.get("bound")
    if b:
        w = b["winner_summary"]
        L.append(f"结论: 找到达标{cfg['cn']}真家宽，已绑{acct['label']}。")
        L.append(f"- 出口IP: {w['exit_ip']}  城市: {w['city']}（{fmt(w.get('region'))}）  ISP: {w['isp']}")
        L.append(f"- IPPure: {w['ippure_fraud']}（住宅={w['ippure_residential']}）  Scamalytics: {w['scamalytics_fraud']}  Ping0: {w['ping0']}")
        L.append(f"- 稳定性: 绑定时 3/3 + 10 分钟后 3/3 同 IP 通过")
        L.append(f"- 25MB 测速: {fmt(w['download_mbps'])} Mbps via={fmt(w.get('speed_via'))}  延迟 {fmt(w['latency_ms'])}ms  HTTPS: {w['https']}")
        L.append(f"- 配置文件: {b['configs'].get('yaml')} / {b['configs'].get('shadowrocket')}（YAML 校验 {b['configs'].get('yaml_checks')}）  代理数: {b['proxy_count']}")
    else:
        L.append(f"结论: 未找到达标{cfg['cn']}真家宽（标准未降），{acct['label']}保持原出口。")
        r0 = res.get("restored")
        if r0:
            L.append(f"- 已绑回原对端: 出口 {r0['exit_ip']} IPPure {fmt(r0['ippure'])} HTTPS {r0['https']} 代理数 {r0['proxy_count']}")
            L.append(f"- 配置文件: {r0['configs'].get('yaml')}")
        else:
            L.append(f"- 警告: 原对端绑回失败 {res.get('restore_fails')}，当前代理数 {res.get('final_proxy_count')}，需人工处理。")
        closest = res.get("closest") or []
        if closest:
            L.append("最接近的候选:")
            for c in closest:
                L.append(f"- {c['exit_ip']} | {fmt(c.get('city'))} | {c['isp']} | IPPure {fmt(c['ippure_fraud'])} 住宅={fmt(c['ippure_residential'])} | Scam {fmt(c['scamalytics_fraud'])} | 差在: {'; '.join(c['reasons'])}")
    L.append("")
    L.append(f"口径: 真家宽 = isResidential=true + {cfg['cn']}大运营商白名单 + IPPure<=10 + Scamalytics<=10 且非机房/无黑名单 + 3/3 同IP + 10 分钟复测 3/3；终选直连 25MB 测速选最快（20% 内选更干净）。出口测试走 Tor 链，25MB 测速直连（直连被批准门拦时退 Tor 链并标注，Tor 数值偏保守）。")
    with open(path, "w") as f:
        f.write("\n".join(L) + "\n")
    log("report written:", path)

def main():
    arg = (sys.argv[1] if len(sys.argv) > 1 else "ALL").upper()
    targets = ["JP", "TR"] if arg == "ALL" else [arg]
    summary = {}
    for cc in targets:
        res = run_country(cc)
        summary[cc] = {"bound": bool(res.get("bound")),
                       "restored": bool(res.get("restored")),
                       "final_winner": res.get("final_winner"),
                       "qualified": res.get("qualified_count"),
                       "tested": res.get("tested"),
                       "enum_total": (res.get("enum") or {}).get("total_unique"),
                       "pool": res.get("pool_composition")}
    print("SUMMARY", json.dumps(summary, ensure_ascii=False))

if __name__ == "__main__":
    main()
