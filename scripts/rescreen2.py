# free-node-fleet — sanitized public copy.
# Local config required before running:
#   1. Copy creds-template.json to creds.json / creds2.json / ... (one per
#      URnetwork account, chmod 600) in THIS directory and fill in your own
#      API key (or wallet seed for wallet-registered accounts).
#   2. Outputs (configs, reports) are written to ./out next to this script.
#   3. Optional: set SINGBOX_BIN if sing-box is not on PATH.
# Never commit filled creds files. Missing creds -> clean exit message.
#!/usr/bin/env python3
"""二号 account-2 重新筛候选（the operator 2026-12-07 21:48 批准替换旧亚特兰大线）。

流程：备份旧 winner(600) -> creds2.winner 置空防巡逻干扰 -> remove 旧代理 ->
枚举美国 provider（排除主号/三号/旧 provider）-> 逐个建代理测出口+ip-api+IPPure 预筛 ->
通过者 Ping0+Scamalytics 信誉复核 -> 绑定最优 -> 3x + 10min 3x 稳定性 -> 写配置与 creds2。
无全面合格者：重绑旧 provider 恢复并报告取舍。凭据不打印；结果 rescreen2-results.json。
重启安全：winner 已置空时从备份恢复旧 provider 记录。
"""
import json, os, re, subprocess, sys, time
from datetime import datetime, timezone
from urllib.parse import urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import screen

FILES = os.path.join(HERE, "out")
os.makedirs(FILES, exist_ok=True)
CREDS2 = os.path.join(HERE, "creds2.json")
BACKUP = os.path.join(HERE, "rescreen2-backup-winner.json")
OUT = os.path.join(HERE, "rescreen2-results.json")

EXCLUDE = set()  # fill with client_ids of lines that must never be touched
MAX_SCREEN = 40
WANT_PASSERS = 3
MAX_REPUTATION = 5
MAX_BIND_ATTEMPTS = 3

def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def log(*a):
    print(now_iso(), *a, flush=True)

def save_results(r):
    json.dump(r, open(OUT, "w"), indent=2, ensure_ascii=False)

def _need_creds(path):
    if not os.path.exists(path):
        sys.exit(f"missing creds file: {path} — copy creds-template.json, fill in your own account, chmod 600, then re-run")

def token2():
    _need_creds(CREDS2)
    return json.load(open(CREDS2))["api_key"]

def _curl_api_once(path, body, method):
    """curl 经环境代理调 API（urllib 在本机被截断响应，curl 可靠）。
    凭据走 600 临时配置文件，不进 argv。"""
    import tempfile
    tok = token2()
    body_path = None
    cfg_fd, cfg_path = tempfile.mkstemp(prefix="api2cfg-", dir="/tmp")
    try:
        lines = [f'url = "https://api.bringyour.com{path}"',
                 f'request = "{method}"',
                 'header = "Content-Type: application/json"',
                 f'header = "Authorization: Bearer {tok}"',
                 'silent', 'max-time = 60']
        if body is not None:
            bfd, body_path = tempfile.mkstemp(prefix="api2body-", dir="/tmp")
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

def api2(path, body=None, method="POST"):
    last = None
    for attempt in range(4):
        r = _curl_api_once(path, body, method)
        err = r.get("error") if isinstance(r, dict) else None
        if not (isinstance(err, str) and err.startswith("curl_rc")):
            return r
        last = r
        log("api retry", attempt + 1, path, r.get("error"))
        time.sleep(5 * (attempt + 1))
    return last or {"error": "api_failed"}

def ip_api_curl(ip):
    out = subprocess.run(["curl", "-s", "-m", "25", "-A", screen.UA,
                          f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,regionName,city,isp,org,as,proxy,hosting,mobile,query"],
                         capture_output=True, text=True, timeout=40)
    try:
        return json.loads(out.stdout)
    except Exception:
        return {"status": "fail", "error": "parse_fail"}

def list_proxies2():
    r = api2("/network/proxies", None, method="GET")
    return r.get("clients") or r.get("proxies") or []

_last_create = 0.0
def create_pinned(provider_id):
    global _last_create
    wait = 13 - (time.time() - _last_create)
    if wait > 0:
        time.sleep(wait)
    _last_create = time.time()
    body = {"proxy_config": {"initial_device_state": {"location": {
        "connect_location_id": {"client_id": provider_id}}}}}
    return api2("/network/auth-client", body)

def remove_proxy(proxy_id):
    r = api2("/network/remove-client", {"client_id": proxy_id})
    time.sleep(2)
    return r

def mask_host(host):
    if not host:
        return None
    parts = host.split(".")
    return "***." + ".".join(parts[1:]) if len(parts) > 2 else host

def curl_via(proxy_url, url, timeout=30, write_fmt=None, extra=None, verbose=False):
    cmd = ["curl", "-s", "-m", str(timeout), "-x", proxy_url]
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

def egress_once(proxy_url):
    r = curl_via(proxy_url, "https://api.ipify.org?format=json", timeout=30,
                 write_fmt="\n@@TIME@@%{time_total}", verbose=True)
    if not r["ok"]:
        return {"ip": None, "error": r["error"], "wall_s": r["wall_s"]}
    body, _, t = r["stdout"].partition("\n@@TIME@@")
    try:
        ip = json.loads(body)["ip"]
    except Exception:
        return {"ip": None, "error": "parse_fail", "wall_s": r["wall_s"]}
    return {"ip": ip, "time_total_s": float(t) if t else r["wall_s"]}

def dc_hit(info):
    hay = " ".join(str(info.get(k, "")) for k in ("isp", "org", "as")).lower()
    return [k for k in screen.DC_KEYWORDS if k in hay]

def egress_stable(proxy_url, need=3, max_attempts=6, early_dc_check=True):
    """连续读数：need 次成功且一致。gate/timeout/rc35 时短等待重试（审批门/预热）。
    early_dc_check: 首个成功读数立即查 ip-api，机房直接返回 ('__DC__', reads, info)。"""
    reads, retries = [], 0
    attempts = 0
    while attempts < max_attempts:
        r = egress_once(proxy_url)
        if not r["ip"] and r.get("error") in ("gate_blocked", "timeout", "subprocess_timeout", "curl_rc_35") and retries < 8:
            retries += 1
            log("    egress retry", retries, r.get("error"))
            time.sleep(40)
            continue
        attempts += 1
        reads.append(r)
        good = [x["ip"] for x in reads if x["ip"]]
        if early_dc_check and len(good) == 1:
            info = ip_api_curl(good[0])
            if info.get("hosting") or info.get("proxy") or dc_hit(info):
                return "__DC__", reads, info
        if len(good) >= need and len(set(good[-need:])) == 1:
            return good[-1], reads, None
        if len(set(good)) > 1:
            return None, reads, None
        time.sleep(2)
    return None, reads, None

def download_test(proxy_url):
    r = curl_via(proxy_url, "https://speed.cloudflare.com/__down?bytes=1000000", timeout=90,
                 write_fmt="%{speed_download} %{http_code} %{size_download} %{time_total}",
                 extra=["-o", "/dev/null"])
    if not r["ok"]:
        return {"ok": False, "error": r["error"]}
    p = r["stdout"].strip().split()
    try:
        return {"ok": True, "mbps": round(float(p[0]) * 8 / 1e6, 2), "http_code": p[1],
                "bytes": int(float(p[2])), "time_total_s": float(p[3])}
    except Exception:
        return {"ok": False, "error": "parse_fail"}

def https_check(proxy_url):
    r = curl_via(proxy_url, "https://example.com", timeout=60,
                 write_fmt="%{http_code} %{time_total}", extra=["-o", "/dev/null"])
    if not r["ok"]:
        return {"ok": False, "error": r["error"]}
    p = r["stdout"].strip().split()
    return {"ok": True, "http_code": p[0], "time_total_s": float(p[1])}

def latency_test(proxy_url):
    r = curl_via(proxy_url, "https://api.ipify.org?format=json", timeout=30,
                 write_fmt="\n@@TIME@@%{time_total}")
    if r["ok"]:
        _, _, t = r["stdout"].partition("\n@@TIME@@")
        try:
            return round(float(t) * 1000)
        except Exception:
            return None
    return None

def ippure_via(proxy_url):
    r = curl_via(proxy_url, "https://my.ippure.com/v1/info", timeout=30)
    if not r["ok"]:
        return {"ok": False, "error": r["error"]}
    try:
        d = json.loads(r["stdout"])
        return {"ok": True, "fraud_score": d.get("fraudScore"),
                "is_residential": d.get("isResidential"), "is_broadcast": d.get("isBroadcast"),
                "ip": d.get("ip")}
    except Exception:
        return {"ok": False, "error": "parse_fail"}

def parse_ping0(text):
    text = re.sub(r"\s+", " ", text)
    res = {}
    m = re.search(r"风控值 \(说明\?\)\s*(\d+(?:\.\d+)?)\s*%\s*(\S+)?", text)
    if m: res["risk_pct"] = float(m.group(1)); res["risk_label"] = m.group(2)
    m = re.search(r"共享人数 \(说明\?\)\s*(\d+\s*-\s*\d+|\d+)", text)
    if m: res["shared"] = m.group(1).replace(" ", "")
    m = re.search(r"IP 类型 \(说明\?\)\s*(\S+)", text)
    if m: res["class"] = m.group(1)
    m = re.search(r"原生 IP \(说明\?\)\s*(\S+)", text)
    if m: res["native"] = m.group(1)
    m = re.search(r"IP 位置 \(说明\?\)\s*(.{0,30})", text)
    if m: res["ping0_location"] = m.group(1).strip()
    return res

PREPROXY = os.environ.get("SCREEN_PREPROXY", "")  # e.g. socks5h://127.0.0.1:9050 (Tor); empty = direct
FETCH_PROXY = os.environ.get("FETCH_PROXY", "")  # e.g. http://127.0.0.1:8913; empty = direct

def ping0_check(ip):
    try:
        from scrapling.fetchers import StealthyFetcher
        page = StealthyFetcher.fetch(
            f"https://ping0.cc/ip/{ip}", proxy=(FETCH_PROXY or None),
            headless=True, network_idle=True, solve_cloudflare=True,
            wait_selector="text=风控值", wait_selector_state="visible",
            timeout=240000, retries=1, retry_delay=5)
        text = page.get_all_text(separator=" ") if hasattr(page, "get_all_text") else ""
        if not text:
            text = " ".join(page.css("body *::text").getall())
        parsed = parse_ping0(text)
        return {"ok": bool(parsed.get("risk_pct") is not None), "status": page.status,
                "parsed": parsed, "via": "chain-relay"}
    except Exception as e:
        return {"ok": False, "error": str(e)[:250]}

def scamalytics_check(ip):
    try:
        from scrapling.fetchers import StealthyFetcher
        page = StealthyFetcher.fetch(
            f"https://scamalytics.com/ip/{ip}", proxy=(FETCH_PROXY or None),
            headless=True, network_idle=True, solve_cloudflare=True,
            timeout=240000, retries=1, retry_delay=5)
        text = page.get_all_text(separator=" ") if hasattr(page, "get_all_text") else ""
        if not text:
            text = " ".join(page.css("body *::text").getall())
        res = {"ok": False, "status": page.status}
        m = re.search(r"Fraud Score:\s*(\d+)", text)
        if m:
            res["ok"] = True
            res["fraud_score"] = int(m.group(1))
        m = re.search(r"Risk:\s*([A-Za-z]+)", text)
        if m: res["risk"] = m.group(1).lower()
        for label, key in [("Residential Proxy", "residential_proxy"), ("Anonymizing VPN", "vpn"),
                           ("Tor Exit Node", "tor"), ("Server", "server"), ("Datacenter", "datacenter"),
                           ("Public Proxy", "public_proxy"), ("Web Proxy", "web_proxy")]:
            m = re.search(re.escape(label) + r"\s+(Yes|No|Unknown)\b", text, re.I)
            if m and key not in res:
                res[key] = m.group(1).capitalize()
        hits = []
        for name in ["Firehol", "IPsum", "Spamhaus", "X4Bnet", "Barracuda", "SORBS"]:
            m = re.search(re.escape(name) + r"(?:\s+\w+){0,3}?\s+(Yes|No)\b", text, re.I)
            if m and m.group(1).lower() == "yes":
                hits.append(name)
        res["blacklist_hits"] = hits
        snippets = {}
        for kw in ["Residential Proxy", "VPN", "Tor", "Datacenter", "Blacklist"]:
            m = re.search(r".{0,40}" + re.escape(kw) + r".{0,80}", text, re.I)
            if m:
                snippets[kw] = re.sub(r"\s+", " ", m.group(0))[:160]
        res["snippets"] = snippets
        res["text_head"] = re.sub(r"\s+", " ", text)[:1200]
        return res
    except Exception as e:
        return {"ok": False, "error": str(e)[:250]}

CITY_CN = {"Oklahoma City": "俄克拉荷马城", "Atlanta": "亚特兰大", "Minneapolis": "明尼阿波利斯",
           "Chicago": "芝加哥", "Seattle": "西雅图", "Phoenix": "凤凰城", "Dallas": "达拉斯",
           "Houston": "休斯敦", "Denver": "丹佛", "Las Vegas": "拉斯维加斯", "Portland": "波特兰",
           "Tampa": "坦帕", "Austin": "奥斯汀", "Columbus": "哥伦布", "Cleveland": "克利夫兰",
           "Jacksonville": "杰克逊维尔", "Kansas City": "堪萨斯城", "Salt Lake City": "盐湖城",
           "Miami": "迈阿密", "Charlotte": "夏洛特", "Nashville": "纳什维尔", "San Antonio": "圣安东尼奥",
           "Indianapolis": "印第安纳波利斯", "Sacramento": "萨克拉门托", "Tucson": "图森",
           "Orlando": "奥兰多", "Pittsburgh": "匹兹堡", "Singapore": "新加坡",
           "Tokyo": "东京", "Osaka": "大阪", "Yokohama": "横滨", "Nagoya": "名古屋",
           "Sapporo": "札幌", "Fukuoka": "福冈", "Kyoto": "京都", "Kobe": "神户",
           "Kawasaki": "川崎", "Saitama": "埼玉", "Chiba": "千叶", "Sendai": "仙台",
           "Hiroshima": "广岛", "Kitakyushu": "北九州", "Niigata": "新潟", "Hamamatsu": "浜松",
           "Kumamoto": "熊本", "Okayama": "冈山", "Shizuoka": "静冈", "Sagamihara": "相模原",
           "Funabashi": "船桥", "Hachioji": "八王子", "Matsuyama": "松山", "Kagoshima": "鹿儿岛",
           "Utsunomiya": "宇都宫", "Oita": "大分", "Kanazawa": "金泽", "Nagasaki": "长崎",
           "Toyama": "富山", "Gifu": "岐阜", "Morioka": "盛冈", "Naha": "那霸",
           "Aomori": "青森", "Akita": "秋田", "Yamagata": "山形", "Fukushima": "福岛",
           "Mito": "水户", "Maebashi": "前桥", "Nagano": "长野", "Kofu": "甲府",
           "Tsu": "津", "Otsu": "大津", "Nara": "奈良", "Wakayama": "和歌山",
           "Tokushima": "德岛", "Takamatsu": "高松", "Kochi": "高知", "Saga": "佐贺",
           "Miyazaki": "宫崎", "Yokosuka": "横须贺", "Kawaguchi": "川口", "Himeji": "姬路",
           "Matsudo": "松户", "Nishinomiya": "西宫", "Kurashiki": "仓敷", "Ichikawa": "市川",
           "Fukuyama": "福山", "Amagasaki": "尼崎", "Takasaki": "高崎", "Toyohashi": "丰桥",
           "Okazaki": "冈崎", "Ichinomiya": "一宫", "Kashiwa": "柏", "Suita": "吹田",
           "Hirakata": "枚方", "Toyonaka": "丰中",
           "Istanbul": "伊斯坦布尔", "Ankara": "安卡拉", "Izmir": "伊兹密尔", "Bursa": "布尔萨",
           "Antalya": "安塔利亚", "Adana": "阿达纳", "Konya": "科尼亚", "Gaziantep": "加济安泰普",
           "Mersin": "梅尔辛", "Kayseri": "开塞利", "Eskisehir": "埃斯基谢希尔", "Samsun": "萨姆松",
           "Trabzon": "特拉布宗", "Diyarbakir": "迪亚巴克尔", "Erzurum": "埃尔祖鲁姆",
           "Kocaeli": "科贾埃利", "Izmit": "伊兹米特", "Sakarya": "萨卡里亚", "Balikesir": "巴勒克埃西尔",
           "Tekirdag": "泰基尔达", "Mugla": "穆拉", "Denizli": "代尼兹利", "Hatay": "哈塔伊",
           "Sanliurfa": "尚勒乌尔法", "Kahramanmaras": "卡赫拉曼马拉什", "Aydin": "艾登",
           "Manisa": "马尼萨", "Elazig": "埃拉泽", "Van": "凡城", "Sivas": "锡瓦斯",
           "Ordu": "奥尔杜", "Afyonkarahisar": "阿菲永", "Corum": "乔鲁姆", "Usak": "乌沙克",
           "Isparta": "伊斯帕尔塔", "Kutahya": "屈塔希亚", "Kirikkale": "克勒克卡莱",
           "Osmaniye": "奥斯马尼耶", "Aksaray": "阿克萨赖", "Duzce": "迪兹杰", "Tokat": "托卡特",
           "Edirne": "埃迪尔内", "Zonguldak": "宗古尔达克", "Batman": "巴特曼", "Yalova": "亚洛瓦",
           "Kirklareli": "克尔克拉雷利", "Canakkale": "恰纳卡莱", "Rize": "里泽", "Bolu": "博卢",
           "Nevsehir": "内夫谢希尔", "Karaman": "卡拉曼", "Nigde": "尼代", "Amasya": "阿马西亚",
           "Kastamonu": "卡斯塔莫努", "Giresun": "吉雷松", "Burdur": "布尔杜尔", "Erzincan": "埃尔津詹",
           "Mus": "穆什", "Bitlis": "比特利斯", "Kirsehir": "克谢希尔", "Hakkari": "哈卡里",
           "Agri": "阿勒", "Kars": "卡尔斯", "Igdir": "伊迪尔", "Ardahan": "阿尔达汉",
           "Artvin": "阿尔特温", "Bayburt": "巴伊布尔特", "Gumushane": "古米什哈内",
           "Bingol": "宾格尔", "Tunceli": "通杰利", "Sirnak": "舍尔纳克", "Siirt": "锡尔特",
           "Mardin": "马尔丁", "Adiyaman": "阿德亚曼", "Kilis": "基利斯", "Yozgat": "约兹加特",
           "Cankiri": "昌克勒", "Karabuk": "卡拉比克", "Bartin": "巴尔滕", "Sinop": "锡诺普",
           "Bilecik": "比莱吉克"}

def write_configs2(w):
    info = w.get("ip_api") or {}
    city = info.get("city") or ""
    region = info.get("regionName") or ""
    isp = info.get("isp") or ""
    ipd = w.get("ippure") or {}
    sc = w.get("scamalytics") or {}
    cc = (info.get("countryCode") or "US").upper()
    COUNTRY_CN = {"SG": ("新加坡家宽", "新加坡"), "JP": ("日本家宽", "日本"),
                  "TR": ("土耳其家宽", "土耳其"), "US": ("美国家宽", "美国")}
    if cc in COUNTRY_CN:
        prefix, country_cn = COUNTRY_CN[cc]
    else:
        country_cn = info.get("country") or cc
        prefix = f"{country_cn}家宽"
    city_cn = CITY_CN.get(city, city or country_cn)
    if cc == "SG":
        city_cn = "新加坡"
    isp_short = isp.split()[0] if isp else 'Residential'
    low = isp.lower()
    for kw, short in [("singtel", "Singtel"), ("singapore telecommunications", "Singtel"),
                      ("starhub", "StarHub"), ("mobileone", "M1"), ("m1 ", "M1"),
                      ("myrepublic", "MyRepublic"), ("viewqwest", "ViewQwest"),
                      ("simba", "SIMBA"), ("tpg", "SIMBA"), ("whizcomms", "WhizComms"),
                      ("ocn", "OCN"), ("ntt", "NTT"), ("kddi", "KDDI"), ("softbank", "SoftBank"),
                      ("rakuten", "Rakuten"), ("nuro", "NURO"), ("so-net", "So-net"),
                      ("sony network", "NURO"), ("biglobe", "BIGLOBE"), ("nifty", "nifty"),
                      ("plala", "Plala"), ("internet initiative", "IIJ"), ("iij", "IIJ"),
                      ("j:com", "J:COM"), ("jcom", "J:COM"), ("optage", "eo光"),
                      ("turk telekom", "TurkTelekom"), ("türk telekom", "TurkTelekom"),
                      ("telekomunikasyon", "TurkTelekom"), ("ttnet", "TurkTelekom"),
                      ("turkcell", "Turkcell"), ("superonline", "Superonline"),
                      ("turknet", "TurkNet"), ("türknet", "TurkNet"), ("kablonet", "Kablonet"),
                      ("turksat", "Kablonet"), ("d-smart", "D-Smart"), ("millenicom", "Millenicom"),
                      ("netspeed", "NetSpeed"), ("vodafone", "Vodafone")]:
        if kw in low:
            isp_short = short
            break
    fraud = ipd.get("fraud_score")
    tier = "珍藏" if (fraud is not None and fraud <= 3) else "合格"
    label = f"{prefix}-{city_cn}-二号机-{tier}{fraud if fraud is not None else '查不到'}分-{isp_short}"
    kind = f"{country_cn}住宅出口"
    if cc == "SG" and ipd.get("is_residential") is False:
        kind = "新加坡运营商段出口（非家庭宽带）"
    remark = (f"# 备注: {kind} · {region} {city} · {isp} · 出口IP {w['exit_ip']}"
              f" · IPPure欺诈分 {ipd.get('fraud_score', '查不到')} · Scamalytics {sc.get('fraud_score', '查不到')}")
    flclash = f"""# URnetwork {kind} · FlClash (mihomo) 配置
{remark}
# 生成时间: {w['finalized_at']}
mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
ipv6: false
proxies:
  - name: "{label}"
    type: http
    server: {w['auth_token'].lower()}.{w['proxy_host']}
    port: {w['https_proxy_port']}
    tls: true
    skip-cert-verify: false
proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - "{label}"
rules:
  - MATCH,PROXY
"""
    shadowrocket = f"""URnetwork {kind} · Shadowrocket 配置
{remark.replace('# ', '')}
生成时间: {w['finalized_at']}

添加方式：Shadowrocket → 右上角 + → 类型选 HTTPS，填：
  服务器: {w['proxy_host']}
  端口: {w['https_proxy_port']}
  用户名: {w['auth_token']}
  密码: (留空)
  TLS: 开

或直接导入链接:
{w['https_proxy_url']}
"""
    yaml_name = f"{prefix}-{city_cn}-二号机.yaml"
    sr_name = f"{prefix}-{city_cn}-二号机-shadowrocket.txt"
    with open(os.path.join(FILES, yaml_name), "w") as f:
        f.write(flclash)
    with open(os.path.join(FILES, sr_name), "w") as f:
        f.write(shadowrocket)
    removed = []
    import glob as _glob
    for pat in ("*-二号机.yaml", "*-二号机-shadowrocket.txt"):
        for p in _glob.glob(os.path.join(FILES, pat)):
            if os.path.basename(p) in (yaml_name, sr_name):
                continue
            os.remove(p)
            removed.append(os.path.basename(p))
    return {"yaml": yaml_name, "shadowrocket": sr_name, "removed_old": removed, "city_cn": city_cn}

def save_winner(w):
    c = json.load(open(CREDS2))
    c["winner"] = w
    json.dump(c, open(CREDS2, "w"), indent=2)
    os.chmod(CREDS2, 0o600)
    hs = os.path.join(HERE, "health-state2.json")
    json.dump({"blocked_streak": 0}, open(hs, "w"), indent=2)

def enum_providers(results):
    r = api2("/network/find-provider-locations", {"query": "United States"})
    locs = [l for l in r.get("locations", []) if l.get("location_type") == "country"]
    if not locs:
        return None, {"error": "us location not found", "resp_keys": sorted(r.keys())}
    us_id = locs[0]["location_id"]
    seen, out = set(), []
    def harvest(loc_id, tag):
        city_seen = set()
        for _ in range(2):
            body = {"specs": [{"location_id": loc_id}], "count": 20, "rank_mode": "quality"}
            if city_seen:
                body["exclude_client_ids"] = sorted(city_seen)
            rr = api2("/network/find-providers2", body)
            provs = rr.get("providers", [])
            new = 0
            for p in provs:
                city_seen.add(p["client_id"])
                if p["client_id"] not in seen:
                    seen.add(p["client_id"])
                    p["source"] = tag
                    out.append(p)
                    new += 1
            if not new:
                break
    harvest(us_id, "US-country")
    for city in screen.TARGET_CITIES:
        rr = api2("/network/find-provider-locations", {"query": city})
        cands = [l for l in rr.get("locations", [])
                 if l.get("location_type") == "city" and l.get("name") == city
                 and (l.get("provider_count") or 0) > 0]
        if not cands:
            continue
        loc = max(cands, key=lambda l: l.get("provider_count") or 0)
        harvest(loc["location_id"], city)
    out.sort(key=lambda p: (p.get("tier", 99), -(p.get("estimated_bytes_per_second") or 0)))
    results["enum"] = {"us_location_id": us_id, "total_unique": len(out), "at": now_iso()}
    log("enum done:", len(out), "unique providers")
    return out, None

def qualify(passer):
    sc = passer.get("scamalytics") or {}
    p0 = (passer.get("ping0") or {}).get("parsed") or {}
    ipd = passer.get("ippure") or {}
    reasons = []
    if not sc.get("ok"):
        return "tradeoff", ["Scamalytics 查不到"]
    if sc.get("fraud_score", 99) > 10:
        return "reject", [f"Scamalytics {sc.get('fraud_score')} > 10"]
    for k in ("vpn", "tor", "server", "datacenter", "public_proxy", "web_proxy"):
        if sc.get(k) == "Yes":
            return "reject", [f"Scamalytics {k}=Yes"]
        if k not in sc:
            reasons.append(f"Scamalytics {k} 标记未解析到")
    if sc.get("blacklist_hits"):
        return "reject", [f"黑名单命中 {sc['blacklist_hits']}"]
    if not ipd.get("ok"):
        return "tradeoff", ["IPPure 查不到"]
    if (ipd.get("fraud_score") or 99) > 10:
        return "reject", [f"IPPure {ipd.get('fraud_score')} > 10"]
    if ipd.get("is_residential") is not True:
        return "reject", [f"IPPure isResidential={ipd.get('is_residential')}"]
    if not (passer.get("ping0") or {}).get("ok"):
        return "tradeoff", ["Ping0 查不到"]
    cls = p0.get("class") or ""
    if any(k in cls for k in ("机房", "IDC", "数据中心")):
        return "reject", [f"Ping0 IP类型={cls}"]
    if not cls:
        return "tradeoff", ["Ping0 IP类型未解析到"]
    risk = p0.get("risk_pct")
    shared = p0.get("shared")
    shared_hi = None
    if shared:
        try:
            shared_hi = int(str(shared).split("-")[-1])
        except Exception:
            shared_hi = None
    if risk is None or risk > 25:
        return "tradeoff", [f"Ping0 风控 {risk}"]
    if shared_hi is None or shared_hi > 10:
        return "tradeoff", [f"Ping0 共享 {shared}"]
    if reasons:
        return "tradeoff", reasons
    if sc.get("residential_proxy") == "Yes":
        return "like_winners", ["Residential Proxy 标记 Yes（与现主号/三号同档）"]
    return "full", []

def bind_and_verify(provider_id, expect_ip, results, tag):
    r = create_pinned(provider_id)
    if r.get("error") or not r.get("client_id"):
        return None, f"create_fail:{r.get('error') or sorted(r.keys())}"
    proxy_id = r["client_id"]
    pcr = r["proxy_config_result"]
    purl = pcr["https_proxy_url"]
    log(f"  bound {tag} proxy={proxy_id} host={mask_host(urlparse(purl).hostname)} port={urlparse(purl).port}")
    ip1, reads1, _dc = egress_stable(purl, early_dc_check=False)
    if not ip1 or ip1 == "__DC__":
        remove_proxy(proxy_id)
        return None, f"round1_unstable:{[x.get('ip') or x.get('error') for x in reads1]}"
    info = ip_api_curl(ip1)
    ipd = ippure_via(purl)
    dirty = (info.get("countryCode") != "US" or info.get("hosting") or info.get("proxy")
             or dc_hit(info) or (ipd.get("ok") and ((ipd.get("fraud_score") or 99) > 10
                                                   or ipd.get("is_residential") is not True)))
    if dirty:
        remove_proxy(proxy_id)
        return None, f"bind_ip_dirty:{ip1} {info.get('isp')} ippure={ipd.get('fraud_score')}/{ipd.get('is_residential')}"
    log(f"  round1 ok ip={ip1} (screened {expect_ip}); waiting 600s")
    time.sleep(600)
    ip2, reads2, _dc2 = egress_stable(purl, early_dc_check=False)
    if ip2 != ip1:
        remove_proxy(proxy_id)
        return None, f"round2_drift:{ip1}->{ip2} {[x.get('ip') or x.get('error') for x in reads2]}"
    dl = download_test(purl)
    hc = https_check(purl)
    lat = latency_test(purl)
    winner = {"provider_client_id": provider_id, "proxy_client_id": proxy_id,
              "exit_ip": ip1, "hostname": screen.rdns(ip1), "ip_api": info,
              "ippure": {"fraud_score": ipd.get("fraud_score"),
                         "is_residential": ipd.get("is_residential"),
                         "is_broadcast": ipd.get("is_broadcast"), "source": "rescreen2"},
              "stability": {"t0": reads1, "t10min": reads2},
              "speed": {"latency_ms": lat, "download_mbps": dl.get("mbps")},
              "download": dl, "https_example": hc,
              "proxy_host": pcr["proxy_host"], "https_proxy_port": pcr["https_proxy_port"],
              "http_proxy_port": pcr["http_proxy_port"], "https_proxy_url": purl,
              "auth_token": pcr["auth_token"], "finalized_at": now_iso()}
    return winner, None

def main():
    results = {"started_at": now_iso(), "candidates": [], "passers": []}
    c2 = json.load(open(CREDS2))
    old_winner = c2.get("winner") or {}
    if not old_winner.get("provider_client_id") and os.path.exists(BACKUP):
        old_winner = json.load(open(BACKUP))
        log("restart: old winner recovered from backup")
    old_provider = old_winner.get("provider_client_id")
    old_proxy_id = old_winner.get("proxy_client_id")
    results["old"] = {"provider_client_id": old_provider, "proxy_client_id": old_proxy_id,
                      "exit_ip": old_winner.get("exit_ip")}
    if old_winner.get("provider_client_id"):
        json.dump(old_winner, open(BACKUP, "w"), indent=2)
        os.chmod(BACKUP, 0o600)
    log("old provider recorded:", old_provider)
    c2["winner"] = None
    json.dump(c2, open(CREDS2, "w"), indent=2)
    os.chmod(CREDS2, 0o600)
    log("patrol shield on (winner=null)")
    save_results(results)
    proxies = list_proxies2()
    log("proxies before remove:", [p.get("client_id") for p in proxies])
    for p in proxies:
        remove_proxy(p["client_id"])
    proxies = list_proxies2()
    results["after_remove_count"] = len(proxies)
    if proxies:
        results["fatal"] = "old proxy remove failed"
        save_results(results)
        log("FATAL remove failed, restoring winner")
        save_winner(old_winner)
        return
    log("old proxy removed; slot free")
    save_results(results)
    providers, err = enum_providers(results)
    if providers is None:
        results["fatal"] = f"enum failed: {err}"
        save_results(results)
        log("FATAL enum; restoring old")
        w, why = bind_and_verify(old_provider, old_winner.get("exit_ip"), results, "restore")
        if w:
            w.update({"ping0": old_winner.get("ping0"), "scamalytics": old_winner.get("scamalytics"),
                      "restored_after": "enum_fail"})
            save_winner(w)
            results["restored"] = {"exit_ip": w["exit_ip"]}
        save_results(results)
        return
    exclude = EXCLUDE | ({old_provider} if old_provider else set())
    providers = [p for p in providers if p["client_id"] not in exclude]
    # 排序：城市来源优先（住宅 provider 多在城市级枚举），US-country 垫底（GoCodeIT 机房扎堆）；
    # 同组内按 tier、est_bps 降序；城市组内部按来源城市轮转，避免单一城市扎堆。
    def skey(p):
        return (p.get("tier", 99), -(p.get("estimated_bytes_per_second") or 0))
    city_providers = sorted([p for p in providers if p.get("source") != "US-country"], key=skey)
    country_providers = sorted([p for p in providers if p.get("source") == "US-country"], key=skey)
    by_city = {}
    for p in city_providers:
        by_city.setdefault(p.get("source"), []).append(p)
    interleaved = []
    city_lists = list(by_city.values())
    idx = 0
    while any(idx < len(l) for l in city_lists):
        for l in city_lists:
            if idx < len(l):
                interleaved.append(l[idx])
        idx += 1
    providers = interleaved + country_providers
    results["enum"]["after_exclude"] = len(providers)
    results["enum"]["city_sourced"] = len(city_providers)
    results["enum"]["country_sourced"] = len(country_providers)
    save_results(results)
    log("ordering: city-first interleaved", len(city_providers), "country last", len(country_providers))
    passers = []
    screened = 0
    for p in providers:
        if screened >= MAX_SCREEN:
            break
        if len(passers) >= WANT_PASSERS and screened >= 15:
            break
        pid = p["client_id"]
        screened += 1
        rec = {"provider_client_id": pid, "tier": p.get("tier"),
               "est_bps": p.get("estimated_bytes_per_second"), "source": p.get("source")}
        r = create_pinned(pid)
        if r.get("error") or not r.get("client_id"):
            rec["verdict"] = "create_fail"
            rec["error"] = r.get("error") or sorted(r.keys())
            results["candidates"].append(rec)
            save_results(results)
            log(f"[{screened}] create_fail {pid[:8]} {rec['error']}")
            continue
        proxy_id = r["client_id"]
        pcr = r["proxy_config_result"]
        purl = pcr["https_proxy_url"]
        rec["proxy_client_id"] = proxy_id
        ip, reads, dc_info = egress_stable(purl)
        rec["reads"] = reads
        if ip == "__DC__":
            rec["exit_ip"] = [x["ip"] for x in reads if x["ip"]][0]
            rec["ip_api"] = dc_info
            rec["verdict"] = f"datacenter_early:{dc_hit(dc_info) or 'hosting/proxy'}"
            remove_proxy(proxy_id)
            results["candidates"].append(rec)
            save_results(results)
            log(f"[{screened}] {rec['verdict']} ip={rec['exit_ip']} {dc_info.get('isp')}")
            continue
        if not ip:
            rec["verdict"] = "unstable_or_timeout"
            remove_proxy(proxy_id)
            results["candidates"].append(rec)
            save_results(results)
            log(f"[{screened}] unstable {pid[:8]}")
            continue
        rec["exit_ip"] = ip
        info = ip_api_curl(ip)
        rec["ip_api"] = info
        if info.get("status") != "success":
            rec["verdict"] = "ip_api_fail"
        elif info.get("countryCode") != "US":
            rec["verdict"] = "non_us"
        elif info.get("hosting") or info.get("proxy"):
            rec["verdict"] = "hosting_or_proxy_flag"
        elif dc_hit(info):
            rec["verdict"] = f"datacenter:{dc_hit(info)}"
        else:
            ipd = ippure_via(purl)
            rec["ippure"] = ipd
            if ipd.get("ok") and (ipd.get("fraud_score") or 0) > 25:
                rec["verdict"] = f"ippure_dirty:{ipd.get('fraud_score')}"
            else:
                rec["verdict"] = "pass_prefilter"
                passers.append(rec)
        remove_proxy(proxy_id)
        results["candidates"].append(rec)
        save_results(results)
        log(f"[{screened}] {rec['verdict']} ip={ip} {info.get('city')} {info.get('isp')} passers={len(passers)}")
    results["screened"] = screened
    results["passers_prefilter"] = len(passers)
    save_results(results)
    passers.sort(key=lambda x: -(x.get("est_bps") or 0))
    rep_targets = passers[:MAX_REPUTATION]
    for rec in rep_targets:
        ip = rec["exit_ip"]
        log("reputation for", ip)
        rec["ping0"] = ping0_check(ip)
        log("  ping0:", (rec["ping0"].get("parsed") or rec["ping0"].get("error")))
        rec["scamalytics"] = scamalytics_check(ip)
        sc = rec["scamalytics"]
        log("  scamalytics ok:", sc.get("ok"), "fraud:", sc.get("fraud_score"),
            "rp:", sc.get("residential_proxy"), "hits:", sc.get("blacklist_hits"))
        level, reasons = qualify(rec)
        rec["level"] = level
        rec["level_reasons"] = reasons
        log("  level:", level, reasons)
        save_results(results)
    results["passers"] = rep_targets
    save_results(results)
    order = {"full": 0, "like_winners": 1}
    bindable = [r for r in rep_targets if r.get("level") in order]
    bindable.sort(key=lambda r: (order[r["level"]],
                                 (r.get("scamalytics") or {}).get("fraud_score", 99),
                                 ((r.get("ping0") or {}).get("parsed") or {}).get("risk_pct", 99),
                                 -(r.get("est_bps") or 0)))
    bound = None
    attempts = 0
    for cand in bindable:
        if attempts >= MAX_BIND_ATTEMPTS:
            break
        attempts += 1
        log(f"bind attempt {attempts}: {cand['provider_client_id'][:8]} level={cand['level']}")
        w, why = bind_and_verify(cand["provider_client_id"], cand["exit_ip"], results, f"cand{attempts}")
        if w:
            w["ping0"] = cand.get("ping0")
            w["scamalytics"] = {k: v for k, v in (cand.get("scamalytics") or {}).items()
                                if k not in ("text_head", "snippets")}
            w["rescreen_level"] = cand["level"]
            w["rescreen_reasons"] = cand["level_reasons"]
            save_winner(w)
            cfg = write_configs2(w)
            results["bound"] = {"provider_client_id": cand["provider_client_id"],
                                "exit_ip": w["exit_ip"], "level": cand["level"],
                                "configs": cfg, "speed": w["speed"],
                                "download": w["download"], "https_example": w["https_example"]}
            bound = w
            log("BOUND OK", w["exit_ip"], cfg)
            break
        else:
            cand["bind_fail"] = why
            log("  bind failed:", why)
            save_results(results)
    if not bound:
        log("no qualified/stable candidate; restoring old provider")
        w, why = bind_and_verify(old_provider, old_winner.get("exit_ip"), results, "restore")
        if w:
            w.update({"ping0": old_winner.get("ping0"), "scamalytics": old_winner.get("scamalytics"),
                      "restored_after": "no_qualified_candidate"})
            save_winner(w)
            cfg = write_configs2(w)
            results["restored"] = {"exit_ip": w["exit_ip"], "configs": cfg,
                                   "note": "旧 provider 重绑恢复（新代理凭据已刷新）"}
            log("RESTORED", w["exit_ip"])
        else:
            results["restore_failed"] = why
            log("RESTORE FAILED:", why)
    final_proxies = list_proxies2()
    results["final_proxy_count"] = len(final_proxies)
    results["finished_at"] = now_iso()
    save_results(results)
    if bound or results.get("restored"):
        try:
            os.remove(BACKUP)
            log("backup removed")
        except Exception:
            pass
    log("DONE")

if __name__ == "__main__":
    main()
