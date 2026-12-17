# free-node-fleet — sanitized public copy.
# Local config required before running:
#   1. Copy creds-template.json to creds.json / creds2.json / ... (one per
#      URnetwork account, chmod 600) in THIS directory and fill in your own
#      API key (or wallet seed for wallet-registered accounts).
#   2. Outputs (configs, reports) are written to ./out next to this script.
#   3. Optional: set SINGBOX_BIN if sing-box is not on PATH.
# Never commit filled creds files. Missing creds -> clean exit message.
#!/usr/bin/env python3
"""URnetwork exit health patrol, both accounts.
Accounts are read from the ACCOUNTS table below (creds.json, creds2.json, ...).
Per account: HEALTHY silent; DRIFTED clean -> update+report; dead/dirty -> failover to
other passers (excluding the other account's live provider), rescreen if exhausted.
Config files are region-named: flclash-us-<city>.yaml / flclash-us-<city>-phone2.yaml.
"""
import json, os, subprocess, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import screen

HERE = os.path.dirname(os.path.abspath(__file__))
ACCOUNTS = [
    {"label": "主号", "creds": os.path.join(HERE, "creds.json"),
     "state": os.path.join(HERE, "health-state.json"), "suffix": ""},
    {"label": "二号", "creds": os.path.join(HERE, "creds2.json"),
     "state": os.path.join(HERE, "health-state2.json"), "suffix": "-phone2"},
    {"label": "三号", "creds": os.path.join(HERE, "creds3.json"),
     "state": os.path.join(HERE, "health-state3.json"), "suffix": "-phone3"},
    {"label": "四号", "creds": os.path.join(HERE, "creds4.json"),
     "state": os.path.join(HERE, "health-state4.json"), "suffix": "-phone4"},
    {"label": "五号", "creds": os.path.join(HERE, "creds5.json"),
     "state": os.path.join(HERE, "health-state5.json"), "suffix": "-phone5"},
]

def _need_creds(path):
    if not os.path.exists(path):
        sys.exit(f"missing creds file: {path} — copy creds-template.json, fill in your own account, chmod 600, then re-run")

def load_state(path):
    return json.load(open(path)) if os.path.exists(path) else {"blocked_streak": 0}

def save_state(path, s):
    json.dump(s, open(path, "w"), indent=2)

def ippure_via(host, http_port, tok):
    px = ["--proxy", f"http://{host}:{http_port}", "--proxy-user", f"{tok}:"]
    try:
        p = subprocess.run(["curl", "-s", "-m", "25"] + px + ["https://my.ippure.com/v1/info"],
                           capture_output=True, text=True, timeout=40)
        d = json.loads(p.stdout)
        return {"fraud_score": d.get("fraudScore"), "is_residential": d.get("isResidential"),
                "is_broadcast": d.get("isBroadcast"), "ip": d.get("ip")}
    except Exception:
        return None

def clean_enough(ip, host, http_port, tok, expect_cc="US"):
    info = screen.ip_api(ip)
    if info.get("countryCode") != expect_cc or info.get("hosting"):
        return False, info, None
    ipd = ippure_via(host, http_port, tok)
    if ipd and ipd.get("fraud_score") is not None and ipd["fraud_score"] > 10:
        return False, info, ipd
    if expect_cc == "SG":
        # Singapore lines (二号/四号) may sit on carrier segments (PCCW,
        # operator-approved mid-tier): drift acceptance = SG + non-datacenter
        # + IPPure <=10 + Scamalytics <=10; isResidential not required.
        hay = " ".join(str(info.get(k, "")) for k in ("isp", "org", "as")).lower()
        if any(k in hay for k in screen.DC_KEYWORDS):
            return False, info, ipd
        sc = screen.scamalytics(ip)
        sfs = (sc or {}).get("fraud_score")
        if sfs is not None and sfs > 10:
            return False, info, ipd
        if any((sc or {}).get(k) == "Yes" for k in ("datacenter", "server", "vpn", "tor")):
            return False, info, ipd
        return True, info, ipd
    if ipd and ipd.get("is_residential") is False:
        return False, info, ipd
    return True, info, ipd

PREPROXY = os.environ.get("SCREEN_PREPROXY", "")  # e.g. socks5h://127.0.0.1:9050 (Tor); empty = direct
FETCH_PROXY = os.environ.get("FETCH_PROXY", "")  # e.g. http://127.0.0.1:8913; empty = direct

def egress_ip_tor(w):
    """Tor-chained egress fallback: some edges (e.g. JP line's edge-3) time
    out on the VM-direct path while the exit itself is alive; the phone
    direct path is independent of the VM path. Returns ip or None."""
    purl = w.get("https_proxy_url")
    if not purl:
        return None
    for _ in range(3):
        try:
            cmd = ["curl", "-s", "-m", "30"]
            if PREPROXY:
                cmd += ["--preproxy", PREPROXY]
            cmd += ["-x", purl, "https://api.ipify.org?format=json"]
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=45)
            return json.loads(p.stdout)["ip"]
        except Exception:
            time.sleep(5)
    return None

def acct_token(acct):
    _need_creds(acct["creds"])
    c = json.load(open(acct["creds"]))
    return c.get("api_key") or c.get("urn_key")

def acct_cleanup(acct):
    tok = acct_token(acct)
    r = screen.api("/network/proxies", None, token=tok, method="GET")
    for p in (r.get("proxies") or r.get("clients") or []):
        screen.api("/network/remove-client", {"client_id": p["client_id"]}, token=tok)
        time.sleep(2)

def acct_create(acct, pid):
    body = {"proxy_config": {"initial_device_state": {"location": {"connect_location_id": {"client_id": pid}}}}}
    return screen.api("/network/auth-client", body, token=acct_token(acct))

def adopt(acct, pid, note, expect_cc="US"):
    acct_cleanup(acct)
    time.sleep(13)
    r = acct_create(acct, pid)
    if r.get("error") or not r.get("client_id"):
        return None
    pcr = r["proxy_config_result"]
    ip, reads = screen.egress_test3(pcr["proxy_host"], pcr["http_proxy_port"], pcr["auth_token"])
    if not ip:
        screen.api("/network/remove-client", {"client_id": r["client_id"]}, token=acct_token(acct))
        return None
    ok, info, ipd = clean_enough(ip, pcr["proxy_host"], pcr["http_proxy_port"], pcr["auth_token"], expect_cc)
    if not ok:
        screen.api("/network/remove-client", {"client_id": r["client_id"]}, token=acct_token(acct))
        return None
    spd = screen.speed_test(pcr["proxy_host"], pcr["http_proxy_port"], pcr["auth_token"])
    winner = {"provider_client_id": pid, "proxy_client_id": r["client_id"], "exit_ip": ip,
              "country": expect_cc, "hostname": screen.rdns(ip), "ip_api": info,
              "ippure": {"fraud_score": (ipd or {}).get("fraud_score"),
                         "is_residential": (ipd or {}).get("is_residential"),
                         "is_broadcast": (ipd or {}).get("is_broadcast"), "source": "health patrol"},
              "scamalytics": screen.scamalytics(ip), "stability": {"adopt": reads}, "speed": spd,
              "proxy_host": pcr["proxy_host"], "https_proxy_port": pcr["https_proxy_port"],
              "http_proxy_port": pcr["http_proxy_port"], "https_proxy_url": pcr["https_proxy_url"],
              "auth_token": pcr["auth_token"], "finalized_at": screen.now_iso(), "adopted_via": note}
    c = json.load(open(acct["creds"])); c["winner"] = winner
    json.dump(c, open(acct["creds"], "w"), indent=2); os.chmod(acct["creds"], 0o600)
    screen.write_configs(winner, suffix=acct["suffix"])
    return winner

def other_live_pids(acct):
    pids = set()
    for a in ACCOUNTS:
        if a is acct or not os.path.exists(a["creds"]):
            continue
        w = json.load(open(a["creds"])).get("winner") or {}
        if w.get("provider_client_id"):
            pids.add(w["provider_client_id"])
    return pids

def check(acct):
    label = acct["label"]
    if not os.path.exists(acct["creds"]):
        print(f"{label} NO_CREDS"); return
    state = load_state(acct["state"])
    creds = json.load(open(acct["creds"]))
    w = creds.get("winner")
    if not w:
        print(f"{label} NO_WINNER"); return
    host, http_port, tok = w["proxy_host"], w["http_proxy_port"], w["auth_token"]
    ip = screen.egress_ip(host, http_port, tok)
    if ip is None:
        for _ in range(2):
            time.sleep(10)
            ip = screen.egress_ip(host, http_port, tok)
            if ip:
                break
    if ip is None:
        ip = egress_ip_tor(w)
        if ip:
            screen.log("health_tor_fallback_ok", acct=label, ip=ip)
    if ip == screen.BLOCKED:
        state["blocked_streak"] = state.get("blocked_streak", 0) + 1
        save_state(acct["state"], state)
        print(f"{label} BLOCKED streak={state['blocked_streak']} host={host}")
        return
    state["blocked_streak"] = 0
    expect_cc = (w.get("ip_api") or {}).get("countryCode") or w.get("country") or "US"
    if ip and ip == w["exit_ip"]:
        save_state(acct["state"], state)
        screen.log("health_ok", acct=label, ip=ip)
        print(f"{label} HEALTHY ip={ip}")
        return
    if ip and ip != w["exit_ip"]:
        ok, info, ipd = clean_enough(ip, host, http_port, tok, expect_cc)
        if ok:
            w["exit_ip"] = ip; w["ip_api"] = info
            w["ippure"] = {"fraud_score": (ipd or {}).get("fraud_score"),
                           "is_residential": (ipd or {}).get("is_residential"),
                           "is_broadcast": (ipd or {}).get("is_broadcast"), "source": "health patrol"}
            w["finalized_at"] = screen.now_iso()
            creds["winner"] = w
            json.dump(creds, open(acct["creds"], "w"), indent=2); os.chmod(acct["creds"], 0o600)
            screen.write_configs(w, suffix=acct["suffix"])
            save_state(acct["state"], state)
            print(f"{label} DRIFTED new_ip={ip} city={info.get('city')} isp={info.get('isp')} ippure={(ipd or {}).get('fraud_score')}")
            return
    screen.log("health_failover_start", acct=label, last_ip=ip)
    results = json.load(open(screen.RESULTS))
    excl = other_live_pids(acct) | {w["provider_client_id"]}
    backups = [r for r in results if r.get("round2_pass") and r["provider_client_id"] not in excl
               and (r.get("ip_api") or {}).get("countryCode", "US") == expect_cc]
    backups.sort(key=lambda r: (r.get("ippure") or {}).get("fraud_score", 99))
    for b in backups:
        nw = adopt(acct, b["provider_client_id"], "health_failover", expect_cc)
        if nw:
            save_state(acct["state"], state)
            print(f"{label} FAILOVER new_ip={nw['exit_ip']} city={(nw['ip_api'] or {}).get('city')} isp={(nw['ip_api'] or {}).get('isp')} ippure={nw['ippure']['fraud_score']}")
            return
    if expect_cc != "US":
        # Non-US lines (SG/JP/TR...): the US rescreen pool cannot produce
        # exits for them; recovery is a country rescreen, not a US redraw.
        # Report and stop (standards not lowered).
        save_state(acct["state"], state)
        print(f"{label} ALL_DOWN {expect_cc} exit lost; US rescreen not applicable, awaiting {expect_cc} rescreen")
        return
    screen.log("health_rescreen", acct=label)
    screen.enum()
    screen.screen(max_candidates=60, want_passers=2)
    results = json.load(open(screen.RESULTS))
    fresh = [r for r in results if r.get("round2_pass") and r["provider_client_id"] not in excl
             and (r.get("ip_api") or {}).get("countryCode", "US") == expect_cc]
    fresh.sort(key=lambda r: (r.get("ippure") or {}).get("fraud_score", 99))
    for b in fresh:
        nw = adopt(acct, b["provider_client_id"], "health_rescreen", expect_cc)
        if nw:
            save_state(acct["state"], state)
            print(f"{label} FAILOVER_RESCREEN new_ip={nw['exit_ip']} city={(nw['ip_api'] or {}).get('city')} isp={(nw['ip_api'] or {}).get('isp')} ippure={nw['ippure']['fraud_score']}")
            return
    save_state(acct["state"], state)
    print(f"{label} ALL_DOWN no clean exit found; standards not lowered")

if __name__ == "__main__":
    for acct in ACCOUNTS:
        check(acct)
