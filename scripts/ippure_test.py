# free-node-fleet — sanitized public copy.
# Local config required before running:
#   1. Copy creds-template.json to creds.json / creds2.json / ... (one per
#      URnetwork account, chmod 600) in THIS directory and fill in your own
#      API key (or wallet seed for wallet-registered accounts).
#   2. Outputs (configs, reports) are written to ./out next to this script.
#   3. Optional: set SINGBOX_BIN if sing-box is not on PATH.
# Never commit filled creds files. Missing creds -> clean exit message.
#!/usr/bin/env python3
"""IPPure test through each passer proxy via Scrapling StealthyFetcher.
Screenshot + extracted scores; saves per-IP immediately."""
import json, os, re, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import screen

FILES = os.path.join(HERE, "out")
os.makedirs(FILES, exist_ok=True)
OUT = os.path.join(os.path.dirname(screen.RESULTS), "ippure-results.json")
os.makedirs(FILES, exist_ok=True)

def save(out):
    with open(OUT, "w") as f:
        json.dump(out, f, indent=2, ensure_ascii=False)

def parse_ippure(text):
    res = {}
    m = re.search(r"纯净度[^\d%]{0,30}(\d+(?:\.\d+)?)\s*%", text)
    if m: res["purity_pct"] = float(m.group(1))
    m = re.search(r"真人[^\d%]{0,30}(\d+(?:\.\d+)?)\s*%", text)
    if m: res["human_pct"] = float(m.group(1))
    return res

def main():
    from scrapling.fetchers import StealthyFetcher
    if not os.path.exists(screen.RESULTS):
        sys.exit('no screen results yet — run screen.py first')
    results = json.load(open(screen.RESULTS))
    passers = [r for r in results if r.get("round2_pass")]
    out = json.load(open(OUT)) if os.path.exists(OUT) else {}
    screen.cleanup_proxies()
    for rec in passers:
        pid, ip = rec["provider_client_id"], rec["exit_ip"]
        if out.get(ip, {}).get("screenshot"):
            print(ip, "already done", flush=True)
            continue
        r = screen.create_proxy(pid)
        if r.get("error") or not r.get("client_id"):
            out[ip] = {"error": (r.get("error") or {}).get("message", "create failed")}
            save(out); print(ip, "create failed", flush=True)
            continue
        pcr = r["proxy_config_result"]
        got, reads = screen.egress_test3(pcr["proxy_host"], pcr["http_proxy_port"], pcr["auth_token"])
        print(ip, "egress now:", got, flush=True)
        shot = os.path.join(FILES, f"ippure-{ip}.png")
        def act(page, _shot=shot):
            try:
                page.wait_for_selector("text=纯净度", timeout=60000)
            except Exception:
                pass
            page.wait_for_timeout(3000)
            page.screenshot(path=_shot, full_page=False)
            return page
        try:
            page = StealthyFetcher.fetch(
                "https://ippure.com/",
                proxy={"server": f"http://{pcr['proxy_host']}:{pcr['http_proxy_port']}",
                       "username": pcr["auth_token"], "password": ""},
                headless=True, network_idle=True, timeout=180000,
                page_action=act, retries=2,
            )
            text = page.get_all_text(separator=" ") if hasattr(page, "get_all_text") else ""
            if not text:
                text = " ".join(page.css("body *::text").getall())
            out[ip] = {"status": page.status, "egress_confirmed": got,
                       "parsed": parse_ippure(text),
                       "screenshot": shot if os.path.exists(shot) else None,
                       "text_head": text[:2000]}
            print(ip, page.status, out[ip]["parsed"], flush=True)
        except Exception as e:
            out[ip] = {"error": str(e)[:300], "egress_confirmed": got}
            print(ip, "ERR", str(e)[:200], flush=True)
        save(out)
        screen.remove_proxy(r["client_id"])
        time.sleep(13)
    print("ALL DONE")

if __name__ == "__main__":
    main()
