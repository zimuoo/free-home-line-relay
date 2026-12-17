# free-node-fleet — sanitized public copy.
# Local config required before running:
#   1. Copy creds-template.json to creds.json / creds2.json / ... (one per
#      URnetwork account, chmod 600) in THIS directory and fill in your own
#      API key (or wallet seed for wallet-registered accounts).
#   2. Outputs (configs, reports) are written to ./out next to this script.
#   3. Optional: set SINGBOX_BIN if sing-box is not on PATH.
# Never commit filled creds files. Missing creds -> clean exit message.
#!/usr/bin/env python3
"""生成 家宽自动最优版-2026-12-08.yaml：url-test 组自动选最快直连节点。
节点：新加坡四号 / 日本二号（札幌 NURO）/ 土耳其五号（伊斯坦布尔 TurkNet）/ 休斯敦三号。
2026-12-08 多国扩展后更新（JP/TR 绑定成功才放对应节点）。"""
import json
import os

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "out", "auto-best.yaml")


def _need_creds(path):
    if not os.path.exists(path):
        sys.exit(f"missing creds file: {path} — copy creds-template.json, fill in your own account, chmod 600, then re-run")

def winner(fn):
    p = os.path.join(HERE, fn)
    _need_creds(p)
    return json.load(open(p))["winner"]


def node(name, w):
    return {"name": name, "type": "http",
            "server": f"{w['auth_token'].lower()}.{w['proxy_host']}",
            "port": w["https_proxy_port"], "tls": True}


def tier(w):
    fs = (w.get("ippure") or {}).get("fraud_score")
    t = "珍藏" if (fs is not None and fs <= 3) else "合格"
    return f"{t}{fs if fs is not None else '查不到'}分"


def main():
    proxies = []
    w4 = winner("creds4.json")
    proxies.append(node(f"直连-新加坡家宽-新加坡-四号机-{tier(w4)}", w4))
    w2 = winner("creds2.json")
    cc2 = (w2.get("ip_api") or {}).get("countryCode") or w2.get("country")
    if cc2 == "JP":
        proxies.append(node(f"直连-日本家宽-札幌-二号机-{tier(w2)}", w2))
    elif cc2 == "SG":
        # JP peer died ~25 min after bind (2026-12-08 22:43 CST probes dead);
        # 二号 settled back to SG PCCW by parallel recovery 23:04 CST.
        proxies.append(node(f"直连-新加坡家宽-新加坡-二号机-{tier(w2)}", w2))
    w5 = winner("creds5.json")
    if (w5.get("ip_api") or {}).get("countryCode") == "TR":
        proxies.append(node(f"直连-土耳其家宽-伊斯坦布尔-五号机-{tier(w5)}", w5))
    w3 = winner("creds3.json")
    proxies.append(node(f"直连-美国家宽-休斯敦-三号机-{tier(w3)}", w3))

    cfg = {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "info",
        "ipv6": False,
        "proxies": proxies,
        "proxy-groups": [{
            "name": "自动最优",
            "type": "url-test",
            "url": "http://www.gstatic.com/generate_204",
            "interval": 60,
            "tolerance": 50,
            "proxies": [p["name"] for p in proxies],
        }],
        "rules": ["GEOIP,CN,DIRECT", "MATCH,自动最优"],
    }
    with open(OUT, "w", encoding="utf-8") as f:
        yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)
    back = yaml.safe_load(open(OUT, encoding="utf-8"))
    assert back["proxy-groups"][0]["type"] == "url-test"
    assert len(back["proxies"]) == len(proxies)
    assert back["proxy-groups"][0]["proxies"] == [p["name"] for p in proxies]
    print("OK", OUT)
    print("nodes:", [p["name"] for p in proxies])
    print("group:", back["proxy-groups"][0]["name"], "interval", back["proxy-groups"][0]["interval"],
          "tolerance", back["proxy-groups"][0]["tolerance"], "url", back["proxy-groups"][0]["url"])


if __name__ == "__main__":
    main()
