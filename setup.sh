#!/usr/bin/env bash
# free-node-fleet bootstrap: checks prerequisites and fetches sing-box if missing.
# Safe to re-run. Downloads only the official sing-box release from GitHub.
set -euo pipefail
cd "$(dirname "$0")"

echo "== free-node-fleet setup =="

command -v python3 >/dev/null || { echo "MISSING: python3 (3.10+) — install it first"; exit 1; }
command -v curl >/dev/null || { echo "MISSING: curl — install it first"; exit 1; }
python3 -c 'import sys; assert sys.version_info >= (3,10), "python 3.10+ required"' \
  || { echo "MISSING: python 3.10+"; exit 1; }
echo "python3 + curl: ok"

if command -v sing-box >/dev/null; then
  echo "sing-box: found ($(sing-box version 2>/dev/null | head -1))"
else
  echo "sing-box: not found, downloading official release..."
  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) OS=linux; ARCH=amd64 ;;
    Linux-aarch64|Linux-arm64) OS=linux; ARCH=arm64 ;;
    Darwin-x86_64) OS=darwin; ARCH=amd64 ;;
    Darwin-arm64) OS=darwin; ARCH=arm64 ;;
    *) echo "unsupported platform $(uname -s)-$(uname -m); install sing-box manually: https://sing-box.sagernet.org/installation/"; exit 1 ;;
  esac
  VER=$(curl -sI https://github.com/SagerNet/sing-box/releases/latest | tr -d '\r' | awk -F/ 'tolower($1) ~ /^location:/ {print $NF}' | head -1)
  [ -n "$VER" ] || { echo "could not resolve latest sing-box version"; exit 1; }
  NUM=${VER#v}
  URL="https://github.com/SagerNet/sing-box/releases/download/${VER}/sing-box-${NUM}-${OS}-${ARCH}.tar.gz"
  echo "downloading $URL"
  TMP=$(mktemp -d)
  curl -sL "$URL" -o "$TMP/sb.tar.gz"
  tar -xzf "$TMP/sb.tar.gz" -C "$TMP"
  mkdir -p bin
  cp "$TMP"/sing-box-*/sing-box bin/sing-box
  chmod +x bin/sing-box
  rm -rf "$TMP"
  echo "sing-box installed to ./bin/sing-box — export SINGBOX_BIN=$PWD/bin/sing-box"
fi

python3 - <<'PY'
import importlib.util
for mod, pkg in [("scrapling", "scrapling[fetchers]")]:
    if importlib.util.find_spec(mod) is None:
        print(f"OPTIONAL MISSING: {mod} — needed only for Scamalytics/Ping0 reputation checks; install with: pip install \"{pkg}\" && scrapling install")
    else:
        print(f"{mod}: ok")
PY

echo
echo "Next steps:"
echo "  1. Register a free URnetwork account (https://ur.io) — one account per exit you want."
echo "  2. cp scripts/creds-template.json scripts/creds.json, fill in your API key, chmod 600 scripts/creds.json"
echo "  3. Optional privacy chain: run Tor locally and export SCREEN_PREPROXY=socks5h://127.0.0.1:9050"
echo "  4. Run: python3 scripts/screen.py   (US residential screening; see SKILL.md for other countries)"
echo "Done."
