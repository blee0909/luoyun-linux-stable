#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BASE_DIR="/opt/luoyun-stable"
MIHOMO_VERSION="${MIHOMO_VERSION:-latest}"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Please run as root (e.g. sudo bash scripts/install.sh)." >&2
  exit 1
fi

# 1. Detect CPU architecture
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64)   MIHOMO_ARCH="amd64-compatible" ;;
  aarch64|arm64)  MIHOMO_ARCH="arm64" ;;
  *)
    echo "Unsupported architecture: $ARCH" >&2
    exit 1
    ;;
esac
echo "[1/5] Detected architecture: $ARCH (mihomo-$MIHOMO_ARCH)"

# 2. Ensure minimal dependencies (python3, pyyaml, curl, setcap)
install_deps() {
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 python3-yaml curl gzip libcap2-bin ca-certificates
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q python3 python3-pyyaml curl gzip libcap ca-certificates
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q python3 python3-pyyaml curl gzip libcap ca-certificates
  elif command -v pacman >/dev/null 2>&1; then
    pacman -Sy --noconfirm --needed python python-yaml curl gzip libcap ca-certificates
  else
    echo "Warning: unknown package manager; ensure python3, PyYAML, curl, gzip, and setcap are installed." >&2
  fi
}

if ! command -v python3 >/dev/null 2>&1 || ! python3 -c "import yaml" 2>/dev/null || ! command -v setcap >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1; then
  echo "[2/5] Installing missing dependencies..."
  install_deps
else
  echo "[2/5] Dependencies OK (python3, PyYAML, curl, setcap)"
fi

# 3. Install mihomo binary if not already present
mkdir -p "$BASE_DIR/profiles"
chmod 700 "$BASE_DIR/profiles"

if [[ ! -x "$BASE_DIR/mihomo" ]]; then
  echo "[3/5] Downloading official mihomo ($MIHOMO_ARCH)..."
  if [[ "$MIHOMO_VERSION" == "latest" ]]; then
    DL_URL="$(curl -fsSL https://api.github.com/repos/MetaCubeX/mihomo/releases/latest | python3 -c "
import sys, json
d = json.load(sys.stdin)
arch = '$MIHOMO_ARCH'
for a in d.get('assets', []):
    n = a['name']
    if f'mihomo-linux-{arch}-' in n and 'go' not in n and n.endswith('.gz'):
        print(a['browser_download_url'])
        break
")"
  else
    DL_URL="https://github.com/MetaCubeX/mihomo/releases/download/${MIHOMO_VERSION}/mihomo-linux-${MIHOMO_ARCH}-${MIHOMO_VERSION}.gz"
  fi
  if [[ -z "${DL_URL:-}" ]]; then
    echo "Failed to resolve mihomo download URL. You may place a mihomo binary at $BASE_DIR/mihomo manually." >&2
    exit 1
  fi
  curl -fsSL --connect-timeout 15 --max-time 180 -o "$BASE_DIR/mihomo.gz" "$DL_URL"
  gunzip -f "$BASE_DIR/mihomo.gz"
  chmod 755 "$BASE_DIR/mihomo"
else
  echo "[3/5] Reusing existing $BASE_DIR/mihomo"
fi
setcap cap_net_admin,cap_net_bind_service+ep "$BASE_DIR/mihomo"

# Populate Geo databases (reuse local Luoyun desktop assets if present, else fetch MetaCubeX meta-rules-dat)
ensure_geo() {
  local name="$1"
  local url="$2"
  local dst="$BASE_DIR/$name"
  if [[ -e "$dst" ]]; then
    return
  fi
  for src in \
    "/usr/share/Luoyun/data/flutter_assets/assets/data/$name" \
    /home/*/.local/share/com.luoyun.app/"$name"
  do
    if [[ -f "$src" ]]; then
      ln -sf "$src" "$dst"
      return
    fi
  done
  echo "  Fetching $name..."
  curl -fsSL --connect-timeout 15 --max-time 120 -o "$dst" "$url" || echo "  Warning: optional $name download failed"
}

ensure_geo "GEOIP.metadb" "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.metadb"
ensure_geo "GEOIP.dat"    "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.dat"
ensure_geo "GEOSITE.dat"  "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat"

# 4. Install engine, CLI, default settings, and systemd units
echo "[4/5] Installing luoyun_stable.py, luoyun-ctl, and systemd units..."
install -m 755 "$REPO_DIR/bin/luoyun_stable.py" "$BASE_DIR/luoyun_stable.py"
ln -sf "$BASE_DIR/luoyun_stable.py" /usr/local/bin/luoyun-ctl

if [[ ! -f "$BASE_DIR/settings.json" ]]; then
  install -m 644 "$REPO_DIR/config/settings.example.json" "$BASE_DIR/settings.json"
fi

install -m 644 "$REPO_DIR/systemd/luoyun-core.service" /etc/systemd/system/luoyun-core.service
install -m 644 "$REPO_DIR/systemd/luoyun-watchdog.service" /etc/systemd/system/luoyun-watchdog.service
systemctl daemon-reload

# 5. Sync (if .env present) & start services if a profile is available
echo "[5/5] Finalizing configuration..."
if [[ -f "$BASE_DIR/.env" ]] && ! compgen -G "$BASE_DIR/profiles/*.yaml" >/dev/null; then
  /usr/local/bin/luoyun-ctl sync
fi

if /usr/local/bin/luoyun-ctl build 2>/dev/null; then
  "$BASE_DIR/mihomo" -t -d "$BASE_DIR" -f "$BASE_DIR/runtime-config.yaml"
  systemctl enable --now luoyun-core.service luoyun-watchdog.service
  echo ""
  echo "Installation complete! Services are running."
  echo "  Status : luoyun-ctl status"
  echo "  Proxy  : http://127.0.0.1:7890"
else
  systemctl enable luoyun-core.service luoyun-watchdog.service
  echo ""
  echo "Installed binaries & systemd units, waiting for subscription YAML:"
  echo "  Option A (file): sudo cp /path/to/profile.yaml $BASE_DIR/profiles/subscription.yaml && sudo chmod 600 $BASE_DIR/profiles/subscription.yaml"
  echo "  Option B (URL) : echo 'LUOYUN_SUB_URL=\"https://...\"' | sudo tee $BASE_DIR/.env && sudo chmod 600 $BASE_DIR/.env && sudo luoyun-ctl sync"
  echo "  Then start     : sudo systemctl start luoyun-core.service luoyun-watchdog.service"
fi
