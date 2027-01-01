#!/bin/bash

# YAET2 (Yet Another Endpoint Toolkit) Linux installer
# Installs latest AppImage release, desktop entry, and yaet2 CLI symlink.
# Usage: install.sh [--beta]
#   (no flag) install the newest stable release (prereleases are skipped)
#   --beta    install the newest beta/prerelease (falls back to stable if none)

set -euo pipefail

REPO="invince/YAET-v2"
APP_NAME="YAET2"
BINARY_NAME="yaet2"
ICON_URL="https://raw.githubusercontent.com/${REPO}/main/src-tauri/icons/icon.png"

RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
NC='\033[0m'

if ! command -v curl &> /dev/null; then
  echo -e "${RED}Error: curl is not installed. Please install it and try again.${NC}"
  exit 1
fi

mkdir -p "$HOME/.local/bin"
mkdir -p "$HOME/.local/share/applications"
mkdir -p "$HOME/.local/share/icons"

CHANNEL="stable"
for arg in "$@"; do
  case "$arg" in
    --beta) CHANNEL="beta" ;;
    -h|--help)
      echo "Usage: install.sh [--beta]"
      echo "  --beta   install the newest beta (prerelease); default installs the newest stable release"
      exit 0
      ;;
    *)
      echo -e "${RED}Error: unknown argument: ${arg}${NC}"
      echo "Usage: install.sh [--beta]"
      exit 1
      ;;
  esac
done

echo -e "${BLUE}Starting installation of ${APP_NAME}...${NC}"
echo "Fetching release information from GitHub (${CHANNEL} channel)..."
# /releases/latest skips prereleases, so list releases and filter locally.
# Authenticate when GITHUB_TOKEN is set: the unauthenticated API is limited to
# 60 requests/hour per IP, which a shared/NAT address can exhaust.
API_AUTH=()
if [ -n "${GITHUB_TOKEN:-}" ]; then
  API_AUTH=(-H "Authorization: Bearer ${GITHUB_TOKEN}")
fi
LIST_JSON=$(curl -fsSL "${API_AUTH[@]}" "https://api.github.com/repos/${REPO}/releases?per_page=20") || true

if [[ "$LIST_JSON" != *'"tag_name"'* ]]; then
  echo -e "${RED}Error: could not fetch the release list from GitHub.${NC}"
  echo "If this is an API rate limit, retry with a token: GITHUB_TOKEN=... bash install.sh"
  exit 1
fi

if command -v python3 >/dev/null 2>&1; then
  TAG=$(printf '%s' "$LIST_JSON" | python3 -c '
import json, sys
channel = sys.argv[1]
releases = [r for r in json.load(sys.stdin) if not r.get("draft")]
stable = [r for r in releases if not r.get("prerelease")]
beta = [r for r in releases if r.get("prerelease")]
pool = (beta or releases) if channel == "beta" else stable
# The API does not reliably return newest-first, so sort by publish time.
pool.sort(key=lambda r: r.get("published_at") or r.get("created_at") or "", reverse=True)
print(pool[0]["tag_name"] if pool else "")
' "$CHANNEL")
elif command -v jq >/dev/null 2>&1; then
  if [ "$CHANNEL" = "beta" ]; then
    TAG=$(printf '%s' "$LIST_JSON" | jq -r '[.[] | select(.draft|not)] | sort_by(.published_at) | reverse | .[0].tag_name // empty')
  else
    TAG=$(printf '%s' "$LIST_JSON" | jq -r '[.[] | select((.draft|not) and (.prerelease|not))] | sort_by(.published_at) | reverse | .[0].tag_name // empty')
  fi
else
  echo -e "${RED}Error: python3 or jq is required to read the release list.${NC}"
  exit 1
fi

if [ -z "$TAG" ]; then
  echo -e "${RED}Error: no ${CHANNEL} release found for ${REPO}.${NC}"
  if [ "$CHANNEL" = "stable" ]; then
    echo -e "Only prereleases are published so far — re-run with: install.sh --beta"
  fi
  echo -e "Check: https://github.com/${REPO}/releases"
  exit 1
fi

RELEASE_JSON=$(curl -fsSL "${API_AUTH[@]}" "https://api.github.com/repos/${REPO}/releases/tags/${TAG}") || true

if [[ "$RELEASE_JSON" == *'"message"'*'Not Found'* ]]; then
  echo -e "${RED}Error: release ${TAG} not found for ${REPO}.${NC}"
  echo -e "Check: https://github.com/${REPO}/releases"
  exit 1
fi

TAG=$(echo "$RELEASE_JSON" | grep -m 1 '"tag_name":' | sed -E 's/.*"([^"]+)".*/\1/')

# Releases ship per-arch AppImages (…_aarch64.AppImage / …_amd64.AppImage);
# pick the one matching this machine instead of the first in the list.
case "$(uname -m)" in
  aarch64|arm64) ARCH_PATTERN='aarch64|arm64' ;;
  x86_64|amd64)  ARCH_PATTERN='x86_64|amd64|x64' ;;
  *) echo -e "${RED}Error: unsupported CPU architecture: $(uname -m)${NC}"; exit 1 ;;
esac

LATEST_RELEASE_URL=$(echo "$RELEASE_JSON" | grep "browser_download_url" | grep -i "\.AppImage" | grep -v "\.sig" | grep -Ei "$ARCH_PATTERN" | cut -d '"' -f 4 | head -n 1)

if [ -z "$LATEST_RELEASE_URL" ] || [[ "$LATEST_RELEASE_URL" == *"null"* ]]; then
  echo -e "${RED}Error: Could not find an AppImage for release ${TAG}.${NC}"
  echo -e "Check: https://github.com/${REPO}/releases"
  exit 1
fi

DOWNLOAD_PATH="$HOME/.local/bin/${APP_NAME}.AppImage"
TMP_PATH="${DOWNLOAD_PATH}.tmp.$$"
trap 'rm -f "$TMP_PATH"' EXIT

echo -e "${BLUE}Downloading ${TAG} AppImage: ${LATEST_RELEASE_URL}${NC}"
# Download to a temp file and rename: writing the live AppImage in place fails
# with "Text file busy" while the app (or its MCP server) is running.
curl -fL "$LATEST_RELEASE_URL" -o "$TMP_PATH"
chmod +x "$TMP_PATH"
mv -f "$TMP_PATH" "$DOWNLOAD_PATH"

echo "Downloading icon..."
# Icons are looked up through the icon theme, so drop the PNG into hicolor
# (a bare ~/.local/share/icons/yaet2.png is not found by Icon=yaet2 → dock shows a blank tile).
ICON_DIR="$HOME/.local/share/icons/hicolor/512x512/apps"
mkdir -p "$ICON_DIR"
curl -fsSL "$ICON_URL" -o "${ICON_DIR}/${BINARY_NAME}.png" || true
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -f -t "$HOME/.local/share/icons/hicolor" >/dev/null 2>&1 || true
fi

# Desktop entry: disable WebKitGTK DMA-BUF renderer by default to avoid black
# windows on some Linux/NVIDIA setups (see README Troubleshooting).
# StartupWMClass must match the window's WM_CLASS ("yaet2"), otherwise the dock
# cannot pair the window with the .desktop entry (no icon / duplicate tile).
echo "Creating desktop entry..."
cat > "$HOME/.local/share/applications/${BINARY_NAME}.desktop" <<EOF
[Desktop Entry]
Name=${APP_NAME}
Exec=env WEBKIT_DISABLE_DMABUF_RENDERER=1 "${DOWNLOAD_PATH}"
Icon=${BINARY_NAME}
Type=Application
Categories=Utility;TerminalEmulator;Network;
Comment=Yet Another Endpoint Toolkit
Terminal=false
StartupWMClass=${BINARY_NAME}
EOF

# Desktop shortcut: GNOME/KDE only show .desktop files living on the desktop,
# and GNOME additionally requires the file to be executable and marked trusted.
DESKTOP_DIR="$( (command -v xdg-user-dir >/dev/null 2>&1 && xdg-user-dir DESKTOP) || echo "$HOME/Desktop")"
if [ -d "$DESKTOP_DIR" ]; then
  cp "$HOME/.local/share/applications/${BINARY_NAME}.desktop" "$DESKTOP_DIR/${BINARY_NAME}.desktop"
  chmod +x "$DESKTOP_DIR/${BINARY_NAME}.desktop"
  if command -v gio >/dev/null 2>&1; then
    gio set "$DESKTOP_DIR/${BINARY_NAME}.desktop" metadata::trusted true 2>/dev/null || true
  fi
  DESKTOP_SHORTCUT="$DESKTOP_DIR/${BINARY_NAME}.desktop"
fi

# CLI convenience symlink
ln -sf "$DOWNLOAD_PATH" "$HOME/.local/bin/${BINARY_NAME}"

echo -e "${GREEN}Installation complete!${NC}"
echo -e "App:  ${DOWNLOAD_PATH}"
echo -e "CLI:  ${BINARY_NAME} (e.g. ${BINARY_NAME} mcp, ${BINARY_NAME} doctor)"
echo -e "${BLUE}Note:${NC} Desktop entry sets WEBKIT_DISABLE_DMABUF_RENDERER=1 to avoid black windows on some Linux/NVIDIA systems."
if [ -n "${DESKTOP_SHORTCUT:-}" ]; then
  echo -e "${GREEN}Desktop shortcut:${NC} ${DESKTOP_SHORTCUT}"
fi
case ":$PATH:" in
  *":$HOME/.local/bin:"*) ;;
  *) echo -e "${RED}Note: ~/.local/bin is not on your PATH — add it to your shell profile to use '${BINARY_NAME}'.${NC}" ;;
esac
