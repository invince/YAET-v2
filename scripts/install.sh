#!/bin/bash

# YAET2 (Yet Another Endpoint Toolkit) Linux installer
# Installs latest AppImage release, desktop entry, and yaet2 CLI symlink.
# Usage: install.sh [tag]   (no tag = newest published release, including betas)

set -euo pipefail

REPO="invince/YAET-v2"
APP_NAME="YAET2"
BINARY_NAME="yaet2"
ICON_URL="https://raw.githubusercontent.com/${REPO}/main/src-tauri/icons/icon.png"

RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
NC='\033[0m'

echo -e "${BLUE}Starting installation of ${APP_NAME}...${NC}"

if ! command -v curl &> /dev/null; then
  echo -e "${RED}Error: curl is not installed. Please install it and try again.${NC}"
  exit 1
fi

mkdir -p "$HOME/.local/bin"
mkdir -p "$HOME/.local/share/applications"
mkdir -p "$HOME/.local/share/icons"

echo "Fetching release information from GitHub..."
REQUESTED_TAG="${1:-}"

if [ -n "$REQUESTED_TAG" ]; then
  RELEASE_JSON=$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/tags/${REQUESTED_TAG}") || true
else
  # /releases/latest skips prereleases, so beta-only repos 404 there.
  # List releases and take the newest published (non-draft) entry instead.
  LIST_JSON=$(curl -fsSL "https://api.github.com/repos/${REPO}/releases?per_page=20") || true
  if command -v python3 >/dev/null 2>&1; then
    TAG=$(printf '%s' "$LIST_JSON" | python3 -c 'import json,sys
releases = [r for r in json.load(sys.stdin) if not r.get("draft")]
print(releases[0]["tag_name"] if releases else "")')
  elif command -v jq >/dev/null 2>&1; then
    TAG=$(printf '%s' "$LIST_JSON" | jq -r '[.[] | select(.draft|not)][0].tag_name // empty')
  else
    echo -e "${RED}Error: python3 or jq is required to read the release list.${NC}"
    exit 1
  fi
  if [ -z "$TAG" ]; then
    echo -e "${RED}Error: No releases found for ${REPO}.${NC}"
    echo -e "Check: https://github.com/${REPO}/releases"
    exit 1
  fi
  RELEASE_JSON=$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/tags/${TAG}") || true
fi

if echo "$RELEASE_JSON" | grep -q '"message":[[:space:]]*"Not Found"'; then
  echo -e "${RED}Error: Release ${REQUESTED_TAG} not found for ${REPO}.${NC}"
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

echo -e "${BLUE}Downloading ${TAG} AppImage: ${LATEST_RELEASE_URL}${NC}"
curl -fL "$LATEST_RELEASE_URL" -o "$DOWNLOAD_PATH"
chmod +x "$DOWNLOAD_PATH"

echo "Downloading icon..."
curl -fsSL "$ICON_URL" -o "$HOME/.local/share/icons/${BINARY_NAME}.png" || true

# Desktop entry: disable WebKitGTK DMA-BUF renderer by default to avoid black
# windows on some Linux/NVIDIA setups (see README Troubleshooting).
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
StartupWMClass=YAET2
EOF

# CLI convenience symlink
ln -sf "$DOWNLOAD_PATH" "$HOME/.local/bin/${BINARY_NAME}"

echo -e "${GREEN}Installation complete!${NC}"
echo -e "App:  ${DOWNLOAD_PATH}"
echo -e "CLI:  ${BINARY_NAME} (e.g. ${BINARY_NAME} mcp, ${BINARY_NAME} doctor)"
echo -e "${BLUE}Note:${NC} Desktop entry sets WEBKIT_DISABLE_DMABUF_RENDERER=1 to avoid black windows on some Linux/NVIDIA systems."
case ":$PATH:" in
  *":$HOME/.local/bin:"*) ;;
  *) echo -e "${RED}Note: ~/.local/bin is not on your PATH — add it to your shell profile to use '${BINARY_NAME}'.${NC}" ;;
esac
