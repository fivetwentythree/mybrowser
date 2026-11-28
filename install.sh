#!/usr/bin/env sh
# One-command installer for MyBrowser.
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/fivetwentythree/mybrowser/main/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/fivetwentythree/mybrowser/main/install.sh | sh -s -- --firefox

set -eu

REPO="fivetwentythree/mybrowser"
RELEASE_URL="https://github.com/${REPO}/releases/latest/download"
BIN_DIR="${MYBROWSER_HOME:+${MYBROWSER_HOME}/bin}"
BIN_DIR="${BIN_DIR:-${XDG_BIN_HOME:-${HOME}/.local/bin}}"
DATA_DIR="${MYBROWSER_HOME:-${XDG_DATA_HOME:-${HOME}/.local/share}/mybrowser}"
EXT_DIR="${DATA_DIR}/extension"
TMP_DIR="$(mktemp -d)"

cleanup() {
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT INT TERM

say() {
  printf '%s\n' "$*"
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1
}

OS="$(uname -s)"
ARCH="$(uname -m)"
ASSET=""
case "${OS}:${ARCH}" in
  Darwin:arm64|Darwin:aarch64) ASSET="mybrowser-macos-arm64.tar.gz" ;;
  Darwin:x86_64)               ASSET="mybrowser-macos-x64.tar.gz" ;;
  Linux:x86_64|Linux:amd64)    ASSET="mybrowser-linux-x64.tar.gz" ;;
  Linux:arm64|Linux:aarch64)   ASSET="mybrowser-linux-arm64.tar.gz" ;;
esac

mkdir -p "${BIN_DIR}" "${EXT_DIR}"

installed_bin=0
installed_ext=0

if [ -n "${ASSET}" ] && need_cmd curl; then
  say "Downloading MyBrowser..."
  if curl -fsSL "${RELEASE_URL}/${ASSET}" -o "${TMP_DIR}/${ASSET}" 2>/dev/null; then
    tar -xzf "${TMP_DIR}/${ASSET}" -C "${TMP_DIR}"
    chmod 0755 "${TMP_DIR}/mybrowser"
    mv "${TMP_DIR}/mybrowser" "${BIN_DIR}/mybrowser"
    installed_bin=1
  fi
  if curl -fsSL "${RELEASE_URL}/mybrowser-extension.zip" -o "${TMP_DIR}/mybrowser-extension.zip" 2>/dev/null; then
    rm -rf "${EXT_DIR}"
    mkdir -p "${EXT_DIR}"
    if need_cmd unzip; then
      unzip -qo "${TMP_DIR}/mybrowser-extension.zip" -d "${EXT_DIR}"
      installed_ext=1
    elif need_cmd tar; then
      tar -xf "${TMP_DIR}/mybrowser-extension.zip" -C "${EXT_DIR}"
      installed_ext=1
    fi
  fi
fi

# Fallback: build automatically from source if no prebuilt asset exists for this machine.
if [ "${installed_bin}" -eq 0 ] || [ "${installed_ext}" -eq 0 ]; then
  if ! need_cmd git || ! need_cmd cargo || ! need_cmd bun; then
    say "No prebuilt release was found for ${OS}/${ARCH}, and building from source needs git, Rust (cargo), and Bun."
    say "Install them, then re-run this command."
    exit 1
  fi
  say "Building MyBrowser for ${OS}/${ARCH} (this takes about a minute)..."
  git clone --depth 1 "https://github.com/${REPO}.git" "${TMP_DIR}/src" >/dev/null 2>&1
  if [ "${installed_ext}" -eq 0 ]; then
    (cd "${TMP_DIR}/src" && bun install --frozen-lockfile >/dev/null 2>&1 && bun run build >/dev/null 2>&1)
    rm -rf "${EXT_DIR}"
    mkdir -p "${EXT_DIR}"
    cp -R "${TMP_DIR}/src/dist/." "${EXT_DIR}/"
    installed_ext=1
  fi
  if [ "${installed_bin}" -eq 0 ]; then
    (cd "${TMP_DIR}/src/rust" && cargo build --release >/dev/null 2>&1)
    chmod 0755 "${TMP_DIR}/src/rust/target/release/mybrowser"
    mv "${TMP_DIR}/src/rust/target/release/mybrowser" "${BIN_DIR}/mybrowser"
    installed_bin=1
  fi
fi

say "✓ Installed mybrowser to ${BIN_DIR}/mybrowser"
say "✓ Installed extension files to ${EXT_DIR}"

# Configure detected AI assistants, start the background service, pre-pair the extension, and open Chrome's extensions page.
export PATH="${BIN_DIR}:${PATH}"
export MYBROWSER_EXTENSION_DIR="${EXT_DIR}"
exec "${BIN_DIR}/mybrowser" install --yes "$@"
