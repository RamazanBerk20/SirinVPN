#!/bin/sh
set -eu

PROJECT_ROOT=$(unset CDPATH; cd -- "$(dirname -- "$0")/.." && pwd)
DESKTOP_DIR="$PROJECT_ROOT/apps/desktop"
BIN_DIR="$DESKTOP_DIR/src-tauri/binaries"
NO_STRIP=${NO_STRIP:-1}
CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-4}
RUST_TEST_THREADS=${RUST_TEST_THREADS:-4}
export NO_STRIP CARGO_BUILD_JOBS RUST_TEST_THREADS

SIRINVPN_PACKAGE_TMP=$(mktemp -d)
cleanup_package_tmp() {
  rm -rf -- "$SIRINVPN_PACKAGE_TMP"
}
trap cleanup_package_tmp 0
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

prepare_appimage_runtime() {
  [ "$(uname -m)" = x86_64 ] || { echo "The reviewed AppImage runtime is x86_64 only" >&2; return 1; }
  # Match the reviewed type2 runtime at commit fedfad5. The upstream continuous
  # asset may advance; a changed download must fail until explicitly reviewed.
  SIRINVPN_RUNTIME_SHA256=617aa77314d57c8b8e4fae9c3f0b35af7b30d5529cb69e98f64f92510ed98a46
  LDAI_RUNTIME_FILE="${XDG_CACHE_HOME:-"$HOME/.cache"}/tauri/runtime-x86_64-$SIRINVPN_RUNTIME_SHA256"
  if [ ! -f "$LDAI_RUNTIME_FILE" ]; then
    curl --ipv4 --fail --location --retry 2 --connect-timeout 10 --max-time 120 \
      https://github.com/AppImage/type2-runtime/releases/download/continuous/runtime-x86_64 \
      --output "$SIRINVPN_PACKAGE_TMP/runtime"
    printf '%s  %s\n' "$SIRINVPN_RUNTIME_SHA256" "$SIRINVPN_PACKAGE_TMP/runtime" | sha256sum --check
    install -D -m 0644 "$SIRINVPN_PACKAGE_TMP/runtime" "$LDAI_RUNTIME_FILE"
  fi
  printf '%s  %s\n' "$SIRINVPN_RUNTIME_SHA256" "$LDAI_RUNTIME_FILE" | sha256sum --check
  export LDAI_RUNTIME_FILE
}

prepare_appimage_pkgconf_compat() {
  if command -v pkgconf >/dev/null 2>&1; then
    SIRINVPN_REAL_PKGCONF=$(command -v pkgconf)
  elif command -v pkg-config >/dev/null 2>&1; then
    SIRINVPN_REAL_PKGCONF=$(command -v pkg-config)
  else
    return 0
  fi

  SIRINVPN_GDK_PIXBUF_BINARY_DIR=$(
    "$SIRINVPN_REAL_PKGCONF" --variable=gdk_pixbuf_binarydir gdk-pixbuf-2.0 2>/dev/null || true
  )
  if [ -z "$SIRINVPN_GDK_PIXBUF_BINARY_DIR" ] || [ -d "$SIRINVPN_GDK_PIXBUF_BINARY_DIR" ]; then
    return 0
  fi

  SIRINVPN_COMPAT_BIN="$SIRINVPN_PACKAGE_TMP/bin"
  SIRINVPN_GDK_PIXBUF_COMPAT_ROOT="$SIRINVPN_PACKAGE_TMP/gdk-pixbuf-2.0/2.10.0"
  mkdir -p "$SIRINVPN_COMPAT_BIN" "$SIRINVPN_GDK_PIXBUF_COMPAT_ROOT/loaders"
  ln -s "$PROJECT_ROOT/scripts/pkgconf-appimage-compat.sh" "$SIRINVPN_COMPAT_BIN/pkgconf"
  export SIRINVPN_REAL_PKGCONF SIRINVPN_GDK_PIXBUF_COMPAT_ROOT
  PATH="$SIRINVPN_COMPAT_BIN:$PATH"
  export PATH
  echo "Using built-in GdkPixbuf loader compatibility for AppImage packaging."
}

repair_appimage_runtime() {
  SIRINVPN_APPIMAGE_BUNDLE_DIR="$PROJECT_ROOT/target/release/bundle/appimage"
  SIRINVPN_APPDIR="$SIRINVPN_APPIMAGE_BUNDLE_DIR/SirinVPN.AppDir"
  SIRINVPN_APPDIR_SERVER="$SIRINVPN_APPDIR/usr/lib/sirinvpn/sirinvpn-server"
  SIRINVPN_APPIMAGE=
  for SIRINVPN_CANDIDATE in "$SIRINVPN_APPIMAGE_BUNDLE_DIR"/*.AppImage; do
    [ -f "$SIRINVPN_CANDIDATE" ] || continue
    case "$SIRINVPN_CANDIDATE" in
      *.repaired.AppImage) continue ;;
    esac
    if [ -n "$SIRINVPN_APPIMAGE" ]; then
      echo "Expected exactly one AppImage in $SIRINVPN_APPIMAGE_BUNDLE_DIR" >&2
      return 1
    fi
    SIRINVPN_APPIMAGE=$SIRINVPN_CANDIDATE
  done
  if [ ! -d "$SIRINVPN_APPDIR/usr/lib" ] || [ -z "$SIRINVPN_APPIMAGE" ]; then
    echo "Tauri did not produce the expected AppImage bundle" >&2
    return 1
  fi
  if [ ! -f "$SIRINVPN_APPDIR_SERVER" ] || [ ! -f "$BIN_DIR/sirinvpn-server" ]; then
    echo "Tauri did not stage the SirinVPN server payload" >&2
    return 1
  fi

  # linuxdeploy adds an AppImage-local RUNPATH to every staged executable.
  # These two components are installed outside the AppImage. Preserve their
  # canonical bytes, including the helper used for exact installed-build checks.
  for SIRINVPN_SYSTEM_COMPONENT in sirinvpn-server sirinvpn-helper; do
    SIRINVPN_APPDIR_COMPONENT="$SIRINVPN_APPDIR/usr/lib/sirinvpn/$SIRINVPN_SYSTEM_COMPONENT"
    if [ ! -f "$SIRINVPN_APPDIR_COMPONENT" ] || [ ! -f "$BIN_DIR/$SIRINVPN_SYSTEM_COMPONENT" ]; then
      echo "Tauri did not stage $SIRINVPN_SYSTEM_COMPONENT" >&2
      return 1
    fi
    if ! cmp -s "$BIN_DIR/$SIRINVPN_SYSTEM_COMPONENT" "$SIRINVPN_APPDIR_COMPONENT"; then
      install -m 0755 "$BIN_DIR/$SIRINVPN_SYSTEM_COMPONENT" "$SIRINVPN_APPDIR_COMPONENT"
    fi
  done

  # Added after linuxdeploy so it never processes a foreign-architecture ELF;
  # the repack below only compresses the AppDir.
  for SIRINVPN_ARCH in x86_64 aarch64; do
    install -m 0755 "$BIN_DIR/sirinvpn-server-$SIRINVPN_ARCH" \
      "$SIRINVPN_APPDIR/usr/lib/sirinvpn/sirinvpn-server-$SIRINVPN_ARCH"
  done

  for SIRINVPN_LIBRARY in "$SIRINVPN_APPDIR/usr/lib"/libwayland-*.so*; do
    if [ -e "$SIRINVPN_LIBRARY" ] || [ -L "$SIRINVPN_LIBRARY" ]; then
      rm -f -- "$SIRINVPN_LIBRARY"
    fi
  done
  # linuxdeploy discovers bundled libraries only during packaging. Collect their
  # exact distribution provenance and notices before producing the final bytes.
  python3 "$PROJECT_ROOT/scripts/collect-appimage-notices.py" "$SIRINVPN_APPDIR"

  # Tauri's GTK bundler currently includes Bookworm's libwayland, which is
  # incompatible with newer host Mesa releases. Repack with the host ABI libs.
  SIRINVPN_TAURI_CACHE=${XDG_CACHE_HOME:-"$HOME/.cache"}/tauri
  SIRINVPN_APPIMAGE_PLUGIN=
  for SIRINVPN_CANDIDATE in \
    "$SIRINVPN_TAURI_CACHE/linuxdeploy-plugin-appimage.AppImage" \
    "$SIRINVPN_TAURI_CACHE/linuxdeploy-plugin-appimage-$(uname -m).AppImage"; do
    if [ -x "$SIRINVPN_CANDIDATE" ]; then
      SIRINVPN_APPIMAGE_PLUGIN=$SIRINVPN_CANDIDATE
      break
    fi
  done
  if [ -z "$SIRINVPN_APPIMAGE_PLUGIN" ]; then
    echo "Tauri's AppImage output plugin was not found" >&2
    return 1
  fi

  SIRINVPN_REPAIRED_APPIMAGE="${SIRINVPN_APPIMAGE%.AppImage}.repaired.AppImage"
  rm -f -- "$SIRINVPN_REPAIRED_APPIMAGE"
  if ! APPIMAGE_EXTRACT_AND_RUN=1 \
      ARCH=$(uname -m) \
      LDAI_OUTPUT="$SIRINVPN_REPAIRED_APPIMAGE" \
      "$SIRINVPN_APPIMAGE_PLUGIN" --appdir "$SIRINVPN_APPDIR"; then
    rm -f -- "$SIRINVPN_REPAIRED_APPIMAGE"
    return 1
  fi
  mv -f -- "$SIRINVPN_REPAIRED_APPIMAGE" "$SIRINVPN_APPIMAGE"
}

cargo build --manifest-path "$PROJECT_ROOT/Cargo.toml" --locked --release \
  -p sirinvpn-server \
  -p sirinvpn-linux-helper \
  -p sirinvpn-cli \
  -p sirinvpn-release \
  -p sirinvpn-release-fetch

mkdir -p "$BIN_DIR"
install -m 0755 "$PROJECT_ROOT/target/release/sirinvpn-server" "$BIN_DIR/sirinvpn-server"
install -m 0755 "$PROJECT_ROOT/target/release/sirinvpn-helper" "$BIN_DIR/sirinvpn-helper"
install -m 0755 "$PROJECT_ROOT/target/release/sirinvpn" "$BIN_DIR/sirinvpn"
install -m 0755 "$PROJECT_ROOT/target/release/sirinvpn-release" "$BIN_DIR/sirinvpn-release"
install -m 0755 "$PROJECT_ROOT/target/release/sirinvpn-release-fetch" "$BIN_DIR/sirinvpn-release-fetch"
# Per-architecture VPS payloads from packaging/Dockerfile.server-payloads (see
# package-linux-container.sh). sirinvpn-server above stays the host-arch copy.
for SIRINVPN_ARCH in x86_64 aarch64; do
  SIRINVPN_PAYLOAD="$PROJECT_ROOT/target/server-payloads/$SIRINVPN_ARCH-unknown-linux-gnu/release/sirinvpn-server"
  if [ ! -f "$SIRINVPN_PAYLOAD" ]; then
    echo "Build the $SIRINVPN_ARCH VPS payload with packaging/Dockerfile.server-payloads first" >&2
    exit 1
  fi
  install -m 0755 "$SIRINVPN_PAYLOAD" "$BIN_DIR/sirinvpn-server-$SIRINVPN_ARCH"
done
# The tray library is loaded dynamically, so ELF dependency scanning cannot
# discover it. Bundle the build-host version and let linuxdeploy collect its
# dependencies; a newer host tray library may require a newer GLib than ours.
SIRINVPN_TRAY_LIBRARY="$(pkg-config --variable=libdir ayatana-appindicator3-0.1)/libayatana-appindicator3.so.1"
install -m 0644 "$SIRINVPN_TRAY_LIBRARY" "$BIN_DIR/libayatana-appindicator3.so.1"

cd "$DESKTOP_DIR"
if [ "${SIRINVPN_DEPENDENCIES_READY:-0}" != 1 ]; then
  pnpm install --frozen-lockfile
else
  # pnpm 11 checks before every script and would reinstall for this container's store.
  export pnpm_config_verify_deps_before_run=false
fi
pnpm test
pnpm build
prepare_appimage_pkgconf_compat
prepare_appimage_runtime
# The Debian package's file list comes from the install layout shared with the
# AUR packages (scripts/install-linux.sh), merged in as a JSON Merge Patch.
pnpm tauri build --config "$("$PROJECT_ROOT/scripts/install-linux.sh" tauri-deb-files)"
repair_appimage_runtime
# Tauri writes the SemVer version unchanged; a prerelease needs Debian's tilde
# so 1.0.0~rc.1 sorts before 1.0.0. Only the control archive changes.
SIRINVPN_VERSION=$(node -p "require('./src-tauri/tauri.conf.json').version")
python3 "$PROJECT_ROOT/scripts/debian_version.py" \
  "$PROJECT_ROOT/target/release/bundle/deb/SirinVPN_${SIRINVPN_VERSION}_amd64.deb"
