#!/usr/bin/env bash
# Package corplink and luci-app-corplink into OpenWrt .ipk (opkg) and v3 .apk (apk-tools).
#
# Usage:
#   apps/openwrt/pack.sh [--version 2026.11.22] [--out dist/openwrt] [--format both|ipk|apk]
#
# Environment overrides:
#   VERSION           Raw release version (e.g. 2026.11.22 or 2026.11.22-13)
#   OUT_DIR           Output directory (default: dist/openwrt)
#   FORMAT            both | ipk | apk (default: both)
#   APK_BIN           Host apk-tools v3 binary path (auto-detected if present)
#   APK_DOCKER_IMAGE  Container image providing apk-tools v3 (default: alpine:edge)

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
OPENWRT_DIR="$ROOT_DIR/apps/openwrt"

VERSION="${VERSION:-$(git -C "$ROOT_DIR" describe --tags --always 2>/dev/null || echo 0.0.0)}"
OUT_DIR="${OUT_DIR:-$ROOT_DIR/dist/openwrt}"
FORMAT="${FORMAT:-both}"
APK_BIN="${APK_BIN:-}"
APK_DOCKER_IMAGE="${APK_DOCKER_IMAGE:-alpine:edge}"
MAINTAINER="corplink-go <https://github.com/acdzh/corplink-go>"
URL="https://github.com/acdzh/corplink-go"
LICENSE="MIT"

while [ $# -gt 0 ]; do
	case "$1" in
		--version)
			VERSION="$2"
			shift 2
			;;
		--out)
			OUT_DIR="$2"
			shift 2
			;;
		--format)
			FORMAT="$2"
			shift 2
			;;
		*)
			echo "unknown argument: $1" >&2
			exit 2
			;;
	esac
done

# Normalize tag versions for opkg and apk-tools v3:
#   v2026.11.22     -> 2026.11.22-r1
#   v2026.11.22-13  -> 2026.11.22-r13
#   dev / commit    -> 0.0.0-r1
normalize_version() {
	local raw="${1#v}"
	if [[ "$raw" =~ ^([0-9]+\.[0-9]+\.[0-9]+)-r?([0-9]+)$ ]]; then
		echo "${BASH_REMATCH[1]}-r${BASH_REMATCH[2]}"
	elif [[ "$raw" =~ ^([0-9]+\.[0-9]+\.[0-9]+)$ ]]; then
		echo "${BASH_REMATCH[1]}-r1"
	else
		echo "0.0.0-r1"
	fi
}

PKG_VERSION="$(normalize_version "$VERSION")"

# Detect tar flavor so root ownership works on both GNU tar (Linux) and BSD tar (macOS).
TAR_OWNER_ARGS=()
if tar --version 2>/dev/null | grep -qi "GNU tar"; then
	TAR_OWNER_ARGS=(--numeric-owner --owner=0 --group=0)
else
	TAR_OWNER_ARGS=(--uid 0 --gid 0 --uname root --gname root)
fi

make_tar_gz() {
	local src_dir="$1"
	local out_file="$2"
	shift 2
	COPYFILE_DISABLE=1 tar -czf "$out_file" "${TAR_OWNER_ARGS[@]}" -C "$src_dir" "$@"
}

# Resolve apk-tools v3 command (native host binary or Docker alpine:edge).
APK_MODE="none"
if [ "$FORMAT" = "apk" ] || [ "$FORMAT" = "both" ]; then
	if [ -n "$APK_BIN" ] && "$APK_BIN" mkpkg --help >/dev/null 2>&1; then
		APK_MODE="host"
	elif command -v apk >/dev/null 2>&1 && apk mkpkg --help >/dev/null 2>&1; then
		APK_BIN="$(command -v apk)"
		APK_MODE="host"
	elif command -v docker >/dev/null 2>&1; then
		APK_MODE="docker"
	else
		echo "error: apk-tools v3 (apk mkpkg) or docker is required to build OpenWrt .apk packages" >&2
		exit 1
	fi
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/corplink-openwrt.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"

# Build an opkg .ipk archive from a control directory and a data root directory.
build_ipk() {
	local ctrl_dir="$1"
	local data_dir="$2"
	local out_file="$3"
	local stage="$WORK_DIR/ipk-stage"
	rm -rf "$stage"
	mkdir -p "$stage"

	printf '2.0\n' >"$stage/debian-binary"
	make_tar_gz "$ctrl_dir" "$stage/control.tar.gz" .
	make_tar_gz "$data_dir" "$stage/data.tar.gz" .
	make_tar_gz "$stage" "$out_file" ./debian-binary ./control.tar.gz ./data.tar.gz
}

# Build an OpenWrt apk-tools v3 .apk archive using apk mkpkg.
build_apk() {
	local pkg_name="$1"
	local pkg_arch="$2"
	local pkg_desc="$3"
	local pkg_depends="$4"
	local data_dir="$5"
	local scripts_dir="$6"
	local out_file="$7"

	local tmp_apk="$WORK_DIR/${pkg_name}-${pkg_arch}.apk"
	rm -f "$tmp_apk"

	local -a args=(
		mkpkg
		--info "name:$pkg_name"
		--info "version:$PKG_VERSION"
		--info "arch:$pkg_arch"
		--info "description:$pkg_desc"
		--info "url:$URL"
		--info "license:$LICENSE"
		--info "maintainer:$MAINTAINER"
		--files "$data_dir"
		--output "$tmp_apk"
	)

	if [ -n "$pkg_depends" ]; then
		args+=(--info "depends:$pkg_depends")
	fi

	if [ -f "$scripts_dir/postinst" ]; then
		args+=(--script "post-install:$scripts_dir/postinst")
		args+=(--script "post-upgrade:$scripts_dir/postinst")
	fi
	if [ -f "$scripts_dir/prerm" ]; then
		args+=(--script "pre-deinstall:$scripts_dir/prerm")
	fi
	if [ -f "$scripts_dir/postrm" ]; then
		args+=(--script "post-deinstall:$scripts_dir/postrm")
	fi

	if [ "$APK_MODE" = "host" ]; then
		"$APK_BIN" "${args[@]}"
	else
		local -a docker_args=(
			mkpkg
			--info "name:$pkg_name"
			--info "version:$PKG_VERSION"
			--info "arch:$pkg_arch"
			--info "description:$pkg_desc"
			--info "url:$URL"
			--info "license:$LICENSE"
			--info "maintainer:$MAINTAINER"
			--files /tmp/apk-stage
			--output "$tmp_apk"
		)
		if [ -n "$pkg_depends" ]; then
			docker_args+=(--info "depends:$pkg_depends")
		fi
		if [ -f "$scripts_dir/postinst" ]; then
			docker_args+=(--script "post-install:$scripts_dir/postinst")
			docker_args+=(--script "post-upgrade:$scripts_dir/postinst")
		fi
		if [ -f "$scripts_dir/prerm" ]; then
			docker_args+=(--script "pre-deinstall:$scripts_dir/prerm")
		fi
		if [ -f "$scripts_dir/postrm" ]; then
			docker_args+=(--script "post-deinstall:$scripts_dir/postrm")
		fi
		docker run --rm \
			-v "$WORK_DIR:$WORK_DIR" \
			"$APK_DOCKER_IMAGE" \
			sh -c 'cp -a "$1" /tmp/apk-stage && chown -R 0:0 /tmp/apk-stage && shift && exec apk "$@"' _ "$data_dir" "${docker_args[@]}"
	fi

	cp "$tmp_apk" "$out_file"
	rm -f "$tmp_apk"
}

# Target mapping: "<goarch>|<goarm>|<gomips>|<openwrt_arches_space_separated>"
TARGETS=(
	"arm64|||aarch64_generic aarch64_cortex-a53 aarch64_cortex-a72"
	"arm|7||arm_cortex-a7_neon-vfpv4 arm_cortex-a9"
	"amd64|||x86_64"
	"mipsle||softfloat|mipsel_24kc"
)

echo "Packaging corplink-go OpenWrt packages (version=$PKG_VERSION, format=$FORMAT)"

# 1. Build Go binaries once per Go target, then package each OpenWrt sub-architecture.
for entry in "${TARGETS[@]}"; do
	IFS='|' read -r goarch goarm gomips owrt_arches <<<"$entry"
	bin_dir="$WORK_DIR/bin/$goarch-${goarm:-none}-${gomips:-none}"
	mkdir -p "$bin_dir"
	bin_path="$bin_dir/corplink"

	echo "  -> building Go binary: linux/$goarch ${goarm:+GOARM=$goarm }${gomips:+GOMIPS=$gomips}"
	(
		cd "$ROOT_DIR"
		CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" GOARM="$goarm" GOMIPS="$gomips" \
			go build -trimpath -ldflags "-s -w -X main.version=${VERSION#v}" \
			-o "$bin_path" ./apps/cli
	)

	data_dir="$WORK_DIR/data-corplink-$goarch"
	rm -rf "$data_dir"
	mkdir -p "$data_dir/usr/bin" "$data_dir/etc/init.d" "$data_dir/etc/config"
	install -m 0755 "$bin_path" "$data_dir/usr/bin/corplink"
	install -m 0755 "$OPENWRT_DIR/corplink/files/corplink.init" "$data_dir/etc/init.d/corplink"
	install -m 0644 "$OPENWRT_DIR/corplink/files/corplink.config" "$data_dir/etc/config/corplink"

	installed_size="$(du -sk "$data_dir" | awk '{print $1}')"

	scripts_dir="$WORK_DIR/scripts-corplink"
	rm -rf "$scripts_dir"
	mkdir -p "$scripts_dir"

	cat >"$scripts_dir/postinst" <<'EOF'
#!/bin/sh
if [ -z "${IPKG_INSTROOT:-}" ]; then
	/etc/init.d/corplink enable >/dev/null 2>&1 || true
	/etc/init.d/corplink restart >/dev/null 2>&1 || true
fi
exit 0
EOF
	chmod 0755 "$scripts_dir/postinst"

	cat >"$scripts_dir/prerm" <<'EOF'
#!/bin/sh
if [ -z "${IPKG_INSTROOT:-}" ]; then
	/etc/init.d/corplink stop >/dev/null 2>&1 || true
	/etc/init.d/corplink disable >/dev/null 2>&1 || true
fi
exit 0
EOF
	chmod 0755 "$scripts_dir/prerm"

	for arch in $owrt_arches; do
		if [ "$FORMAT" = "ipk" ] || [ "$FORMAT" = "both" ]; then
			ctrl_dir="$WORK_DIR/ctrl-corplink-$arch"
			rm -rf "$ctrl_dir"
			mkdir -p "$ctrl_dir"
			cat >"$ctrl_dir/control" <<EOF
Package: corplink
Version: $PKG_VERSION
Depends: ca-bundle
Section: net
Architecture: $arch
Installed-Size: $installed_size
Maintainer: $MAINTAINER
Description: CorpLink user-space WireGuard proxy and web control panel
EOF
			printf '/etc/config/corplink\n' >"$ctrl_dir/conffiles"
			cp "$scripts_dir/postinst" "$scripts_dir/prerm" "$ctrl_dir/"
			build_ipk "$ctrl_dir" "$data_dir" "$OUT_DIR/corplink_${PKG_VERSION}_${arch}.ipk"
		fi

		if [ "$FORMAT" = "apk" ] || [ "$FORMAT" = "both" ]; then
			build_apk \
				"corplink" \
				"$arch" \
				"CorpLink user-space WireGuard proxy and web control panel" \
				"ca-bundle" \
				"$data_dir" \
				"$scripts_dir" \
				"$OUT_DIR/corplink-${PKG_VERSION}-${arch}.apk"
		fi
	done
done

# 2. Package architecture-independent luci-app-corplink.
luci_data="$WORK_DIR/data-luci"
rm -rf "$luci_data"
mkdir -p \
	"$luci_data/usr/share/luci/menu.d" \
	"$luci_data/usr/share/rpcd/acl.d" \
	"$luci_data/www/luci-static/resources/view/corplink"

install -m 0644 \
	"$OPENWRT_DIR/luci-app-corplink/root/usr/share/luci/menu.d/luci-app-corplink.json" \
	"$luci_data/usr/share/luci/menu.d/luci-app-corplink.json"
install -m 0644 \
	"$OPENWRT_DIR/luci-app-corplink/root/usr/share/rpcd/acl.d/luci-app-corplink.json" \
	"$luci_data/usr/share/rpcd/acl.d/luci-app-corplink.json"
install -m 0644 \
	"$OPENWRT_DIR/luci-app-corplink/htdocs/luci-static/resources/view/corplink/settings.js" \
	"$luci_data/www/luci-static/resources/view/corplink/settings.js"
install -m 0644 \
	"$OPENWRT_DIR/luci-app-corplink/htdocs/luci-static/resources/view/corplink/panel.js" \
	"$luci_data/www/luci-static/resources/view/corplink/panel.js"

luci_size="$(du -sk "$luci_data" | awk '{print $1}')"

luci_scripts="$WORK_DIR/scripts-luci"
rm -rf "$luci_scripts"
mkdir -p "$luci_scripts"

cat >"$luci_scripts/postinst" <<'EOF'
#!/bin/sh
if [ -z "${IPKG_INSTROOT:-}" ]; then
	rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache/* 2>/dev/null || true
	/etc/init.d/rpcd reload >/dev/null 2>&1 || true
fi
exit 0
EOF
chmod 0755 "$luci_scripts/postinst"

cat >"$luci_scripts/postrm" <<'EOF'
#!/bin/sh
if [ -z "${IPKG_INSTROOT:-}" ]; then
	rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache/* 2>/dev/null || true
	/etc/init.d/rpcd reload >/dev/null 2>&1 || true
fi
exit 0
EOF
chmod 0755 "$luci_scripts/postrm"

if [ "$FORMAT" = "ipk" ] || [ "$FORMAT" = "both" ]; then
	luci_ctrl="$WORK_DIR/ctrl-luci"
	rm -rf "$luci_ctrl"
	mkdir -p "$luci_ctrl"
	cat >"$luci_ctrl/control" <<EOF
Package: luci-app-corplink
Version: $PKG_VERSION
Depends: corplink, luci-base
Section: luci
Architecture: all
Installed-Size: $luci_size
Maintainer: $MAINTAINER
Description: LuCI web interface for CorpLink proxy service
EOF
	cp "$luci_scripts/postinst" "$luci_scripts/postrm" "$luci_ctrl/"
	build_ipk "$luci_ctrl" "$luci_data" "$OUT_DIR/luci-app-corplink_${PKG_VERSION}_all.ipk"
fi

if [ "$FORMAT" = "apk" ] || [ "$FORMAT" = "both" ]; then
	build_apk \
		"luci-app-corplink" \
		"noarch" \
		"LuCI web interface for CorpLink proxy service" \
		"corplink luci-base" \
		"$luci_data" \
		"$luci_scripts" \
		"$OUT_DIR/luci-app-corplink-${PKG_VERSION}-noarch.apk"
fi

echo "Done. Artifacts in $OUT_DIR:"
ls -lh "$OUT_DIR"
