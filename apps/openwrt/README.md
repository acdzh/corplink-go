# OpenWrt / LuCI 端

在 OpenWrt / ImmortalWrt 路由器上以纯代理 + 内嵌控制面板形态运行 `corplink-go`，不做路由器 `dnsmasq` 或透明代理联动。

## 包结构

源码在同仓维护，安装包拆成两个：

- **`corplink`（架构相关）**：安装 `/usr/bin/corplink`、`/etc/init.d/corplink`（`procd` 守护）与 `/etc/config/corplink`（UCI 配置），依赖 `ca-bundle`。
- **`luci-app-corplink`（架构无关：`all` / `noarch`）**：纯 LuCI JS 界面（无需 `luci-compat`），包含两个页面：
  - **基本设置**：查看服务运行状态、开关服务、配置混合代理端口、控制面板端口、本地 DNS（默认 `off`）、数据目录（默认 `/etc/corplink`）与 MTU。
  - **控制面板**：通过 `iframe` 嵌入运行在面板端口上的 [httpapi](../../httpapi/static/index.html) 页面，复用完整的登录、节点、测速、TOTP 与日志能力。

## 覆盖架构

| Go 目标 | OpenWrt 包架构 | 常见设备 |
| --- | --- | --- |
| `linux/arm64` | `aarch64_generic`、`aarch64_cortex-a53`、`aarch64_cortex-a72` | 主流 64 位 ARM 路由器与单板机 |
| `linux/arm` (`GOARM=7`) | `arm_cortex-a7_neon-vfpv4`、`arm_cortex-a9` | 32 位 ARM 路由器 |
| `linux/amd64` | `x86_64` | x86 软路由 / 虚拟机 |
| `linux/mipsle` (`GOMIPS=softfloat`) | `mipsel_24kc` | MT7621 等大闪存或外挂存储设备 |

## 安装

先在路由器确认架构与包管理器：

```sh
# OpenWrt 23.05 / ImmortalWrt（opkg）
opkg print-architecture
opkg install corplink_<version>_<arch>.ipk luci-app-corplink_<version>_all.ipk

# OpenWrt 25.x / Snapshot（apk-tools v3）
apk --print-arch
apk add --allow-untrusted corplink-<version>-<arch>.apk luci-app-corplink-<version>-noarch.apk
```

安装完成后刷新 LuCI，进入 **服务 → CorpLink**，在「基本设置」勾选 **启用服务** 并点击 **保存并应用**，随后切换到「控制面板」即可完成登录与连接。

## 本地打包

```bash
# 同时产出 .ipk 与 OpenWrt v3 .apk（需要本机 apk-tools v3 或 docker）
bash apps/openwrt/pack.sh --version 2026.11.22 --out dist/openwrt --format both

# 只产出 .ipk（零外部依赖）
bash apps/openwrt/pack.sh --version 2026.11.22 --out dist/openwrt --format ipk
```

## 注意事项

- 数据目录默认在 `/etc/corplink`，不要改到 `/tmp`，否则重启路由器会丢失 `session.json` 和设备私钥。
- 控制面板无鉴权，请勿将面板端口暴露到公网。
- 如果 LuCI 使用 HTTPS 访问，浏览器可能会拦截 HTTP `iframe`，点击页面顶部的「新窗口打开」按钮即可直接访问面板。
