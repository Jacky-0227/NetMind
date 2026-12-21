<div align="center">

# NetMind

**轻量、隐私优先的 OpenWrt 家庭网络监测、本地多源威胁检测与 AI 诊断系统**

[![CI](https://github.com/Jacky-0227/NetMind/actions/workflows/ci.yml/badge.svg)](https://github.com/Jacky-0227/NetMind/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-teal.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-go.mod-00ADD8?logo=go)](go.mod)
[![OpenWrt](https://img.shields.io/badge/OpenWrt-24.10%20(opkg)%20%7C%2025.12%20(apk)-00B5E2)](scripts/install-openwrt.sh)
[![iOS](https://img.shields.io/badge/iOS-16%2B%20原生%20UIKit-000000?logo=apple)](ios)

[English](README.md) | 简体中文

</div>

<p align="center">
  <img src="docs/images/ios-showcase.png" alt="NetMind 原生 iOS 客户端 — 安全中心 · 事件取证 · 隐私脱敏 AI 助手" width="100%" />
</p>
<p align="center">
  <img src="docs/images/luci-overview.png" alt="NetMind OpenWrt LuCI 网页控制台" width="100%" />
</p>

---

## 为什么做 NetMind？

大多数路由器只告诉你「当前网速多少」，却无法回答：**家里的设备在后台连谁？为什么打游戏突然高延迟？凌晨三点是谁在持续上传？** 而企业级安全方案往往需要昂贵的旁路服务器，还可能把全家访问记录上传到第三方云端。

**NetMind** 直接常驻在你的 OpenWrt 软路由（NanoPi R4S / R5S / x86 / ARM64 设备）上，实测仅占 **~20–26 MiB 内存**，内置 **A03 硬性隐私脱敏门禁**、**中英双语 LuCI 网页控制台**（支持一键切换 `EN / 中文`），以及零第三方依赖的 **原生 iOS 客户端**（~245 KB IPA）。

### 核心特性

- **极简轻量 · 保护闪存 / SD 卡**：单一静态 Go 程序 + 纯 Go SQLite（60 分钟内存环 + 5 分钟批量落盘 + 挂载与磁盘空间写保护）。
- **三层本地主动防御（低误报 · 代理路由感知）**：
  - **第一层 · 本地多源威胁情报库**：本地缓存并每日更新 5 个免费开源威胁情报源（`FeodoTracker`、`SpamhausDROP`、`EmergingThreats`、`BinaryDefense`、`BlocklistDE`）+ 自定义 JSON 名单，全部在路由器内存中毫秒级离线比对，**绝不把家庭访问记录发送给第三方**。
  - **第二层 · 设备行为画像与增量异常检测**：按设备建立独立行为档案（首次接入、历史在线时长、日均下载/上传、常用时段、30+ 常见服务商离线归类、近 30 天新增目标）；采用跨快照正增量计数，杜绝长连接重复累加误报；检测异常上传/深夜上传（`D02`）、短时高并发（`D03`）、非常用端口新地址突增（`D04`）与真周期信标（`D05`，需 ≥ 7 次分离新建连接、跨度 ≥ 90 分钟且间隔偏差 ≤ ±20%）。自动关联 `nf_conntrack` 与 OpenClash/Mihomo 真实路由，代理线路需配合异常上传或威胁命中佐证才告警，同时 **`S01` 威胁情报命中绝不豁免**。
  - **第三层 · 跨事件关联与受控安全响应**：同一设备 2 小时内多项异常自动合并时间线（`S02`）；提供 10 项取证表的 **「事件调查页」**；支持人工二次确认触发 **「临时限制联网（15 / 30 / 60 分钟）」**（通过独立 `inet netmind_guard` 表与内核超时自动释放，绝不改动 `fw4`、OpenClash 或 CAKE，且保留局域网通信）。
- **隐私优先 AI 诊断引擎（本地可逆还原真名 + A03 硬门禁）**：
  - 兼容任意 OpenAI-Compatible 接口（**DeepSeek / OpenAI / OpenRouter / 本地 Ollama**），也可纯离线运行。
  - **请求级本地可逆映射 + 全盘实时快照（`v1.1.0`）**：每次提问自动在路由器内存中把设备名、OpenClash 策略组与节点、事件目标 `IP:端口` 置换为稳定占位符（`[[DEV_1]]`、`[[NODE_1]]`、`[[GRP_1]]`、`[[DST_1]]`），携带全盘实时状态（负载、WAN/CAKE、探测延迟、节点分布、设备流量与 24h 告警）发给模型，返回后在本地毫秒级还原为真名——**既彻底解决蒙眼答非所问，又严格守住零隐私外发**。
  - 出站硬校验（`AuditOutboundJSON`）确保 **任何真实 IPv4/IPv6、MAC、域名、URL、设备名、节点名与凭据绝不会离开路由器**；查询「连了哪些 IP/端口」亦可 100% 在本地吐出清单并一键复制。
- **双端中英双语体验（LuCI 网页 + 原生 iOS App）**：
  - **LuCI 网页端（`状态 → NetMind`）**：总览 / 安全中心 / 设备档案 / 线路质量（可选联动 OpenClash 节点分布）/ AI 助手 / 日周月报 / 系统设置，顶部支持一键切换 **`EN / 中文`**。
  - **原生 iOS 客户端（纯 UIKit，~245 KB IPA，中英双语）**：发光护盾安全中心、7 天风险趋势柱图、设备行为画像、事件调查页、多轮 AI 追问、Bark 富文本推送与 TOFU TLS 证书钉扎。

---

## 架构总览

```mermaid
flowchart TD
    Devices["家庭网络设备（LAN / 可选多 VLAN）"] --> Collector["OpenWrt 采集层（netdev nftables + conntrack + iwinfo + 可选 OpenClash）"]
    Collector --> Perf["网络性能与 CAKE 队列分析"]
    Collector --> Sec["网络安全检测（D01–D05 / S01–S02）"]
    Collector --> Profile["设备行为画像引擎（正增量统计）"]
    Sec --> Intel["本地多源威胁情报库（内存毫秒匹配 · 零外发）"]
    Perf --> DB["本地 SQLite + 60 分钟内存环（5 分钟批量落盘）"]
    Intel --> DB
    Profile --> DB
    DB --> Web["LuCI 网页控制台（Unix Socket + rpcd · EN / 中文）"]
    DB --> iOS["原生 iOS 客户端（TOFU 证书钉扎 · EN / 中文）"]
    DB --> Push["富文本异常推送（Bark / ntfy）"]
    DB --> Guard["受控安全响应（人工确认 · 内核超时自动解除）"]
    DB -. "仅发送脱敏指标（A03 隐私门禁）" .-> AI["可选 AI 引擎（DeepSeek / OpenAI / Ollama）"]
    AI -. "按需深度研判" .-> Web
    AI -. "按需深度研判" .-> iOS
```

---

## 快速安装（OpenWrt）

在 [Releases](https://github.com/Jacky-0227/NetMind/releases) 下载对应架构的安装包（NanoPi R4S/R5S/ARM64 选 `aarch64_generic`，x86 软路由选 `x86_64`，ARMv7 选 `arm_cortex-a7`）。

### 方式一：OpenWrt 25.12+（`apk`）与通用一键安装脚本（推荐）

OpenWrt 25.12 已改用 `apk` 取代 `opkg`。通用 `.tar.gz` 安装包同时兼容 **OpenWrt 25.12（`apk`）与 OpenWrt 24.10（`opkg`）**，自动检测依赖、动态分配不冲突的 `netmind` UID/GID，升级时自动保留已有配置：

```sh
tar -xzf netmind-1.0.0-aarch64_generic.tar.gz
cd netmind-1.0.0-aarch64_generic
sh install-openwrt.sh
```

如需卸载（默认保留配置与历史数据，加 `--purge` 彻底清除）：

```sh
/usr/share/netmind/uninstall.sh          # 保留 /etc/config/netmind 与 /opt/netmind
/usr/share/netmind/uninstall.sh --purge  # 彻底清理
```

### 方式二：OpenWrt 24.10（`opkg` `.ipk` 包）

```sh
opkg update
opkg install curl jq ca-bundle openssl-util
opkg install netmind_1.0.0_aarch64_generic.ipk luci-app-netmind_1.0.0_all.ipk
```

安装完成后打开 LuCI 后台 → **状态 → NetMind** 即可使用（默认自动探测 `eth0` + `br-lan`；国内双线用户可在 `/etc/config/netmind` 中将 `probe_domestic_url` 设为 `https://connect.rom.miui.com/generate_204`，`timezone` 设为 `Asia/Shanghai`）。

### 可选：配置 AI 助手（DeepSeek / OpenAI / OpenRouter / 本地 Ollama）

将密钥存放在权限为 `0600` 的独立文件中（切勿写入 UCI 配置文件）：

```sh
mkdir -p /etc/netmind/secrets && chmod 700 /etc/netmind/secrets
printf '%s\n' 'sk-你的密钥' > /etc/netmind/secrets/ai.key
chown netmind:netmind /etc/netmind/secrets/ai.key && chmod 600 /etc/netmind/secrets/ai.key
uci set netmind.ai.allow_live_summaries='1'
uci commit netmind
/etc/init.d/netmind restart
```

### 可选：配对原生 iOS 客户端

在 OpenWrt 终端执行：

```sh
/usr/share/netmind/pair-mobile.sh
```

脚本会创建最小权限的 `netmind-mobile` 账号，并输出一行包含路由器 IP、随机配对码与 TLS 证书 SHA-256 指纹的配对串：

```text
netmind://192.168.1.1/<随机配对码>/<证书SHA256指纹>
```

通过 AltStore / SideStore / TrollStore 或 Xcode 签名安装 `NetMind-1.0.0-unsigned.ipa`，点击「配对网关」粘贴该字符串即可完成配对与证书钉扎。详见 [docs/IOS_BUILD.md](docs/IOS_BUILD.md)。

---

## 配套项目

- **[openwrt-asuswrt-vlan-gateway](https://github.com/Jacky-0227/openwrt-asuswrt-vlan-gateway)** — 同系列家庭网络网关架构：华硕原厂固件多 VLAN Trunk（`Direct` / `Proxy` / `Game` SSID 即策略）、OpenWrt `fw4`/nftables TProxy 加固与亚毫秒级 CAKE 游戏 QoS。NetMind 可零侵入监测其多网段流量、CAKE 队列与 OpenClash 分流节点。

## 隐私与安全设计

完整安全架构、A03 隐私脱敏规范与最小权限进程拆分详见 [docs/PRIVACY_AND_SECURITY.md](docs/PRIVACY_AND_SECURITY.md)。

## 开源协议

基于 [MIT License](LICENSE) 开源 © 2026 [Jacky-0227](https://github.com/Jacky-0227)。
