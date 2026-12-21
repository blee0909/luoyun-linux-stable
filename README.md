# luoyun-linux-stable

面向 Linux 服务器与 WSL2 的落云（ClashMeta / mihomo）客户端节点稳定性加固与高可用守护方案。

无需 GTK 桌面环境，同时支持 **`x86_64 (amd64)`** 与 **`aarch64 (arm64)`**，通过 `systemd` 常驻托管、配置清洗加固、隔离通道吞吐评分与跨入口域秒级自愈，解决原生客户端在 Linux 下的断连、卡顿与假死问题。

## 解决的核心痛点

1. **单入口关联雪崩**：大量节点共享少量入口域；原 `fallback` 未做入口去重，切到同入口另一节点依然不可用。本方案按入口哈希去重构建热备池，故障时强制跨入口切换并对故障入口递增冷却（300s → 600s → 1200s）与扣分。
2. **「低延迟陷阱」**：原 `url-test` 只测 `generate_204` 延迟，常选中延迟低但严重限速（<1 Mbps）的节点。本方案通过独立隔离端口（`127.0.0.1:17891`）后台异步做 5 秒持续吞吐 + TTFB + 抖动综合评分，**不中断 `7890` 主业务流量**，重罚 `< 5 Mbps` 限速节点。
3. **协议与无效节点污染**：自动过滤到期/公告占位项与无 IPv6 环境下的 IPv6 专用节点；优先 `AnyTLS`（规避 UDP QoS 下 `Hysteria2` 高丢包），并注入 `idle-session-check-interval: 30`、`idle-session-timeout: 60`、`min-idle-session: 6` 会话保活池。
4. **半死抖动与亚健康劣化（Brownout）**：常态 10 秒真实 HTTPS 探测 + 首次异常 2 秒快复测 + 8 次滑动窗口（`≥2/8` 失败即切）+ 连续 3 次 `>1100ms` 亚健康检测（经隔离口 `17891` 对比实测：仅当跨入口备选节点 `<当前×60% 且 <1000ms` 才触发软切换，防本机网络波动误切）；后台异步评分期间零阻塞，重启后 1 秒内热启动恢复上次健康节点。
5. **WSL2 / Linux 网络加固**：关闭无效 IPv6、直连国内高速 DNS/DoH、开启 `sniffer` / `unified-delay` / `tcp-concurrent`，完整保留原订阅分流规则（国内直连、海外走稳定主线）。

## 架构概览

```text
luoyun-core.service (mihomo)
├── 127.0.0.1:7890  -> 落云 -> 自动最优 (主业务代理，支持可选 TUN)
├── 127.0.0.1:17891 -> 测速通道 (隔离后台带宽评分与故障靶向验证，零打扰)
└── 127.0.0.1:9090  -> 本地回环控制 API

luoyun-watchdog.service (luoyun_stable.py)
├── 主线程：10s 心跳 / 2s 快复测 / 5-窗口防抖动 / 跨入口秒级自愈 / 订阅变更热重载
└── 后台线程：每 15 分钟异步跨入口吞吐重排（迟滞 25% 防频繁切换）
```

## 快速部署（任意 Linux 服务器 / WSL2）

```bash
# 1. 克隆仓库
git clone https://github.com/blee0909/luoyun-linux-stable.git
cd luoyun-linux-stable

# 2. 提供订阅配置（二选一，凭据严禁提交到 Git）
# 方式 A：直接放入导出的订阅 YAML（或在本机已用桌面端同步过）
sudo mkdir -p /opt/luoyun-stable/profiles
sudo cp /path/to/your-profile.yaml /opt/luoyun-stable/profiles/subscription.yaml
sudo chmod 600 /opt/luoyun-stable/profiles/subscription.yaml

# 方式 B：无 GUI 服务器通过受保护 .env 拉取订阅
echo 'LUOYUN_SUB_URL="https://你的个人订阅链接"' | sudo tee /opt/luoyun-stable/.env >/dev/null
sudo chmod 600 /opt/luoyun-stable/.env

# 3. 一键安装并启动（自动适配 amd64/arm64，自动拉取 mihomo 与 Geo 数据）
sudo bash scripts/install.sh
```

> 若服务器直连 GitHub Releases 较慢，可先设置 `HTTP_PROXY` / `HTTPS_PROXY` 环境变量再执行 `install.sh`，或提前将 `mihomo` 放到 `/opt/luoyun-stable/mihomo`。

## 日常运维命令（`luoyun-ctl`）

```bash
luoyun-ctl status              # 查看服务状态、当前主节点、跨入口热备排名与切换记录
sudo luoyun-ctl sync           # 从 /opt/luoyun-stable/.env 拉取最新订阅并校验热重载
sudo luoyun-ctl rescore        # 立即触发后台异步跨入口重测与重排
sudo luoyun-ctl tun on         # 开启 Linux TUN 全局透明代理（已预授 cap_net_admin）
sudo luoyun-ctl tun off        # 关闭 TUN，仅保留 127.0.0.1:7890 混合代理
luoyun-ctl test-failover       # 注入死节点故障，验证自动跨入口自愈链路
journalctl -u luoyun-watchdog.service -f
```

终端临时使用代理（未开 TUN 时）：

```bash
export http_proxy=http://127.0.0.1:7890 https_proxy=http://127.0.0.1:7890 all_proxy=socks5h://127.0.0.1:7890
```

## 压测与验收

仓库内置多负载长稳压测工具 `scripts/soak_test.py`（同时叠加 2 req/s 持续交互、多路跨 CDN 持续下载、每 90s 20 并发突发风暴、H2 长连接保活、国内分流校验及定时混沌断链）：

```bash
sudo python3 -u scripts/soak_test.py --minutes 10
# 更长时长（如 1 小时压测）：
sudo python3 -u scripts/soak_test.py --minutes 60 --streams 3 --burst-workers 25 --burst-reqs 150
```

WSL2 晚高峰 10 分钟实测基线：总传输 **4.0 GB**（均速 **56.2 Mbps**，峰值 **76.1 Mbps**），非混沌注入分钟交互 SLA **100%**，满载下 20 并发突发风暴 **96.9%**，注入断链自动跨入口恢复 **11–16s**，`mihomo` 内存稳态 **66–67 MB**、零连接泄漏。

## 安全提示

- 个人订阅链接、节点 YAML、`/opt/luoyun-stable/.env` 与 `/opt/luoyun-stable/runtime-config.yaml` 均包含敏感凭据，本仓库 `.gitignore` 已默认拦截，**严禁**强制提交或公开分享。
- 仅回环地址 `127.0.0.1` 监听代理与管理 API（`allow-lan: false`），不向公网暴露端口。
