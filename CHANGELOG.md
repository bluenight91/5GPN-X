# Changelog

## v1.4.0 (2026-12-08)

### Added

- **全新精密网络仪器风 WebUI（`webui/index.html`）**：保持单文件零构建（Vercel 与本机 `/console` 自动部署即生效），全面重设计浅色冷石 / 深色炭黑双主题、定制全套矢量图标（桌面侧边栏 + 移动端自动隐藏底栏）、`tabular-nums` 等宽数字排版。
- **首页信息架构与可视化升级**：顶部实时吞吐仪表 + 出口一键快速切换栏 + 自定义自动刷新开关；5 列对称 KPI 指标卡与分级进度条；服务健康矩阵；升级渐变面积流量图与延迟图（动态 Y 轴留白、悬浮十字准星光环、点击图例开关单条曲线）。
- **内置弹窗与运维交互升级**：用内置无障碍确认/输入弹窗全面替代浏览器原生 `confirm()`/`prompt()`；代理凭据新增一键复制按钮；快照列表支持行内直接点按「恢复 / 删除」。
- **新增 WebUI 运维与安全后端接口（`lib/api-server.py`）**：新增 `GET/POST /api/api-allow`（API 来源白名单管理，展示当前来访 IP 防误锁）、`GET/POST /api/failover`（出口故障转移开关与候选顺序管理）、`POST /api/rotate-token`（一键轮换 API 令牌并自动同步到本机浏览器）。

## v1.3.1 (2026-12-08)

### Fixed

- **Mihomo TUN 默认栈回退为 `gvisor`（保留 `gso: true` + `mtu: 9000`）**：`v1.3.0` 将默认栈切换为 `mixed`（TCP 走 `system` 栈），在 Linux 上会绑定 TUN IP 的随机高端口并将 SYN 注入内核 `INPUT` 链；在默认 `FIREWALL_MODE=preserve`（I1）且主机 `INPUT` 为 `policy drop`（未放行 `iifname "pgw-*"`）的环境下会静默丢弃出站 TCP。现恢复 `gvisor` 为默认栈以保证防火墙无关的可靠出网，同时完整保留 `gso` + `mtu 9000` 性能提升；主机已放行 `pgw-*` 入站时仍可通过 `MIHOMO_STACK=mixed` 显式启用。
- **修复 `doctor --deep` 出网与 DoH 探测假阳性/多 URL 拼接 Bug**：`curl -w '%{http_code}' ... || echo 000` 在超时时会输出 `000000`，绕过 `!= "000"` 检查误报 `[PASS]`；现改用正则 `^[1-5][0-9]{2}$` 严格校验 HTTP 状态码，并修复 `/etc/mosdns/.remote_dns` 含多个 DoH URL 时 `grep -m1 -o` 拼接多行导致探测失败的问题。

## v1.3.0 (2026-12-08)

### Added

- **原生 Go TCP/443 零拷贝网关（`lib/wa-shim.go`）**：替代热路径上的单线程 Python `wa-shim.py`；新增 `WA_SHIM_DIRECT_SNI=1` 直连 TLS SNI 快路径，在进程内解析 ClientHello SNI（~34 ns/op）、经单飞 IPv4 DNS 缓存直连上游并以 Linux `splice(2)` 零拷贝转发，消除回环 TCP 跳与 `sniproxy` 双次用户态拷贝；非标准/异常流量仍无缝 fail-open 到 `sniproxy`，无 Go 环境保留 `wa-shim.py` 回退。
- **QUIC 代理引擎全面升级（`lib/quic-proxy.go`）**：64 分片无锁热路径（`netip.AddrPort` + 1s 原子时钟，0 alloc/packet）、支持 **QUIC v2（RFC 9369）** 与 **后量子（ML-KEM）多包分片 CRYPTO 重组**、内置单飞 IPv4 DNS 缓存（默认直连本机 `mosdns`）+ 自环/私网 IP 防护、客户端 CIDR ACL 与 16 并发建连池防泛洪。
- **SOCKS5 UDP ASSOCIATE（RFC 1928）**：`lib/client-socks.go` 新增 UDP 转发，支持 Telegram 语音通话与 QUIC over SOCKS5。
- **TLS 证书自动热重载**：`5gpn-api` 与 `5gpn-clash-remote` 按文件 mtime 自动重载 Let's Encrypt 证书，续期零中断。
- 新增可选私网 HTTP/HTTPS 正向代理：默认 TCP `38444`，客户端 CIDR 与 Basic 用户名/密码双重限制，支持普通 HTTP 转发和 HTTPS CONNECT；以 `pxout` 运行并跟随当前出口。CLI、API、WebUI、Telegram、doctor、防火墙及卸载流程均已集成。

### Changed

- **Mihomo TUN 与分流引擎优化**：默认 TUN 切换为 `stack: mixed` + `gso: true`（`gso-max-size: 65536`）+ `mtu: 9000`；`sniffer` 新增 `QUIC: {ports: [443]}` 修复 HTTP/3 分流；启用 `tcp-concurrent`、`unified-delay`、`keep-alive` 与 DNS `arc` 缓存；DNS 上游去重并优先海外解析；自动将 `rules.conf` 中的 GitHub `/blob/` 网页链接规范化为 `raw.githubusercontent.com`；支持保留 `,no-resolve`。
- **mosdns 性能与抗干扰优化**：`fallback` 改为阈值按需触发（`always_standby: false`），消除健康场景下的三级并发查询放大与 TCP 超时刷屏；`lazy_cache_ttl` 提升至 24h 并启用 `dump_file` 跨重启持久化；私网代理域名抑制 `HTTPS (65) / SVCB (64)` 记录防 ECH 破坏 SNI 分流；`update-rules.sh` 并发带超时拉取规则、动态海外 `bootstrap`、TCP 回退去重 DoH。
- **控制面与运维提速**：`api-server.py` 启用 HTTP/1.1 Keep-Alive + Gzip 压缩、`/api/mihomo/overview` 并发拉取 + 短期缓存（消除 1s 阻塞）、`/api/status` 合并为单次 `systemctl is-active` 调用、`/proc/net/tcp` 零 fork 连接统计与 JSON mtime 缓存；WebUI 切后台自动暂停轮询；`do_update` 跳过冗余 `apt-get` 与多出口重复 `regen_smart`；`check_exits` 并发探测；全 Go 服务纳入低内存 `GOMEMLIMIT=32MiB`。
- **凭据安全加固**：`client-socks`、`client-http-proxy`、`clash-remote` 改为通过 `EnvironmentFile` 环境变量读取密码/密钥（兼容 CLI 参数），不再在 `ps aux` / `/proc/<pid>/cmdline` 中暴露明文；`client-http-proxy` / `client-socks` / `client-mtproto` / `clash-remote` 均修复 half-close 截断、启用 TCP KeepAlive 与 `Type=notify` 就绪通知，且 `client-http-proxy` 排空 `bufio.Reader` 恢复 `splice(2)` 零拷贝。
- 客户端网段现在支持 IPv4 `/31` 与 `/32`，可在保留默认网段的同时精确放行单个客户端 IP。
- WebUI 登录页现在记住控制面板地址和 API 令牌（localStorage 持久化，旧 sessionStorage 会话令牌自动迁移），重新打开页面自动连接；「清除」按钮仍会彻底擦除凭据。注意：令牌持久化在本机浏览器中，公用设备上请务必用「清除」退出。

### Fixed

- 修复 `install_whatsapp_shim()` 硬编码 `WA_SHIM_ALLOW_CIDR=172.22.0.0/16` 导致 `5gpn update` 覆盖自定义多客户端网段的回归；`set_client_cidr` 现同步刷新 `quic-proxy.env`。
- 修复 `api-server.py` `list_exits()` 仍读取旧 sing-box `.json` 导致 mihomo/WG 出口地址显示为空的问题。
- 修复 `set_policy()` 使用 `grep -vF "${cat}="` 可能误删同后缀分类名的问题（改用 `awk` 精确匹配）。
- 公网 8111 的 iOS 描述文件服务对每个连接起一个 systemd 实例。扫描器连上后不发请求时，10 秒 SIGALRM 超时会把该实例记成 failed，整机 `systemctl is-system-running` 变成 degraded，外部编排的健康门禁因此判定更新失败。超时现在以退出码 0 结束；单元声明 `SuccessExitStatus=ALRM`，并在安装/更新时清掉已经 failed 的实例。
- doctor 检查多客户端网段时，按 mosdns 的空格分隔格式比对 CIDR，避免配置实际已刷新却因持久化值使用逗号而误报警告；新增 `rules.conf` GitHub `/blob/` 链接巡检提醒。
- WebUI 7d/30d 日汇总流量图纵轴单位错误：日汇总点是一天的总字节量，此前套用速率公式（字节×8÷86400）把每日总量显示成"全天平均速率"（如 7.7GB/天 显示为 717 Kbps）。现在日汇总视图按每日总量（GB/天）绘制，并在图注中注明"流量=每日总量，延迟=日均值"，与速率口径的 24h 及更短窗口区分开。Policy 测试锁定。

## v1.2.2 (2026-08-18)

### Removed

- 移除 WLOC 虚拟定位功能：苹果在最新 iOS beta 中对 `gs-loc.apple.com` 启用证书固定，拦截改写定位响应已失效；升级时自动清理旧 WLOC 单元与运行时文件。

### Fixed

- `--update` 此前只刷新 mosdns 模板而不重渲染活配置 `/etc/mosdns/config.yaml`（只有每周规则更新才渲染）：模板与活配置漂移导致 WLOC 移除后旧配置仍引用已删除的 `wloc.txt`，mosdns 崩溃循环。`do_update` 现在刷新模板后立即重渲染并验证（validate-then-publish，失败仅告警）。Policy 测试锁定。
- `/api/traffic/daily` 与 `/api/latency/daily` 端点少传 `_load_json` 的 default 参数，请求即 TypeError（webui 7d/30d 图无数据）。新增真实 HTTP 端点级回归测试。

## v1.2.0 (2026-08-08)

### Added

- Daily config snapshot timer: `5gpn-snapshot.timer` takes a config snapshot every day (retention `SNAP_KEEP=7`), so a bad change can be rolled back with `5gpn rollback <name>` even when nobody noticed for days. Sandboxed per I10; locked by `tests/test_snapshot_timer_policy.sh`.
- API token self-service rotation: `5gpn --rotate-token` (also 运维 → 🔑 轮换令牌 in the TG bot, behind a confirm step) regenerates `API_TOKEN`, re-renders dependent units, and restarts the API without a full reinstall.
- API/webui source allowlist: `etc/api-allow.list` (CIDRs, hot-reloaded) makes the app layer answer HTTP 403 to non-listed sources on the control API; managed via `5gpn --api-allow list|add|del` and the TG bot (运维 → 🛡 API 白名单). Enforced at the HTTP layer because the installer never opens 8444 in any firewall template — that stays the operator's own firewall's job.
- Opt-in exit failover watchdog (invariant I11): `5gpn failover on|off|status|order` runs `lib/failover.py` against the active exit (probe via the exit's own `pgw-<name>` interface), switching to the next candidate after 3 consecutive failures with anti-flap guards (600s cooldown, ≤3 switches/hour, 300s grace after a manual switch, candidate order from `FAILOVER_ORDER` or measured latency). Telegram notifications reuse the bot credentials. Off by default.
- Long-range stats: the API now rolls the 24h traffic/latency rings into per-UTC-day buckets kept for 62 days (`history-traffic.json` / `history-latency.json`, idempotent fold, atomic writes) and serves them via `GET /api/traffic/daily?days=N` / `GET /api/latency/daily?days=N`. The webui time-range selector gains 7d/30d windows (daily ticks, UTC-day tooltips, in-progress today included).
- systemd unit hardening (invariant I10): sniproxy gets `ProtectSystem=strict` + `/var/run` write path (still no `NoNewPrivileges` — it binds 80/443 as root then setuid's to `pxout`); quic-proxy gets strict sandbox + capability bounding; mosdns is address-family restricted; `5gpn-mihomo@` is bounded to `CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER` (TUN + config I/O only); the iOS profile responder is sandboxed; the root orchestrators `5gpn-tgbot`/`5gpn-api` get `ProtectSystem=full` with an explicit identical `ReadWritePaths` whitelist (`/etc/5gpn`, `/etc/mosdns`, `/etc/sniproxy.conf`, `/etc/wireguard`, `/etc/nftables.conf`, `/etc/letsencrypt`, `/etc/systemd/system`, `/usr/local/bin`). Locked by `tests/test_systemd_hardening_policy.sh`. **Server-side acceptance after updating:** `systemd-analyze security <unit>` before/after, restart every unit, re-run `smoke-check`, and exercise add/delete/switch-exit from the TG bot — a missed whitelist path shows up as a read-only-fs error and gets a follow-up fix.
- Post-deploy readiness probe: `verify_installation` runs `doctor --deep --json` at the end of both fresh installs and `--update`, classifying failures by surface — core (services / listening ports / control API) fails the deploy with a pointer to `5gpn doctor --deep`, advisory (DNS answers, egress path, certs) only warns since domain propagation and cert issuance are legitimately transient. No automatic rollback on probe failure (fail-before-publish; the manual `5gpn rollback` path is printed instead). Locked by `tests/test_readiness_probe_policy.sh`.
- Normative architecture doc `docs/architecture.md`: system boundary, data flow, and runtime invariants I1–I9 (firewall managed-mode limits, loopback-only Clash API, pxout egress marking, secret permissions, sniproxy resolver rules, deterministic TUN naming, idempotent installs, validate-then-publish, public-repo hygiene), locked by the new `tests/test_architecture_invariants.sh` policy test. A short `AGENTS.md` points agents at the doc and the hard constraints.
- mihomo MASQUE exit type: `5gpn add-exit` accepts a custom `masque://` share URI or a pasted mihomo-style masque YAML proxy block (usque/wiki format); base64 keys are validated and normalized (URL-safe/PEM tolerated), `ip`/`ipv6` must be CIDR, `network` limited to `quic`/`h2`. The TG bot accepts both forms too (YAML paste takes its `name:` field as the exit name). UDP-transport exits (hysteria2/tuic/masque) are no longer TCP-probed by `check-exits`/`preflight_exit`, avoiding false UNREACHABLE/DOWN reports.

### Changed

- `install.sh` (5.5k lines) is split into sourced modules `lib/setup-core.sh` (deps/mosdns/sniproxy/certs/iOS), `lib/setup-exit.sh` (egress/mihomo/policy routing), `lib/setup-control.sh` (API/tgbot/webui/client proxies/failover), and `lib/setup-ops.sh` (schedules/snapshots/update/uninstall/lifecycle); `install.sh` keeps constants, the curl|bash bootstrap, logging helpers, usage, and command dispatch. Function bodies moved byte-for-byte (verified by a structural comparison script); curl|bash bootstrap re-execs into a full clone as before. ShellCheck in CI covers the new files; `tests/test_install_modules_policy.sh` locks the layout.

### Fixed

- Readiness probe raced service startup: right after `do_update` restarts mosdns, a low-memory host needs seconds to load rulesets and bind 53/853, so the probe reported false core failures (`DoT/DNS not listening`) on an otherwise healthy deploy. `verify_installation` now poll-waits (up to 60s) for the DoT/DNS listeners before running `doctor --deep`.
- I10 comment regression: the `5gpn-mihomo@` unit heredoc is unquoted, so a backticked `` `ip route/rule` `` in an explanatory comment was executed at unit-render time (`Object "route/rule" is unknown` noise on every install/update). Backticks removed; policy test now rejects backticks in any unquoted systemd unit heredoc.
- `--update` now re-renders the tgbot unit via `setup_tgbot` (reusing the existing `tgbot.env` credentials, non-interactive) instead of only swapping `tgbot.py` and restarting — previously the I10 sandbox directives never reached `5gpn-tgbot.service` on updated hosts. Policy test asserts every hardened unit is re-rendered during updates.
- Managed firewall mode: the generated `/etc/nftables.conf` no longer starts with a global `flush ruleset`; it now recreates only the project's own `inet filter` table (idempotent add-then-delete). A full flush also deleted chains owned by other netfilter users of the same kernel ruleset — notably docker's `DOCKER`/`DOCKER-FORWARD` chains via the iptables-nft shim — breaking `docker compose up` network creation (`No chain/target/match by that name`) until a docker restart.

## v1.1.0 (2026-07-28)

### Added

- HTTPS Clash remote API for third-party panels (Sphere / Neko Dash): token-authenticated remote read of mihomo state over HTTPS, enable/reset flow with API-parsed output contract.
- Optional private MTProto proxy on TCP 5753 (mtg + client-CIDR ACL): classic secrets Telegram can paste as 32-hex, FakeTLS wrap for bare keys, enable fails closed when mtg/front are inactive, fuller status coverage.
- Self-service version bumps: `5gpn update-webui [ver]` upgrades the vendored metacubexd dashboard and `5gpn update-mihomo [ver]` upgrades the mihomo TUN engine (restarting running exit instances). Explicit versions are pinned via `etc/metacubexd.pin` / `etc/mihomo.pin` so later `5gpn update` runs never silently downgrade; mihomo installs now record the installed version and `ensure_mihomo` resolves env > pin > repo default.
- Component version management in WebUI and TG bot: `GET /api/component/versions` reports current/pinned/latest (upstream latest from GitHub, 10-minute cache, failure-tolerant) and `POST /api/component/update` runs the pinned upgrade. The WebUI settings (运维 → 组件版本) and the bot ops menu (运维 → 🧩 组件版本) offer update checks, one-click upgrades (mihomo upgrade asks for confirmation since it restarts exits), and manual version pinning.

### Changed

- Hardening defaults: API now binds to `127.0.0.1` by default with empty CORS, mosdns cache/logging and China-DNS concurrency are reduced, and health checks run every 20 minutes.
- Runtime units now include restart throttles and memory caps; mihomo Go memory limits scale with RAM.
- Client CIDR handling supports comma-separated multi-CIDR lists across mosdns/firewall paths, with wide CIDRs gated by `FORCE_WIDE_CIDR=1`.
- WebUI stores API tokens in `sessionStorage`, distinguishes lightweight config packages from runtime snapshots, and exposes doctor/report/snapshot operations.

### Added

- Optional health-change webhook via `/opt/5gpn/etc/webhook.env` (`WEBHOOK_URL=...`) in addition to Telegram alerts.

### Fixed

- TG bot DNS upstream validation now matches `--set-dns`: DoH/DoT upstreams may use domain hostnames and custom paths (e.g. self-hosted AdGuard Home `https://domain/api/<id>`), while udp/tcp upstreams still require IP literals. Previously the bot rejected any non-IP hostname and any DoH path other than `/dns-query`, so camouflaged DoH endpoints could only be set from the CLI.
- `5gpn snapshot list` and `5gpn snapshot restore [id]` now dispatch to snapshot subcommands correctly.
- Private SOCKS5 enablement now aborts if firewall synchronization fails.

### Fixed

- **Bot doctor 在 #12 后仍误报**：`doctor --json` 改为经临时文件传 RESULTS（避免 argv/locale 丢检查项）；Bot 侧隔离 stderr、用干净 PATH 调用，并对 tgbot/api/smart/fwmark/pgw_exit 做主机侧复核纠错（Bot 进程存活即认定 tgbot 在跑）。

### Fixed

- **Bot doctor 仍误报服务/fwmark 全挂**：即便 #11 已合入，若未跑完 `5gpn update`，磁盘上旧的整份 `5gpn-ctl` 仍会 bootstrap。Bot 现启动时自动把 legacy ctl 修成薄包装，且 `op_doctor` 直接调用 `/opt/5gpn/scripts/doctor.sh`；doctor 内 `systemctl`/`ip`/`nft` 改用绝对路径。
- **Bot doctor 误报服务全挂**：`/opt/5gpn/bin/5gpn-ctl` 曾是整份 `install.sh` 拷贝，`SCRIPT_DIR` 变成 `/opt/5gpn/bin`，每次调用都会 bootstrap `git clone`，自检结果不可靠。改为与 `5gpn` 相同的薄包装，转调 `/opt/5gpn/install.sh`。
- **mihomo 面板看不到出口**：smart 配置缺少 `proxy-groups` 时，metacubexd「代理」页不易列出仅作为规则目标的出口；现会预加载全部出口，并增加仅供展示的 `EXITS` 选择组（规则仍直接指向出口名，不影响分流）。
- **Bot「自检 doctor」失败但终端正常**：systemd 下 `LANG=C` 时 `doctor --json` 打印中文检查项触发 `UnicodeEncodeError`。改为显式 UTF-8 写出，并为 tgbot 设置 `LANG=C.UTF-8`。
- **`5gpn update` 在 setup_api 中断**：`API_PORT_DEFAULT` 被误删导致 `set -u` 报 *unbound variable*；已恢复默认 `8444`。

### Added

- **私网 SOCKS5（可选）**：仅客户端 CIDR 可连、用户名/密码鉴权；默认监听 **TCP 38443**（避开 1080/7890 等常见口）；进程以 `pxout` 运行，出站跟随当前出口。
  - CLI：`5gpn enable-client-socks` / `disable-client-socks` / `client-socks-status` / `reset-client-socks-creds`
  - WebUI「设置 → 私网 SOCKS5」、API `GET/POST /api/client-socks`、Bot「运维 → 私网 SOCKS5」
  - 防火墙按模式放行（managed 写入规则槽；preserve/auto 打 `5gpn-socks` 标签）；doctor / report / uninstall / `set-client-cidr` 已挂钩

### Changed

- Telegram「诊断报告」：只发脱敏 `.txt` 附件，聊天中不再刷全文。
- Telegram「自检 doctor」：改为摘要（失败/警告列表），完整现场用诊断报告。
- 健康告警文案改为引导使用 Bot「运维」菜单；告警中列出失败项。

### Added

- Bot「DoT 管理 → 客户端网段」：查看 / 设置 / 自动探测。
- WebUI「设置 → 客户端网段」与 API `GET/POST /api/client-cidr`。
- doctor：检测 git HEAD 与 `.deployed-rev` 不一致（半更新）、健康定时器未启用。

### Fixed

- **`5gpn update` 同文件 install 中断**：在 `/opt/5gpn` 原地更新时，`install` 把 `scripts/*.sh` 拷到自身会报 *are the same file* 并触发失败回滚，导致 tgbot 等后续步骤未跑完。现用 `install_repo_script` 跳过同源拷贝。

### Added

- **`5gpn doctor`**：结构化只读健康检查（`--json` / `--deep` / `--quiet`）；原 `5gpn smoke` 变为 `doctor --deep` 别名。
- **`5gpn report`**：生成脱敏诊断报告到 `/tmp`（可选 `--full`）。
- **`5gpn snapshot` / `5gpn rollback`**：配置快照与回滚（默认保留 5 份，目录 `/var/lib/5gpn/snapshots`）。
- **更新前自动快照**：`5gpn update` 在改动运行时前创建 `pre-update` 快照；失败时尝试自动回滚。
- **`5gpn set-client-cidr` / `detect-client-cidr`**：可配置私网客户端源网段（写入 `/etc/mosdns/.client_cidr`，默认仍为 `172.22.0.0/16`）；mosdns 与 managed 防火墙随之渲染。
- **`5gpn-health.timer`**：每 20 分钟跑 doctor；在配置了 Telegram Bot 或 webhook 时，失败/恢复会推送告警。
- Telegram Bot 运维菜单：自检、诊断报告、快照、回滚。
- 文档：`docs/TROUBLESHOOTING.md` 排查手册。

### Changed

- mosdns 模板中 `client_ip` 改为 `__CLIENT_CIDR__` 占位符，由 `update-rules` 按配置替换。
- managed 防火墙（nft/iptables）白名单改为读取 `.client_cidr`，不再写死 `172.22.0.0/16`。
