# 对 ProxyBridge 的补丁

`scripts/prepare-core-src.ps1`（由 `scripts/build-core.ps1` 调用）按下面的步骤处理 ProxyBridge 源码，子模块本身始终保持上游原样：

1. 把 `third_party/ProxyBridge/Windows/src` 复制到 `.cache/core-src`；
2. 把换行统一成 LF，这样补丁的应用结果与 `core.autocrlf` 设置无关；
3. 在仓库根目录用 `git apply --directory=.cache/core-src` 按文件名顺序应用补丁；
4. 用反向检查确认每个补丁确实生效。

补丁文件按 LF 换行生成。当前基线为上游 [v4.4.0_Windows](https://github.com/InterceptSuite/ProxyBridge/releases/tag/v4.4.0_Windows)，子模块固定在 `3e611b87a0aee2fcee79966b5c498d7b7c83fcc0`。

## 4.4.0 适配与验证

- 新版 AddRule 和 EditRule 最后一个参数控制每条规则的回环代理。正式程序传 FALSE，只有 P4 指定的 TCP 端口例外。加载时检查 GetFlows 导出，避免将旧 DLL 当作新版使用。
- P5 沿用新版连接跟踪的 PID 和规则 ID。P7 保留动态进程清单，新增和编辑均保留每条规则的回环设置。P8 在分流前只处理一次 DNS 应答，域名缓存继续供新版连接记录使用。
- P10 的 UDP 启动检查迁至 pb_udp.c。IPv4 端口独占绑定、关联线程创建成功后才报告就绪，无须等待远端。停止时先等关联线程退出，再清理它使用的锁、事件和套接字。
- Windows x64 实测通过 16 份补丁正向应用、反向检查、MSVC 构建和真实 DLL 测试。管理员运行 scripts/e2e-windows.ps1 -Outbound 所用的两套测试，覆盖端口占用回滚、指定 TCP 代理端口、同目标双 UDP 套接字、进程与目录及 IP 分流、IPv6 和 DNS 断线保护。以上两套测试使用回环节点，未覆盖第三方驱动实际重注入和真实游戏。公网 UDP 行为另行验证。

### 全局模式未知归属策略（P18）

- 保持原有导出序号 1～24，新增可选的 `ProxyBridge_SetUnknownProcessPolicy`（25）。默认 DIRECT，停止后复位。严格全局模式要求同时具备该接口和中继状态接口。
- 查不到 PID 或进程名时，先保留本地控制流量和未跟踪的 TCP FIN/RST，再按原顺序仅匹配进程为 `*` 且有具体主机、端口或域名过滤条件的规则。忽略进程排除和无条件的兜底代理规则。未命中时，无排除清单走节点，有排除清单阻断。代理不可用及对应 IPv6 中继缺失时阻断。停止汇总增加 `strict_proxy`、`strict_block` 两项。

### 进程归属、中继状态和停止（P12～P17）

- 未知 PID 仍默认直连，TCP 不缓存这次决定。UDP 按地址族和端口独立记录套接字事件，不借用 TCP 的 PID。捕获新 PID 后，旧归属下的进程缓存、直连决定和代理跟踪记录均失效。稳态 TTL 不变。事件和表查询均未命中时才短暂重试两次。直连包重新注入可能产生 PID 4 的合成 CONNECT，忽略该事件，仍接受系统进程的 BIND 和 UDP 表记录。多个进程同时共享同族同端口仍有歧义。
- `ProxyBridgeCore.def` 固定原有序号 1～23。可选的 `ProxyBridge_GetRelayStatus` 使用序号 24，低四位依次表示 TCP4、TCP6、UDP4、UDP6 本地中继就绪，不代表远端节点在线。旧 DLL 仍可按日志告警。缺少对应 IPv6 中继时只阻断已匹配代理的 IPv6 包，不提供严格防泄露或 Kill Switch 保证。
- 停止时的 `Session summary` 分别统计未知 PID、完整路径读取失败、IPv6 中继缺失阻断和无可用代理配置的回退次数。按发生次数累计，不能当作不同连接数或外泄包数。握手等待期间定期检查停止信号，独立代理测试仍沿用 Winsock 超时。
- `./scripts/build-core.ps1 -Test` 用构建 DLL 的同一批 MSVC 对象运行原生测试，无需启动驱动。

### UDP 同一套接字切换目标（P11）

旧版只要源端口和地址族相同，发往新地址或新端口的包就会沿用上一目标的代理决定。现在只有目标 IP 和端口都相同且记录未过期时才走代理快速路径。换目标后先经过原有的直连缓存、规则和特殊地址检查。直连不改写原代理记录，迟到的回包仍可送达。新目标也走代理时，由原有的连接登记函数原地更新，继续使用同一进程、端口、地址族和代理配置对应的 UDP 关联。

为减少连续换目标的开销，收包线程在同一系统时钟刻度内复用最近一次成功读取的进程名。IPv6 仅在源地址、源端口相同且仍有代理跟踪记录时复用该刻度内查得的非零 PID。命中不续期，不缓存新目标的代理判定。端口快速复用时仍存在进程归属误判的可能。

管理员运行 `scripts/e2e-windows.ps1 -Outbound` 时，`udp-destination-switch` 用一个未连接套接字依次访问代理、直连、直连、代理目标。节点回显和本地收包端分别核对数据及来源。另需在双栈下检查同 IP 换端口、局域网、迟到回包和下述公网映射。

### UDP 首个套接字回归

启动后立即发包时，共享关联可能已创建而独立关联还在握手。此时首个套接字会一直使用共享关联，只能接收最后一个目标的回复。中继现在利用原有最多 2 秒的缓冲时间等待首个独立关联，启动接口仍只等待本地就绪。超时、代理握手失败或独立关联不足时保留原有降级行为。

回归时分别选择 TCP 和 UDP 节点传输。启动后立即用同一未连接的 UDP 套接字访问多个端点，检查公网映射，再用从未联系过的端点异步回包。首个和下一个套接字都需验证。在测试程序允许对应来源入站的条件下，两次均收到跨端口和跨地址回包。Windows 防火墙仍会独立过滤应用入站流量，不能据此推断所有游戏的 NAT 类型。

## 补丁清单

| 编号 | 文件 | 内容 | 状态 |
|---|---|---|---|
| P1 | `0001-firewall-rule-name.patch` | 防火墙入站规则从 `ProxyBridge relay <哈希>` 改为 `MSBOOST relay <哈希>`，说明文字同步修改 | 已生效（M1）。专用网络实测不需要这条规则；公用网络和 VPN 网卡需要它（待 M4 实测），因此保留 |
| P2 | — | 没有 UDP 规则时不截获 UDP | 由性能数据决定 |
| P3 | — | 导出中继端口的占用状态，或允许自定义端口 | 按需 |
| P4 | `0002-localhost-proxy-ports.patch` | 新增 `ProxyBridge_SetLocalhostProxyPorts`：列出的本机 TCP 端口不再一律直连，可以按规则代理。启动器把 Windows 系统代理（v2rayN、Clash 等）的端口传进来，游戏发往系统代理的连接就会转到启动器自己处理，而不是交给那些软件。UDP 和其他本机端口不受影响 | 已生效（v1.0.1） |
| P5 | `0003-impostor-bridge.patch` | 兼容会转发数据包的网络驱动（新文件 `pb_bridge.c`）。主句柄的过滤条件会跳过其他驱动注入的包（impostor），有的电脑上已建立连接的包都会被转发，转交因此失败。桥在主句柄下方（优先级 122）收取外发的 impostor TCP、UDP 包，从主句柄上方（124）重新注入，主句柄就照常按规则处理。同一个包如果带着更低的 TTL 又被收回来，桥自动关闭。另记转交过程的计数，停止时写两行汇总（`Hand-off summary`、`Bridge summary`）。转交的数据包计数只统计 IPv4，中转接收的统计包括 IPv6 | v1.1.1。测试版 dev-a634de4 已在出问题的电脑上验证（2026-10-25） |
| P6 | `0004-ipv4-directed-broadcast.patch` | 按本机网卡前缀识别 IPv4 定向广播。启动时和每 30 秒刷新内存广播表，数据包线程读取快照；公网地址仅因末字节为 255 不会被判为广播 | 已纳入构建 |
| P7 | `0005-dynamic-process-list.patch` | 动态保存程序和文件夹规则，单条清单最多 65535 个 UTF-8 字节。编辑时先分配完整新规则，再在锁内替换各字段 | 已纳入构建 |
| P8 | `0006-loopback-dns-snoop.patch` | 记录 IPv4 和 IPv6 回环 UDP 53 应答中的域名映射，供进程模式的 SOCKS5 域名转发使用。分流开始监听后再刷新系统 DNS 缓存 | 已纳入构建 |
| P9 | `0007-firewall-before-listen.patch` | 在中继监听前校验当前程序的同名入站放行规则，重建禁用、缺少网络配置或协议、限制地址、端口、接口或服务的规则，保留出站规则 | 已纳入构建 |
| P10 | `0008-relay-startup.patch` | 等待 IPv4 TCP 监听和启用的 IPv4 UDP 绑定就绪再启动分流。IPv6 可选，不等待远端 UDP ASSOCIATE。启动失败时统一调用 `ProxyBridge_Stop`，可通过 `ProxyBridge_GetRelayStartError` 查询端口及 Windows 错误码 | 已纳入构建 |
| P11 | `0009-udp-destination-recheck.patch` | UDP 换目标时重查分流，直连保留原代理关联，代理命中后才更新目的地址和端口 | 已纳入构建 |
| P12 | `0010-tcp-unknown-owner.patch` | IPv4/IPv6 TCP 仅缓存已知 PID 的直连决定 | 已纳入构建 |
| P13 | `0011-udp-socket-owner.patch` | UDP BIND 和 CONNECT 归属、跨进程复用失效、UDP 表短重试 | 已纳入构建 |
| P14 | `0012-process-image-path.patch` | 1024 个宽字符的进程路径和配套 UTF-8 缓冲区，保留完整路径精确匹配 | 已纳入构建 |
| P15 | `0013-relay-readiness.patch` | 导出中继就绪位，显式阻断缺少对应中继的 IPv6 代理流量 | 已纳入构建 |
| P16 | `0014-session-counters.patch` | 四项会话诊断计数，停止时一次汇总 | 已纳入构建 |
| P17 | `0015-cancel-pending-handshakes.patch` | 允许停止中断中继工作线程的握手接收等待 | 已纳入构建 |
| P18 | `0016-strict-unknown-owner-policy.patch` | 可选的未知归属策略，保留本地控制流量和目标直连规则，停止时复位并汇总 | 已纳入构建 |

规则名的哈希算法未改动，因此 `internal/redirector.FirewallRuleNames` 能同时算出自编核心和官方核心的规则名。“清理”只删除当前程序对应的入站规则，保留同名出站规则。
