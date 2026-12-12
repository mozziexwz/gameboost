# 对 ProxyBridge 的补丁

`scripts/prepare-core-src.ps1`（由 `scripts/build-core.ps1` 调用）按下面的步骤处理 ProxyBridge 源码，子模块本身始终保持上游原样：

1. 把 `third_party/ProxyBridge/Windows/src` 复制到 `.cache/core-src`；
2. 把换行统一成 LF，这样补丁的应用结果与 `core.autocrlf` 设置无关；
3. 在仓库根目录用 `git apply --directory=.cache/core-src` 按文件名顺序应用补丁；
4. 用反向检查确认每个补丁确实生效。

补丁文件按 LF 换行生成。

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

规则名的哈希算法未改动，因此 `internal/redirector.FirewallRuleNames` 能同时算出自编核心和官方核心的规则名。“清理”只删除当前程序对应的入站规则，保留同名出站规则。
