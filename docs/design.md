# host-router 域名转发设计

## 协议入口

单进程读取一份 YAML。每个启用的协议独立绑定 TCP 监听地址、路由表和握手并发限额，RDP 额外绑定同端口 UDP。启动时先完成全部绑定，再接受连接。配置中同一域名在两个协议下可以指向不同设备。SIGHUP 只替换路由和日志级别，监听集合发生变化时整次重载被拒绝。

## 域名匹配

加载配置时，每个协议将精确域名和以 `*.` 开头的规则分开存储，统一转为小写。SNI 和 NetName 使用同一套匹配逻辑。先查完整域名，再从完整名称开始逐次去掉最左侧的一段，查找通配规则的后缀。这样可以覆盖域名本身和任意层级子域名，优先命中最长后缀，且与配置顺序无关。只对匹配使用的名称做处理，原始握手仍按原样交给后端。

## SMB 文件共享

Direct TCP 的长度前缀后是协商消息。入口在 SMB 3.1.1 请求的协商上下文中查找唯一 NetName，按完整名称选择后端。客户端和服务器决定最终协议版本，目标服务器仍可选择双方支持的较低版本。

客户端直接发送 SMB2 NEGOTIATE 时，入口将其原样交给目标服务器。多协议协商时，入口只对声明 `SMB 2.???` 的 SMB_COM_NEGOTIATE 回复临时版本 `0x02ff`，从第二条请求取得域名。选中后端后重放第一条请求，确认后端也返回 `0x02ff`，再将第二条请求原样转交。这样双方的消息序号保持一致，SMB 3.1.1 的预身份验证完整性校验覆盖原始协商内容。

只在等待后端响应时登记完整协商请求，避免回环反复拨号。相同的并发协商请求会被拒绝，收到响应头后释放记录。入口透传后续认证和文件数据，不处理 SMB1 文件操作。

日志中的 `two_stage=true` 表示客户端先发起多协议协商，入口从第二条请求中读取 NetName。`two_stage=false` 表示客户端直接发送 SMB2 NEGOTIATE。

参考 Microsoft 的 [SMB 协商规范](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/77f696b8-9aa0-4ed1-abb2-c097c0ccb05a)、[Windows 版本差异](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/a64e55aa-1152-48e4-8206-edd96444e7f7)和[多协议协商示例](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/8df1a501-ce4e-4287-8848-5f1d4733e280)。

## RDP 远程桌面

同一个公网 IP 同时监听 TCP 和 UDP 3389。TCP 按完整域名选择 Windows，UDP 加速通道沿用该连接的目标。用户用原生客户端输入域名，目标机继续负责证书、NLA 和桌面会话。无有效域名的连接在入口结束，后端收到的连接数应为零。

采用 Go 独立服务，直接运行或用 Docker 部署。每个协议的路由表将一个域名映射到一个后端。入口只管理连接和路由，DNS、证书和账号由现有系统管理。

## 为什么要代答握手

RDP 客户端先发 X.224 Connection Request，收到 Connection Confirm 后才发送带 SNI 的 TLS ClientHello。只等待 TLS 首包会让双方互相等待。入口需要先代答一次，代价是尚未知道目标主机就要选定安全协议。

```mermaid
sequenceDiagram
    participant C as 客户端
    participant R as 入口
    participant W as Windows
    C->>R: X.224 请求（保留原文）
    R->>C: X.224 应答（提前选择安全协议）
    C->>R: TLS ClientHello
    alt SNI 命中路由
        R->>W: 原始 X.224 请求
        W->>R: 实际协商应答
        alt 协商兼容
            R->>W: 原始 ClientHello 和已读后续数据
            C<<->>W: 经入口双向透传 TLS
        else 协商冲突
            R--xW: 关闭后端连接
            R--xC: 断开
        end
    else 缺少或未命中域名
        R--xC: 断开
    end
```

SNI 是客户端声明的名称，只用于选路。入口无法判断客户端是否查询过 DNS，也无法据此验证用户身份。

## 安全协议与兼容性

以 Windows 自带的 mstsc 连接默认开启 NLA 的 Windows 和 Windows Server 为基准。客户端声明支持的协议集合，入口只从中选择以下模式。

| 协议 | 登录行为 |
|---|---|
| HYBRID | 通过 CredSSP 完成 NLA，在建立桌面会话前验证身份 |
| HYBRID_EX | 在 HYBRID 基础上，服务端提前返回用户是否有权访问桌面的结果 |

协议选择与域名路由分开，便于以后扩展。客户端可以同时声明 SSL，但入口只接受 NLA 协商结果。仅支持 SSL 或传统 RDP 安全层的连接在入口结束。

**保留原始请求。** Windows 会在后续握手中回传客户端声明的协议集合。客户端会校验该集合，改写成单一协议可能导致认证后断开。入口将原始请求交给后端，检查实际选中的协议与代答一致，并核对代答中声明的能力。后端拒绝或结果不兼容时关闭两端连接。

**代答策略。** 入口优先选择 HYBRID_EX，其次为 HYBRID。入口声明扩展客户端数据和图形管线两项能力，后端应至少支持这两项。同一客户端请求若在不同后端得到互不兼容的应答，入口在看到域名前无法区分它们，需要明确可共用入口的后端范围。

协议依据见微软的 [RDP 协商应答](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/b2975bdc-6d56-49ee-9c57-f2ff3a0b6817)和[客户端校验规则](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/d4fa5ef0-87c2-4256-b958-d50718a58d0b)。

## 转发回环保护

Docker 端口映射或多台路由器互相转发时，同一条连接可能换一个来源地址回到入口。TLS 透传会保留 ClientHello 的 32 字节随机数，因此每个实例在连接后端前，按这个随机数登记活动连接。相同随机数再次到达时，入口直接断开重复连接并记录域名和目标地址。后端协商失败或会话结束时释放记录。

保护始终启用，配置重载保留活动记录。它能在握手首次返回时阻止继续拨号。正常并发连接各自生成随机数，可共享来源 IP 和域名。

## UDP 加速

Windows 通过 TCP 主连接发起[多传输协商](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdsod/aa0449fc-9642-4206-90a8-aac72f1b72fd)，随后客户端向 UDP 3389 发起连接。UDP 首包没有目标域名。同一个客户端可以同时打开两台桌面，仅凭来源 IP 无法选路。

### 选择后端

入口保持 TLS 透传，Windows 在加密通道内用 [Request ID 和 securityCookie](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpemt/02d833db-5c7c-4c15-a18e-179df6d8a34d) 识别桌面会话。入口只需要选出目标机器。

1. 后端 TCP 协商通过后，按来源 IP 登记实际后端 IP 和端口。[TCP 初始请求](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/18a27ef9-6f9a-4501-b000-94b1fe3c2c10)携带有效 Correlation ID 时，额外登记该标识。
2. [UDP SYN](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpeudp/066f9acf-fd57-4f95-ab3f-334e748bab10) 优先匹配同一来源 IP 下的 Correlation ID。唯一命中时直接转发，标识冲突时丢弃。没有命中时排除已知 ID 不同的连接。UDP 没有 ID 时考虑该来源的所有活动后端。
3. 按后端地址和端口去重。只有一个候选时直接转发。两个候选时只比较 v3 握手。其余情况丢弃本次 UDP 请求。

日志中的 `has_correlation=false` 表示 TCP 握手没有可用的 Correlation ID，仍可使用 UDP。`UDP mapped` 表示入口已经选定 UDP 后端，实际加速状态以 mstsc 连接信息为准。

### 比较两台后端

支持校验 cookieHash 的 Windows 版本在校验失败时将版本降为 v2。[不同版本的行为](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpeudp/cb93d5bf-25d1-4780-b58b-54c5579902d3)有差异，协商版本只能作为选路线索。

入口并行发送原始 SYN，核对 [SYN+ACK](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpeudp/96eaa81a-ff42-40a2-884c-96b3834db6c8) 的应答序列号和版本。在 550 毫秒内仅一台回复 v3，另一台回复 v2 或读取超时时，复核候选仍有效，沿用选中后端的 UDP socket 回送应答。两台都回复 v3、错误应答或网络错误时结束本次比较。

实测中另一台 Windows 有时保持静默，因此接受读取超时。丢包或响应过慢也可能导致相同现象，超时无法证明目标身份。入口最多同时比较 8 组，比较期间其他连接继续收发。

### 映射与回收

每个客户端 UDP 来源 IP 和端口独享一个后端 socket。后续数据只在这条映射上双向透传。路由重载保留现有映射。

- 精确关联的映射随 TCP 连接关闭。
- 只确定后端时，入口无法判断属于哪个用户。每条映射独立计时，双向空闲 90 秒后回收。同一来源到该后端的最后一条 TCP 连接关闭时立即清理剩余映射。

## 验证

在 Linux 上用 Go 1.24 或更新版本运行 `go test -race ./...` 和 `go build -o host-router .`。按 [README](../README.md) 启动服务。

自动测试覆盖 SMB 直接协商和两阶段协商、双协议同名路由与热重载、TLS 透传、精确关联、双后端响应组合、同一后端多用户、断开清理和重载。实机验收用同一客户端按两种顺序连接两台 Windows，再给其中一台增加第二个用户。确认三条 UDP 通道分别双向收发，断开一个窗口后其余通道继续工作。

### 实机与集成测试记录

- RDP 使用 MsRdpEx 从同一客户端同时连接 Windows 11 和 Windows Server 2022，包括同一台 Windows Server 上的两个会话。三个 UDP 通道均双向收发，关闭其中一个会话后其余通道仍可用。
- Windows 客户端通过同一入口 IP 和两个域名，同时访问 Windows 11 25H2 和 Windows Server 2022 的共享。日志记录到两阶段协商和直接协商。
- Samba 4.19.5 的 `smbclient` 从同一 IP 并发访问两个域名，分别上传并读回 1 MiB 文件，内容一致。两条连接分别协商到 SMB 3.1.1 和 SMB 3.0.2。

域账号认证和 SMB Multichannel 尚未单独验证。

## CI 与发布

每次推送分支、提交 PR 或推送版本 tag 时，CI 运行 Go 静态检查、竞态测试、Compose 校验、双协议容器启动和 FreeRDP 集成测试。后者使用两个独立的 Xvfb 显示器和临时测试账号，通过路由器分别以 HYBRID 和 HYBRID_EX 登录。客户端必须依次收到远端红色、绿色桌面，才算通过。UDP 关联由 Go 测试覆盖。

推送形如 `v0.0.1` 的 tag 后，测试通过才发布 Linux amd64 和 arm64 压缩包。GHCR 镜像直接使用这两个包内的程序，镜像版本去掉 tag 的 `v` 前缀，同时更新 `latest`。

## 转发与运行

- **选路**：忽略大小写，精确匹配优先于通配规则。缺少 SNI 或 NetName、IP 字面量和未知域名直接断开。后端地址只取自路由表。
- **TCP 透传**：握手阶段限制时间、并发和缓存大小，支持跨 TLS 记录的 ClientHello。按原顺序转发全部缓存字节，进入双向转发后清除握手时限。TLS 在客户端和 Windows 之间建立。
- **重载**：校验完整配置后一次性更新路由和日志级别。路由变更只影响新连接，日志级别即时生效。重载失败时报告原因，保留当前配置。
- **日志**：默认使用 info，记录来源、目标、拒绝阶段、连接时长和流量。debug 额外记录初始 Cookie、客户端协议集合、代答与后端实际应答，以及 UDP 关联结果和丢弃原因。用连接 ID 关联各阶段。入口只报告转发状态，登录结果由 Windows 记录。
