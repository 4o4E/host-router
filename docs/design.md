# RDP 域名转发设计

## 目标与边界

同一个公网 IP 同时监听 TCP 和 UDP 3389。TCP 按完整域名选择 Windows，UDP 加速通道沿用该连接的目标。用户用原生客户端输入域名，目标机继续负责证书、NLA 和桌面会话。无有效域名的连接在入口结束，后端收到的连接数应为零。

采用 Go 独立服务，直接运行或用 Docker 部署。静态 YAML 足以表达一个域名对应一个后端的关系。入口只管理连接和路由，DNS、证书和账号由现有系统管理。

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
    alt SNI 精确命中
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

首版以 Windows 自带的 mstsc 连接默认开启 NLA 的 Windows 和 Windows Server 为基准。客户端声明支持的协议集合，入口只从中选择以下模式。

| 协议 | 登录行为 |
|---|---|
| HYBRID | 通过 CredSSP 完成 NLA，在建立桌面会话前验证身份 |
| HYBRID_EX | 在 HYBRID 基础上，服务端提前返回用户是否有权访问桌面的结果 |

协议选择与域名路由分开，便于以后扩展。客户端可以同时声明 SSL，但首版只接受 NLA 协商结果。仅支持 SSL 或传统 RDP 安全层的连接在入口结束。

**保留原始请求。** Windows 会在后续握手中回传客户端声明的协议集合。客户端会校验该集合，改写成单一协议可能导致认证后断开。入口将原始请求交给后端，检查实际选中的协议与代答一致，并核对代答中声明的能力。后端拒绝或结果不兼容时关闭两端连接。

**代答策略。** 原型优先选择 HYBRID_EX，其次为 HYBRID。入口声明扩展客户端数据和图形管线两项能力，后端应至少支持这两项。同一客户端请求若在不同后端得到互不兼容的应答，入口在看到域名前无法区分它们，需要明确可共用入口的后端范围。

协议依据见微软的 [RDP 协商应答](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/b2975bdc-6d56-49ee-9c57-f2ff3a0b6817)和[客户端校验规则](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/d4fa5ef0-87c2-4256-b958-d50718a58d0b)。

## 转发回环保护

Docker 端口映射或多台路由器互相转发时，同一条连接可能换一个来源地址回到入口。TLS 透传会保留 ClientHello 的 32 字节随机数，因此每个实例在连接后端前，按这个随机数登记活动连接。相同随机数再次到达时，入口直接断开重复连接并记录域名和目标地址。后端协商失败或会话结束时释放记录。

保护始终启用，配置重载保留活动记录。它能在握手首次返回时阻止继续拨号。正常并发连接各自生成随机数，可共享来源 IP 和域名。

## UDP 加速

Windows 通过 TCP 主连接发起[多传输协商](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdsod/aa0449fc-9642-4206-90a8-aac72f1b72fd)，随后客户端向 UDP 3389 发起连接。UDP 首包没有目标域名。同一个客户端可以同时打开两台桌面，仅凭来源 IP 无法选路。

**会话关联。** 使用客户端在 [TCP 初始请求](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/18a27ef9-6f9a-4501-b000-94b1fe3c2c10)和 [UDP SYN](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpeudp/066f9acf-fd57-4f95-ab3f-334e748bab10) 中携带的 16 字节 Correlation ID 关联两条通道。该字段可选，只用于关联连接。

1. TCP 域名命中且后端协商通过后，记录来源 IP、Correlation ID 和本次选定的后端。
2. UDP SYN 按来源 IP 和 Correlation ID 查找唯一存活的 TCP 连接。首包缺少标识或无法唯一匹配时丢弃。匹配成功后，按客户端和入口两端的 IP、端口记录这条 UDP 流，后续数据报按映射双向透传。丢弃没有映射的后续数据报。
3. 已建立的 UDP 流跟随原 TCP 连接，重载路由后仍访问原后端。TCP 连接结束时清理关联和对应的 UDP 流。

**验收。** 核对默认 mstsc 在两种握手中是否稳定提供相同标识。用同一公网 IP 同时连接两台 Windows，确认两个桌面均实际启用 UDP、流量到达各自后端。重载、断线重连后复测。单独向 UDP 3389 发送未关联流量，后端应收不到数据。

## 原型验证

在 Linux 上用 Go 1.24 或更新版本运行 `go test -race ./...` 和 `go build -o rdp-sni-router .`。按 [README](../README.md) 启动原型。

自动测试使用两个模拟后端和真实 TLS 连接，覆盖跨记录的 ClientHello、同源 UDP 分流、路由重载和拒绝路径。实机验收还需用 mstsc 直连和经入口分别登录 Windows 与 Windows Server，对比进入的桌面、证书和 UDP 状态。仅完成 TLS 握手不能证明 NLA 登录成功。

## CI 与发布

每次推送分支、提交 PR 或推送版本 tag 时，CI 运行 Go 静态检查、竞态测试和 FreeRDP 集成测试。后者使用两个独立的 Xvfb 显示器和临时测试账号，通过路由器分别以 HYBRID 和 HYBRID_EX 登录。客户端必须依次收到远端红色、绿色桌面，才算通过。UDP 关联由 Go 测试覆盖。

推送形如 `v0.0.1` 的 tag 后，测试通过才发布 Linux amd64 和 arm64 压缩包。GHCR 镜像直接使用这两个包内的程序，镜像版本去掉 tag 的 `v` 前缀，同时更新 `latest`。

## 转发与运行

- **选路**：按完整域名忽略大小写精确匹配。缺少 SNI、IP 字面量和未知域名直接断开。后端地址只取自路由表。
- **TCP 透传**：握手阶段限制时间、并发和缓存大小，支持跨 TLS 记录的 ClientHello。按原顺序转发全部缓存字节，进入双向转发后清除握手时限。TLS 在客户端和 Windows 之间建立。
- **重载**：校验完整配置后一次性更新路由和日志级别。路由变更只影响新连接，日志级别即时生效。重载失败时报告原因，保留当前配置。
- **日志**：默认使用 info，记录来源、目标、拒绝阶段、连接时长和流量。debug 额外记录初始 Cookie、客户端协议集合、代答与后端实际应答，以及 UDP 关联结果和丢弃原因。用连接 ID 关联各阶段。入口只报告转发状态，登录结果由 Windows 记录。
