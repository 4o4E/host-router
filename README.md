# host-router

**host-router 为家里云（家庭私有云）提供按域名转发连接的入口。** 家里只有一个公网 IP，同时有台式机、Windows 服务器和 NAS 时，可以给每台设备分配一个域名，让它们共用同一个入口 IP 和各协议的标准端口。

| 场景 | 在原生客户端中输入 | 入口转发到 |
| --- | --- | --- |
| 远程桌面 | `desktop.example.com` | 家里的台式机，TCP/UDP 3389 |
| 远程桌面 | `work.example.com` | Windows 服务器，TCP/UDP 3389 |
| 文件共享（内网或 VPN） | `\\nas.example.com\photos` | NAS，TCP 445 |
| 文件共享（内网或 VPN） | `\\work.example.com\data` | Windows 服务器，TCP 445 |

在 DNS 中把域名指向客户端能访问的入口 IP。host-router 从 RDP 的 TLS SNI 或 SMB 的 NetName 读取完整域名，按协议分别查找内网地址。登录、证书和文件权限由目标设备管理。家宽远程访问需要有可达的入口，例如端口转发或 VPN。

## 配置

一个进程可以同时转发 RDP 和 SMB，也可以只保留其中一个配置块。示例文件默认启用 RDP 和 SMB，让 `work.example.com` 同时提供远程桌面和文件共享。

```yaml
rdp:
  listen: ":3389"
  routes:
    desktop.example.com: 192.168.1.10:3389
    work.example.com: 192.168.1.11:3389

smb:
  listen: ":445"
  routes:
    nas.example.com: 192.168.1.20:445
    work.example.com: 192.168.1.11:445

log:
  level: info
```

- 每个协议独立设置监听地址和路由。域名忽略大小写，按完整名称匹配。缺少域名、使用 IP 或未命中路由时，入口断开连接。
- RDP 在同一端口监听 TCP 和 UDP。SMB 只监听 TCP。启用前检查入口机的端口是否空闲，尤其是 NAS 自身可能正在使用 445。
- **请将 SMB 限制在可信内网或 VPN 内**，避免将 TCP 445 直接暴露到公网。域名只负责选路，转发不会额外加密文件内容。

## 从 v0.0.x 升级

**v0.1.0 调整了配置格式。** 将旧配置顶层的 `listen` 和 `routes` 一起缩进到 `rdp` 下，`log` 保持顶层。试用过 SMB 原型的用户将对应配置放到 `smb` 下，移除原型启动参数。旧格式会在启动时被拒绝。

项目、程序和 Compose 服务从 `rdp-sni-router` 更名为 `host-router`。镜像改用 `ghcr.io/4o4e/host-router`，容器配置目录改为 `/etc/host-router`。升级前备份配置，在旧 Compose 目录停止旧服务，再切换到新版，避免端口冲突。

## Docker Compose 部署

下载 [compose.yaml](https://raw.githubusercontent.com/4o4E/host-router/main/compose.yaml) 和 [config.example.yaml](https://raw.githubusercontent.com/4o4E/host-router/main/config.example.yaml) 到同一目录，首次部署时创建配置。

```sh
mkdir -p config
cp -i config.example.yaml config/config.yaml
```

编辑 `config/config.yaml`，确保容器用户（UID 65532）能读取文件。将两个协议的域名和后端地址换成自己的，容器内的 SMB 监听地址保持 `listen: ":445"`。

Compose 示例默认映射 TCP/UDP 3389 和 TCP 445。**即使未启用 SMB，Docker 也会占用宿主机 TCP 445。** 默认映射到所有网络接口，请用防火墙限制 SMB 访问来源。

- 只使用 RDP 时，移除 `smb` 配置块和 `445:445/tcp` 映射，避免与宿主机上的 Samba 冲突。
- 只使用 SMB 时，移除 `rdp` 配置块和两条 3389 映射。

```sh
docker compose up -d
docker compose logs -f
```

## 直接运行 Linux 程序

从 [GitHub Releases](https://github.com/4o4E/host-router/releases) 下载对应架构的压缩包，解压后修改 `config.yaml`。SMB 建议直接绑定内网 IP，例如 `listen: "192.168.1.5:445"`。绑定 445 需要低端口监听权限。

```sh
./host-router -config config.yaml
```

## 热重载

路由或日志级别变化后，向进程发送 `SIGHUP`。Compose 部署使用以下命令。

```sh
docker compose kill --signal HUP host-router
```

重载成功后，新连接使用新路由，已连接的桌面和文件共享保持在线。任一协议配置出错时，整份重载被拒绝，原配置继续生效。启停协议或修改监听地址需要重启。修改 Compose 端口映射后执行 `docker compose up -d` 重建容器。

## RDP 远程桌面

将 TCP 和 UDP 3389 同时转发到入口，允许入口访问目标 Windows 的两个端口。仅转发 TCP 时可以连接桌面，但无法使用 UDP 加速。在 mstsc 中输入 `work.example.com`，使用目标 Windows 的账号登录。

已用 MsRdpEx 实测同一客户端同时连接 Windows 11 和 Windows Server 2022，包括同一台 Windows Server 上的两个会话。

### 使用限制

- **客户端必须发送域名。** 入口只接受 TLS 握手中携带的已配置域名（SNI）。直接输入 IP、缺少 SNI 或域名拼写错误时，入口断开连接，不访问后端。
- **公网仍能探测到 3389。** 入口需要先回应一次 RDP 握手才能看到域名。这能过滤普通 IP 扫描。知道有效域名的人仍可尝试登录，登录验证由目标 Windows 负责。
- **证书由目标 Windows 提供。** 自签名证书或名称不匹配会触发警告。要消除警告，请为目标机器配置客户端信任且匹配访问域名的证书。
- **使用 Windows 默认登录方式。** 客户端和目标机器需支持网络级别身份验证（NLA）。
- **UDP 加速需要同一来源 IP。** TCP 和 UDP 应从同一公网 IP 到达同一个入口实例。多个用户连接同一台 Windows 时，各自使用独立的 UDP 通道。
- **来源 IP。** Windows 看到的是入口机地址，原始来源 IP 可在入口日志中查询。

### 多台桌面同时使用 UDP

入口优先用 TCP 和 UDP 共同携带的 Correlation ID 匹配连接。客户端缺少这个标识时，同一来源 IP 下的连接按实际后端地址和端口合并计算，包括共用公网 IP 的不同设备。

- **一个候选后端**，直接转发到该后端。
- **两个候选后端**，需要 RDP-UDP v3。入口将握手首包发给两台，只在一台回复 v3、另一台回复 v2 或 550 毫秒内未回复时选中前者。后续数据只发给选中的机器。
- **两台都回复 v3、无法区分或候选超过两个**，本次不建立 UDP 映射，TCP 主连接保留。

### 排查连接问题

普通日志记录来源 IP、路由结果和断开原因。`has_correlation=false` 表示 TCP 握手没有可用的 Correlation ID，仍可使用 UDP。`UDP mapped` 表示入口已经选定 UDP 后端。要确认桌面正在使用 UDP，请查看 mstsc 连接栏的连接信息。

出现 `forwarding loop detected` 表示同一次握手回到了入口，服务已自动中止这次转发。检查日志中 `name` 对应的 `target`，将它改为 Windows 的内网地址和端口，保存后重载配置。

需要查看握手细节时，将 `log.level` 改为 `debug` 并重载。Debug 日志包含协商参数和初始 RDP Cookie，可能出现用户名。排查结束后将级别改回 `info` 并重载。入口能确认连接是否已转发，登录结果请在 Windows 上查看。

## SMB 文件共享

在资源管理器分别打开 `\\nas.example.com\photos` 和 `\\work.example.com\data`，共享名以目标设备的实际配置为准。同一域名下的所有共享都转发到同一台设备。日志中的 `two_stage=true` 表示客户端先询问支持的协议，再发送带域名的协商请求。

### 已验证的场景

- Windows 客户端通过同一个入口 IP、两个域名同时访问 Windows 11 25H2 和 Windows Server 2022 的共享。实测既有两阶段协商，也有直接协商。
- Samba 4.19.5 的 `smbclient` 从同一 IP 并发访问两个域名，分别上传并读回 1 MiB 文件，内容一致。两条连接分别协商到 SMB 3.1.1 和 SMB 3.0.2。

域账号认证和 SMB Multichannel 尚未单独验证。

### 客户端兼容性

客户端需要在 SMB 3.1.1 协商请求中通过 NetName 发送完整域名。支持直接协商和[两阶段协商](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/8df1a501-ce4e-4287-8848-5f1d4733e280)。如果客户端先询问是否支持新版 SMB，入口会先应答，再从第二条请求读取域名。两种方式都要求域名命中路由，入口不提供 SMB1 文件访问。

- Windows 10 1903 及以后版本、Windows 11、Windows Server 2022 和 2025 作为客户端时支持 NetName，具体版本和配置需以实际协商为准。
- Windows 10 1809 及更早版本、Windows Server 2019 及更早的长期服务版本作为客户端时不会发送 NetName，入口无法按域名区分目标。

以上限制针对访问共享的设备。提供共享的旧版 Windows 或 NAS 能否使用，取决于双方能否协商共同的 SMB 版本，以及后端能否接受该域名。

参考 Microsoft 的 [SMB 协商规范](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/77f696b8-9aa0-4ed1-abb2-c097c0ccb05a)和 [Windows 版本差异](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/a64e55aa-1152-48e4-8206-edd96444e7f7)。

[开发设计](docs/design.md)
