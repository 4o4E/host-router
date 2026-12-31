# host-router

**host-router 为家里云（家庭私有云）提供按域名转发连接的入口。** 家里只有一个公网 IP，同时有台式机、Windows 服务器和 NAS 时，可以给每台设备分配一个域名，让它们共用同一个入口 IP 和各协议的标准端口。

| 场景 | 在原生客户端中输入 | 入口转发到 |
| --- | --- | --- |
| 远程桌面 | `desktop.example.com` | 家里的台式机，TCP/UDP 3389 |
| 远程桌面 | `work.example.com` | Windows 服务器，TCP/UDP 3389 |
| 文件共享（内网原型） | `\\nas.example.com\photos` | NAS，TCP 445 |
| 文件共享（内网原型） | `\\work.example.com\data` | Windows 服务器，TCP 445 |

在 DNS 中把同一协议的域名指向入口。host-router 从协议握手中读取目标域名，按配置选择内网设备。用户仍用目标设备的账号登录，域名只负责选路。家宽需要能把相应端口转发到入口机。

**默认运行 RDP，保留原生 UDP 加速。** [SMB 原型](#smb-prototype)需要单独启动，仅在可信网络中测试。两个协议可以分别运行一个进程。

## RDP 远程桌面

已用 MsRdpEx 实测同一客户端同时连接 Windows 11 和 Windows Server 2022，包括同一台 Windows Server 上的两个会话。

### 端口转发

**请同时开启 TCP 3389 和 UDP 3389 转发。** TCP 用于建立远程桌面主连接。只转发 TCP 时，桌面仍可连接，但无法使用 UDP 加速。

- **路由器或网关**：如果入口机在内网，将公网 TCP 3389 和 UDP 3389 都转发到同一台入口机的 3389 端口。关闭原有直达 Windows 的公网端口映射。
- **防火墙或安全组**：放行公网到入口机、入口机到目标 Windows 的 TCP 3389 和 UDP 3389。
- **Docker**：使用端口映射部署时，同时配置 `3389:3389/tcp` 和 `3389:3389/udp`。

### Docker Compose 部署

项目已从 `rdp-sni-router` 更名为 `host-router`，原有 RDP 配置文件可以继续使用。切换时请同步更新服务名、镜像名和容器挂载目录，先停止占用 3389 的旧服务。旧版发布包和镜像保留原名。

以下命令使用新名称。新镜像发布前，在项目根目录使用 Go 1.24 或更新版本和 Docker Buildx 本地构建当前平台的镜像。

```sh
.github/scripts/build.sh
docker buildx build --load -f .github/Dockerfile -t ghcr.io/4o4e/host-router:latest dist
```

将 [compose.yaml](https://raw.githubusercontent.com/4o4E/host-router/main/compose.yaml) 和 [config.example.yaml](https://raw.githubusercontent.com/4o4E/host-router/main/config.example.yaml) 下载到同一目录。在该目录执行以下命令，创建首次部署的配置。

```sh
mkdir -p config
cp -i config.example.yaml config/config.yaml
```

编辑 `config/config.yaml`，将域名和 Windows 内网地址换成自己的。所有域名都要解析到入口 IP。确保容器用户（UID 65532）能读取配置。

```yaml
listen: ":3389"
routes:
  desktop.example.com: 192.168.1.10:3389
  work.example.com: 192.168.1.11:3389
log:
  level: info
```

启动服务并查看日志。

```sh
docker compose up -d
docker compose logs -f
```

在 Windows 远程桌面连接（mstsc）中输入 `work.example.com` 即可连接第二台机器，使用目标 Windows 的账号登录。

修改路由或日志级别后，执行以下命令重载配置。已连接的桌面保持在线。

```sh
docker compose kill --signal HUP host-router
```

### 直接运行 Linux 程序

从 [GitHub Releases](https://github.com/4o4E/host-router/releases) 下载对应架构的压缩包，解压后按上例修改随包提供的 `config.yaml`，在解压目录启动服务。

```sh
./host-router -config config.yaml
```

修改路由或日志级别后，向服务进程发送 `SIGHUP` 重载配置。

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

<a id="smb-prototype"></a>

## SMB 文件共享（原型）

使用当前源码构建，旧版 RDP 发布包不含此功能。请在可信内网或 VPN 中测试，避免将 TCP 445 直接暴露到公网。域名转发不会额外加密文件内容。

例如入口机的内网地址是 `192.168.1.5`，将两个域名都解析到该地址，将包内的 `smb.example.yaml` 或以下配置另存为 `smb.yaml`。将示例地址替换为实际地址，确保入口机的 TCP 445 空闲。

```yaml
listen: "192.168.1.5:445"
routes:
  nas.example.com: 192.168.1.20:445
  work.example.com: 192.168.1.11:445
```

在 Linux 项目根目录执行以下命令。使用已构建的原型包时，解压后直接执行第二条命令。绑定 445 需要相应的低端口监听权限。

```sh
go build -o host-router .
./host-router -smb-prototype -config smb.yaml
```

在资源管理器分别打开 `\\nas.example.com\photos` 和 `\\work.example.com\data`，共享名以目标设备的实际配置为准。同一个域名下的所有共享都转发到同一台设备。

**验证范围**：已用 Samba 4.19.5 的 `smbclient` 从同一 IP 并发访问两个不同域名，分别上传并读回 1 MiB 文件。两条连接分别协商到 SMB 3.1.1 和 SMB 3.0.2。尚未验证 Windows 资源管理器、域账号认证和 SMB Multichannel。

### 客户端兼容性

SMB 域名路由需要发起连接的客户端在首次协商中通过 NetName 发送完整域名。仅支持 SMB 3.1.1 仍可能缺少这个字段。

- Windows 10 1903 及以后版本、Windows 11、Windows Server 2022 和 2025 作为客户端时预计具备此能力，尚未实测。
- Windows 10 1809 及更早版本、Windows Server 2019 及更早的长期服务版本作为客户端时不会发送 NetName，入口无法按域名区分目标。

以上限制针对访问共享的设备。提供共享的旧版 Windows 或 NAS 能否使用，取决于双方能否协商共同的 SMB 版本，以及后端能否接受该域名。

参考 Microsoft 的 [SMB 协商规范](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/77f696b8-9aa0-4ed1-abb2-c097c0ccb05a)和 [Windows 版本差异](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/a64e55aa-1152-48e4-8206-edd96444e7f7)。

[RDP 开发设计](docs/design.md)
