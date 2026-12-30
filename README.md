# rdp-sni-router

用一个公网 IP 和标准 3389 端口，按域名连接不同的 Windows 远程桌面，保留原生 UDP 加速。

已用 MsRdpEx 实测同一客户端同时连接 Windows 11 和 Windows Server 2022，包括同一台 Windows Server 上的两个会话。

## 端口转发

**请同时开启 TCP 3389 和 UDP 3389 转发。** TCP 用于建立远程桌面主连接。只转发 TCP 时，桌面仍可连接，但无法使用 UDP 加速。

- **路由器或网关**：如果入口机在内网，将公网 TCP 3389 和 UDP 3389 都转发到同一台入口机的 3389 端口。关闭原有直达 Windows 的公网端口映射。
- **防火墙或安全组**：放行公网到入口机、入口机到目标 Windows 的 TCP 3389 和 UDP 3389。
- **Docker**：使用端口映射部署时，同时配置 `3389:3389/tcp` 和 `3389:3389/udp`。

## Docker Compose 部署

将 [compose.yaml](https://raw.githubusercontent.com/4o4E/rdp-sni-router/main/compose.yaml) 和 [config.example.yaml](https://raw.githubusercontent.com/4o4E/rdp-sni-router/main/config.example.yaml) 下载到同一目录。在该目录执行以下命令，创建首次部署的配置。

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
docker compose kill --signal HUP rdp-sni-router
```

## 直接运行 Linux 程序

从 [GitHub Releases](https://github.com/4o4E/rdp-sni-router/releases) 下载对应架构的压缩包，解压后按上例修改随包提供的 `config.yaml`，在解压目录启动服务。

```sh
./rdp-sni-router -config config.yaml
```

修改路由或日志级别后，向服务进程发送 `SIGHUP` 重载配置。

## 使用限制

- **客户端必须发送域名。** 入口只接受 TLS 握手中携带的已配置域名（SNI）。直接输入 IP、缺少 SNI 或域名拼写错误时，入口断开连接，不访问后端。
- **公网仍能探测到 3389。** 入口需要先回应一次 RDP 握手才能看到域名。这能过滤普通 IP 扫描。知道有效域名的人仍可尝试登录，登录验证由目标 Windows 负责。
- **证书由目标 Windows 提供。** 自签名证书或名称不匹配会触发警告。要消除警告，请为目标机器配置客户端信任且匹配访问域名的证书。
- **使用 Windows 默认登录方式。** 客户端和目标机器需支持网络级别身份验证（NLA）。
- **UDP 加速需要同一来源 IP。** TCP 和 UDP 应从同一公网 IP 到达同一个入口实例。多个用户连接同一台 Windows 时，各自使用独立的 UDP 通道。
- **来源 IP。** Windows 看到的是入口机地址，原始来源 IP 可在入口日志中查询。

## 多台桌面同时使用 UDP

入口优先用 TCP 和 UDP 共同携带的 Correlation ID 匹配连接。客户端缺少这个标识时，同一来源 IP 下的连接按实际后端地址和端口合并计算，包括共用公网 IP 的不同设备。

- **一个候选后端**，直接转发到该后端。
- **两个候选后端**，需要 RDP-UDP v3。入口将握手首包发给两台，只在一台回复 v3、另一台回复 v2 或 550 毫秒内未回复时选中前者。后续数据只发给选中的机器。
- **两台都回复 v3、无法区分或候选超过两个**，本次不建立 UDP 映射，TCP 主连接保留。

## 排查连接问题

普通日志记录来源 IP、路由结果和断开原因。`has_correlation=false` 表示 TCP 握手没有可用的 Correlation ID，仍可使用 UDP。`UDP mapped` 表示入口已经选定 UDP 后端。要确认桌面正在使用 UDP，请查看 mstsc 连接栏的连接信息。

出现 `forwarding loop detected` 表示同一次握手回到了入口，服务已自动中止这次转发。检查日志中 `name` 对应的 `target`，将它改为 Windows 的内网地址和端口，保存后重载配置。

需要查看握手细节时，将 `log.level` 改为 `debug` 并重载。Debug 日志包含协商参数和初始 RDP Cookie，可能出现用户名。排查结束后将级别改回 `info` 并重载。入口能确认连接是否已转发，登录结果请在 Windows 上查看。

[开发设计](docs/design.md)
