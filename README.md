# host-router

host-router 让家里云的多台设备共用一个入口 IP。给每台设备分配域名，就能用 Windows 远程桌面和文件资源管理器直接访问，无需记住每台设备的端口。

| 场景 | 在原生客户端中输入 | 入口转发到 |
| --- | --- | --- |
| 远程桌面 | `desktop.example.com` | 家里的台式机，TCP/UDP 3389 |
| 远程桌面 | `work.example.com` | Windows 服务器，TCP/UDP 3389 |
| 文件共享（内网或 VPN） | `\\nas.example.com\photos` | NAS，TCP 445 |
| 文件共享（内网或 VPN） | `\\work.example.com\data` | Windows 服务器，TCP 445 |

## 部署前准备

1. 将域名解析到客户端能访问的入口 IP。用域名连接，直接输入 IP 时无法转发。
2. 确认入口机能访问目标设备，且监听端口空闲。NAS 自带的文件共享可能已占用 TCP 445。
3. 使用远程桌面时，将 TCP 和 UDP 3389 都转发到同一入口。只转发 TCP 也能登录，但没有 UDP 加速。

**请将 SMB 限制在可信内网或 VPN 内。** Compose 默认在所有网络接口映射 TCP 445，请用防火墙限制来源，避免直接暴露到公网。域名只用于选择设备。登录和文件权限由目标设备管理，转发不会额外加密文件内容。

## Docker Compose 部署

下载 [compose.yaml](https://raw.githubusercontent.com/4o4E/host-router/main/compose.yaml) 和 [config.example.yaml](https://raw.githubusercontent.com/4o4E/host-router/main/config.example.yaml) 到同一目录，首次部署时创建配置。

```sh
mkdir -p config
cp -i config.example.yaml config/config.yaml
```

编辑 `config/config.yaml`。在 `routes` 中，左侧填访问时使用的完整域名，右侧填目标设备的内网地址和端口。下面的 `work.example.com` 同时提供远程桌面和文件共享。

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

示例默认启用两种服务。只需要其中一种时，同时修改配置和 `compose.yaml`，避免占用多余端口。

| 只使用 | 从配置中删除 | 从 Compose 中删除 |
| --- | --- | --- |
| 远程桌面 | `smb` | `445:445/tcp` |
| 文件共享 | `rdp` | `3389:3389/tcp` 和 `3389:3389/udp` |

确保容器用户（UID 65532）能读取配置，然后启动服务并查看日志。

```sh
docker compose up -d
docker compose logs -f
```

## 多个子域名指向同一台设备

RDP 和 SMB 都可以在 `routes` 里使用通配符。v0.1.0 仅支持精确域名。以 `*.` 开头的域名要加引号。

```yaml
routes:
  "*.desktop.example.com": 192.168.1.10:3389
  "*.dev.desktop.example.com": 192.168.1.20:3389
  admin.desktop.example.com: 192.168.1.30:3389
```

| 输入的域名 | 连接到 |
| --- | --- |
| `desktop.example.com`、`user.desktop.example.com`、`a.b.user.desktop.example.com` | `192.168.1.10` |
| `dev.desktop.example.com`、`user.dev.desktop.example.com` | `192.168.1.20` |
| `admin.desktop.example.com` | `192.168.1.30` |

完整域名优先匹配，其次选择后缀最长的通配规则。`*.desktop.example.com` 包含域名本身和任意层级的子域名，不匹配 `otherdesktop.example.com`。

请确保实际使用的域名都能解析到入口 IP。通配路由不会自动创建 DNS 记录，系统 `hosts` 文件只能逐个列出名称。远程桌面的证书仍由目标 Windows 提供。

## 直接运行 Linux 程序

从 [GitHub Releases](https://github.com/4o4E/host-router/releases) 下载对应架构的压缩包，解压后按上例修改 `config.yaml`。SMB 建议绑定入口机的内网 IP，例如 `listen: "192.168.1.5:445"`。绑定 445 需要低端口监听权限。

```sh
./host-router -config config.yaml
```

## 修改配置

修改路由或日志级别后，向进程发送 `SIGHUP`。Compose 部署执行以下命令。

```sh
docker compose kill --signal HUP host-router
```

新路由只影响新连接，现有桌面和文件共享保持在线。配置有误时，服务继续使用原配置。启停协议或修改监听地址需要重启服务。修改 Compose 端口映射后，执行 `docker compose up -d`。

## 兼容性与排障

### RDP 远程桌面

- **无法登录时**，在远程桌面连接（mstsc）中输入完整域名，使用目标 Windows 的账号。客户端和目标机都需要支持网络级别身份验证（NLA）。
- **出现证书警告时**，为目标 Windows 配置客户端信任、且与访问域名匹配的证书。
- **没有 UDP 加速时**，在 mstsc 连接栏查看连接信息，确认 TCP 和 UDP 从同一来源 IP 到达同一入口。共用公网 IP 的用户同时连接多台电脑时，部分会话可能只使用 TCP，桌面仍可用。

### SMB 文件共享

在资源管理器中输入 `\\nas.example.com\photos`，将 `photos` 换成目标设备上已有的共享名。同一域名下的所有共享都指向同一台设备。

**旧版客户端可能无法按域名连接。** 访问共享的设备需要在连接时发送完整域名，仅支持 SMB 3.1.1 还不够。

| 发起访问的 Windows 系统 | 按域名转发 |
| --- | --- |
| Windows 10 1903 及以上、Windows 11、Windows Server 2022 和 2025 | 支持，需使用域名连接 |
| Windows 10 1809 及更早版本、Windows Server 2019 及更早的长期服务版本 | 不支持 |

这项限制针对客户端。旧版 Windows 或 NAS 作为共享服务器时，能否使用取决于双方是否支持共同的 SMB 版本，以及服务器是否接受该域名。host-router 不支持 SMB1 文件访问。

### 查看日志

目标设备看到的来源 IP 是入口机地址。要查看客户端来源、转发目标和断开原因，请查入口日志。登录失败或共享权限不足时，请查目标设备的日志。

- 出现 `forwarding loop detected` 时，检查对应域名是否指回入口，把目标改为设备的内网地址和端口后重载。
- 需要更多信息时，将 `log.level` 改为 `debug` 并重载。详细日志可能包含用户名，排查后改回 `info`。

## 从 v0.0.x 升级

**v0.1.0 调整了配置格式。** 将旧配置顶层的 `listen` 和 `routes` 一起缩进到 `rdp` 下，`log` 保持顶层。旧格式会在启动时被拒绝。

项目、程序和 Compose 服务从 `rdp-sni-router` 更名为 `host-router`。镜像改用 `ghcr.io/4o4e/host-router`，容器配置目录改为 `/etc/host-router`。升级前备份配置，在旧 Compose 目录停止旧服务，再切换到新版，避免端口冲突。
