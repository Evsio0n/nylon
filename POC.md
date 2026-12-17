# Nylon 上游迁移 PoC

基线为本地 P0 提交 `00e5ebe`。新版沿用 `encodeous/nylon@9f2124b` 的运行时、配置协调、Polyamide 接口、IPC 和 CLI。WireGuard 传输基于 `encodeous/polyamide-wireguard-go@14b07b889d6b`，通过根模块的 replace 固定到 `third_party/wireguard`。这个目录包含本地的 IPv6 地址池修复、策略路由标记、版本 9 和 10 的出口与分片封装、批量提交优化。直接删除 replace 会丢失这些修改。

## 运行与升级

使用 Go 1.26.3 或更新版本，在仓库根目录执行以下命令。测试使用 Go 1.27.3。

```sh
go build -o nylon .
./nylon verify central.yaml --node node.yaml
./nylon run -c central.yaml -n node.yaml
```

- 中央配置可通过 `nylon reload`、本机 Web 控制面或分发包在线应用。修改本机 node.yaml 仍要重启。通过 `nylon status --json` 核对运行状态。保留 `nylon inspect <interface>` 入口，旧版 IPC 客户端需随守护进程一起升级。
- Web UI 位于 `http://127.0.0.1:58175/ui/`。Mesh 地址只提供拓扑聚合所需的状态和邻居查询。Prometheus 独立监听，建议在 node.yaml 使用 `observability_addr: "127.0.0.1:9090"`。接口包括 /metrics、/healthz、/readyz 和 /discovery，无内置认证或 TLS。
- 在 node.yaml 设置 `no_tun: true` 可运行纯中继。该节点保留 graph 邻接关系，不能声明 addresses、prefixes、系统路由或出口角色。
- 保留 `mtu`、`fragment_mtu`、`fragment_peers`、`fwmark`、`exit_node` 和 `advertise_exit_node`。Linux 默认用端口号作为路由表号和标记，需避免与其他服务冲突。出口的 IPv4 NAT 只覆盖明确配置的路由器地址。启用出口会打开 IP 转发，退出不修改主机转发开关。
- P0 与新版混跑期间不启用 PSK。升级所有节点后，用 `nylon genpsk` 生成网络密钥，安全写入 central.yaml 的 `preshared_key` 并协调切换。密钥不匹配时链路会中断。回退 P0 前需统一撤销 PSK，恢复之前的配置与二进制。
- `nylon init` 生成配置。已有节点运行 `nylon init --serve`，新节点用 `nylon init --connect <地址> --token <一次性令牌> --address <网内地址>` 注册。服务端生成 central.join.yaml。仍需补充 graph、分发并重载。原有节点文件中的 dist.url 与 dist.key 可用于缺少中央文件时的首次引导，持续分发由 central.yaml 的 dist 管理。

## 复测

```sh
go test -tags router_test ./...
go test -race -tags 'router_test integration' ./...
go test -race github.com/encodeous/polyamide-wireguard-go/{adapter,device,conn,tun}
go vet -tags router_test ./...
```

最后一组独立的 Linux ARM64 容器测试使用内网 A–B–C。A 与 C 使用 TUN，B 无 TUN，无 NET_ADMIN。三机启用 PSK，A 选择 C 作为出口。A 和 C 的 MTU 为 1500，分片阈值为 1200，B 的阈值为 900。验证了 ICMP、出口地址、监控、Web UI、热加地址、拒绝非法中继配置及拒绝后通信。另测了 P0 与新版关闭 PSK 时的双向连通与分片。未做生产部署、长时间公网测试、iOS 真机运行或 Windows 实机验证。
