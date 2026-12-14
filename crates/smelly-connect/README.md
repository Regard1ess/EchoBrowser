# smelly-connect

`smelly-connect` 是工作区中的主 crate，负责 EasyConnect 的控制面、会话、路由、代理与 Rust 数据面接入。

当前 crate 版本：`0.2.0`

正式命令行入口由工作区中的 `smelly-connect-cli` crate 提供；本 crate 保持库定位。

当前已经支持：

- 用户名/密码登录
- 图形验证码回调
- 资源规则解析
- 获取分配 IP
- `EasyConnectConfig::new(...).connect()`
- `connect_tcp()`
- 本地 HTTP 代理
- `reqwest_client()`
- ICMP keepalive

示例程序：

- `request_ip`
- `debug_route`
- `fetch_jwxt`

更完整的中文说明见仓库根目录的 [README.md](../README.md)。

### Raw packet embedding

`EasyConnectConfig::connect_packets()` returns a `PacketSession` with the assigned
IPv4 address, server-issued resources and raw packet I/O. It starts no smoltcp
stack or local proxy. `session.sender()` is cloneable for concurrent sends;
`session.recv()` receives packets. The two queues each hold at most 64 packets,
with 1–65515 bytes per packet (the TLS record limit includes a 20-byte MAC).
Successful sends mean queue admission, not delivery to the peer.

`session.cancel()` closes admission and requests cancellation. Always await
`session.shutdown()` to prove both data workers have ended and the request-IP
lease connection has been released. Repeated shutdown calls preserve the result;
cancelling the shutdown future does not lose its task handle. Transport failure
terminates both directions and rejects queued stale packets. Dropping a session
requests cancellation even if sender clones remain, but does not await cleanup.

This is an embedding interface, not a complete Android VPN adapter. The caller
must enforce resource authorization, map source addresses and provide platform
socket protection/DNS integration. The current bootstrap uses the existing
connectors and resolver. Stream-stack ICMP keepalive options are rejected before
connecting in raw mode. `PacketSession::from_tunnels` also accepts already
handshaken, owned lease/receive/send TLS connections for lower-level embedding.
