# Network Forensics Service

029 项目是一个纯 Go 网络数据包取证与协议重组分析服务。它接收受控的 PCAP 文件，解析链路层、IPv4/IPv6、TCP/UDP 元数据，建立 flow 索引，并为案件生成不可变哈希链证据。核心代码不执行载荷脚本，也不连接外部 SaaS。

## 快速运行

```bash
go test ./...
go vet ./...
go build ./...
HTTP_ADDR=:8090 go run ./cmd/forensicsd
```

创建案件：`curl -sS -X POST localhost:8090/api/v1/cases -H 'content-type: application/json' -d '{"name":"demo capture"}'`。上传接口使用 `POST /api/v1/captures/ingest?case_id=<id>`，body 为 classic PCAP 二进制。案件封存使用 `POST /api/v1/cases/{id}/seal`，证据链可通过 `/evidence` 查询。过滤器支持 `protocol=TCP` 和 `port=443`。

## 模块

`internal/pcap` 负责 classic PCAP/受限 PCAPNG；`internal/pcap/frames.go` 负责以太网/IP/传输层；`internal/reassembly` 负责 TCP/IP 分片；`internal/protocol` 负责 DNS、HTTP、TLS 元数据；`internal/caseapp` 编排案件、采集和证据；`internal/transport/http` 只处理 HTTP 适配。领域层不依赖数据库或网络框架，当前 repository 为可替换内存实现。

## 运行边界

默认单包上限 4 MiB、请求 body 上限 16 MiB、单次最多 100000 个包；超限返回稳定错误码。生产部署应将证据对象写入加密对象存储，并将内存仓储替换为事务数据库。未实现的 QUIC 深度解密和真实抓包设备适配器必须返回明确的未实现错误，不能伪造成功。
