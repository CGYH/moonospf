# fixture 来源与复现

本文说明如何检查现有 fixture，以及维护者在持有原始抓包时如何再提取字节向量。
原始抓包无统一再分发许可，不随仓库或 mooncakes 包分发；第三方数据边界见
[THIRD_PARTY.md](../THIRD_PARTY.md)。

## 1. 直接使用入库 fixture

验收不需要原始抓包。仓库包含提取后的 OSPF PDU 字节向量和构造拓扑：

| 路径 | 内容 | 来源口径 |
|---|---|---|
| `fixtures/packets/ospf-cap.json` | 31 个 OSPF PDU，覆盖五类报文 | 从 `ospf.cap` 逐包提取，`source` 记录包序号和获取日期 |
| `fixtures/packets/ospf-md5-cap.json` | 2 个 AuType=2 Hello PDU | 从 `ospf-md5.cap` 提取；只验证普通编解码往返 |
| `fixtures/packets/constructed.json` | 边界、截断、负向及范围标记用例 | 各条 `derivation` 说明构造依据 |
| `fixtures/semantics/p1.json` | Options、LSDB、离线认证及 AS-external 用例 | 构造拓扑和报文，非 RFC 连续示例 |
| `fixtures/spf/` | 单区域 SPF 与完整 ECMP 路径 | 构造拓扑，含手算/派生说明 |
| `fixtures/multarea/` | inter-area、transit、失效路径和 ECMP | 构造 LSDB 快照，含预期完整路由表 |

运行完整验收：

```bash
moon run cmd/moonospf --target native -- acceptance --out docs/acceptance-report.json
moon run cmd/moonospf --target native -- acceptance --check docs/acceptance-report.json
```

报告中的 `pass` 只表示该 fixture 声明的检查通过；`na` 和 `out_of_scope` 单列，
不计为通过。AuType=2 抓包 fixture 的往返成功不代表 MD5 已验证：提取器按 OSPF
`Packet length` 截取 PDU，不保留 RFC 2328 §D.3 所述的尾部认证摘要。

## 2. 维护者再提取普通抓包

在仓库根目录准备一个**仓库外**的原始抓包路径，例如 `<pcap-dir>/ospf.cap`，
再准备一个不在 `fixtures/` 下的临时输出路径。以下命令中的路径必须按本机情况替换，
不得把原始抓包复制进 `fixtures/raw/`；该目录仅出现在历史 `source.file` 字段中。

```bash
python tools/extract_pcap.py <pcap-dir>/ospf.cap \
  --origin "Wireshark SampleCaptures ospf.cap (Simple OSPF initialization)" \
  --out <temporary-dir>/ospf-cap.json
python tools/extract_pcap.py <pcap-dir>/ospf-md5.cap \
  --origin "Wireshark SampleCaptures ospf-md5.cap (OSPF-MD5)" \
  --out <temporary-dir>/ospf-md5-cap.json
```

提取器只接受 libpcap、Ethernet/IPv4、IP protocol 89 和 OSPFv2。它先按 IP total length
去掉以太网短帧填充，再按 OSPF `Packet length` 取 PDU。它不是通用 pcapng、VLAN、
IPv6 或 IP 分片解析器；超出这些条件的输入不能据此视为已覆盖。

再生成后应断言：

1. 记录数非空，普通抓包为 31 条，MD5 抓包为 2 条；
2. 每条 `case_id` 中的包序号、`input.value` 和 `expect` 与入库 fixture 一致；
3. `source.file` 是维护者本地输入路径，再生成时与入库的 `fixtures/raw/...` 不同，
   该差异不是 PDU 内容差异；
4. 完成核对前不覆盖入库 JSON，也不把临时输出加入公开包。

2026-12-14 已使用维护者本地留存的原始抓包执行上述两项再提取，并逐条比较第 1、2
项：31/31 和 2/2 的记录均一致。此项证据只覆盖字节向量与来源元数据，不新增第三方
原始文件，也不证明 MD5 摘要或真实设备互操作。

## 3. 构造 fixture 与路由示例

构造 fixture 不从抓包再生成，其权威输入就是入库 JSON。`source.kind` 或
`derivation` 应区分 RFC 字段/算法依据与实际构造内容；不能写成 RFC 原文示例。
多区域案例可直接执行：

```bash
moon run cmd/moonospf --target native -- multarea fixtures/multarea/interarea-ecmp.json
```

其输出、成本对照和范围说明见
[代表案例](examples/representative-cases.md#案例四多区域-ecmp162--168)。
