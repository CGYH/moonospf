# 报文、拓扑与验证数据

## 选择输入

在模块根目录执行 `moon run cmd/moonospf --target native -- --help` 查看用法。下表省略 `moon run cmd/moonospf --target native --` 前缀。

| 子命令 | 输入 | 结果 |
|---|---|---|
| `decode-hex` | 一条十六进制 PDU | JSON 协议判定 |
| `decode-packet` | 一条二进制 PDU 的文件路径 | 与十六进制入口相同 |
| `replay` | 根路由器 ID、按时间排序的 JSON 数组文件 | 安装计数和最终路由表 |
| `spf` | 单区域 JSON 对象文件 | 有向距离、出口与路径 |
| `multarea` | 多区域 JSON 对象文件 | 区域内、区域间和外部路由 |
| `acceptance` | 自动遍历当前目录的 `fixtures/` | 逐例报告，可选 `--check` 或 `--out` |

解码完成一次协议判定即返回 0。协议不合法时查看 `ok=false` 以及 `error.code`、`error.field`。无效十六进制、文件读写失败、拓扑错误、回放失败或基线不一致返回 1。参数用法错误返回 2。可运行的命令与完整字段见[六个示例](examples/representative-cases.md)。

## 自建报文与顺序回放

默认验证全程使用独立构造的数据。`python tools/generate_packets.py --check` 根据协议字段重新计算报文字节并比对现有文件，不改写文件。去掉 `--check` 可重新生成，手工维护的预期需要另行审阅。

| 文件 | 内容 |
|---|---|
| [lab.json](../fixtures/packets/lab.json) | 31 个 Null 认证 PDU，五类报文、Type 1–5 LSA、重复、替换、旧实例与 MaxAge |
| [auth.json](../fixtures/packets/auth.json) | 两个带加密认证字段的 Hello，仅含声明长度内的内容 |
| [constructed.json](../fixtures/packets/constructed.json) | 正常、截断、非法字段和两项排除说明 |
| [p1.json](../fixtures/semantics/p1.json) | Options、LSDB、离线认证和外部路由判定 |
| [spf](../fixtures/spf) · [multarea](../fixtures/multarea) | 单区域与多区域拓扑，含手工预期的目的地、成本和完整路径 |

`replay` 接收十六进制字符串数组或含 `input.value` 的对象数组。对象的 `input.encoding` 如有提供必须为 `hex`。每个 PDU 从 OSPF 头开始。回放只接受 Null 认证，至少需要一个 LSU。每个出现 LSU 的区域均须提供根路由器的有效 Router-LSA。年龄取输入值，不模拟时间流逝。回放不读取预期路由。

## JSON 拓扑约定

[单区域示例](../fixtures/spf/four-node.json)的 `root` 是点分十进制路由器 ID，`lsas` 包含 Router-LSA 和 Network-LSA。[多区域示例](../fixtures/multarea/external-forwarding.json)额外提供布尔值 `rfc1583_compatible` 和非空的 `areas`。每个区域需要唯一的 `area_id` 及 `lsas`、`externals`、`ranges` 三个数组。可选的 `case_id`、`expect` 等元数据不参与路由计算。

- 每个 JSON 对象中的字段名必须唯一。数值必须在位宽内且没有非零小数部分。`seq` 为十进制无符号 32 位字符串，禁止保留值 `2147483648`，默认 `"2147483649"`。`age` 为 0–3600，默认 1。`options` 为 0–255，默认 2。
- `lsas` 中每个区域的 `type + lsid + adv` 只能出现一次。`router` 的 `lsid` 等于 `adv`，`links` 的 `metric` 为 16 位，非末端链路必须大于零。`network` 的 `attached` 是互不重复的路由器 ID，包含指定路由器和至少一位邻居。同一网络顶点不能有两个活跃的指定路由器。
- 多区域的 `lsas` 还可含 `summary_ip` 和 `summary_asbr`，后者掩码须为零。摘要和外部度量为 24 位，`16777215` 表示不可达。网络掩码须连续。`ranges` 中的 `prefix` 必须是规范网络地址，`active` 为布尔值。同一区域内不得重复同一前缀和掩码。
- Type 5 放在 `externals`，类型为 `as_external`。`forwarding_address` 必填，`e` 默认为假，即 E1。`external_route_tag` 默认为 0。身份在整个自治系统内共享，允许同区或跨区的一致副本和能判定新旧的不同版本。
- 快照没有线上的 LSA 校验和。对同一身份的每一对副本按 [§13.1](https://www.rfc-editor.org/rfc/rfc2328.html#section-13.1) 比较版本。如果同序列下仅有一条达到 MaxAge，以撤销为准。其余情况下，年龄差严格超过 900 秒才取较年轻者。判定相同但 Options 或正文不同的两条记录会报错，指出双方的 `areas[i].externals[j]`。这个检查只作用于 JSON。真实报文回放继续比较报文中的实际校验和。

## 可选的真实抓包复验

需要复盘自己的抓包时，将文件及提取结果保存在仓库外。下面假定源码的同级目录 `captures` 已存在，包含使用者自行取得的两个文件。来源和许可边界见[第三方说明](../THIRD_PARTY.md)。

```sh
python tools/extract_pcap.py ../captures/ospf.cap --origin ospf.cap --out ../captures/plain.json
python tools/extract_pcap.py ../captures/ospf-md5.cap --origin ospf-md5.cap --out ../captures/auth.json
moon run cmd/moonospf --target native -- replay 192.168.170.8 ../captures/plain.json
```

与第三方说明中的散列相同时，普通文件可提取 31 条，回放得到到达 `192.168.170.0/24` 的成本 10。另一文件提取两条带认证字段的 PDU，不能用于 Null 回放。工具按 OSPF 声明长度截取，丢弃尾部认证摘要。它仅处理传统微秒精度 libpcap 中的 Ethernet、未分片 IPv4、协议号 89 和 OSPFv2，不解析 VLAN 或 pcapng。原始 PDU 可能含口令和真实地址，请勿将结果公开或混入默认数据。

## 回归报告

每个案例需要唯一 `case_id` 和非空 `category`。`expect.routes` 中按输出顺序给出地址、掩码、成本和每条路径的接口、下一跳、通告者及区域。多区域还需路径类型、E2 度量、关联区域及路径数。认证拒绝案例必须给出 `expect_reason`。`na` 和 `out_of_scope` 各需独立理由。

新增案例先独立推导预期，可用 `acceptance --out` 写临时文件并审阅变化，再单独执行 `acceptance --check docs/acceptance-report.json`。两种参数互斥。失败不会更新既有基线。报告记录判定和原因，不能独自发现所有仍能通过检查的输入变化。
