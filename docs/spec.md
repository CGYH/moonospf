# moonospf 规格基线（spec.md）

> 历史设计基线：v0.1-draft（2026-12-09），记录初始 P0 范围，不代表当前能力。
> 当前能力和范围以 [../CONFORMANCE.md](../CONFORMANCE.md) 与
> [compliance.md](compliance.md) 为准；实际测试结果见 [acceptance.md](acceptance.md)。
> 标准依据：RFC 2328（OSPF Version 2, April 1998）。所有 § 号已按原文核实，
> **正文中不出现未经核实的节号。**

## 1. 目标与非目标

### 1.1 目标

提供纯 MoonBit、无 I/O 依赖的 OSPFv2 P0 能力：

- 将 OSPFv2 PDU 字节解码为结构化值，并能反向编码为字节（往返逐字节一致）。
- 将五类 LSA 字节解码/编码；计算并校验 LSA Fletcher 校验和。
- 从单区域 LSDB 计算 intra-area 最短路径树与路由表条目（确定性、纯函数）。

### 1.2 非目标

- 不做邻居状态机、DD 主从协商、flooding、重同步、计时器。
- 不做认证口令/密码学校验（AuType 与认证字段只编解码）。
- 不做 Opaque LSA、跨区域、AS-external 计算、ECMP、虚链路。
- 不做 IP 层封装/分片/组播收发。

## 2. 术语与数据模型

### 2.1 OSPF 公共包头（RFC 2328 §A.3.1）

固定 24 字节，字段顺序：Version(1) / Type(1) / PacketLength(2) / RouterID(4) /
AreaID(4) / Checksum(2) / AuType(2) / Authentication(8)。全部网络字节序（大端）。

- Version 必须为 2；Type ∈ {1,2,3,4,5}。
- PacketLength 包含 24 字节头，且必须等于输入切片长度（严格模式）或 ≤ 输入长度（宽松模式，见 §4.3）。

### 2.2 五种报文（§A.3.2–§A.3.6）

| Type | 报文 | 专属字段 |
|---|---|---|
| 1 | Hello | NetworkMask(4)、HelloInterval(2)、Options(1)、RtrPri(1)、RouterDeadInterval(4)、DR(4)、BDR(4)、Neighbor 列表(4×n) |
| 2 | Database Description | InterfaceMTU(2)、Options(1)、I/M/MS 位(1)、DDSequence(4)、LSA 头列表(20×n) |
| 3 | Link State Request | 条目列表，每项 LS type(4)/LinkStateID(4)/AdvertisingRouter(4) |
| 4 | Link State Update | NumLSAs(4)、LSA 列表（变长，按各自 length 切分） |
| 5 | Link State Ack | LSA 头列表(20×n) |

约束：

- Hello 的 Neighbor 数量由 PacketLength 推导，必须整除 4。
- DD/LSAck 的 LSA 头数量由 PacketLength 推导，必须整除 20。
- LSR 条目数量由 PacketLength 推导，必须整除 12。
- LSU 的 NumLSAs 必须与实际可切分的 LSA 个数一致；任一 LSA length < 20 或越界 → 解析失败。

### 2.3 LSA 头与五类 LSA（§A.4.1–§A.4.5）

LSA 头 20 字节：LSAge(2)/Options(1)/LSType(1)/LinkStateID(4)/AdvertisingRouter(4)/
LSSequenceNumber(4)/LSChecksum(2)/Length(2)。

- Length 包含 20 字节头；必须 ≥ 20 且不超过所在容器剩余长度。
- Router-LSA（Type 1）：flags(1: V/E/B) + reserved(1) + NumLinks(2) + link 条目。
  每个 link：LinkID(4)/LinkData(4)/Type(1)/NumTOS(1)/Metric(2) + TOS 块（每块 4 字节）。
  link Type ∈ {1,2,3,4}。
- Network-LSA（Type 2）：NetworkMask(4) + AttachedRouter(4×n)。
- Summary-LSA（Type 3/4）：NetworkMask(4) + TOS(1)+Metric(3) + 可选 TOS 块。
- AS-external-LSA（Type 5）：NetworkMask(4) + E/TOS(1)+Metric(3) + ForwardingAddress(4) + Tag(4) + 可选 TOS 块。

TOS 处理：P0 只解释 TOS=0 主 metric；非零 TOS 块按原始字节保留（`tos_blocks`），
不参与任何计算，保证往返一致。

### 2.4 SPF 输入/输出（§16.1、§16.1.1、§11）

输入：

```text
SpfInput {
  root_router_id : UInt32           // 计算路由器自身 Router ID
  lsdb           : Array[Lsa]       // 单区域全部 LSA（只使用 Type 1/2）
}
```

输出：

```text
SpfResult {
  vertices : Array[SpfVertex]       // 按顶点 ID + 类型排序，确定性输出
  routes   : Array[SpfRoute]        // 按 (destination_type, destination_id) 排序
}
SpfVertex { kind, id, distance, parent, next_hops }
SpfRoute  { destination_type(router|network), destination_id, cost, next_hops, lsa_origin }
```

规则（逐条对应原文）：

1. 两阶段：阶段一只处理 router 顶点与 transit network 顶点；阶段二挂 stub 网络。
2. 候选列表为空终止；每次取距根最近者；**等距时 network 顶点先于 router 顶点**（§16.1 原文）。
3. 传递链路必须双向（W 的 LSA 中存在指回 V 的 link），否则跳过。
4. 跳过 LS age == MaxAge（3600）或缺失的 LSA。
5. 距离相同则合并下一跳集合；距离更小则替换。
6. Router-LSA 的 V 位置位时置 TransitCapability=TRUE（P0 只记录，不参与计算）。
7. 下一跳计算（§16.1.1）：P0 采用"父顶点为根 → 出接口 = 该 link；否则继承父顶点下一跳"的
   主干规则，覆盖 p2p 与 broadcast transit 两类；虚拟链路/NBMA 不在 P0。

确定性要求：所有输出按稳定键排序；不输出墙钟、随机数、绝对路径；64 位整数按十进制字符串渲染。

## 3. 校验和

### 3.1 OSPF 包头校验和

标准 Internet checksum（16 位反码和），覆盖除 Checksum 字段外的整个 OSPF PDU。
AuType=2（加密认证）时该字段不参与校验（按 RFC 2328 附录 D 的说明保留字段，P0 只编解码）。

### 3.2 LSA Fletcher 校验和（§12.1.7）

- 覆盖范围：LSA 从 Offset 2（跳过 LS age）到 Length 末尾。
- 算法：Fletcher checksum（ISO 8473 附录 B 变体），校验字段自身在计算时置 0。
- 结果 0 视为失败（§12.1.7 原文明确）。
- 校验失败在严格模式下返回错误；宽松模式标记 `checksum_ok=false` 并继续。

## 4. API 与错误模型

### 4.1 包划分

| 包 | 职责 |
|---|---|
| `src/bytes` | 大端读写、边界检查、hex 编解码（无外部依赖） |
| `src/checksum` | Internet checksum、Fletcher checksum |
| `src/packet` | 公共头 + 五类报文编解码 |
| `src/lsa` | LSA 头 + 五类 LSA 编解码 |
| `src/lsdb` | 内存 LSDB（插入/查询/按 key 去重） |
| `src/spf` | Dijkstra 两阶段 + 下一跳 + 路由表 |
| `src/json` | 确定性 JSON 投影（供 CLI/验收使用） |
| `src/acceptance` | 六类 fixture 执行器与统计 |
| `cmd/moonospf` | 命令行入口（decode / encode / spf / acceptance） |

### 4.2 错误类型

```text
suberror OspfError {
  Truncated(field : String, need : Int, have : Int)
  InvalidValue(field : String, detail : String)
  ChecksumMismatch(kind : String)
  Unsupported(kind : String)
}
```

- 所有解析函数返回 `Result[T, OspfError]`（MoonBit 用 `raise` + `catch` 或 `T?`；
  设计阶段定为 `raise OspfError`，调用方显式 `catch`）。
- 错误信息中不得包含绝对路径；字段名使用稳定英文标识。

### 4.3 严格/宽松模式

`DecodeOptions { strict_length : Bool, verify_checksum : Bool }`。
默认严格：长度必须精确匹配、校验和必须通过。宽松模式用于抓包截断场景（truncation 类）。

## 5. 验收口径

- 六类 fixture：normal / bounds / truncation / round-trip / reference / NA。
- 四态判定：`pass` / `fail` / `na`（附书面理由）/ `out_of_scope`（附范围条款）。
- 统计口径：`pass + fail + na + out_of_scope = total`；**报告同时给出 pass 与 na 分列**，
  不得把 NA 计入通过。
- 确定性：同一输入重复执行，JSON 报告逐字节一致；`--check` 对已存报告做漂移检测。

## 6. 可复现命令（验收时逐条实跑）

```bash
moon version --all
moonc -v
moon update
moon fmt --check
moon check --target all --deny-warn
moon test --target all
moon run cmd/moonospf --target native -- decode-hex <hex>
moon run cmd/moonospf --target native -- acceptance --out docs/acceptance-report.json
moon run cmd/moonospf --target native -- acceptance --check docs/acceptance-report.json
```
