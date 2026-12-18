# moonospf 合规矩阵（最终定位版本）

> 判定口径：每个条目对应 RFC 2328 的一个可定位章节。状态四种：
> **实现**（有代码 + 有测试）、**部分**（字段编解码有、语义计算无）、
> **不包含**（本版本明确不提供，非计划延期项，不冒称通过）、
> **NA**（经原文核对不适用，附依据）。
> 「实现」不等于「与任何真实设备互操作通过」；本库是离线字节层与纯函数路由计算工具。
> 本版本为最终定位，不再向 RFC 2328 全量符合性推进。

## 0. 总体定位声明

- **本版本定位**：OSPFv2 离线报文/LSA 编解码与多区域路由计算工具。
- **覆盖**：报文/LSA 编解码、LSDB、单区域 SPF、多区域路由（§16.1–§16.6）、
  Options 语义、LSA 新旧判定、完整 ECMP、离线认证字段检查（不含 MD5 密码学）。
- **不包含**：见 §5；这些是本版本的能力边界，不承诺后续补齐。
- 本库不发送/接收报文，**不声明** IETF 认证、真实设备互操作或 RFC 2328 全量实现。

# moonospf 实现与验证对照

本表把 [RFC 2328](https://www.rfc-editor.org/rfc/rfc2328.html) 中选取的离线规则对应到实现入口和验证证据。表内“实现”只覆盖该行列出的规则。“部分”会注明未验证的语义，范围外的能力列在第 5 节。验收报告中的状态单独统计，详见 [验收记录](acceptance.md)。

从 [六个示例](examples/representative-cases.md) 可直接复现报文解析、单区域和多区域计算及抓包回放。协议代码不依赖设备、系统路由表或网络收发。命令行文件 I/O 仅需 native 后端。

## 1. 报文编解码（§A.3）

| 章节 | 内容 | 状态 | 代码 | 证据 |
|---|---|---|---|---|
| §A.3.1 | 24 字节公共头 | 实现 | `src/packet/decode.mbt` `decode_packet` | 抓包用例 + `p1-auth-*` 认证 fixture |
| §A.3.2 | Hello | 实现 | `decode_hello` / `encode_packet` | Hello 抓包 + 构造（无邻居/1 邻居） |
| §A.3.3 | Database Description | 实现（仅报文） | `decode_database_description` | DD 抓包（flags 0x07） |
| §A.3.4 | Link State Request | 实现 | `decode_link_state_request` | LSR 抓包（1 条） |
| §A.3.5 | Link State Update | 实现 | `decode_link_state_update` | LSU 抓包（#LSAs=1） |
| §A.3.6 | Link State Acknowledgment | 实现（仅报文） | `decode_link_state_ack` | LSAck 抓包（13 个头） |

## 2. 基础协议语义

| 章节 | 内容 | 状态 | 代码 | 证据 |
|---|---|---|---|---|
| §A.2 | Options 位 | 实现 | `src/lsa/options.mbt`：已分配位（DC/EA/N/P/MC/E）解析、编码、往返；未分配位接收忽略、本机生成清零、诊断说明 | `p1-options-assigned-roundtrip`、`p1-options-unassigned-diagnostic` fixture + `options_wbtest` |
| §A.2 | Hello E-bit 不匹配拒绝 | 实现（离线判定） | `validate_hello_options` | `options_wbtest` |
| §A.3.1/§D.4 | 包头校验和范围 | 实现 | `src/checksum/checksum.mbt`：排除 Checksum（12–13）与 64 位认证（16–23），AuType（14–15）参与校验 | 全部 33 个 reference fixture 往返 + `p1-auth-null-rejects-bad-checksum` |
| §D.1 | Null 认证 | 实现（离线） | `verify_offline_authentication`：AuType 匹配 + 校验和 | `p1-auth-null-rejects-bad-checksum` fixture |
| §D.2 | Simple password | 实现（离线字段与校验） | 64 位口令比对 + 校验和 | `p1-auth-simple-password-accepts`、`p1-auth-simple-password-wrong-password` |
| §D.3 | Cryptographic 字段 | 部分（可离线判定部分） | Key ID / Auth Data Len / 加密序号解析；保留字段为 0；校验和字段为 0；重放窗口（序号不回退）；尾部摘要长度一致 | `p1-auth-md5-*` 3 个 fixture |
| §D.3/D.4.3/D.5.3 | MD5 摘要生成与验证 | **不包含** | — | `CryptographicUnverified` 判定如实返回"字段与重放窗口已验、MD5 未实现"，不计为通过 |
| §B | MaxAge / MaxAgeDiff 常量 | 实现 | `src/lsdb/recency.mbt` | `p1-lsdb-maxage-wins` 等 fixture |
| §12.1.1 | LS age（≤ MaxAge、饱和老化） | 实现 | `age_lsa`；解码拒绝 age > MaxAge | `recency_wbtest` |
| §12.1.6 | LS sequence number（有符号线性空间、0x80000000 保留） | 实现 | `validate_sequence`、`next_sequence`（MaxSequenceNumber 触发换新前需先行老化） | `p1-lsdb-signed-sequence` fixture |
| §12.1.7 | LS checksum（含 0 值失败） | 实现 | `src/checksum` | 抓包已知答案 + `p1-lsdb-checksum-tiebreak` |
| §13.1 | 新旧 LSA 判定 | 实现 | `compare_recency`：有符号序列号 → 无符号 checksum → MaxAge → 严格大于 MaxAgeDiff 的 age | `p1-lsdb-*` 5 个 fixture + `recency_wbtest` |
| §13.2 | 确定性安装/替换 + 内容变化语义 | 实现（数据库部分） | `Lsdb::install`（InstalledNew/ReplacedNewer/IgnoredSame/RejectedOlder）、`routing_content_changed`（Options、MaxAge 位、length、正文；不含 age 漂移与 seq/checksum） | fixture 实际执行安装并核对保留实例；flooding/重传列表不属于本轮（见 §5） |

### 从报文构建快照

`src/replay/replay.mbt` 的 `replay` 按输入顺序严格解码每个 PDU，拒绝非 Null 认证，只有 LSU 改变快照。Type 1–4 分区域安装，Type 5 在全 AS 比较新旧。`Lsdb::install` 用于已解码且已验证的数据，直接调用时不会重新计算校验和。MaxAge 实例可留在数据库中，但不参与路由计算。

[回放单测](../src/replay/replay_wbtest.mbt) 覆盖多区域身份隔离、旧实例、损坏的 PDU 和无效根。`tools/verify_cli.py` 用同一组 31 个 PDU 正序与倒序回放，对照安装统计和最终路由表。

## 3. LSA 编解码（§A.4）

对手工组装的结构，优先使用 `src/lsa/validate.mbt` 中的 `encode_lsa_checked`。它验证字段宽度、保留序号、头与正文类型、TOS 块长度和总长度。`encode_packet` 内部对 LSU 调用该入口。`encode_lsa` 保留给符合约束的可信数据。

| 章节 | 内容 | 状态 | 代码 | 证据 |
|---|---|---|---|---|
| §A.4.1 | 20 字节 LSA 头 | 实现 | `decode_lsa_header` | 抓包 Network-LSA |
| §A.4.2 | Router-LSA（V/E/B、link 1–4） | 实现 | `decode_router_body` | 抓包 Router-LSA（E 位、transit link） |
| §A.4.3 | Network-LSA | 实现 | `decode_network_body` | 抓包 Network-LSA（2 个 attached） |
| §A.4.4 | Summary-LSA Type-3/4 | 实现（编解码和计算） | `decode_summary_body` | 构造 Type 3 与额外 4 字节 TOS 度量的往返，Type 4 mask 必须为 0 |
| §A.4.5 | AS-external-LSA Type-5 | 实现（编解码和计算） | `decode_as_external_body` | 抓包 12 条 Type-5 |
| §12.1.3 | LS type 码 1–5 | 实现 | `LsaType` | 未知类型保留原样（不解释） |

## 4. SPF 与路由计算（§11、§16）

[单区域实现](../src/spf/spf.mbt) 和 [多区域实现](../src/spf/multarea.mbt) 分别对应 [单区域测试](../src/spf/spf_wbtest.mbt) 和 [多区域测试](../src/spf/multarea_wbtest.mbt)。`moon test src/spf --target all` 可逐后端执行。当前验收报告还包含 2 个单区域和 9 个多区域案例。

| 章节 | 已实现的离线规则 | 代码入口 | 复核重点 |
|---|---|---|---|
| §11、§16.1 | 路由器与网络分开标识，网络键包含掩码 | `build_routes`、`install_stub` | 相同地址不同掩码，等价 stub 与 transit 路径 |
| §16.1 阶段一 | 双向链路检查，等距时网络先于路由器 | `compute_spf`、`has_back_link`、`closer_than` | 单向边不入树，48 组小图与 Floyd–Warshall 比较 |
| §16.1 阶段二 | 追加 stub 代价，合并相同前缀 | `install_stub` | 四节点拓扑中到 10.0.2.0/24 的代价为 15 |
| §16.1.1 | 点对点、广播网络和直连 stub 的下一跳 | `compute_spf`、`broadcast_hops` | 不等价并行边只保留低成本接口，广播网取对端地址 |
| §16.2 | 单区域检查本区域摘要，多区域先查骨干。要求通告者是可达的 ABR，排除自身、失效摘要与活动聚合范围 | `install_summaries` | Type 3/4、两 ABR 等价路径、跨区活动范围 |
| §16.3 | 非骨干中转区域中的可达 Router-LSA 置 V 位。第二轮可改善既有骨干路径或补充等价路径 | `RouteTable::compute`、`install_summaries` | 非本机 V 位、区域顺序交换、不能创建不可达目的地 |
| §16.4 | 先检查 ASBR 可达性，再按转发地址最长前缀查表。E1 成本为 X+Y，E2 分列 X、Y。按兼容开关应用 §16.4.1 | `preferred_asbr`、`external_candidate`、`compare_external` | Type 4 撤销，/24 与 /16 竞争，E2 外部度量与路径类别的优先级 |
| §16.5 | 恢复原始区域内结果再重算摘要，按 ASBR 和转发地址重审受影响的外部路由。中转代价上升时重算区域树 | `incremental_summary` | 更新、撤销和最长前缀回退，与全量计算对照 |
| §16.6 | 重新计算指定前缀的外部候选，保留其他前缀 | `incremental_external` | E1 优先、E2 等价和撤销，与全量计算对照 |
| §16.8 | 路径保留下一跳、通告者和区域，排序后去重 | `route_paths`、`merge_route_paths` | 保持路径数量不变而篡改区域时，验收仍须失败 |

[更新约定和算法细节](routing.md) 说明了快照所有权、输入变化时需要调用的函数和必须全量重算的情况。

## 5. 范围外的协议行为

| 条目 | 章节依据 | 当前状态 |
|---|---|---|
| 邻居状态机、DD 主从协商 | §10（尤其 §10.3、§10.6、§10.8） | 不包含 |
| Flooding / 重同步 / Ack 时序 | §13（收发与重传列表维护） | 不包含；数据库侧前置（§13.1/§13.2 的判定与安装）已实现 |
| MD5 摘要 | 附录 D（§D.3–§D.5 密码学部分） | 不包含；字段、重放窗口与尾部长度检查已实现，合法包判定为 `CryptographicUnverified`，记"部分" |
| 完整认证运行时（密钥生命周期、KeyStart/StopAccept 等） | 附录 D（§D.3 表格与 §C） | 不包含 |
| 虚链路计算 | §15、§16.3 虚链路 next hop 解析 | 不包含；§16.3 计算只做摘要路径改善部分 |
| NBMA / Point-to-MultiPoint 运行态 | §9.5、附录 C | 不包含（类型 1–4 链路编解码支持，协议运行态不覆盖） |
| Opaque LSA | RFC 2370 | 仅作范围说明；Type 9 原样往返 |

## 6. 结论的适用范围

测试说明了所列输入和离线规则下的行为。未进行真实设备互操作、IETF 一致性认证或大规模性能验证。加密认证案例核对字段和返回状态，摘要本身仍未验证。数据来源、工具链和许可见 [第三方说明](../THIRD_PARTY.md)。
