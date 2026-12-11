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
| §A.3.1/§D.4 | 包头校验和范围 | 实现（修正） | `src/checksum/checksum.mbt`：排除 Checksum（12–13）与 64 位认证（16–23），AuType（14–15）参与校验 | 全部 33 个 reference fixture 往返 + `p1-auth-null-rejects-bad-checksum` |
| §D.1 | Null 认证 | 实现（离线） | `verify_offline_authentication`：AuType 匹配 + 校验和 | `p1-auth-null-rejects-bad-checksum` fixture |
| §D.2 | Simple password | 实现（离线字段与校验） | 64 位口令比对 + 校验和 | `p1-auth-simple-password-accepts`、`p1-auth-simple-password-wrong-password` |
| §D.3 | Cryptographic 字段 | 部分（可离线判定部分） | Key ID / Auth Data Len / 加密序号解析；保留字段为 0；校验和字段为 0；重放窗口（序号不回退）；尾部摘要长度一致 | `p1-auth-md5-*` 4 个 fixture |
| §D.3/D.4.3/D.5.3 | MD5 摘要生成与验证 | **不包含**（本版本明确不提供） | — | `CryptographicUnverified` 判定如实返回"字段与重放窗口已验、MD5 未实现"，不计为通过 |
| §B | MaxAge / MaxAgeDiff 常量 | 实现 | `src/lsdb/recency.mbt` | `p1-lsdb-maxage-wins` 等 fixture |
| §12.1.1 | LS age（≤ MaxAge、饱和老化） | 实现 | `age_lsa`；解码拒绝 age > MaxAge | `recency_wbtest` |
| §12.1.6 | LS sequence number（有符号线性空间、0x80000000 保留） | 实现 | `validate_sequence`、`next_sequence`（MaxSequenceNumber 触发换新前需先行老化） | `p1-lsdb-signed-sequence` fixture |
| §12.1.7 | LS checksum（含 0 值失败） | 实现 | `src/checksum`（P0 已有，本轮并入新旧判定） | 抓包已知答案 + `p1-lsdb-checksum-tiebreak` |
| §13.1 | 新旧 LSA 判定 | 实现 | `compare_recency`：有符号序列号 → 无符号 checksum → MaxAge → 严格大于 MaxAgeDiff 的 age | `p1-lsdb-*` 5 个 fixture + `recency_wbtest` |
| §13.2 | 确定性安装/替换 + 内容变化语义 | 实现（数据库部分） | `Lsdb::install`（InstalledNew/ReplacedNewer/IgnoredSame/RejectedOlder）、`routing_content_changed`（Options、MaxAge 位、length、正文；不含 age 漂移与 seq/checksum） | fixture 实际执行安装并核对保留实例；flooding/重传列表不属于本轮（见 §5） |

## 3. LSA 编解码（§A.4）

| 章节 | 内容 | 状态 | 代码 | 证据 |
|---|---|---|---|---|
| §A.4.1 | 20 字节 LSA 头 | 实现 | `decode_lsa_header` | 抓包 Network-LSA |
| §A.4.2 | Router-LSA（V/E/B、link 1–4） | 实现 | `decode_router_body` | 抓包 Router-LSA（E 位、transit link） |
| §A.4.3 | Network-LSA | 实现 | `decode_network_body` | 抓包 Network-LSA（2 个 attached） |
| §A.4.4 | Summary-LSA Type-3/4 | 实现（编解码 + P2 计算） | `decode_summary_body` | 构造 Type-3 往返；Type-4 mask 必须为 0 |
| §A.4.5 | AS-external-LSA Type-5 | 实现（编解码 + P2 计算） | `decode_as_external_body` | 抓包 12 条 Type-5 |
| §12.1.3 | LS type 码 1–5 | 实现 | `LsaType` | 未知类型保留原样（不解释） |

## 4. SPF 与路由计算（§11、§16）

| 章节 | 内容 | 状态 | 代码 | 证据 |
|---|---|---|---|---|
| §16.1 阶段一 | transit 顶点 Dijkstra | 实现 | `compute_spf` | 9 个拓扑单测 + spf fixture |
| §16.1 2(b) | 双向链路要求 | 实现 | `has_back_link` | 单向 link 用例 |
| §16.1 tie-break | 等距时 network 先于 router | 实现 | `closer_than` | tie 用例 |
| §16.1 阶段二 | stub 网络挂接 | 实现 | stage 2 循环 | stub cost 15 用例 |
| §16.1.1 | 下一跳计算（p2p/broadcast 主干） | 实现（主干规则） | `next_hop_for` | p2p 直连接口断言 |
| §16.2 | inter-area 路由计算 | 实现 | `src/spf/multarea.mbt` `install_one_summary`：ABR 只看骨干、单区域看本区域；BR 查表、IAC=dist(BR)+metric、LSInfinity/MaxAge/自起源/active range 排除 | `multarea-*` fixture 6 项 + `multarea_wbtest`（16.2/16.4/16.3/16.6） |
| §16.3 | transit area summary | 实现（摘要路径改善部分） | `install_summaries` transit 分支：仅本机 V 置位的非骨干区域、只改既有骨干 intra/inter 路由、不创建新路由 | `multarea-transit-*` fixture（改善 + 不创建） + wbtest |
| §16.4 | AS-external 计算 | 实现 | `install_externals`：E1 cost=X+Y、E2 cost=X/type2_cost=Y、FA 非零走最长前缀查表、ASBR 不可达忽略、16.4.1 非 RFC1583 优先非骨干 intra | `multarea-external-with-unreachable-asbr`、`multarea-stale-*` fixture + wbtest E2/FA 用例 |
| §16.5/§16.6 | 增量更新语义 | 实现（目的粒度） | `incremental_summary`（只重算该目的地，必要时重审全部外部）、`incremental_external`（只重算该目的地外部） | `multarea_wbtest` 增量两用例（dijsktra_runs 不变、external_examined=2） |
| §16.8 | ECMP | 实现 | `RoutePath`（next hop + Advertising Router + area 三元组）、`route_paths`/`merge_route_paths`，确定性排序去重 | `spf-ecmp-complete-paths` fixture（两条并行链路的完整路径）+ `spf_wbtest` 双接口断言 |
| §11 | 路由表条目（router/network） | 实现 | `SpfRoute` | 四节点案例 |

## 5. 本版本明确不包含（能力边界，不冒称完成）

| 条目 | 章节依据 | 当前状态 |
|---|---|---|
| 邻居状态机、DD 主从协商 | §10（尤其 §10.3、§10.6、§10.8） | 不包含 |
| Flooding / 重同步 / Ack 时序 | §13（收发与重传列表维护） | 不包含；数据库侧前置（§13.1/§13.2 的判定与安装）已实现 |
| MD5 摘要 | 附录 D（§D.3–§D.5 密码学部分） | 不包含；字段、重放窗口与尾部长度检查已实现，合法包判定为 `CryptographicUnverified`，记"部分" |
| 完整认证运行时（密钥生命周期、KeyStart/StopAccept 等） | 附录 D（§D.3 表格与 §C） | 不包含 |
| 虚链路计算 | §15、§16.3 虚链路 next hop 解析 | 不包含；§16.3 计算只做摘要路径改善部分 |
| NBMA / Point-to-MultiPoint 运行态 | §9.5、附录 C | 不包含（类型 1–4 链路编解码支持，协议运行态不覆盖） |
| Opaque LSA | RFC 2370 | 只引用不实现；Type 9 原样往返 |

## 6. P2 完成状态

§16.2（inter-area）、§16.3（transit summary，仅摘要改善，不建立虚链路邻接）、
§16.4（AS-external E1/E2/FA）、§16.5/§16.6（增量）
均按"实现（有代码 + fixture + wbtest）"记录于 §4，证据见各行列。
虚链路邻接与 NBMA/P2MP 运行态属 §5 不包含清单，不计通过也不伪装 NA。

## 7. 不声明事项（沿袭并保持）

- 不声明通过 IETF 一致性测试；RFC 2328 没有配套官方测试套件。
- 不声明与 Cisco/Juniper/FRR 等真实设备互操作；本库不发送/接收报文。
- 不声明 RFC 2328 全量实现：§10 状态机、§13 flooding 过程、§15 虚链路、附录 D
  密码学均属本版本不包含范围并在上表逐条标注。
- 不声明性能指标；fixture 规模见 `docs/acceptance.md` 实测记录。
- 字节向量提取自 Wireshark SampleCaptures 抓包（无统一再分发许可，原始 .cap 文件未随仓库分发）；来源逐条记录于 fixture `source` 字段。
