# moonospf 能力边界

项目交付 OSPFv2 离线编解码、报文回放与多区域路由计算。下表把可直接验证的行为与未覆盖的协议过程分开。详见 [实现与验证对照](docs/compliance.md) 和 [路由更新约定](docs/routing.md)。

## 一、包含的能力（Supported）

| 能力 | RFC 2328 章节 | 说明 |
|---|---|---|
| 公共包头编解码 | §A.3.1 | 24 字节头，校验和范围正确（排除 64 位认证字段） |
| Hello / DD / LSR / LSU / LSAck 编解码 | §A.3.2–§A.3.6 | 五类报文字段级，decode→encode 逐字节往返 |
| LSA 头与 Type 1–5 体编解码 | §A.4.1–§A.4.5 | Router/Network/Summary(3,4)/AS-external(5)，未知类型保留原始正文，回放拒绝安装 |
| Options 语义 | §A.2 | 已分配位解析/往返；Hello E-bit 不匹配拒绝；未分配位诊断 |
| 校验和 | §A.3.1、§12.1.7 | Internet checksum 与 Fletcher。LSA 校验和不能为 0 |
| 离线回放 | §A.3、§13.1–13.2、§16 | Null 认证，逐帧严格解码和安装更新，最终计算一次路由表。Type 5 全 AS 共享，其他已支持类型按区域隔离 |
| 手工构造的 LSA | §A.4 | `encode_lsa_checked` 检查位宽、长度与类型。`encode_lsa` 接受可信结构 |
| LSDB 身份存取 | §12.1、§12.2 | (type, LSID, adv) 键，MaxAge 过滤 |
| LS age / sequence | §12.1.1、§12.1.6、§B | 饱和老化、有符号线性序列空间、0x80000000 保留 |
| LSA 新旧判定与安装 | §13.1、§13.2 | sequence→checksum→MaxAge→MaxAgeDiff；安装/替换/忽略/拒绝 |
| 单区域 SPF | §16.1、§16.1.1 | 两阶段 Dijkstra、双向链路、network 优先 tie-break、下一跳 |
| transit 网络路由条目 | §16.1 步骤 4 | 网络条目入路由表，掩码来自 Network-LSA |
| inter-area 路由 | §16.2 | ABR 只看骨干、单区域看本区域、BR 查表、LSInfinity/MaxAge/自起源排除 |
| transit area summary | §16.3 | 多区域时根据可达 V 位识别中转区域，只改善既有骨干路径 |
| AS-external 路由 | §16.4 | E1 cost=X+Y、E2 cost=X/type2_cost=Y、FA 最长前缀、ASBR 可达性、§16.4.1 偏好 |
| 增量更新 | §16.5、§16.6 | 调用方先更新快照。重算目标前缀及依赖，中转摘要导致成本上升时重算区域树 |
| ECMP | §16.8 | 完整 (next hop, adv router, area) 路径元组，确定性排序去重 |
| Null / Simple password 离线检查 | §D.1、§D.2 | AuType 匹配 + 校验和 + 64 位口令比对 |

## 二、Partial（如实标注，不计为通过）

| 能力 | 章节 | 已实现部分 | 缺失部分 |
|---|---|---|---|
| Cryptographic 认证 | §D.3–§D.5 | Key ID/Auth Data Len/序号解析、保留位为 0、校验和为 0、重放窗口、尾部摘要长度一致 | **MD5 摘要本身未实现**；字段合法的包判定为 `CryptographicUnverified`，不冒称通过 |

## 三、明确不包含（Not included，能力边界，非计划延期项）

| 能力 | 章节 | 边界说明 |
|---|---|---|
| 邻居/接口状态机、DD 主从协商 | §8–§10 | 无 Down/Attempt/Init/2-Way/ExStart/Exchange/Loading/Full 状态机、无 DR/BDR 选举 |
| Flooding / 重传 / 真实数据库同步过程 | §13（过程部分） | 仅实现数据库侧前置（§13.1/§13.2），无泛洪、无重传列表、无 Ack 时序 |
| LSA 生成/刷新/MaxAge 撤销 | §12.4、§14 | 无 LSA 起源与老化撤销逻辑 |
| 虚链路完整行为 | §15 | §16.3 仅做摘要路径改善，不建立虚链路邻接 |
| NBMA / Point-to-MultiPoint 完整协议行为 | §9.5、附录 C | 链路类型 1–4 可编解码，协议运行态不覆盖 |
| MD5 摘要密码学校验 | 附录 D | 见 §二 Partial |
| 完整认证密钥生命周期 | 附录 D、§C | 无 KeyStart/StopAccept 等 |
| 真实设备互操作、IP 层收发 | — | 本库不发送/接收报文 |
| Opaque LSA | RFC 2370 | 另一标准，超出 RFC 2328 范围，Type 9 原样保留不解释 |

## 四、如何读验收报告

- `pass` 表示实际结果符合该案例的预期，包含正确拒绝异常输入和返回 `CryptographicUnverified` 的测试。拒绝类认证案例还需匹配具体原因。`fail` 表示实际结果有偏差或输入未通过验收格式检查。
- `na` 用于需要在线邻居状态机的 DD 主从协商。`out_of_scope` 用于 RFC 2370 Opaque LSA 语义。这两类各自附理由，单独计数。
- [机器报告](docs/acceptance-report.json) 可用 `acceptance --check docs/acceptance-report.json` 逐字节核对。计数和命令见 [验收记录](docs/acceptance.md)。
- 以上结论不涉及厂商设备互操作或 IETF 一致性认证。
