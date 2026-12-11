# CONFORMANCE — moonospf 能力边界

> 本文档描述 **本版本** 的实际能力与明确不包含项。本版本为最终定位：
> **OSPFv2 离线报文/LSA 编解码与多区域路由计算工具**，不承诺后续开发。
> 状态口径：Supported（有代码 + 有测试）/ Partial（部分语义）/
> Not included（本版本明确不提供）/ NA（不适用，附依据）。
> 详细逐条证据见 [docs/compliance.md](docs/compliance.md)。

## 一、包含的能力（Supported）

| 能力 | RFC 2328 章节 | 说明 |
|---|---|---|
| 公共包头编解码 | §A.3.1 | 24 字节头，校验和范围正确（排除 64 位认证字段） |
| Hello / DD / LSR / LSU / LSAck 编解码 | §A.3.2–§A.3.6 | 五类报文字段级，decode→encode 逐字节往返 |
| LSA 头与 Type 1–5 体编解码 | §A.4.1–§A.4.5 | Router/Network/Summary(3,4)/AS-external(5)，未知类型原样保留 |
| Options 语义 | §A.2 | 已分配位解析/往返；Hello E-bit 不匹配拒绝；未分配位诊断 |
| 校验和 | §A.3.1、§12.1.7 | Internet checksum + Fletcher，0 值失败 |
| LSDB 身份存取 | §12.1、§12.2 | (type, LSID, adv) 键，MaxAge 过滤 |
| LS age / sequence | §12.1.1、§12.1.6、§B | 饱和老化、有符号线性序列空间、0x80000000 保留 |
| LSA 新旧判定与安装 | §13.1、§13.2 | sequence→checksum→MaxAge→MaxAgeDiff；安装/替换/忽略/拒绝 |
| 单区域 SPF | §16.1、§16.1.1 | 两阶段 Dijkstra、双向链路、network 优先 tie-break、下一跳 |
| transit 网络路由条目 | §16.1 步骤 4 | 网络条目入路由表，掩码来自 Network-LSA |
| inter-area 路由 | §16.2 | ABR 只看骨干、单区域看本区域、BR 查表、LSInfinity/MaxAge/自起源排除 |
| transit area summary | §16.3 | 只改善既有骨干 intra/inter 路由，不凭空创建 |
| AS-external 路由 | §16.4 | E1 cost=X+Y、E2 cost=X/type2_cost=Y、FA 最长前缀、ASBR 可达性、§16.4.1 偏好 |
| 增量更新 | §16.5、§16.6 | 目的粒度重算，失效范围正确 |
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

## 四、NA（不适用，附依据）

- 本工具是离线纯函数库，无网络 I/O、无真实链路，因此 §8–§10 的在线交互、
  §13 的泛洪时序、§15 的虚链路邻接对"离线工具"这一交付形态本身不适用；
  但为避免把 NA 当通过，上述条目统一记入 §三"不包含"，**不计为 Supported**。

## 五、验收口径

- 验收报告：`docs/acceptance-report.json`（`--out` 生成、`--check` 逐字节比对防漂移）。
- 计数（pass/fail/na/out_of_scope/total）全部由验收运行器实际执行产生，
  见 `docs/acceptance.md` 最新记录，不手工填写。
- 本版本**不声明**通过 IETF 一致性测试、**不声明**与任何真实设备互操作。
