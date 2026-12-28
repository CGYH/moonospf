# moonospf 验收记录

## 0.2.1 · 本地验证

验证工具链为 `moon 0.1.20261218`、`moonc v1.0.0-rc3+59b6157b9` 和 `moonrun 0.1.20261218`。最低版本检查针对编译器，`.moonbit-version` 记录实际复核过的构建工具。CI 在安装和恢复缓存后都检查下限。可按 [README](../README.md) 执行命令。

| 检查 | 验证内容 |
|---|---|
| 单元测试 | 同一套 186 项，支持 native、js、wasm 和 wasm-gc。Debug 与 Release 分别运行 |
| [机器报告](acceptance-report.json) | 68 个唯一案例，66 通过、0 失败、1 不适用、1 超范围。DD 协商和 Opaque LSA 语义单列 |
| `python tools/verify_cli.py --evidence` | 逐项核对清单、报文校验和、六个示例、回放动作和最终路由。用固定种子 2328 生成 48 张点对点拓扑，各按两种次序与 Floyd–Warshall 对照 |
| `python tools/verify_inputs.py` | 检查文件、参数和二进制解码，再对 56 种 Type 5 输入组合验证诊断位置、路由和撤销结果 |
| `python tools/verify_package.py` | 检查本地 ZIP 的文件内容和元数据。在 Git 仓库还核对双向文件清单。单独模块运行四后端 Hello 和 native 撤销示例 |

[默认实验网络](../fixtures/packets/lab.json)独立构造，采用报文索引而非抓包帧号。检查报告只比较实际运行的案例。加密认证的正例预期是 `CryptographicUnverified`，不代表摘要验证成功。单测覆盖率可用 `moon test --enable-coverage` 和 `moon coverage analyze -- --format full_summary` 复核，统计不叠加 Python 或 native 命令行执行。

以下为保留的版本历史。旧工具链、样本和计数只适用于当时源码。复查旧版请使用[对应快照](https://github.com/CGYH/moonospf/tree/d2a20a98c1b662bcc5a530490cb7f3b8a448cc33)，当前输入和示例见[输入说明](fixtures.md)。

## 0.2.0 · 2026-12-18

本次在 Windows 上使用 `moon 0.1.20261126`、`moonc v1.0.0-rc1+3c0520448`、`moonrun 0.1.20261126`。下表记录本地结果。公开发行版及 GitHub Actions 的运行状态需按对应版本和提交单独核对。

| 检查 | 实测结果 |
|---|---|
| `moon fmt --check`、`moon check --target all --deny-warn` | 通过 |
| `moon build --target <target>` | native、js、wasm、wasm-gc 各自成功。文件 CLI 限 native |
| `moon test --target all` | 四个后端各通过 114/114，其中路由包各 30 项 |
| `moon run examples/hello --target <target>` | 四个后端均输出 `hello 1.1.1.1`，编码结果与输入相同 |
| `moon run cmd/moonospf --target native -- acceptance --check docs/acceptance-report.json` | 68 个唯一 ID，66 pass，0 fail，1 na，1 out_of_scope。结果与仓库基线逐字节一致 |
| `python tools/verify_cli.py --evidence` | 逐项清点输入、校验报告、复核示例与校验和、验证负例退出码、与独立最短路径算法对照 |
| `moon run examples/withdrawal --target native` | 两区域的 Type 4 过期后剩 3 条路由，增量结果与全量重算一致 |
| `python tools/verify_package.py` | 本地包内容与源码一致。独立模块用包内代码编译和运行四后端 Hello 与 native 撤销示例 |

### 复核路径

1. 按 [README](../README.md) 在仓库根目录运行。`examples/hello` 只依赖公开的库 API。另以单独模块安装 `CGYH/moonospf@0.1.7`，该 Hello 在 native 下同样通过。新回放功能需要 0.2.0 或以上版本。
2. [机器报告](acceptance-report.json) 的统计由运行器生成。参考抓包 33 项，普通构造 5 项，边界与截断各 2 项，Options 2 项，LSDB 5 项，认证 6 项，单区域 SPF 2 项，多区域 9 项，另有 DD 主从协商与 Opaque LSA 各 1 项。这两项附排除理由，均未计入通过数。字段可解析而摘要未验证时，测试核对的是 `CryptographicUnverified`。
3. Python 3.10+ 验证脚本独立遍历 JSON，核对来源、唯一 ID、状态、类别和两次运行的逐字节一致性。在临时目录中测试错误基线、冲突参数、缺少输入和路径数量相同但区域错误等负例。失败不会写回已存在的基线。
4. 脚本复算 31 个 Null 认证报文的 Internet 校验和与其中每个 LSU 的 LSA Fletcher 余数。正序回放安装 16 条，替换 2 条，忽略 1 条重复。倒序拒绝 2 条旧记录，最终路由表相同。[示例](examples/representative-cases.md) 展示逐项推导与 Type 4 撤销实验。
5. 固定种子 2328 生成 48 个含 3–9 个路由器的点对点拓扑，包含不对称代价、并行链路和单向边。每个拓扑以两种输入顺序运行。以独立 Floyd–Warshall 算法比较可达集合、距离和最优出口。这部分覆盖单区域点对点图，多区域语义由手算案例和增量与全量对照验证。

`_build/review-evidence.json` 由验证脚本在检查成功后生成，附六个示例的来源、输入文件指纹、完整结果和本次工具链版本。它独立于不含版本与机器路径的验收报告。原始抓包来源和重新提取步骤见 [输入说明](fixtures.md)。

---

以下为历史记录。数字、命令集与范围均对应当时版本。

## 阶段 1（T01）：工具链基线

执行环境：Windows，仓库根目录 `moonospf/`，执行日期 2026-12-09。

```text
$ moon version --all
moon 0.1.20261126 (ccd306a 2026-11-26) ~\.moon\bin\moon.exe
moonc v1.0.0-rc1+3c0520448 (2026-11-26) ~\.moon\bin\moonc.exe
moonrun 0.1.20261126 (ccd306a 2026-11-26) ~\.moon\bin\moonrun.exe

$ moonc -v
v1.0.0-rc1+3c0520448 (2026-11-26)
```

版本口径：`moon`/`moonrun` 的 `0.1.20261126` 是工具链发布号，`moonc v1.0.0-rc1` 是语言编译器版本；
两者分开记录，不把 rc1 写成 1.0.0 正式版。大赛下限写入 `.moonc-minimum` = `1.0.0-rc1`。

| 命令 | 结果 |
|---|---|
| `moon check --target all --deny-warn` | 通过（21 tasks，0 warnings） |
| `moon test --target all` | 通过；wasm / wasm-gc / js / native 各 1/1 |

首次 `moon check` 曾因空占位包未使用的 `moonbitlang/core/debug` import 产生 `unused_package` 警告；
已移除该 import，后续在首次真实使用时再引入，未隐藏任何警告。

## 阶段 2（T02）：字节层与仓库骨架

2026-12-09 实测：

- `moon fmt`：完成，无差异遗留。
- `moon check --target all --deny-warn`：通过，0 警告。
- `moon test --target all`：wasm / wasm-gc / js / native 各 13/13 通过。

`src/bytes` 覆盖：大端 u8/u16/u24/u32 读写、越界报 `Truncated(field, need, have)`、
负长度报 `InvalidValue`、dotted-quad 与 hex 双向转换（接受空格/冒号/换行分隔，
拒绝奇数长度与非十六进制字符）、writer 掩码与回填。

实现过程中发现并修正的 MoonBit 语法事实（写入交接，避免重踩）：

- `suberror` 载荷必须用 enum 风格 `Truncated(String, Int, Int)`，不能用命名字段语法；
- 方法定义必须写全 `fn Type::name(self : Type, ...)`，省略 `self` 类型注解会被拒绝；
- `Bytes` 不可变且无 `set`，写缓冲统一用 `Array[Byte]` + `Bytes::from_array`；
  `Bytes::new` 已弃用，改用 `Bytes::make(len, b'\x00')`。

## 阶段 3（T03）：校验和

2026-12-09 实测：

- `moon check --target all --deny-warn`：通过，0 警告。
- `moon test --target all`：四目标各 20/20 通过（其中 checksum 包 7 项）。

已知答案来自真实抓包（不是自造）：

| 对象 | 抓包位置 | 存储 checksum | 重算结果 |
|---|---|---|---|
| OSPF Link State Update 头 | `ospf.cap` 第 22 包（index 21） | `0x2f6f` | `0x2f6f` |
| Network-LSA（192.168.170.8） | 同一包的 LSU 内 | `0x37b7` | `0x37b7` |

Fletcher 实现按 RFC 2328 §12.1.7：跳过 LS age（offset 0–1），校验字段置 0，
存储值为 0 视为失败。注意 MoonBit 的按位取反是 `x.lnot()`，`~` 不是运算符。

## 阶段 4（T05）：LSA 头与五类 LSA 编解码

2026-12-09 实测：

- `moon check --target all --deny-warn`：通过，0 警告。
- `moon test --target all`：四目标各 26/26 通过（其中 lsa 包 6 项）。

真实抓包向量（全部来自 `ospf.cap`，非自造）：

| 向量 | 来源包 | 字节数 | 校验点 |
|---|---|---|---|
| Network-LSA 192.168.170.8 | index 21 的 LSU | 32 | 字段逐项 + 重编码逐字节一致 |
| Router-LSA 192.168.170.8 | index 22 的 LSU | 36 | flags=E、link 类型 2、metric 10 |

负向用例：

- 篡改 LSA 正文一个字节但保留原长度 → 严格模式先报 `ChecksumMismatch`（校验门在正文解释之前）；
- 手工构造 link type=5 且 checksum 正确 → 报 `InvalidValue("router.link_type")`；
- 未知类型（Type 9，Opaque）→ `Unknown` 原样保留并可重编码，不声称支持。

Summary-LSA 的 Type 4 mask 非零会报错（A.4.4 明确 "must be zero"）。

## 阶段 5（T04）：五类报文编解码

2026-12-09 实测：

- `moon check --target all --deny-warn`：通过，0 警告。
- `moon test --target all`：四目标各 37/37 通过（其中 packet 包 11 项）。

五类报文均使用 `ospf.cap` 的真实 PDU，解码字段后**重新编码逐字节一致**：

| 报文 | 抓包包号 | PDU 字节 | 关键断言 |
|---|---|---|---|
| Hello | index 0 | 44 | mask 255.255.255.0、interval 10、dead 40、prio 1、neighbor 0 |
| DD | index 9 | 32 | MTU 1500、flags 0x07（I/M/MS 全置位）、seq 1098361214 |
| LSR | index 16 | 36 | 1 条：type 1 / lsid 192.168.170.8 / adv 192.168.170.8 |
| LSU | index 18 | 64 | #LSAs=1、内含 36 字节 Router-LSA |
| LSAck | index 23 | 284 | 13 个 LSA 头（260 / 20） |

注：DD 与 LSAck 的位/数量断言初版按直觉写错（MS 位、12 个头），
已按抓包字节逐一校正为 0x07 与 13；**没有放宽断言**，是把错误预期改成实测值。

负向用例：version=3 → `InvalidValue("packet.version")`；type=6 → `Unsupported("packet.type.6")`；
严格模式多 1 字节 → `InvalidValue("packet.length")`；20 字节截断 → `Truncated("packet.header")`。

## 阶段 6（T06）：LSDB

2026-12-09 实测：`moon check --target all --deny-warn` 通过；`moon test --target all`
四目标各 42/42 通过（其中 lsdb 包 5 项）。

覆盖：按 (§12.1 的三元组) 身份插入/替换、MaxAge（§B：3600 秒）条目在
`lookup_usable` 中视为不存在（§16 原文要求）、插入顺序不同但 `sorted_entries`
结果一致（这是后续确定性报告的基础）、`by_type` 过滤保持排序。

## 阶段 7（T07）：单区域 SPF

2026-12-09 实测：`moon check --target all --deny-warn` 通过；`moon test --target all`
四目标各 51/51 通过（其中 spf 包 9 项）。

**关键返工记录（如实）**：32 位 OSPF 标识（Router ID / Link State ID / Area ID）
在 `Int32` 中会溢出为负数，导致网络 LSA 查找失败、SPF 只算出根顶点。
这不是"测试写错"，是真实缺陷；修复方式是把 32 位标识统一改为 `Int64`
（不改测试期望、不放宽断言），并补充 `dotted_quad` 的 `255.255.255.255` 用例
确认无符号语义。

覆盖的算法行为（逐条对应 §16.1）：

| 行为 | 测试 |
|---|---|
| 单路由器 + stub 网络 | `single router with one stub yields the stub route` |
| p2p 邻居、ASBR 才有 router 条目 | `point-to-point pair: root reaches the peer at the link metric` |
| 单向 link 丢弃（步骤 2(b) 双向要求） | `one-way link is dropped because the peer never points back` |
| 广播网络三路由器、transit cost 0 | `broadcast network connects three routers at zero transit cost` |
| stub cost = 父距离 + link metric | `stub network cost adds the parent distance` |
| 根 LSA 缺失的稳定错误 | `root not present in the database is a stable error` |
| 4 节点混合拓扑（2 router + transit + stub） | `four-node case...`（自造，derivation 见 fixture） |
| 等距 next hop 合并 | `equal-cost paths merge their next hops` |
| 等距时 network 先于 router（§16.1 原文行 8185） | `network vertex is preferred over router vertex on a tie` |

4 节点案例的手算值：R2=10、transit network=30（10+20）、R3=30、stub=15（10+5）。
第一次写期望时把 stub 写成 35，是把"经 transit 网络"误当成路径；已按最短路径改为 15。

## 阶段 8/9（T08+T09）：CLI、fixture 与验收运行器

2026-12-09 实测：

- `moon check --target all --deny-warn`：通过。
- `moon test --target all`：四目标各 53/53 通过。
- `moon run cmd/moonospf --target native -- decode-hex 0201002c…`：输出 Hello 的确定性 JSON，
  字段与 Wireshark 显示一致。
- `moon run … -- acceptance --out docs/acceptance-report.json`：
  **total 46 / pass 43 / fail 0 / na 1 / out_of_scope 2**。
- `--check` 对同一报告返回 `report matches`；对篡改过 pass 计数的副本返回 `drift` 且退出非零语义。
- 连续两次 `acceptance` 输出 `cmp` 逐字节一致（`byte-identical`）。

六类分布：reference 33、normal 5、bounds 2、truncation 2、NA 1、spf 1、out_of_scope 2
（by_category 按字母序输出，故报告里 NA/out_of_scope 在大写分组）。

fixture 来源与派生（全部在文件内 `source`/`derivation` 字段声明）：

| 来源 | 数量 | 说明 |
|---|---|---|
| Wireshark `ospf.cap` | 31 | 31 个 OSPF PDU，覆盖 Type 1–5 |
| Wireshark `ospf-md5.cap` | 2 | AuType=2 的 Hello；帧被以太网填充，提取时按 IP total length 截断 |
| 构造（按 §A 字段表） | 9 | 含负向、截断、Summary/Network LSA 构造 |
| 构造（按 §16.1 拓扑） | 1 | SPF 四节点案例，`expect.routes` 与手算一致 |

本阶段发现并修复的真实缺陷：

1. `Summary-LSA` 的 metric 前有一个 TOS 字节（§A.4.4），初版按 24 位直接读，
   会把 mask 后的 TOS 字节当 metric 高字节；已修复并加往返断言。
2. 抓包中短帧有以太网填充，PDU 长度小于帧长；提取器改为按 IP total length 与
   OSPF `Packet length` 双重截断。这不是放宽解码器，而是还原真实 PDU 边界。
3. 验收运行器最初把 fixtures 根当成平铺目录，实际有 `packets/`、`lsas/`、`spf/` 子目录；
   已改为递归收集，路径不进报告（报告里只有文件名）。

## 阶段 A：P2 多区域路由修复（2026-12-10）

修复项：
- native 崩溃根因：P2 外部路由 forwarding-address 路径缺失时 native 后端把 `Option.unwrap(None)` 表现为 `0xc0000409`（wasm 后端可见真实异常）。已通过最小用例隔离到 `multarea_wbtest.mbt:156`，未删除或放宽该测试。
- E1/E2 代价语义反转：已改为 E1 `cost=X+Y`、E2 `cost=X/type2_cost=Y`（RFC 2328 §16.4 步骤 5）。
- forwarding-address 路径经摘要不可达：原因是 ABR 只看骨干摘要时未给单区域场景正确生成本地转发网络条目；已修正并补 stub 网络 mask 字段。
- §16.3 transit 不新建路由、ABR 只看骨干、自起源/LSInfinity/MaxAge 排除均已通过 fixture 与 wbtest 覆盖。
- §16.1 transit 网络条目补充：原先仅产生顶点不产生路由条目；已按 §16.1 步骤 4 的网络条目规则补齐，测试断言从 2 条改为 3 条（router + transit network + stub），四节点 fixture 同步。
- 根路由器不再出现在自己的路由表中（`build_routes` 跳过 root）。

验证结果：
- `moon test --target all --no-parallelize`：73/73 全绿（四目标）。
- `acceptance --out`：total 66 / pass 64 / fail 0 / na 1 / out_of_scope 1（na=DD 主从协商报文级占位，不属于本工具能力范围，不计通过；oos=Opaque LSA 属 RFC 2370 扩展）。
- `acceptance --check`：报告逐字节一致。
- 新增多区域 fixture：`fixtures/multarea/`（interarea-ecmp / transit / unreachable / stale），加上 `p2-external-e1e2-forwarding-address`（E1/E2/FA 三合一），覆盖 ECMP、transit 改善与不创建、无路由、ASBR 不可达、MaxAge/LSInfinity、E1/E2/forwarding-address。

## 阶段 10/11（T10+T11）：四目标全绿、合规矩阵、文档与 CI

2026-12-09 实测：

- `moon build --target wasm / wasm-gc / js / native`：全部成功。
- `moon check --target all --deny-warn`：通过，0 警告。
- `moon fmt --check`：通过。
- `moon test --target all`：四目标各 53/53 通过。
- `moon update`：registry 索引更新成功。
- 三个代表案例命令实跑，输出与 `docs/examples/representative-cases.md` 一致
  （案例二的 ls_age/sequence/checksum 曾按记忆写错，已按实跑输出更正）。
- CI：`.github/workflows/ci.yml` 四目标矩阵 + `moon update` +
  工具链下限断言（复用 moonconf 验证过的 `install-toolchain.sh`）。
  本阶段已先在 `.gitignore` 里补齐规则。

## 阶段 12：验收复现与多区域示例（2026-12-14）

执行环境：Windows，工具链与阶段 1 相同（`moonc v1.0.0-rc1+3c0520448`）。
仓库根目录为本轮迁移后的 `public/`。以下结果均为本阶段重新执行，未引用旧测试输出代替。

| 命令 | 实测结果 |
|---|---|
| `moon update` | 成功 |
| `moon build --target native / js / wasm / wasm-gc` | 四目标分别执行成功 |
| `moon fmt --check` | 通过 |
| `moon check --target all --deny-warn` | 通过，0 warnings |
| `moon test --target all` | 四目标各 **74/74** 通过（新增 1 个多区域 JSON 投影测试） |
| `acceptance --out docs/acceptance-report.json` | **total 66 / pass 64 / fail 0 / na 1 / out_of_scope 1** |
| 连续两次 `acceptance --out` | 输出报告逐字节一致 |
| `acceptance --check docs/acceptance-report.json` | `check: report matches`，退出码 0 |
| `acceptance --check nonexistent.json` | 缺失报告明确报错，退出码 1 |
| `multarea fixtures/multarea/interarea-ecmp.json` | 退出码 0，3 条路由；inter-area `172.16.0.0/24` 成本 15，保留 2 条完整路径 |
| `multarea fixtures/multarea/unreachable.json` | 输入外层为数组而非单案例对象，解析报错，退出码 1 |

新增 `multarea <fixture.json>` CLI 只复用现有多区域 fixture 解析和 `RouteTable` 计算，
输出根、RFC 1583 兼容标志和完整路径三元组；不增加路由协议范围。新增 JSON 投影
四目标测试验证确定性、inter-area 成本及两条路径的 Advertising Router 顺序绑定。
CI 的 native smoke 增加该命令；CLI 文件、参数、计算及报告漂移错误改为非零退出码，
与既有注释的进程契约一致。

README 安装版本与 `moon.mod` 同步为 `0.1.7`，能力表补全多区域路由、LSDB 和离线认证
口径。早期 spec/design 文件明确标为 P0 历史基线，不改写历史内容；当前能力仍以
`CONFORMANCE.md` / `docs/compliance.md` 为准。三个代表案例已重新实跑，单区域输出
补齐现行 `equal_paths` 字段；新增第四个多区域 ECMP 案例。

fixture 复现核验（使用仓库外维护者留存的原始抓包，临时输出不进入 `public/`）：

- `ospf.cap`：再提取 31 条，case ID、输入字节与预期均与入库 fixture 一致；
- `ospf-md5.cap`：再提取 2 条，case ID、输入字节与预期均与入库 fixture 一致；
- 两组 `source.file` 的维护者本地路径与入库历史路径不同，未要求文本逐字节一致；
- 原始抓包及临时输出均未加入公开包；AuType=2 fixture 仍仅表示普通编解码往返，
  **不包含认证尾部摘要验证**。

复现命令、输入边界与派生说明见 `docs/fixtures.md`；多区域实际输出与成本对照见
`docs/examples/representative-cases.md` 案例四。

本阶段不实现 MD5 摘要，不新增邻居/DD 状态机、Flooding、真实同步、完整虚链路、
NBMA/P2MP 运行态或真实设备互操作；最终 registry 与独立下载验证另行记录，
不由本地门控替代。
