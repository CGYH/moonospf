# moonospf 任务分解（tasks.md）

> 版本 v0.1-draft（2026-12-09，第零步产出，待用户确认后冻结）。
> 规则：每个主任务以"提交任务"收尾；**先验证后提交**；提交用 `git add -- 明确路径`。
> 每个子任务四要素：依赖 / 对应 / 验收 / 验证。
> 依赖图：T01 → T02 → {T03, T04, T05} → T06 → T07 → T08 → T09 → T10 → T11 → T12。

## 依赖图

```text
T01 工具链基线
 └─▶ T02 骨架与字节层
      ├─▶ T03 校验和
      ├─▶ T04 报文编解码 ──┐
      └─▶ T05 LSA 编解码 ──┤
                           ├─▶ T06 LSDB
                           │    └─▶ T07 SPF
                           │         └─▶ T08 CLI 与示例
                           └────────────▶ T09 fixture 与验收运行器
                                           └─▶ T10 四目标验收与合规矩阵
                                                └─▶ T11 文档/CI/发布准备
                                                     └─▶ T12 发布与三件验证
```

---

## T01 工具链基线（固定第一任务）

| 子任务 | 依赖 | 对应 | 验收 | 验证 |
|---|---|---|---|---|
| T01.1 记录 `moon version --all`、`moonc -v` 原文 | — | 手册 §2.1；spec §6 | `docs/acceptance.md` 含两段命令原文与执行日期 | 人工比对终端输出与文件内容一致 |
| T01.2 写入 `.moonc-minimum`=1.0.0-rc1、`.moonbit-version` | T01.1 | 手册 §2.6 | 两文件存在且非空 | `cat` 两文件 |
| T01.3 最小契约测试（空包 + 1 个 test） | T01.2 | spec §4.1 | `moon test --target all` 四目标通过 | `moon test --target all` |
| T01.4 提交 | T01.3 | 手册 §2.3 | 单提交，信息说明"建立工具链基线与最小骨架" | `git log -1 --stat` |

## T02 骨架与字节层

| 子任务 | 依赖 | 对应 | 验收 | 验证 |
|---|---|---|---|---|
| T02.2 `src/bytes`：u8/u16/u24/u32 大端读写 + 边界错误 + hex | T02.1 | spec §2.1、§4.2 | 单元测试覆盖 0/1/最大长度、越界、奇数 hex | `moon test src/bytes` |
| T02.3 `src/bytes` 往返属性测试 | T02.2 | design §5 | 随机固定种子 256 组写→读一致 | `moon test src/bytes` |
| T02.4 提交 | T02.3 | 手册 §2.3 | `moon check --target all --deny-warn` 通过 | `moon check --target all --deny-warn` |

## T03 校验和

| 子任务 | 依赖 | 对应 | 验收 | 验证 |
|---|---|---|---|---|
| T03.1 Internet checksum | T02 | spec §3.1 | 标准向量（全 0、0xFFFF 进位回卷）通过 | `moon test src/checksum` |
| T03.2 Fletcher checksum | T02 | spec §3.2、§12.1.7 | 用 `ospf.cap` 真实 LSA 的原始 checksum 作为已知答案 | `moon test src/checksum` |
| T03.3 校验失败语义（0 值视为失败） | T03.2 | spec §3.2 | 构造 checksum=0 的 LSA → 返回 `ChecksumMismatch` | `moon test src/checksum` |
| T03.4 提交 | T03.3 | 手册 §2.3 | 四目标测试通过 | `moon test --target all` |

## T04 报文编解码

| 子任务 | 依赖 | 对应 | 验收 | 验证 |
|---|---|---|---|---|
| T04.1 公共头编解码 | T02 | §A.3.1 | 24 字节字段逐项；Version≠2 → 错误 | `moon test src/packet` |
| T04.2 Hello | T04.1 | §A.3.2 | 抓包 Hello 解码字段与 Wireshark 显示一致 | fixture 回归 |
| T04.3 DD + LSR | T04.1 | §A.3.3、§A.3.4 | I/M/MS 位、DD 序列、LSA 头列表；12 字节条目整除检查 | `moon test src/packet` |
| T04.4 LSU + LSAck | T04.1、T05 | §A.3.5、§A.3.6 | NumLSAs 与实际切分一致；Ack 头列表 20 整除 | fixture 回归 |
| T04.5 往返编码 | T04.2–T04.4 | design §5 | 五类报文 decode→encode 逐字节一致 | `moon test src/packet` |
| T04.6 提交 | T04.5 | 手册 §2.3 | 全绿 | `moon check --target all --deny-warn` |

## T05 LSA 编解码

| 子任务 | 依赖 | 对应 | 验收 | 验证 |
|---|---|---|---|---|
| T05.1 LSA 头 | T02 | §A.4.1、§12.1 | 20 字节字段；Length ≥ 20 校验 | `moon test src/lsa` |
| T05.2 Router-LSA | T05.1、T03 | §A.4.2 | V/E/B、link 类型 1–4、TOS 块保留 | `moon test src/lsa` |
| T05.3 Network-LSA | T05.1 | §A.4.3 | Mask + Attached Router 列表 | `moon test src/lsa` |
| T05.4 Summary-LSA（3/4） | T05.1 | §A.4.4 | Type 3/4 共用体；Type 4 mask 必须为 0 的告警 | `moon test src/lsa` |
| T05.5 AS-external-LSA | T05.1 | §A.4.5 | E 位、Forwarding address、Tag | `moon test src/lsa` |
| T05.6 Unknown 类型保留 | T05.1 | design D4 | 未知类型原样往返不崩溃 | `moon test src/lsa` |
| T05.7 提交 | T05.6 | 手册 §2.3 | 全绿 | `moon test --target all` |

## T06 LSDB

| 子任务 | 依赖 | 对应 | 验收 | 验证 |
|---|---|---|---|---|
| T06.1 插入/查询（key = type, lsid, adv） | T05 | §12.1、§12.2 | 重复 key 覆盖；查询返回最新 | `moon test src/lsdb` |
| T06.2 MaxAge 过滤 | T06.1 | §B、§16 | age=3600 的 LSA 不参与 SPF | `moon test src/lsdb` |
| T06.3 确定性遍历顺序 | T06.2 | spec §2.4 | 同一集合插入顺序不同，遍历结果一致 | `moon test src/lsdb` |
| T06.4 提交 | T06.3 | 手册 §2.3 | 全绿 | `moon check --target all --deny-warn` |

## T07 SPF

| 子任务 | 依赖 | 对应 | 验收 | 验证 |
|---|---|---|---|---|
| T07.1 阶段一 Dijkstra（transit 顶点） | T06 | §16.1 步骤 1–5 | 单 router、两 router p2p、broadcast 网络三类最小拓扑 | `moon test src/spf` |
| T07.2 等距 tie-break（network 先于 router） | T07.1 | §16.1（行 8185 原文） | 等距拓扑的输出顺序与原文规则一致 | `moon test src/spf` |
| T07.3 双向链路校验 | T07.1 | §16.1 步骤 2(b) | 单向 link 被跳过 | `moon test src/spf` |
| T07.4 阶段二 stub 网络 | T07.1 | §16.1 第二阶段 | stub 路由 cost = 父 router 距离 + link metric | `moon test src/spf` |
| T07.5 下一跳计算 | T07.1 | §16.1.1 | 根直连 → 出接口；非直连 → 继承父下一跳 | `moon test src/spf` |
| T07.6 4 节点案例（2 router + 1 transit + stub） | T07.2–T07.5 | §16.1 | 路由表与手算一致；Python 第二实现交叉核对 | `moon test src/spf` + 开发期脚本 |
| T07.7 提交 | T07.6 | 手册 §2.3 | 全绿 | `moon test --target all` |

## T08 CLI 与可运行示例

| 子任务 | 依赖 | 对应 | 验收 | 验证 |
|---|---|---|---|---|
| T08.1 `decode-hex` / `encode-json` 子命令 | T04、T05 | design §2 D3 | 输入 hex → JSON；输入 JSON → hex | `moon run cmd/moonospf --target native -- decode-hex 0201...` |
| T08.2 `spf` 子命令 | T07 | design §2 | 输入 LSDB JSON → 路由表 JSON | `moon run cmd/moonospf --target native -- spf fixtures/spf/case1.json` |
| T08.3 最小示例脚本（examples/） | T08.1、T08.2 | 手册 §2.6 第 6 项 | 仓库内可直接运行，输出稳定 | 实跑并记录输出 |
| T08.4 提交 | T08.3 | 手册 §2.3 | 全绿 | `moon check --target all --deny-warn` |

## T09 fixture 与验收运行器

| 子任务 | 依赖 | 对应 | 验收 | 验证 |
|---|---|---|---|---|
| T09.1 pcap 提取工具（开发期） | T04、T05 | PROJECT §6 | `ospf.cap` 31 包、`ospf-md5.cap` 39 包可提取 OSPF PDU | 运行脚本输出计数 |
| T09.2 reference fixture（抓包真实报文） | T09.1 | PROJECT §6 | 五类报文 + Type 1/2/5 LSA 各至少 1 条 | `python tools/validate_fixtures.py` |
| T09.3 构造 fixture（normal/bounds/truncation/round-trip） | T04、T05 | design §4 | 每类 ≥ 3 条；derivation 字段齐全 | 同上 |
| T09.4 NA fixture（范围外，附书面理由） | T09.3 | spec §5 | 每条有 `na_reason`，与 PROJECT §2 范围外条目对应 | 同上 |
| T09.5 验收运行器（六类统计 + 四态） | T09.2–T09.4 | spec §5 | 输出 JSON 含 pass/fail/na/out_of_scope/total | `moon run ... acceptance` |
| T09.6 `--check` 防漂移 | T09.5 | spec §5 | 两次运行逐字节一致；篡改报告后 `--check` 失败 | 实跑两次 + 故意改一份副本 |
| T09.7 提交 | T09.6 | 手册 §2.3 | 全绿 | `moon test --target all` |

## T10 四目标验收与合规矩阵

| 子任务 | 依赖 | 对应 | 验收 | 验证 |
|---|---|---|---|---|
| T10.1 wasm / wasm-gc / js / native build + test | T09 | 手册 §2.6 | 四目标全绿 | `moon build --target X`、`moon test --target X` |
| T10.2 `moon check --target all --deny-warn` + `moon fmt --check` | T10.1 | 手册 §2.6 | 0 警告 | 实跑 |
| T10.3 native 验收冒烟（三个代表案例） | T10.1 | PROJECT §7 | 三案例命令实跑有稳定输出 | 实跑并记录 |
| T10.5 `docs/acceptance.md` 阶段记录 + 完整报告 | T10.3 | 手册 §2.6 | 报告 JSON 入库 `docs/`，原始大文件在 `_build/` | 人工核对 |
| T10.6 提交 | T10.5 | 手册 §2.3 | 全绿 | `git log -1 --stat` |

## T11 文档、CI、发布准备

| 子任务 | 依赖 | 对应 | 验收 | 验证 |
|---|---|---|---|---|
| T11.1 README（目标/安装/使用/最小示例/复现步骤） | T10 | 手册 §2.6 第 4 项 | 每条命令实跑过 | 逐条实跑 |
| T11.2 THIRD_PARTY.md + LICENSE（Apache-2.0 全文） | T10 | 手册 §2.6 第 9 项 | 参考项目名/链接/许可证/固定 commit 齐全 | 人工核对 |
| T11.3 CI workflow（四目标矩阵 + `moon update` + 工具链断言） | T11.2 | 手册 §2.6 | 复用 moonconf 的 `install-toolchain.sh`，CI 绿 | GitHub Actions 结果 |
| T11.5 提交 | T11.4 | 手册 §2.3 | 全绿 | `git log -1 --stat` |

## T12 发布与三件验证

| 子任务 | 依赖 | 对应 | 验收 | 验证 |
|---|---|---|---|---|
| T12.1 门控五连 | T11 | 手册 §4.3 | `moon update && moon fmt --check && moon check --target all --deny-warn && moon test --target all && moon package --list` 全过 | 实跑 |
| T12.2 `moon publish`（0.1.0） | T12.1 | 手册 §4.3 | `Server status: 200 OK` | 实跑 |
| T12.3 registry 状态 | T12.2 | 手册 §4.4 | `build_status: success`、版本未 yanked | 打开文档页核对 |
| T12.4 仓库外 `moon add` + import 实测 | T12.2 | 手册 §4.4 | 新建项目 `moon add CGYH/moonospf@0.1.0`，import 跑通 | 实跑 |
| T12.5 `moon tree` 依赖树核对 | T12.4 | 手册 §4.4 | 依赖解析正确 | 实跑 |
