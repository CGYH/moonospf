# moonospf 设计基线（design.md）

> 历史设计基线：v0.1-draft（2026-12-09），记录初始 P0 架构，不代表当前完整结构。
> 当前能力见 [../CONFORMANCE.md](../CONFORMANCE.md) 与 [compliance.md](compliance.md)；
> 多区域计算由 `src/spf/multarea.mbt` 实现，fixture 复现说明见
> [fixtures.md](fixtures.md)。

## 1. 总体架构

```text
        ┌──────────────┐
bytes ─▶│  src/bytes   │ 大端读/写 + 边界检查
        └──────┬───────┘
               ▼
        ┌──────────────┐   ┌──────────────┐
        │ src/checksum │◀──│   src/lsa    │◀──┐
        └──────┬───────┘   └──────┬───────┘   │
               ▼                  ▼           │
        ┌────────────────────────────────┐    │
        │          src/packet            │    │
        └──────────────┬─────────────────┘    │
                       ▼                      │
        ┌──────────────┐   ┌──────────────┐   │
        │  src/lsdb    │──▶│   src/spf    │───┘
        └──────────────┘   └──────┬───────┘
                                  ▼
                         ┌──────────────┐
                         │   src/json   │
                         └──────┬───────┘
                                ▼
                    ┌────────────────────┐
                    │ src/acceptance + cmd│
                    └────────────────────┘
```

依赖方向单向，无环；`cmd` 只依赖 `src/*`；`src/*` 不依赖 `cmd`。

## 2. 关键设计决策

### D1 字节层用 `Bytes` + 游标，不用流式 Reader

OSPF PDU 最大 65535 字节，单包内存可控。`ByteReader { data : Bytes, pos : Int }` +
`ByteWriter { buf : Array[Byte] }` 足够；避免引入 I/O trait，保证 wasm/js/native 行为一致。

### D2 结构体建模"字段即 RFC 字段"

每种报文/LSA 一个 `pub(all) struct`，字段名与 RFC 字段名一一对应（snake_case），
便于验收输出与 RFC 对照表逐字段核对。枚举用于有语义的字段：

```text
pub(all) enum PacketType { Hello; DatabaseDescription; LinkStateRequest; LinkStateUpdate; LinkStateAck }
pub(all) enum LsaType { Router; Network; SummaryIp; SummaryAsbr; AsExternal }
```

### D3 解析入口按"探测类型"分发

```text
pub fn decode_packet(bytes : Bytes, opts : DecodeOptions) -> Packet raise OspfError
pub fn decode_lsa(bytes : Bytes, opts : DecodeOptions) -> Lsa raise OspfError
```

`decode_packet` 先读公共头，按 Type 分发；未知 Type 返回 `Unsupported`。

### D4 LSA 采用"统一头 + 类型体"的枚举

```text
pub(all) struct LsaHeader { ... }
pub(all) enum LsaBody {
  Router(RouterLsa)
  Network(NetworkLsa)
  Summary(SummaryLsa)      // type 3/4 共用
  AsExternal(AsExternalLsa)
  Unknown(LsaType, Bytes)  // Opaque/未知类型：原样保留，便于前向兼容
}
pub(all) struct Lsa { header : LsaHeader; body : LsaBody }
```

`Unknown` 分支保证遇到 RFC 2370 Opaque LSA 时不崩溃、可往返，但**不声明支持**。

### D5 Fletcher 校验和实现

按 ISO 8473 附录 B 的两遍扫描（c0/c1），模 255；校验字段置 0 参与计算；
结果写回时取 `(255 - ((c1 * 255 + c0) % 255))` 的补码形式。
必须用 RFC 2328 附录 A 字段表中的真实 LSA（来自 ospf.cap）做已知答案测试。

### D6 SPF 用"顶点表 + 候选数组"，不用优先队列

单区域 LSDB 规模在 P0 fixture 内 < 100 顶点；O(V²) 扫描足够且输出确定。
等距 tie-break 显式实现：比较 `(distance, kind_rank, id)`，`kind_rank` 中 network=0、router=1。

### D7 确定性 JSON

`src/json` 自己实现最小 JSON writer（对象键按固定顺序，数组按排序后顺序），
不依赖第三方 JSON 库的 map 迭代顺序。64 位整数以字符串输出。

### D8 验收运行器与 CLI 同源

`src/acceptance` 提供 `run_all(fixtures) -> Report`；`cmd` 只做参数解析与文件读写。
这样 wasm/js 下也能跑同一套逻辑（文件读写由 CLI 负责，库层接收字符串）。

## 3. 目录结构

```text
moonospf/
  moon.mod
  .gitignore
  .moonc-minimum          # 1.0.0-rc1
  .moonbit-version        # 实测版本
  README.md
  THIRD_PARTY.md
  LICENSE                 # Apache-2.0 全文
  docs/
    spec.md design.md
    acceptance.md         # 工具链证据 + 各阶段实测记录
    compliance.md         # 合规矩阵（§ → 实现 → 测试）
    rfc2328-inventory.md  # 锚点表与引文摘录
    examples/
  fixtures/
    packets/            # 报文类 fixture（JSON，含 hex 与期望字段）
    lsas/               # LSA 类 fixture
    spf/                # SPF 案例
    raw/                # 原始 pcap（reference 来源，含来源说明）
  src/
    bytes/ checksum/ packet/ lsa/ lsdb/ spf/ json/ acceptance/
  cmd/moonospf/
  tools/
    extract_pcap.py     # pcap → OSPF PDU hex + 期望 JSON（仅开发期）
    validate_fixtures.py
  _build/               # gitignore
  .github/
    workflows/ci.yml
    scripts/install-toolchain.sh
```

## 4. fixture JSON 模式

```json
{
  "case_id": "ospf-hello-wireshark-01",
  "category": "reference",
  "source": {
    "kind": "pcap",
    "file": "ospf.cap (Wireshark SampleCaptures, fetched locally; not distributed in this repository)",
    "packet_index": 0,
    "origin": "Wireshark SampleCaptures ospf.cap (Simple OSPF initialization)",
    "retrieved": "2026-12-09"
  },
  "derivation": null,
  "input": { "encoding": "hex", "value": "0201..." },
  "expect": { "ok": true, "packet": { "type": "hello", "...": "..." } },
  "checks": ["normal", "round-trip"]
}
```

- 自造案例：`source.kind = "constructed"`，`derivation` 必填，写
  "按 RFC 2328 §A.x 字段表构造，非 RFC 原文示例" 或 "按 §16.1 算法构造，非 RFC 原文示例"。
- NA 案例：`expect.ok = false`，`expect.error = { code, field }`，`na_reason` 必填。
- truncation 案例：`expect.ok = false` 且 `category = "truncation"`。

## 5. 测试策略

| 层 | 方式 |
|---|---|
| 单元 | 每个包内 `*_wbtest.mbt`，覆盖边界（0 长度、最大长度、字段全 0/全 1） |
| 往返 | 解码→编码→逐字节比较；对 reference fixture 全量执行 |
| 已知答案 | Fletcher 校验和用抓包 LSA 的原始 checksum 校验 |
| SPF | 手算拓扑 + 第二实现（Python 脚本，仅开发期交叉验证，不入库） |
| 回归 | `fixture_regression_wbtest.mbt` 读取全部 fixture JSON 跑一遍 |
| 确定性 | 同一 fixture 跑两次，JSON 输出字符串相等 |

## 6. 风险与缓解

| 风险 | 缓解 |
|---|---|
| 抓包只覆盖小拓扑，SPF 样本不足 | 自造拓扑 + 手算 + Python 交叉验证；fixture 声明派生 |
| MoonBit 位操作 API 差异 | 在 `src/bytes` 封装 `u8/u16/u24/u32` 读写，业务层不直接移位 |
| `--deny-warn` 对未使用代码报错 | 每阶段只引入当阶段使用的 import；占位代码不提交 |
| 四目标行为差异（尤其 native 整数） | CI 矩阵全跑；本地每阶段跑 `--target all` |
