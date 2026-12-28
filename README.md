# MoonOSPF

[![CI](https://github.com/CGYH/moonospf/actions/workflows/ci.yml/badge.svg)](https://github.com/CGYH/moonospf/actions/workflows/ci.yml)
[![Mooncakes](https://img.shields.io/badge/Mooncakes-CGYH%2Fmoonospf-orange)](https://mooncakes.io/docs/CGYH/moonospf)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

**纯 MoonBit 的 OSPFv2 离线工具库。** 输入报文字节或 JSON 拓扑，计算从指定路由器出发的路由表。可以用它复盘一次路由撤销、检查多个等价出口，或在修改路由算法后比较增量更新与全量重算的结果。

核心库只依赖 MoonBit 标准库，支持 native、js、wasm、wasm-gc。文件命令行工具使用 native。计算无需连接路由器，也无需网络管理权限。

## 一分钟体验 · 撤销一条通告，为什么少了三条路由？

准备好 [MoonBit 工具链](https://www.moonbitlang.com/download/) 和本机 C 编译器，在[源码仓库](https://github.com/CGYH/moonospf)根目录执行。此版本要求 `moonc >= 1.0.0-rc3`，验证使用的构建工具是 `moon 0.1.20261218`。第一次更新索引需要联网。

```sh
moon version --all
moon update
moon run examples/withdrawal --target native
```

```text
Before: E1 cost=27, E2 cost=15 type2_cost=7
After: E1 and E2 withdrawn, 172.16.2.0/24 cost=15
Verified: 3 routes match full recomputation
```

[示例](examples/withdrawal/main.mbt)读取[两个区域的快照](fixtures/multarea/external-forwarding.json)，把一条 Type 4 摘要的年龄改成 3600 秒，让它失效。虚线表示外部路由的通告关系，实线标出到达对应目标的成本。

```mermaid
flowchart LR
  R["起点 1.1.1.1"] -->|"区域 0 · 10"| B["区域边界路由器 2.2.2.2"]
  B -->|"Type 4 · 9"| A["外部出口 5.5.5.5"]
  B -->|"Type 3 · 5"| N["172.16.2.0/24"]
  R -->|"区域 1 · 3 + 1"| W["172.16.0.0/16"]
  A -.->|"E1 · 8"| E1["198.51.100.0/24"]
  A -.->|"E2 · 7"| E2["203.0.113.0/24"]
```

| 目的地 | 撤销前 | 撤销后 |
|---|---|---|
| 外部出口 `5.5.5.5` | 10 + 9 = 19 | 不可达 |
| E1 外部网段 | 19 + 8 = 27 | 撤销 |
| E2 外部网段 | 内部成本 15，外部度量 7 | 撤销 |
| 区域边界路由器和两个内部网段 | 成本分别为 10、15、4 | 三条均保留 |

E2 使用转发地址 `172.16.2.42`。它同时落在 /16 和 /24 内，按最长前缀选 /24，内部成本为 10 + 5。即使 /24 仍可达，发布 E2 的外部出口也必须可达。因此六条路由变成三条。程序会比较两次计算的完整路由 JSON，包括下一跳和出口接口。

## 从报文得到路由表

```sh
moon run examples/hello --target native
moon run cmd/moonospf --target native -- replay 192.0.2.11 fixtures/packets/lab.json
moon run cmd/moonospf --target native -- spf fixtures/spf/four-node.json
moon run cmd/moonospf --target native -- multarea fixtures/multarea/interarea-ecmp.json
```

- Hello 严格解码并重新编码，逐字节核对后输出 `hello 1.1.1.1`。
- 回放[自建实验网络](fixtures/packets/lab.json)的 31 个报文。11 个链路状态更新携带 25 个通告实例。新增 16、替换 5、重复 3、较旧 1，最终得到 8 条路由。
- 单区域示例中，起点到 `10.0.2.0/24` 的成本为 15。多区域示例到 `172.16.0.0/24` 有两个成本均为 15 的出口。

```mermaid
flowchart TD
  A["OSPFv2 报文字节"] --> B["packet / lsa · 解码和校验"]
  B --> C["replay · 顺序处理更新"]
  C --> D["lsdb · 按身份和版本安装"]
  J["JSON 拓扑"] --> K["spf_fixture · 校验快照"]
  K --> D
  D --> S["spf · 区域内最短路径"]
  S --> M["摘要和外部路由计算"]
  M --> T["路由表与等价下一跳"]
  T --> P["report · 确定性 JSON"]
```

## 在独立应用中使用

在已有 MoonBit 模块的根目录安装 [Mooncakes 上的最新发布版](https://mooncakes.io/docs/CGYH/moonospf)。下列 Hello 示例也适用于 `0.2.0`。使用源码附带的实验数据时，请将代码和数据取自同一版本。

```sh
moon add CGYH/moonospf
```

新建 `hello/moon.pkg`。

```moonbit
import {
  "CGYH/moonospf/src/bytes",
  "CGYH/moonospf/src/lsa",
  "CGYH/moonospf/src/packet",
}

pkgtype(kind: "executable")
```

在 `hello/main.mbt` 放入完整程序。输入为一个 OSPFv2 PDU，不含以太网和 IP 头。

```moonbit
fn main {
  let hex = "0201002c010101010000000075b900000000000000000000ffffffc00009021100000024c000020bc000020c"
  let data = @bytes.from_hex(hex).unwrap()
  let packet = @packet.decode_packet(data, @lsa.DecodeOptions::strict()) catch {
    error => abort(error.message())
  }
  let encoded = @packet.encode_packet(packet) catch {
    error => abort(error.message())
  }
  if encoded != data {
    abort("round trip failed")
  }
  println(
    packet.type_name() + " " + @bytes.dotted_quad(packet.header().router_id),
  )
}
```

```sh
moon run hello --target native
```

预期输出 `hello 1.1.1.1`。此处使用固定常量。读取外部数据时应处理 `from_hex` 返回的 `None`，并通过 `OspfError.code()` 和 `field_name()` 定位解码失败的字段。

## 能力与接口

| 任务 | 入口 | 规则 |
|---|---|---|
| Hello、DD、LSR、LSU、LSAck 编解码 | [packet](src/packet/pkg.generated.mbti) · `decode_packet` / `encode_packet` | 公共头、长度、校验和、认证字段 |
| Type 1–5 链路状态通告（LSA） | [lsa](src/lsa/pkg.generated.mbti) · `decode_lsa` / `encode_lsa_checked` | Options、字段位宽、正文类型、Fletcher 校验 |
| 链路状态数据库（LSDB） | [lsdb](src/lsdb/pkg.generated.mbti) · `Lsdb::install` | 版本比较、重复和过期处理 |
| 顺序回放 | [replay](src/replay/pkg.generated.mbti) · `parse_capture` / `replay` | 严格解码、按区域安装、计算末态 |
| 单区域和多区域 | [spf](src/spf/pkg.generated.mbti) · `compute_spf` / `RouteTable::compute` | 双向链路、等价多路径（ECMP）、E1/E2 和转发地址 |
| 摘要与外部路由更新 | [路由约定](docs/routing.md) · `incremental_summary` / `incremental_external` | 调用方先修改共享快照 |
| 结果与回归检查 | [report](src/report/pkg.generated.mbti) / [acceptance](src/acceptance/pkg.generated.mbti) | 有序 JSON、案例清单和排除理由 |

`decode-hex` 和 `decode-packet` 对协议错误也会返回 JSON，调用方须查看 `ok`。命令用法、退出码和输入字段见[输入说明](docs/fixtures.md)。更多输出与推导见[六个示例](docs/examples/representative-cases.md)。

## 验证源码

```sh
moon fmt --check
moon check --target all --deny-warn
moon test --target all
moon test --target all --release
moon run cmd/moonospf --target native -- acceptance --check docs/acceptance-report.json
python tools/verify_cli.py --evidence
python tools/verify_inputs.py
python tools/verify_package.py
```

Python 3.10+ 验证脚本仅用标准库。四后端测试和独立模块运行还需要 Node.js 与本机 C 工具链。脚本会检查生成数据、校验和、48 张随机拓扑的独立最短路径对照、冲突排列和打包文件，输出 `_build/review-evidence.json` 与 `_build/package-files.json`。本地打包不会发布。

[实测记录](docs/acceptance.md) · [机器报告](docs/acceptance-report.json) · [设计说明](docs/design.md) · [协议约定](docs/spec.md) · [版本变更](CHANGELOG.md)

## 适用范围和许可

以 [RFC 2328](https://www.rfc-editor.org/rfc/rfc2328.html) 的离线规则为基线。回放只接受 Null 认证。简单口令从报告中脱敏。加密认证字段合法仍返回 `CryptographicUnverified`，未校验 MD5 摘要。没有真实收发、邻居状态机、泛洪重传或完整虚链路。详见[能力边界](CONFORMANCE.md)与[实现对照](docs/compliance.md)。

采用 [Apache-2.0](LICENSE)。默认报文独立构造，原始抓包与旧抓包派生向量不随本版本分发。上游资料和本地复验边界见[第三方说明](THIRD_PARTY.md)。
