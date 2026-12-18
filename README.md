# moonospf

纯 MoonBit 的 OSPFv2 离线工具库。给它一组报文字节，可以查看主要字段、验证校验和，把链路状态更新安装到数据库，再计算从指定路由器出发的路由表。也可以直接给出 JSON 拓扑，检查多区域路径、外部路由和等价下一跳。

适用于抓包复盘、路由算法教学和控制面回归测试。核心库只依赖 MoonBit 标准库，支持 native、js、wasm 和 wasm-gc。文件命令行工具使用 native。所有计算都在本地进行，无需路由器或网络权限。

## 从源码运行

在 [moonospf 源码仓库](https://github.com/CGYH/moonospf) 根目录使用 `moonc >= 1.0.0-rc1`。当前源码版本为 `0.2.0`。下面的回放和撤销示例需要此版本源码。

```sh
moon update
moon run examples/hello --target native
moon run examples/withdrawal --target native
moon run cmd/moonospf --target native -- replay 192.168.170.8 fixtures/packets/ospf-cap.json
moon run cmd/moonospf --target native -- multarea fixtures/multarea/external-forwarding.json
```

| 命令 | 可以核对的结果 |
|---|---|
| `examples/hello` | 严格解码并逐字节往返后，输出 `hello 1.1.1.1` |
| [examples/withdrawal](examples/withdrawal/main.mbt) | 令 Type 4 摘要过期。六条路由变为三条，E1 和 E2 消失，增量结果与全量重算一致 |
| `replay` | 31 个报文中有 8 个 LSU。安装 16 条新记录，替换 2 条，忽略 1 条重复。最终到 `192.168.170.0/24` 的成本为 10 |
| `multarea` | E1 成本为 27。E2 通过更长的 /24 前缀转发，内部成本为 15，外部度量为 7 |

[六个可复现实例](docs/examples/representative-cases.md) 给出输入出处、推导和输出。[输入格式](docs/fixtures.md) 说明如何换成自己的数据。

## 在其他 MoonBit 项目使用

在已有模块中安装 [Mooncakes 上的发行版](https://mooncakes.io/docs/CGYH/moonospf)。`0.1.7` 支持下面的 Hello 示例，未包含本次路由修复或 `replay`。本轮源码的变化和迁移方式见 [CHANGELOG](CHANGELOG.md)。

```sh
moon add CGYH/moonospf@0.1.7
```

将 [examples/hello/moon.pkg](examples/hello/moon.pkg) 和 [main.mbt](examples/hello/main.mbt) 放入模块的 `examples/hello` 目录，执行 `moon run examples/hello --target native`。示例完整导入 `src/bytes`、`src/lsa` 和 `src/packet`。核心调用如下。

```moonbit
let packet = @packet.decode_packet(data, @lsa.DecodeOptions::strict()) catch {
  error => abort(error.message())
}
println(packet.type_name())
```

`data` 是不含以太网和 IP 头的 `Bytes`。示例使用固定输入，应用接收外部数据时应处理 `OspfError`，可通过 `code()` 和 `field_name()` 定位问题。

## 选择入口

| 输入和用途 | MoonBit 入口 | 规则 |
|---|---|---|
| 五类报文的解码与重编码 | [packet](src/packet/pkg.generated.mbti) · `decode_packet` / `encode_packet` | RFC 2328 A.3 |
| Type 1–5 LSA 与 Options | [lsa](src/lsa/pkg.generated.mbti) · `decode_lsa` / `encode_lsa_checked` | A.2、A.4、12.1 |
| 比较同一 LSA 的多个实例 | [lsdb](src/lsdb/pkg.generated.mbti) · `compare_recency` / `Lsdb::install` | 13.1–13.2 |
| 顺序回放报文 | [replay](src/replay/pkg.generated.mbti) · `parse_capture` / `replay` | 严格解码、按区域安装、计算最终快照 |
| 单区域 SPF 和多区域路由 | [spf](src/spf/pkg.generated.mbti) · `compute_spf` / `RouteTable::compute` | 16.1–16.4、16.8 |
| 更新摘要和外部路由 | `incremental_summary` / `incremental_external` | 16.5–16.6，先修改输入快照 |
| 确定性 JSON 及验收 | [report](src/report/pkg.generated.mbti) / [acceptance](src/acceptance/pkg.generated.mbti) | 顺序固定、无时间戳 |

### 其他命令

```sh
moon run cmd/moonospf --target native -- decode-hex 0201002cc0a8aa0800000001273b00000000000000000000ffffff00000a020100000028c0a8aa0800000000
moon run cmd/moonospf --target native -- spf fixtures/spf/four-node.json
moon run cmd/moonospf --target native -- multarea fixtures/multarea/interarea-ecmp.json
```

`decode-packet <file>` 接收单个二进制 PDU。`decode-hex` 和 `decode-packet` 正常完成一次协议判定时退出码为 0，调用方需检查 JSON 中的 `ok`。文件、输入格式、路由计算、验收失败或报告漂移返回 1，命令用法错误返回 2。简单口令在 JSON 中显示为 `[redacted]`。

## 复核结果

```sh
moon fmt --check
moon check --target all --deny-warn
moon test --target all
moon run cmd/moonospf --target native -- acceptance --check docs/acceptance-report.json
python tools/verify_cli.py --evidence
python tools/verify_package.py
```

- 四个后端各 114 个测试。68 个独立验收案例中，66 个通过，0 个失败，1 个不适用，1 个超出范围。DD 主从协商与 RFC 2370 Opaque LSA 不计入通过数。
- 最后两条命令是额外验证，需要 Python 3.10+。`verify_cli.py` 检查 CLI 退出码、报告完整性、抓包校验和与正反序回放，并用 Floyd–Warshall 对照 48 个点对点拓扑的距离和第一跳。
- 加上 `--evidence` 会生成 `_build/review-evidence.json`，可直接对照六个示例的输入来源、文件指纹、实测 JSON 和工具链版本。此文件由验证脚本汇总，单独运行 CLI 只输出对应结果。
- `verify_package.py` 在本地运行 `moon package`、核对文件清单和内容，并在临时工作区中用打包后的库编译和运行两个示例。该命令不会发布包。
- [验收记录](docs/acceptance.md) · [机器报告](docs/acceptance-report.json) · [CI 配置](https://github.com/CGYH/moonospf/blob/main/.github/workflows/ci.yml) · [算法与增量更新约定](docs/routing.md)

## 能力边界

以 [RFC 2328](https://www.rfc-editor.org/rfc/rfc2328.html) 为基线。离线回放只接受 Null 认证。独立认证 API 可检查 Null、简单口令、加密认证字段和序列号。未验证 MD5 摘要时返回 `CryptographicUnverified`。解码成功不表示认证成功。

数据来自显式快照或输入序列。未提供收发、邻居协商、泛洪、重传、完整虚链路、NBMA 和 Point-to-MultiPoint 运行态，没有厂商互操作或 IETF 认证结论。详见 [能力边界](CONFORMANCE.md) 和 [逐项证据](docs/compliance.md)。

## 开源与来源

[Apache-2.0](LICENSE)。参考项目、工具链与 Wireshark 抓包向量的来源和许可说明见 [THIRD_PARTY.md](THIRD_PARTY.md)。仓库不附原始抓包。
