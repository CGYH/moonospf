# moonospf

纯 MoonBit 的 **OSPFv2（RFC 2328, April 1998）离线工具库**：报文/LSA 编解码、
多区域与 AS-external 路由计算（§16.1–§16.6）。无网络 I/O、无硬件依赖，
可在 `wasm` / `wasm-gc` / `js` / `native` 四个后端运行。

**本版本为最终定位**：OSPFv2 离线报文/LSA 编解码与多区域路由计算工具。
已实现报文/LSA 编解码、单区域与多区域 SPF、inter-area/transit/AS-external
计算与增量更新（能力边界详见 [CONFORMANCE.md](CONFORMANCE.md) 与
[docs/compliance.md](docs/compliance.md)）。
本库不发送/接收报文，**不声明**与任何厂商设备互操作，**不声明**通过
IETF 一致性测试，**不是** RFC 2328 全量实现，也不承诺后续开发。

## 目标

| 模块 | 覆盖 | 标准锚点 |
|---|---|---|
| 报文 | 公共包头 + Hello / DD / LSR / LSU / LSAck | §A.3.1–§A.3.6 |
| LSA | LSA 头 + Router / Network / Summary(3,4) / AS-external(5) | §A.4.1–§A.4.5 |
| 校验 | Internet checksum + Fletcher checksum | §A.3.1、§12.1.7 |
| 单区域 SPF | 两阶段 Dijkstra、transit 网络条目、下一跳、完整 ECMP | §16.1、§16.1.1、§16.8 |
| 多区域路由 | inter-area、transit 摘要改善、AS-external E1/E2/FA、目的粒度增量更新 | §16.2–§16.6 |
| LSDB | 按 (type, LSID, adv) 身份存取、MaxAge 过滤、新旧判定与安装 | §12.1、§13.1–§13.2、§B |
| 离线认证 | Null / Simple password 检查；Cryptographic 字段与重放窗口（不含 MD5） | §D.1–§D.5 |

## 安装

作为依赖使用（mooncakes 发布后）：

```bash
moon add CGYH/moonospf@0.1.7
```

本地开发：

```bash
git clone https://github.com/CGYH/moonospf
cd moonospf
moon update
moon check --target all --deny-warn
moon test --target all
```

工具链要求：`moonc >= 1.0.0-rc1`（记录在 `.moonc-minimum`；实测版本见
`docs/acceptance.md`）。

## 使用

### 解码一个 PDU

```bash
moon run cmd/moonospf --target native -- decode-hex <hex>
```

示例（提取自 Wireshark SampleCaptures `ospf.cap` 的第 1 个 Hello）：

```bash
moon run cmd/moonospf --target native -- decode-hex \
0201002cc0a8aa0800000001273b00000000000000000000ffffff00000a020100000028c0a8aa0800000000
```

输出为确定性 JSON：

```json
{"ok":true,"packet":{"type":"hello","version":2,"packet_length":44,
"router_id":"192.168.170.8","area_id":"0.0.0.1","checksum":"0x273b",
"auth_type":0,"authentication":"0000000000000000",
"network_mask":"255.255.255.0","hello_interval":10,"options":2,
"router_priority":1,"router_dead_interval":40,
"designated_router":"192.168.170.8","backup_designated_router":"0.0.0.0",
"neighbors":[]}}
```

### 计算单区域 SPF

```bash
moon run cmd/moonospf --target native -- spf fixtures/spf/four-node.json
```

### 计算多区域路由

```bash
moon run cmd/moonospf --target native -- multarea fixtures/multarea/interarea-ecmp.json
```

输出 inter-area ECMP 的完整路径三元组；输入、实跑结果和成本对照见
[多区域案例](docs/examples/representative-cases.md#案例四多区域-ecmp162--168)。

### 跑验收

```bash
moon run cmd/moonospf --target native -- acceptance --out docs/acceptance-report.json
moon run cmd/moonospf --target native -- acceptance --check docs/acceptance-report.json
```

`--check` 对已存报告做逐字节比对；不一致或无法读取报告时退出码非零。

### 在代码里调用

```moonbit
// moon.pkg:  "CGYH/moonospf/src/packet", "CGYH/moonospf/src/lsa"
let options = @lsa.DecodeOptions::strict()
match @bytes.from_hex(hex) {
  None => println("bad hex")
  Some(bytes) => {
    let packet = @packet.decode_packet(bytes, options) catch {
      error => { println(error.message()); return }
    }
    println(packet.type_name())
  }
}
```

完整 API 见 `src/*/pkg.generated.mbti`。

## 最小示例

`docs/examples/representative-cases.md` 含四个可直接复现的案例（Hello、Router-LSA 往返、
四节点 SPF、多区域 ECMP），每个都有标准 §、输入要点与结论输出。
fixture 的来源、提取和再生成核验见 [fixture 复现说明](docs/fixtures.md)。

## 测试与验收

- 单元测试：`moon test --target all`，四目标各 74 项。
- 验收：66 项 fixture，**pass 64 / fail 0 / na 1 / out_of_scope 1**；
  原始报告 `docs/acceptance-report.json`，口径说明 `docs/acceptance.md`。
  `na` 是 DD 主从协商报文级占位（不属于本工具能力范围，如实记录不计通过），
  `out_of_scope` 是 RFC 2370 Opaque LSA（另一标准，超出 RFC 2328 范围）。
- reference fixture 的字节向量提取自 Wireshark SampleCaptures 的 `ospf.cap`（31 个 PDU，覆盖五类报文）；原始抓包因无统一再分发许可未随仓库分发，来源逐条记录于 fixture 的 `source` 字段
  与 `ospf-md5.cap`（2 个 AuType=2 Hello）；构造用例在文件内 `derivation` 声明派生方式。

## 范围外（明确不实现）

本版本**不包含**（明确边界，非计划延期项）：

- 邻居状态机与 DD 协商（§8–§10）
- Flooding / 重传 / 真实数据库同步过程（§13 过程部分）
- 虚链路完整行为（§15）
- NBMA / Point-to-MultiPoint 完整协议行为（§9.5、附录 C）
- MD5 摘要密码学校验（附录 D §D.3–§D.5 密码学部分；字段/重放窗口/长度等
  离线检查已实现，合法包判定为 `CryptographicUnverified` 而非通过）
- 真实设备互操作、IP 层收发
- Opaque LSA（RFC 2370，另一标准）

逐条依据见 [CONFORMANCE.md](CONFORMANCE.md) 与
[docs/compliance.md](docs/compliance.md)。

## 目录

```text
src/bytes        大端读写、hex、dotted-quad
src/checksum     Internet / Fletcher 校验和
src/packet       公共头 + 五类报文
src/lsa          LSA 头 + 五类 LSA 体
src/lsdb         单区域 LSDB（recency/install）
src/spf          §16.1 两阶段 SPF + §16.2–§16.6 多区域路由（multarea.mbt）
src/report       确定性 JSON 投影
src/json         最小 JSON writer
src/acceptance   四态验收运行器
src/spf_fixture  SPF 拓扑 fixture 解析
cmd/moonospf     CLI
fixtures/        报文、LSA、SPF 用例（字节向量，来源见 source 字段与 THIRD_PARTY.md）
docs/            规格、设计、任务、验收、合规、案例
```

## 许可证

Apache-2.0，见 [LICENSE](LICENSE)。参考项目与抓包来源见 [THIRD_PARTY.md](THIRD_PARTY.md)。
