# OSPFv2 数据与错误约定

接口按包划分。公共类型和签名以各包的 `pkg.generated.mbti` 为准。这里说明使用接口时需要遵守的条件。算法与支持范围分别见[路由说明](routing.md)和[实现对照](compliance.md)。

## 报文和链路状态通告

[报文接口](../src/packet/pkg.generated.mbti)直接接收 `Bytes`。多字节字段使用网络字节序。普通位宽字段使用 `Int32`，无符号 32 位地址、序列号和路由标签由 `Int64` 承载。公共头长 24 字节，包含协议版本、类型、长度、路由器 ID、区域 ID、校验和、认证类型和 8 字节认证字段。

| 类型 | 固定正文 | 后续内容 |
|---|---|---|
| Hello | 20 字节 | 每个邻居 ID 4 字节 |
| Database Description | 8 字节 | 每项一个 20 字节 LSA 头 |
| Link State Request | 无 | 每项 12 字节的类型、链路状态 ID 和通告者 |
| Link State Update | 4 字节的通告数量 | 每个 LSA 都有自己的头和长度 |
| Link State Acknowledgment | 无 | 每项一个 20 字节 LSA 头 |

[LSA 接口](../src/lsa/pkg.generated.mbti)按头中的类型选择正文。Router-LSA 的 ID 等于通告者，链路类型 1–4 可编解码。Network-LSA 描述指定路由器及邻居。Type 3 和 Type 4 共用摘要结构，Type 4 掩码必须为零。Type 5 包含外部度量、E 位、转发地址和路由标签。非零 TOS 的附加块保留为字节，路由计算使用主度量。未知 LSA 的正文可原样保留，回放拒绝安装未知类型。

## 严格读取与诊断

- `DecodeOptions::strict()` 检查声明长度、完整报文及通告的校验和，以及已支持的结构约束。拒绝多余字节、不能无损表示的 DD 或 Router 保留位、保留序列号及非法年龄。DD 和 LSAck 仅带 LSA 头，可以核对可能的长度及校验和非零，无法重算缺少正文的 LSA 校验和。
- `DecodeOptions::lenient()` 允许缓冲区在声明长度之后还有数据，跳过校验和验证并放宽部分结构约束。仍会拒绝截断和无法解析的结构。宽松解码结果可能无法重新编码或逐字节复原。
- 接收端保留 Options 中的未知位，`Options::for_origination` 清除未分配位。Hello 的 E 位需根据调用方提供的区域语义单独判断。
- 对手工构造的数据使用 `encode_lsa_checked` 或 `encode_packet`。编码器计算实际长度和校验和。`encode_lsa` 供已确认符合约束的数据使用。
- [错误类型](../src/bytes/pkg.generated.mbti)提供 `code()`、`field_name()` 与 `message()`。回放失败时字段名带报文索引。JSON 快照解析使用 `Result`，输入规则见[快照说明](fixtures.md)。

## 校验和与认证

[校验和实现](../src/checksum/checksum.mbt)计算普通报文校验和时跳过 8 字节认证字段，保留认证类型。LSA 的 Fletcher 校验覆盖除 LS age 以外的所有字节。因而改变年龄无需重算 LSA 校验和。

普通编解码接收 OSPF 声明长度内的 PDU。`verify_offline_authentication` 是单独的认证字段检查入口。对加密认证，应传入带尾部的完整缓冲区，用于核对声明的附加长度和序号。该入口不检查协议正文，也不计算 MD5 摘要。`CryptographicUnverified` 不能用作身份确认。简单口令的原始字节在库对象中可见，JSON 报告会以 `[redacted]` 替代。
