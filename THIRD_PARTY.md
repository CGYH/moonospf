# THIRD_PARTY — 参考项目与数据来源

> 本项目**未复制**任何参考项目的实现代码。参考项目仅用于理解字段顺序、
> 边界检查惯例与真实报文形态；所有代码均为本项目原创 MoonBit 实现。
> 标准文本与参考基线严格分开：标准是 RFC 2328，参考项目不是标准。

## 1. 标准文本

| 文档 | 版本 | 来源 | 用途 |
|---|---|---|---|
| RFC 2328 | OSPF Version 2, April 1998（STD 54） | https://www.rfc-editor.org/rfc/rfc2328.txt | 唯一的规范性依据；所有 § 锚点已逐条核对 |

只引用不实现：RFC 2370（Opaque LSA）、RFC 5709/7474/9355/9454 等更新文档、
RFC 1583 兼容模式、RFC 1584（MOSPF）。

## 2. 参考实现（只读参考，未复制代码）

| 项目 | 链接 | 许可证 | 固定版本 | 参考内容 |
|---|---|---|---|---|
| FRRouting (ospfd) | https://github.com/FRRouting/frr | 混合许可；`ospfd/ospf_packet.c` 文件头 SPDX `GPL-2.0-or-later`，COPYING 声明逐文件 SPDX | master `73d0dae889a33dafcb0664b664e9a23d50207447`（2026-12-08） | 报文解析的字段顺序与边界检查思路 |

说明：FRR 是 GPL 系项目。本项目只在阅读层面参考其字段处理顺序，**没有**复制、
翻译或改写其代码；本项目的 MoonBit 实现独立编写，许可证为 Apache-2.0。

## 3. 测试输入数据（不是代码依赖）

| 数据 | 来源 | 许可/状态 | 用途 |
|---|---|---|---|
| Wireshark SampleCaptures `ospf.cap` | https://wiki.wireshark.org/SampleCaptures | 抓包文件本身无统一开源许可；**未随本仓库分发** | 31 个 OSPF PDU，覆盖五类报文与 Type 1/2/5 LSA 的提取来源 |
| Wireshark SampleCaptures `ospf-md5.cap` | 同上 | 同上 | 2 个 AuType=2 Hello 的提取来源 |

Wireshark SampleCaptures 页面未对抓包文件授予统一的再分发许可，因此
原始抓包文件**不在本仓库中**。`fixtures/packets/*.json` 内的字节向量是
从上述抓包中提取单个 PDU 后的派生测试数据，`source` 字段逐条记录来源
文件、包序号与获取日期，仅用于离线回归测试；下游如需原始抓包应自行从
上游页面获取，再分发前自行确认其版权状态。

## 4. MoonBit 依赖

本模块**无第三方 MoonBit 依赖**（仅使用 `moonbitlang/core` 标准库：
`json`、`async/fs`、`env`）。因此不存在传递依赖的许可证问题。

## 5. 本项目许可证

Apache License 2.0，全文见 `LICENSE`。
