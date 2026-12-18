# THIRD_PARTY — 参考项目与数据来源

> 本项目**未复制**任何参考项目的实现代码。参考项目仅用于理解字段顺序、
> 边界检查惯例与真实报文形态；协议处理与路由计算均为本项目的 MoonBit 实现。
> 标准文本与参考基线严格分开：标准是 RFC 2328，参考项目不是标准。

## 1. 标准文本

| 文档 | 版本 | 来源 | 用途 |
|---|---|---|---|
| RFC 2328 | OSPF Version 2, April 1998（STD 54） | https://www.rfc-editor.org/rfc/rfc2328.txt | 协议范围与算法的规范性依据 |

只引用不实现：RFC 2370（Opaque LSA）、RFC 5709/7474/9355/9454 等更新文档、
RFC 1584（MOSPF）。外部路径的 RFC1583Compatibility 开关按 RFC 2328 §16.4 处理。

## 2. 参考实现（只读参考，未复制代码）

| 项目 | 链接 | 许可证 | 固定版本 | 参考内容 |
|---|---|---|---|---|
| FRRouting (ospfd) | https://github.com/FRRouting/frr | 混合许可；`ospfd/ospf_packet.c` 文件头 SPDX `GPL-2.0-or-later`，COPYING 声明逐文件 SPDX | master `73d0dae889a33dafcb0664b664e9a23d50207447`（2026-12-08） | 报文解析的字段顺序与边界检查思路 |
| libnetconf2 | [项目与许可](https://github.com/CESNET/libnetconf2/blob/master/LICENSE) | BSD-3-Clause | 未固定版本 | 仅参考协议库的产品形态，无代码、样例或测试数据引入 |
| sysrepo | [项目与许可](https://github.com/sysrepo/sysrepo/blob/master/LICENSE) | BSD-3-Clause | 未固定版本 | 仅参考网络管理库的使用场景，无代码、样例或测试数据引入 |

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

以下散列标识本次复核的原始样本，可用于识别上游文件是否变化。它们不构成再分发许可。

| 原始文件 | 字节数 | SHA-256 |
|---|---:|---|
| [ospf.cap](https://wiki.wireshark.org/uploads/__moin_import__/attachments/SampleCaptures/ospf.cap) | 3922 | 78732ac9c50fbf38b0092f539de7df56f1eb397e2cc38696954d4d64b4fefe38 |
| [ospf-md5.cap](https://wiki.wireshark.org/uploads/__moin_import__/attachments/SampleCaptures/ospf-md5.cap) | 4102 | f6b44372fc92ee7a315872a5ca22667056c7e94a0fa231b73a5dd172757bc952 |

## 4. MoonBit 依赖

仅依赖随工具链提供的 [moonbitlang/core](https://github.com/moonbitlang/core)，
[Apache-2.0](https://github.com/moonbitlang/core/blob/main/LICENSE)，
本地核对版本为 `1.0.0-rc1+3c0520448`。该标准库的许可附录署名为
Copyright 2025 International Digital Economy Academy。仓库没有复制其实现源码。
`moon info` 生成各包的接口清单，`tools/` 中的开发辅助脚本仅使用 Python 标准库。

## 5. 本项目许可证

[Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0.txt)，
全文见 [LICENSE](LICENSE)。许可附录保留官方示例占位符。本项目许可不替代第三方数据的原始授权。
