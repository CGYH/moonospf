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

## 3. 自建报文和可选抓包

本版本的默认输入按 RFC 字段和自建拓扑设计。[生成器](tools/generate_packets.py)构造五类报文、Type 1–5 LSA、认证字段和边界负例，独立计算校验和。回放包含广播网和点对点链路、两条覆盖同一转发地址的摘要、新旧替换、重复和撤销。默认测试、CI 和包均不需要下载真实抓包。

早期版本使用过 [Wireshark SampleCaptures](https://wiki.wireshark.org/SampleCaptures) 中的 `ospf.cap` 和 `ospf-md5.cap`，分别提取 31 和 2 个 PDU。当前源码及发行包不包含这两个附件或这些派生向量。历史提交与旧发行包的内容保持原状。

- [Wireshark 软件](https://www.wireshark.org/faq.html)采用 GNU GPL。软件本身没有链接或嵌入本项目。
- [Wiki 许可](https://wiki.wireshark.org/License)说明原创内容适用 GNU GPL。样本列表介绍了两个附件的用途，未找到能明确覆盖附件及其中报文字节在此项目中再分发的授权依据。
- 需要复验者可以自行取得文件，按[本地提取步骤](docs/fixtures.md)操作。使用者应自行确认使用和再分发权限，并保护原始口令和网络信息。

以下散列标识本次复核的原始样本，可用于识别上游文件是否变化。它们不构成再分发许可。

| 原始文件 | 字节数 | SHA-256 |
|---|---:|---|
| [ospf.cap](https://wiki.wireshark.org/uploads/__moin_import__/attachments/SampleCaptures/ospf.cap) | 3922 | 78732ac9c50fbf38b0092f539de7df56f1eb397e2cc38696954d4d64b4fefe38 |
| [ospf-md5.cap](https://wiki.wireshark.org/uploads/__moin_import__/attachments/SampleCaptures/ospf-md5.cap) | 4102 | f6b44372fc92ee7a315872a5ca22667056c7e94a0fa231b73a5dd172757bc952 |

## 4. MoonBit 依赖

仅依赖随工具链提供的 [moonbitlang/core](https://github.com/moonbitlang/core)，
[Apache-2.0](https://github.com/moonbitlang/core/blob/main/LICENSE)，
本地核对版本为 `1.0.0-rc3+59b6157b9`。该标准库的许可附录署名为
Copyright 2025 International Digital Economy Academy。仓库没有复制其实现源码。
`moon info` 生成各包的接口清单，`tools/` 中的开发辅助脚本仅使用 Python 标准库。

## 5. 本项目许可证

[Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0.txt)，
全文见 [LICENSE](LICENSE)。许可附录保留官方示例占位符。本项目许可不替代第三方数据的原始授权。
