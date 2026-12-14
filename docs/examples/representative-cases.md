# 四个代表案例（标准 § → 输入 → 输出）

> 案例一至三的输出为当前实现的实际输出（2026-12-09 运行）。
> 案例一的输入来自真实抓包；案例二验证抓包报文往返；案例三、四使用构造拓扑。
> 案例四的命令于 2026-12-14 实跑。JSON 采用固定键顺序；下文按字段换行以便阅读。
> 输出块若为摘要，会在其前明确列出省略内容；未标摘要的块均完整展示命令输出。

## 案例一：Hello 解析（§A.3.2 + §A.3.1）

**标准依据**：Hello 的字段顺序见 §A.3.2，公共头见 §A.3.1。
**输入要点**：Wireshark SampleCaptures `ospf.cap` 第 1 个报文（index 0），
44 字节，尚未建立邻居。

```bash
moon run cmd/moonospf --target native -- decode-hex \
0201002cc0a8aa0800000001273b00000000000000000000ffffff00000a020100000028c0a8aa0800000000
```

**结论输出**（摘要）：

```json
{"ok":true,"packet":{"type":"hello","version":2,"packet_length":44,
"router_id":"192.168.170.8","area_id":"0.0.0.1","checksum":"0x273b",
"auth_type":0,"authentication":"0000000000000000","network_mask":"255.255.255.0","hello_interval":10,
"options":2,"router_priority":1,"router_dead_interval":40,
"designated_router":"192.168.170.8","backup_designated_router":"0.0.0.0",
"neighbors":[]}}
```

**读法**：dead/hello = 40/10 = 4 倍，符合 §C.3 的建议值；DR 字段等于自身，
说明该路由器自认为是 DR；邻居列表为空，对应链路刚启动。

## 案例二：Router-LSA 往返（§A.4.1 + §A.4.2 + §12.1.7）

**标准依据**：LSA 头 §A.4.1，Router-LSA 体 §A.4.2，Fletcher 校验 §12.1.7。
**输入要点**：`ospf.cap` index 22 的 LSU 内嵌 Router-LSA，36 字节，
flags=0x02（E 位），1 条 stub link（Link ID 192.168.170.0，Link Data 255.255.255.0，metric=10）。

```bash
moon run cmd/moonospf --target native -- decode-hex \
02040040c0a8aa0800000001961f000000000000000000000000000103e20201c0a8aa08c0a8aa0880000dc32506002402000001c0a8aa00ffffff000300000a
```

**结论输出**（摘要）：

```json
{"ok":true,"packet":{"type":"link_state_update","version":2,"packet_length":64,
"router_id":"192.168.170.8","area_id":"0.0.0.1","checksum":"0x961f",
"auth_type":0,"authentication":"0000000000000000","lsa_count":1,
"lsas":[{"header":{"ls_type":"router","ls_type_code":1,"link_state_id":"192.168.170.8",
"advertising_router":"192.168.170.8","ls_age":994,"sequence":"2147487171",
"checksum":"0x2506","length":36},
"body":{"kind":"router","v_bit":false,"e_bit":true,"b_bit":false,
"links":[{"link_id":"192.168.170.0","link_data":"255.255.255.0",
"kind":"stub_network","metric":10}]}}]}}
```

**往返证据**：同一 PDU 解码后再编码，输出与输入 hex 逐字节一致
（`src/packet/packet_wbtest.mbt` 的 `link state update re-encodes byte for byte`）。

## 案例三：单区域 SPF（§16.1 + §16.1.1）

**标准依据**：§16.1 两阶段算法、§16.1.1 下一跳。
**输入要点**：4 节点拓扑（自造，非 RFC 原文示例）——
R1 --(p2p 10)-- R2 --(broadcast 20)--> N --(0)--> R3，R2 另挂 stub 10.0.2.0/24 cost 5。

```bash
moon run cmd/moonospf --target native -- spf fixtures/spf/four-node.json
```

**结论输出**（实际）：

```json
{"root":"1.1.1.1","transit_capability":false,
"vertices":[{"kind":"router","id":"1.1.1.1","distance":0},
{"kind":"router","id":"2.2.2.2","distance":10},
{"kind":"network","id":"10.0.1.1","distance":30},
{"kind":"router","id":"3.3.3.3","distance":30}],
"routes":[{"destination_kind":"router","destination":"3.3.3.3","cost":30,
"next_hops":[{"interface":"10.0.0.1","next_router":"0.0.0.0"}],
"lsa_origin":"router|3.3.3.3|3.3.3.3",
"equal_paths":[{"next_hop":[{"interface":"10.0.0.1","next_router":"0.0.0.0"}],
"advertising_router":"3.3.3.3","area_id":"0.0.0.0"}]},
{"destination_kind":"network","destination":"10.0.1.0","cost":30,
"next_hops":[{"interface":"10.0.0.1","next_router":"0.0.0.0"}],
"lsa_origin":"network|10.0.1.1|2.2.2.2",
"equal_paths":[{"next_hop":[{"interface":"10.0.0.1","next_router":"0.0.0.0"}],
"advertising_router":"10.0.1.1","area_id":"0.0.0.0"}]},
{"destination_kind":"network","destination":"10.0.2.0","cost":15,
"next_hops":[{"interface":"10.0.0.1","next_router":"0.0.0.0"}],
"lsa_origin":"router|2.2.2.2|2.2.2.2",
"equal_paths":[{"next_hop":[{"interface":"10.0.0.1","next_router":"0.0.0.0"}],
"advertising_router":"2.2.2.2","area_id":"0.0.0.0"}]}]}
```

**手算对照**：

| 目的地 | 路径 | 费用 |
|---|---|---|
| R2 | R1→R2 p2p | 10 |
| transit 10.0.1.0/24 | R1→R2 (10) + R2→N (20) | 30 |
| transit 10.0.1.0/24（网络条目） | 同 N | 30 |
| R3 | 同 N | 30 |
| stub 10.0.2.0/24 | R1→R2 (10) + stub (5) | 15 |

**注意**：R2 本身不是 ABR/ASBR，所以不产生 router 条目；R3 是 ASBR（E 位），
按 §16.1 步骤 4 产生 router 条目；transit 网络 10.0.1.0/24 按 §16.1 步骤 4 的
网络条目规则（掩码 255.255.255.0）产生 network 条目。这与 `docs/compliance.md` §4
的说明一致。

## 案例四：多区域 ECMP（§16.2 + §16.8）

**标准依据**：§16.2 的 inter-area 路由计算、§16.8 的等成本多路径。
**输入要点**：`fixtures/multarea/interarea-ecmp.json` 是构造拓扑，非 RFC 原文示例。
根路由器在骨干区域分别以成本 10 到达 ABR `2.2.2.2` 和 `3.3.3.3`；两个 ABR
分别发布 `172.16.0.0/24` 的 Type-3 摘要，metric 均为 5。两条总成本均为 15，
因此结果必须保留两组完整的 `(next hop, Advertising Router, area)` 路径三元组。

```bash
moon run cmd/moonospf --target native -- multarea fixtures/multarea/interarea-ecmp.json
```

**结论输出**（2026-12-14 实跑；省略两条 ABR 自身的 intra-area 路由，仅展示
本案例关注的 inter-area 条目）：

```json
{"root":"1.1.1.1","rfc1583_compatible":true,
"routes":[
  {"destination_kind":"network","destination":"172.16.0.0",
  "mask":"255.255.255.0","path_type":"inter_area","cost":15,
  "type2_cost":0,"area_id":"0.0.0.0","paths":[
    {"next_hop":[{"interface":"10.0.0.1","next_router":"0.0.0.0"}],
    "advertising_router":"2.2.2.2","area_id":"0.0.0.0"},
    {"next_hop":[{"interface":"10.0.1.1","next_router":"0.0.0.0"}],
    "advertising_router":"3.3.3.3","area_id":"0.0.0.0"}
  ]}
]}
```

**成本对照**：经 `2.2.2.2` 为 `10 + 5 = 15`，经 `3.3.3.3` 也为 `10 + 5 = 15`。
完整命令还输出两个 ABR 的 router 路由，成本均为 10。`paths` 数组保持上述顺序，
且每个 next hop 与其摘要发布者、区域绑定，不能只保留去重后的接口列表。
同一 fixture 也由验收运行器核对完整的 3 条路由及 `path_count=2`，不是仅靠文档目测。

此示例只展示离线 LSDB 快照的路由计算，不代表邻居建立、数据库同步或真实设备互操作。
