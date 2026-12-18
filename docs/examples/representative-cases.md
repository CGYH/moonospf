# 六个可复现实例

在仓库根目录运行命令，工具链与结果见 [验收记录](../acceptance.md)。以下抓包序号从 0 开始，指 `source.packet_index`，与 Wireshark 从 1 开始的帧号相差 1。前三例和第五例展示完整 JSON，第四例只摘录目标网络，第六例列出关键字段。

运行 `python tools/verify_cli.py --evidence` 可将六例的完整结果、来源与工具链写入 `_build/review-evidence.json`。脚本同时核对下文的 JSON，验证第六例撤销 Type 4 的效果。`file_sha256_lf` 按换行归一化为 LF 后的整个输入文件计算。

## 案例一：Hello 解析（§A.3.2 + §A.3.1）

**标准依据**：Hello 的字段顺序见 §A.3.2，公共头见 §A.3.1。
**输入要点**：Wireshark SampleCaptures `ospf.cap` 第 1 个报文（index 0），
44 字节，邻居列表为空。

```bash
moon run cmd/moonospf --target native -- decode-hex 0201002cc0a8aa0800000001273b00000000000000000000ffffff00000a020100000028c0a8aa0800000000
```

**结论输出**：

```json
{"ok":true,"packet":{"type":"hello","version":2,"packet_length":44,
"router_id":"192.168.170.8","area_id":"0.0.0.1","checksum":"0x273b",
"auth_type":0,"authentication":"0000000000000000","network_mask":"255.255.255.0","hello_interval":10,
"options":2,"router_priority":1,"router_dead_interval":40,
"designated_router":"192.168.170.8","backup_designated_router":"0.0.0.0",
"neighbors":[]}}
```

**读法**：dead/hello = 40/10 = 4 倍，符合 §C.3 的建议值；DR 字段等于自身，
说明该路由器自认为是 DR；仅凭该帧不能判断邻居状态机进度。

## 案例二：Router-LSA 往返（§A.4.1 + §A.4.2 + §12.1.7）

**标准依据**：LSA 头 §A.4.1，Router-LSA 体 §A.4.2，Fletcher 校验 §12.1.7。
**输入要点**：`ospf.cap` index 18 的 LSU 内嵌 Router-LSA，36 字节，
flags=0x02（E 位），1 条 stub link（Link ID 192.168.170.0，Link Data 255.255.255.0，metric=10）。

```bash
moon run cmd/moonospf --target native -- decode-hex 02040040c0a8aa0800000001961f000000000000000000000000000103e20201c0a8aa08c0a8aa0880000dc32506002402000001c0a8aa00ffffff000300000a
```

**结论输出**：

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

三个容易混淆的已知答案如下，见 `fixtures/packets/ospf-cap.json`。校验和列取自 LSA 头，不是外层 LSU 的包头校验和。

| 索引 | 帧号 | LSA | 长度 | 校验和 |
|---:|---:|---|---:|---|
| 18 | 19 | Router，stub link | 36 | `0x2506` |
| 21 | 22 | Network，通告者 192.168.170.8 | 32 | `0x37b7` |
| 22 | 23 | Router，transit link | 36 | `0xaf57` |

`src/lsa/lsa_wbtest.mbt` 对 index 22 的 Router-LSA 核对 transit 类型、metric 10、校验和和逐字节往返。`python tools/verify_cli.py` 还对三帧的类型、校验和及全部 LSU 的 Fletcher 余数做独立检查。

## 案例三：单区域 SPF（§16.1 + §16.1.1）

**标准依据**：§16.1 两阶段算法、§16.1.1 下一跳。
**输入要点**：4 节点拓扑（自造，非 RFC 原文示例）——
R1 --(p2p 10)-- R2 --(broadcast 20)--> N --(0)--> R3，R2 另挂 stub 10.0.2.0/24 cost 5。

```bash
moon run cmd/moonospf --target native -- spf fixtures/spf/four-node.json
```

**结论输出**（实际）：

```json
{
  "root": "1.1.1.1",
  "transit_capability": false,
  "vertices": [
    {
      "kind": "router",
      "id": "1.1.1.1",
      "distance": 0
    },
    {
      "kind": "router",
      "id": "2.2.2.2",
      "distance": 10
    },
    {
      "kind": "network",
      "id": "10.0.1.1",
      "distance": 30
    },
    {
      "kind": "router",
      "id": "3.3.3.3",
      "distance": 30
    }
  ],
  "routes": [
    {
      "destination_kind": "router",
      "destination": "3.3.3.3",
      "mask": "0.0.0.0",
      "cost": 30,
      "next_hops": [
        {
          "interface": "10.0.0.1",
          "next_router": "0.0.0.0"
        }
      ],
      "lsa_origin": "router|3.3.3.3|3.3.3.3",
      "equal_paths": [
        {
          "next_hop": [
            {
              "interface": "10.0.0.1",
              "next_router": "0.0.0.0"
            }
          ],
          "advertising_router": "3.3.3.3",
          "area_id": "0.0.0.0"
        }
      ]
    },
    {
      "destination_kind": "network",
      "destination": "10.0.1.0",
      "mask": "255.255.255.0",
      "cost": 30,
      "next_hops": [
        {
          "interface": "10.0.0.1",
          "next_router": "0.0.0.0"
        }
      ],
      "lsa_origin": "network|10.0.1.1|2.2.2.2",
      "equal_paths": [
        {
          "next_hop": [
            {
              "interface": "10.0.0.1",
              "next_router": "0.0.0.0"
            }
          ],
          "advertising_router": "2.2.2.2",
          "area_id": "0.0.0.0"
        }
      ]
    },
    {
      "destination_kind": "network",
      "destination": "10.0.2.0",
      "mask": "255.255.255.0",
      "cost": 15,
      "next_hops": [
        {
          "interface": "10.0.0.1",
          "next_router": "0.0.0.0"
        }
      ],
      "lsa_origin": "router|2.2.2.2|2.2.2.2",
      "equal_paths": [
        {
          "next_hop": [
            {
              "interface": "10.0.0.1",
              "next_router": "0.0.0.0"
            }
          ],
          "advertising_router": "2.2.2.2",
          "area_id": "0.0.0.0"
        }
      ]
    }
  ]
}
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

**结论输出**（省略两条 ABR 自身的 intra-area 路由，仅展示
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
运行器同时核对三条路由的成本、掩码和每一条路径的完整字段。

此示例只展示离线 LSDB 快照的路由计算，不代表邻居建立、数据库同步或真实设备互操作。

## 案例五 · 从实际 LSU 回放到路由表

```sh
moon run cmd/moonospf --target native -- replay 192.168.170.8 fixtures/packets/ospf-cap.json
```

`replay` 首先对每个 PDU 做严格解码，只有 Link State Update 会改变数据库。LSA 的身份由类型、Link State ID 和通告路由器组成。区域内记录按区域隔离，Type 5 在整个自治系统中比较新旧。

```json
{
  "packet_count": 31,
  "update_count": 8,
  "installed": 16,
  "replaced": 2,
  "duplicates": 1,
  "older": 0,
  "table": {
    "root": "192.168.170.8",
    "rfc1583_compatible": false,
    "routes": [
      {
        "destination_kind": "network",
        "destination": "192.168.170.0",
        "mask": "255.255.255.0",
        "path_type": "intra_area",
        "cost": 10,
        "type2_cost": 0,
        "area_id": "0.0.0.1",
        "paths": [
          {
            "next_hop": [
              {
                "interface": "192.168.170.8",
                "next_router": "0.0.0.0"
              }
            ],
            "advertising_router": "192.168.170.8",
            "area_id": "0.0.0.1"
          }
        ]
      }
    ]
  }
}
```

**为什么只有一条路由？** 索引 22 的 Router-LSA 替换了索引 18 的旧记录，根节点通过 transit 链路抵达本地 /24。索引 21 的 Network-LSA 虽然列出了 `192.168.170.3`，但索引 24 中它的 Router-LSA 没有指回该 transit 网络的链路。根据 §16.1 的双向检查，该节点不进入树。`192.168.170.2` 的记录已经达到 MaxAge。两者通告的外部网络都缺少可达的 ASBR。

这个结果只描述输入字节能证明的拓扑。`tools/verify_cli.py` 还会逆序输入同一组报文，核对最终路由表相同、旧实例拒绝计数变为 2。

## 案例六 · 两区域的 E1、E2 和转发地址

```sh
moon run cmd/moonospf --target native -- multarea fixtures/multarea/external-forwarding.json
```

[输入拓扑](../../fixtures/multarea/external-forwarding.json) 含两个区域，按 §16.2 和 §16.4 构造，使用文档示例地址。原始输出共六条路由，下面列出两条外部路由的推导。

| 外部目的地 | 依据 | cost | type2_cost |
|---|---|---:|---:|
| `198.51.100.0/24` | E1，转发地址为零。到 ABR 为 10，Type 4 到 ASBR 为 9，再加外部度量 8 | 27 | 0 |
| `203.0.113.0/24` | E2，转发地址 `172.16.2.42`。最长前缀匹配 Type 3 的 /24，内部成本 10 + 5，外部度量单列 | 15 | 7 |

Area 1 里还有成本仅为 4 的 `172.16.0.0/16`。这里先选择最长匹配前缀，因此 E2 使用 /24，输出接口为 `10.0.0.1`，通告者为 `5.5.5.5`。在副本中将 Type 4 的 age 设为 3600，两个外部目的地都会消失，即使转发地址本身依然可达。

在仓库根目录可直接运行 [撤销示例](../../examples/withdrawal/main.mbt)。它只修改内存中的快照，不写回文件。六条路由中，ASBR 路由和两条外部路由一起消失，增量结果和从新快照全量计算得到的 JSON 相同。

```sh
moon run examples/withdrawal --target native
```

```text
Before: E1 cost=27, E2 cost=15 type2_cost=7
After: E1 and E2 withdrawn, 172.16.2.0/24 cost=15
Verified: 3 routes match full recomputation
```
