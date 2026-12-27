# 六个可复现实例

从源码根目录运行。文中索引从 0 开始，报文取自独立构造的 [lab.json](../../fixtures/packets/lab.json)。前三段 JSON 展示完整输出，第四、五段摘录目标路由。第六例展示一次路由撤销。

`python tools/verify_cli.py --evidence` 会逐项核对下列 JSON、检查第六例撤销前后的结果，将六例完整输出、来源、文件指纹及工具链版本保存至 `_build/review-evidence.json`。

## 1. 从 Hello 读出邻居

索引 0 的 Hello 长度为 52 字节，包含 24 字节公共头、20 字节固定正文和两个 4 字节邻居 ID。发送者每 5 秒发送 Hello，失效间隔为 20 秒。邻居列表表示发送者在本段时间内听到的路由器，不能据此推断已经完成数据库同步。

```sh
moon run cmd/moonospf --target native -- decode-hex 02010034c000020b00000000a19500000000000000000000ffffff0000050250000000140a46000c0a46000bc000020cc000020f
```

```json
{
  "ok": true,
  "packet": {
    "type": "hello",
    "version": 2,
    "packet_length": 52,
    "router_id": "192.0.2.11",
    "area_id": "0.0.0.0",
    "checksum": "0xa195",
    "auth_type": 0,
    "authentication": "0000000000000000",
    "network_mask": "255.255.255.0",
    "hello_interval": 5,
    "options": 2,
    "router_priority": 80,
    "router_dead_interval": 20,
    "designated_router": "10.70.0.12",
    "backup_designated_router": "10.70.0.11",
    "neighbors": [
      "192.0.2.12",
      "192.0.2.15"
    ]
  }
}
```

## 2. 区分更新报文与其中的通告

索引 10 的 LSU 有 1 个 Router-LSA。外层长度为 24 + 4 + 48 = 76 字节。内层通告写出两条链路，分别连接广播网络和点对点邻居。两个层次的校验和也不同，外层为 `0xba1e`，内层为 `0x9726`。

```sh
moon run cmd/moonospf --target native -- decode-hex 0204004cc000020b00000000ba1e000000000000000000000000000100060201c000020bc000020b8000000197260030000000020a46000c0a46000b02000010c000020d0a47000101000003
```

```json
{
  "ok": true,
  "packet": {
    "type": "link_state_update",
    "version": 2,
    "packet_length": 76,
    "router_id": "192.0.2.11",
    "area_id": "0.0.0.0",
    "checksum": "0xba1e",
    "auth_type": 0,
    "authentication": "0000000000000000",
    "lsa_count": 1,
    "lsas": [
      {
        "header": {
          "ls_type": "router",
          "ls_type_code": 1,
          "link_state_id": "192.0.2.11",
          "advertising_router": "192.0.2.11",
          "ls_age": 6,
          "sequence": "2147483649",
          "checksum": "0x9726",
          "length": 48
        },
        "body": {
          "kind": "router",
          "v_bit": false,
          "e_bit": false,
          "b_bit": false,
          "links": [
            {
              "link_id": "10.70.0.12",
              "link_data": "10.70.0.11",
              "kind": "transit_network",
              "metric": 16
            },
            {
              "link_id": "192.0.2.13",
              "link_data": "10.71.0.1",
              "kind": "point_to_point",
              "metric": 3
            }
          ]
        }
      }
    ]
  }
}
```

| 报文索引 | 内部索引 | 通告 | 字节数 | LSA 校验和 |
|---:|---:|---|---:|---|
| 10 | 0 | Router，广播链路成本 16 | 48 | `0x9726` |
| 11 | 2 | Network，四个附着路由器 | 40 | `0x29be` |
| 22 | 0 | Router，广播链路成本降为 7 | 48 | `0xf2d2` |

## 3. 单区域 SPF

从 R1 到 R2 成本 10，经 R2 到广播网还需 20。从网络顶点到附着的 R3 不再增加成本，所以二者距离都是 30。R2 的末端网络 `10.0.2.0/24` 只需 10 + 5 = 15。最短路径树中的路由器未必都需要独立路由条目。

```sh
moon run cmd/moonospf --target native -- spf fixtures/spf/four-node.json
```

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

## 4. 两条等价的区域间路径

从根到两个区域边界路由器各需 10。它们为同一目的网段通告成本为 5 的摘要。总成本均为 15，下面仅保留区域间条目，完整表还包含两个边界路由器。比较每条路径时，出口接口、下一跳、通告者和区域应一起核对。

```sh
moon run cmd/moonospf --target native -- multarea fixtures/multarea/interarea-ecmp.json
```

```json
{
  "root": "1.1.1.1",
  "rfc1583_compatible": true,
  "routes": [
    {
      "destination_kind": "network",
      "destination": "172.16.0.0",
      "mask": "255.255.255.0",
      "path_type": "inter_area",
      "cost": 15,
      "type2_cost": 0,
      "area_id": "0.0.0.0",
      "paths": [
        {
          "next_hop": [
            {
              "interface": "10.0.0.1",
              "next_router": "0.0.0.0"
            }
          ],
          "advertising_router": "2.2.2.2",
          "area_id": "0.0.0.0"
        },
        {
          "next_hop": [
            {
              "interface": "10.0.1.1",
              "next_router": "0.0.0.0"
            }
          ],
          "advertising_router": "3.3.3.3",
          "area_id": "0.0.0.0"
        }
      ]
    }
  ]
}
```

## 5. 离线回放一段链路变化

在索引 22，根到广播网的成本从 16 降为 7。索引 23 撤销一个路由器、一条摘要和一条外部通告。另一台路由器缺少反向链路。最终 8 条路由中有两条外部路由，下面仅保留这两条。

- E1 经过区域边界和自治系统边界，总成本为 7 + 14 + 5 = 26。
- E2 的转发地址 `172.20.10.1` 同时匹配 /16 和 /21。使用更具体的 /21，内部成本 7 + 9 = 16，外部度量 12 单列。
- 11 条更新含 25 个通告实例。16 个新装、5 个替换、3 个重复、1 个较旧。倒序回放会改变动作计数，脚本还检查最终路由表一致。

```sh
moon run cmd/moonospf --target native -- replay 192.0.2.11 fixtures/packets/lab.json
```

```json
{
  "packet_count": 31,
  "update_count": 11,
  "installed": 16,
  "replaced": 5,
  "duplicates": 3,
  "older": 1,
  "table": {
    "root": "192.0.2.11",
    "rfc1583_compatible": false,
    "routes": [
      {
        "destination_kind": "network",
        "destination": "198.51.100.0",
        "mask": "255.255.255.128",
        "path_type": "type_1_external",
        "cost": 26,
        "type2_cost": 0,
        "area_id": "0.0.0.0",
        "paths": [
          {
            "next_hop": [
              {
                "interface": "10.70.0.11",
                "next_router": "10.70.0.12"
              }
            ],
            "advertising_router": "192.0.2.16",
            "area_id": "0.0.0.0"
          }
        ]
      },
      {
        "destination_kind": "network",
        "destination": "203.0.113.0",
        "mask": "255.255.255.0",
        "path_type": "type_2_external",
        "cost": 16,
        "type2_cost": 12,
        "area_id": "0.0.0.0",
        "paths": [
          {
            "next_hop": [
              {
                "interface": "10.70.0.11",
                "next_router": "10.70.0.12"
              }
            ],
            "advertising_router": "192.0.2.16",
            "area_id": "0.0.0.0"
          }
        ]
      }
    ]
  }
}
```

## 6. 两区域的 E1、E2 和转发地址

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
