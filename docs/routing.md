# 从输入到路由结果

## 选择数据模型

| 输入 | 入口 | 约定 |
|---|---|---|
| 抓包中的一组 OSPF PDU | `@replay.replay` | 逐条严格解码，按新旧顺序安装，只在最后计算一次 |
| 单区域的 Router-LSA、Network-LSA | `@spf.compute_spf` | 指定根路由器。拓扑中的单向边不参与计算 |
| 多个区域的 LSDB 和 Type 5 列表 | `@spf.RouteTable::compute` | 每个区域有唯一 ID，均包含根的有效 Router-LSA。每个区域地址范围的 active 由调用者提供 |

标识和地址使用 `Int64` 承载无符号 32 位值，度量使用 `Int32`。输入由调用方保存。`Lsdb::insert` 按键直接替换，用于已选好的快照。处理一串带版本的更新时应使用 `Lsdb::install` 并检查返回的安装动作。路由表不会自行推进 LS age 或定时刷新。

## 全量计算

1. [单区域 SPF](../src/spf/spf.mbt) 先在路由器和 transit 网络上运行 Dijkstra，距离相同时优先选择网络顶点，再将 stub 前缀与已有网络条目合并。距离只统计出向链路代价，从网络到路由器的代价为零。
2. [多区域计算](../src/spf/multarea.mbt) 为每个区域保留到 ABR 或 ASBR 的区域内条目。一个区域时检查本区域摘要，多个区域时先检查骨干摘要。可达的 Router-LSA 置 V 位会使区域具备中转能力。第二轮检查非骨干中转区域时，只能改善已有骨干条目的成本或增加等价下一跳。
3. 每个 Type 5 先要求 ASBR 可达。转发地址为零时选择 ASBR 条目，否则查找匹配转发地址的最长内部前缀。区域内和区域间路由优先于外部路径。E1 优先于 E2。两个 E2 先比外部度量。关闭 RFC1583Compatibility 后，仍相同时优先取经非骨干区域内路径抵达 ASBR 或转发地址的候选，再比成本。
4. `routes` 中的网络条目按地址和掩码区分，路由器条目还按区域区分。`lookup` 返回排序后的第一个精确匹配，查看同一个 ASBR 的所有区域需遍历 `routes`。等价路径保存在 `equal_paths` 中，下一跳相同但通告者或区域不同的记录仍分别保留。

`interface_of(root, link_id)` 用来解析本机 stub 的出口以及没有接口地址的本机链路。CLI 在缺少映射时返回 `0.0.0.0`。直连点对点链路的 `next_router` 为零，直连广播网络上的邻居使用对端接口地址。单区域 API 没有 Area ID 入参，因此其路径中区域占位值为零。多区域 API 会填写实际的区域 ID。中转改善后条目的关联区域仍为骨干，路径的区域记录实际出口。

### 相同成本与转发地址

同一网络在多个区域有区域内路径时，保留成本最低的关联区域。成本相同时按本库的确定性策略选数值最小的区域 ID，同一关联区域内仍可有多个等价出口。到同一 ASBR 的路由器条目则按区域分别保留。选择通向该 ASBR 的外部路径时，先应用兼容性规则，再取最小成本，仍相同则取最大的区域 ID。两种选择针对不同对象。

非零转发地址在直连广播网或本机直连末端网段上时，该地址本身作为下一跳。其他情况下继承内部路径。目的地址落在活动聚合范围内，若只有更短的前缀可达，按 §11.1 的丢弃规则处理，避免错误回退到默认路由。转为外部路径后再次按完整元组去重。

24 位的 LSInfinity 限制单条通告度量。有限路径的累计成本可以超过它，超出 Int32 上限的候选不参与选择，防止有符号溢出。直接传给路由 API 的结构应先通过检查，特别是跨区域的同身份 Type 5 副本。跨副本冲突检查在 [JSON 快照入口](fixtures.md) 执行。

## 增量更新

运行 `moon run examples/withdrawal --target native` 即可复现一次实际更新。[完整代码](../examples/withdrawal/main.mbt) 只从公开接口读取两区域快照，先显示 E1 和 E2 成本，然后将 Type 4 摘要置为 MaxAge，核对后续路由和全量重算结果。示例中的 `unwrap` 针对已知拓扑，应用处理自定义输入时应区分 `Some` 和 `None`。

先更新与表共享的 `area.db` 或 `area.externals`，再通知路由表。以下为已得到同一身份的新实例 `new_summary` 时的调用片段，外层函数需要传播或捕获 `OspfError`。

```moonbit
match area.db.install(new_summary) {
  InstalledNew | ReplacedNewer =>
    table.incremental_summary(new_summary, area.area_id)
  IgnoredSame | RejectedOlder => ()
}
```

- 修改 Type 3 或 Type 4 后，用未经过中转改善的区域内结果恢复目标前缀，再按顺序处理摘要。更新 ASBR 或覆盖非零转发地址的前缀时重审外部路由。若中转摘要导致已有骨干路径成本上升，按 §16.5 的第二种情况重算区域树。
- 修改 Type 5 时，先替换或移除相应输入数组中的实例，再将新实例或被移除的旧实例传给 `table.incremental_external`。内部路径仍覆盖该目的地时无需重算外部候选。
- 两种函数都以传入 LSA 的目的地为更新键。若掩码或目的地变化，分别通知旧键、新键，或执行全量计算。删除新版 Type 5 后，若其他区域内的同身份旧副本重新生效且掩码不同，同样要通知这两个键。Router-LSA、Network-LSA、附着区域、范围配置或接口映射变化需要重新调用 `compute`。
- `dijkstra_runs`、`summary_examined` 和 `external_examined` 是累计次数。`incremental_action` 记录最近一次更新的处理方式，便于与全量结果交叉检查。

## 复核与限制

`moon test src/spf --target all` 覆盖摘要成本变更、撤销、最长前缀回退、E1/E2 竞争、中转成本上升及区域顺序交换等情况。`python tools/verify_cli.py` 用独立的 Floyd–Warshall 算法比较小规模点对点图中的最短距离和全部最优第一跳。

核心算法为内存内快照计算，候选集和 LSDB 采用线性查找，适合教学与离线回归。没有大规模性能承诺。回放不补全缺失报文，不推导虚链路邻接或实际收敛时序。
