# 更新记录

## 0.2.0 · 2026-12-18

### 新功能

- `src/replay` 与 `replay <root> <file>` 串联严格解码、LSA 安装和最终路由计算。可直接使用已有抓包向量。
- `encode_lsa_checked` 验证手工构造的 LSA。`encode_packet` 对 LSU 使用该入口。保留适用于可信输入的 `encode_lsa`。
- 新增 `examples/withdrawal` 演示 Type 4 更新与全量重算的对照。`tools/verify_package.py` 在临时工作区内检查打包产物和示例。
- 补充跨后端库示例、两区域 Type 3/4/5 组合案例、独立校验和与最短路径对照。`python tools/verify_cli.py --evidence` 生成含六个示例及工具链版本的 JSON。

### 正确性修复

- Summary-LSA 的每个额外 TOS 度量按 4 字节读取。拒绝序列号保留值的后继计算、过长报文和超出位宽的字段。
- 并行链路逐边选择，网络按前缀与掩码区分，等价路径保留通告者和区域。中转区域在骨干摘要计算完成后才能改善路径。
- 同一 ASBR 在不同区域分别保留。E2 先比较外部度量，再按兼容开关比较内部路径类别和成本。新旧外部 LSA 按 §13.1 判定。
- 摘要改变转发地址、ASBR 或中转成本时，增量更新重新计算相应依赖。验收工具拒绝漏项、重复 ID、缺失排除理由、路径字段错误和报告漂移。

### 从 0.1.7 迁移

- 用 `RouteTable::compute` 构造路由表。直接构造结构体的调用方需增加 `transit_areas` 和 `interface_of`。`internal` 保存未经过摘要改善的区域内结果。
- `incremental_summary` 现在可能抛出 `OspfError`，调用方应处理或上抛。详见 [路由说明](docs/routing.md)。
- 单区域路由 JSON 新增 `mask`，直连 stub 无接口映射时接口为 `0.0.0.0`。简单口令不会出现在报告中。
- 自定义验收拓扑需给每条路由增加 `paths` 和 `mask`。认证拒绝案例需提供 `expect_reason`。`--out` 与 `--check` 分开执行。失败报告输出到标准输出并返回非零，既有基线不会被覆盖。

## 0.1.7 · 2026-12-14

提供离线编解码、单区域 SPF、多区域计算、认证字段检查、验收报告与 ECMP 示例。该版本记录见 [验收历史](docs/acceptance.md)。
