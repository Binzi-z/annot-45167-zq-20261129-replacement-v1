# 离线凭证审计（Go 标准库，Windows 本地）

题面见 `task/PROMPT.txt`。本仓库在 `example.invalid/localfixture` 模块内实现一个
完全本地的审计：目录、时间、签章验证状态全部合成，不访问网络、不读系统时钟。

## 运行

```powershell
go test ./...                              # 全部测试（含仓库自带的 fixture_test.go）
go run ./cmd/audit -scenario small         # 合成小世界：重叠/隔代撤销/用途纠缠/离线绑定
go run ./cmd/audit -scenario fixture       # 读取 fixture.json 的公开输入
go run ./cmd/audit -scenario sparse -depth 48   # 高深度稀疏区间的增量撤销访问结点数
```

## 模型

- **序号与层级**：凭证槽位键为 `(叶序号, 用途, 队列世代)`。同一序号的不同用途或
  不同世代是**不同槽位**，压缩时绝不合并（`Tier` / `EntryKey`）。
- **签发记录**：区间用二叉覆盖段表示（`Cover`：按最大对齐块自左向右分解），每个
  已签发范围展开为若干 `L<i>@<base>` 节点。压缩只在**同层完整兄弟**之间进行
  （`mergeComplete`），不会跨缺口或跨层级合并。
- **版本化承诺**：Merkle 树对*每个已签发版本*（`序号/用途/世代/era/site/serial`）
  做承诺。离线终端消费的旧版本即使之后被同槽位的再签发取代，仍能给出可验证的叶与
  祖先见证；从未签发的版本给相邻版本的缺失证明（`AbsenceProof`）。
- **撤销**：撤销记录引用**原始叶序号**（`Revocation.Spans`），可按用途/世代收窄。
  审计时把序号映射到槽位。撤销只影响**不早于**其生效世代的版本：较早的撤销不能
  追溯较晚的再签发（隔代撤销）。尚未到审计时点的撤销不计入。
- **离线二次确认**：终端离线消费时固化 `ConsumedVersion`（含版本哈希）。回到线上
  的确认必须绑定**早先实际消费的版本**；绑定到之后的再签发会报错（`VerifyBinding`）。

## 输出

`Audit` 返回 `AuditReport`：

- `Cover`：最小一致的有效覆盖（按区间归一化）；`Unproven`：无有效证据的补集。
- `Segments`：按层（用途+世代）压缩后的有效覆盖，给出合并后的二叉覆盖段。
- `Batch` / `Misaccepted`：逐条重新判定。`SnapshotStatus` 是终端离线消费时点应得
  的结论，`Status` 是审计时点的结论；终端离线接受、但快照时点即为无效的条目记为
  误接受。每个条目附 `LeafProof`（叶+祖先见证）或 `Absence`，可用 `WitnessValid`
  对照签名根验证。
- `Reference`：小数据逐叶参考核对的结果——重叠、隔代撤销、用途纠缠，以及范围级
  审计与逐叶结论是否一致。
- `AuditSparse`：高深度稀疏区间上一次增量撤销访问的结点数与规范覆盖范围；整块命中
  的节点会被短路标记，代价只与深度成正比。

## 文件

| 文件 | 内容 |
| --- | --- |
| `interval.go` | 半开区间与区间集合运算 |
| `dyadic.go` | 二叉覆盖段分解与完整兄弟压缩 |
| `issuance.go` | 用途/队列世代/签发记录 |
| `merkle.go` | 版本化 Merkle 树、包含/缺失见证 |
| `materialize.go` | 版本枚举与按世代的胜出解析 |
| `account.go` | 合成时钟、签章状态、目录 |
| `world.go` | 世界输入、撤销、离线消费与确认绑定 |
| `audit.go` | 审计主逻辑、逐叶参考核对 |
| `sparse.go` | 惰性稀疏线段树与增量撤销统计 |
| `scenarios.go` | 合成小世界 / 公开 fixture / 深稀疏世界 |
| `report.go` | 确定性文本报告 |
| `cmd/audit` | 命令行入口 |
| `audit_test.go` | 区间/覆盖/压缩/见证/绑定/稀疏的测试 |
