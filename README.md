# 离线验证终端 · 本地审计（Go 标准库）

题面见 `task/PROMPT.txt`。本仓库用 **Go 标准库**在 Windows 上做一次完全本地的离线审计：
目录、时间、签章验证状态、站点、凭证、撤销、上传确认 **全部是合成数据**，不读取任何真实磁盘
清单，不联网。`fixture.json` 是题面给定的公开小样本，另配逐叶参考核对。

## 它回答什么

对一个“离线验证终端 + 两个站点”的合成系统，输出：

1. **最小一致的有效凭证覆盖**：每个用途（purpose）下，用最少的、对齐的二叉覆盖段
   （aligned binary covering segments）表示所有“仍然有效”的凭证叶。
2. **未证范围（unproven）**：覆盖之外的叶区间，同样分解成对齐段。
3. **误接受的可验证叶与祖先见证**：对每一条被错误的接受，给出可被独立审计重放的
   叶 + 祖先前序（renewal 祖先、撤销发生的同叶地标）见证。
4. **高深度稀疏区间上一次增量撤销的开销**：访问的二叉结点数、影响的范围与切分结果。

## 核心建模

- **叶序号 = 原始序号，永不重编**。压缩只会把一组完整的相邻有权叶替换成一个对齐的二叉段，
  从不改变叶号。撤销记录引用的是**原始叶号**；覆盖与撤销之间按原始叶号做连接（join），
  所以“站点只留压缩区间、另一站点按原始叶号记撤销”这类错位能被精确解析回去。

- **签发记录 = 二叉覆盖段 + 队列世代**。每条 `IssuanceEntry` 是一个对齐段
  （`len` 为 2 的幂，`lo` 能被 `len` 整除），带 `purpose` 与 `queue`（队列世代）。
  压缩只在**同一个 (purpose, queue) 层内**把完整的相邻对齐段向上合并；
  **同一叶号不同用途的层，以及不同队列世代，绝不合并**（见 `audit/issuance.go`、
  `audit/sites.go`）。

- **版本谱系按 (purpose, queue, leaf) 分键**，不是只按 leaf。同一个叶号在
  `login` 和 `refresh` 下是两条互不相干的版本链，撤销/续期都不会串味
  （见 `audit/model.go` 的 `lineageKey` 与 `audit/audit_test.go` 的
  `TestPurposeEntanglement`）。

- **离线二次确认必须绑定早先实际消费的版本**。`Evaluate` 按时间顺序回放接受记录并
  维护消费账本：离线出示会消费其版本；上传后的 `SecondConfirm` 只有绑定“此前确实
  被离线消费过的那一版”才算数。无绑定、绑定到未来版本/自身、绑定到从未被消费的版本，
  分别给出 `unbound-version` / `bound-version-mismatch`（见 `audit/evaluate.go`）。

- **签章验证状态是合成的**。目录项、时代封装（era seal）用 ed25519 合成密钥签名，
  终端离线用标准库重验；目录路径、大小、时间、签名状态全部在 `audit/synth.go` 里生成。
  空时代也封装，所以“被删掉的时代”会改变其后所有承诺，`VerifySeals` 会精确报出断点。

## 输出结构

`audit.Snapshot`：

```
Coverage[purpose] []Span    // 最小一致有效覆盖
Unproven[purpose] []Span    // 未证范围（覆盖的补集）
Findings         []Finding  // 误接受 + 见证
Stats                       // 统计
```

`Finding.Witness` 的第一个元素一定是被出示的凭证叶本身；版本类发现后面跟续期祖先直到
创世版；撤销类发现再附上“撤销时代在同叶封装的最近地标”。`VerifyWitness` 会把见证逐条
回查，确认都能在公开时代序列里解析。

## 运行

```powershell
# 全部测试
go test ./...

# 本地审计 + JSON 报告（合成站点，默认 2^16 叶、8 个时代、种子 45167）
go run ./cmd/audit -limit 4096 -eras 6

# 写出报告文件
go run ./cmd/audit -limit 65536 -eras 8 -seed 45167 -out report.json
```

报告包含：`fixture`（公开样本逐叶分析）、`site`（覆盖/未证/发现/统计/封装与目录校验）、
`witness_all_verifiable`、`incremental_revoke`（一次增量撤销的访问结点数与范围）。

## 公开样本 `fixture.json` 的逐叶结论

```
条目 0: [0,4) login   queue 3
条目 1: [4,8) refresh queue 3
条目 2: [2,4) login   queue 4
```

- `login/q3` 覆盖 `[0,4)`，未证 `[4,8)`；`refresh/q3` 覆盖 `[4,8)`。
- 叶 4 处 `login/q3` 与 `refresh/q3` 相邻且完整，但用途不同 → **不合并**（merge barrier）。
- 叶 2、3 在 `login` 下同时属于 queue 3 与 queue 4 → **层叠但独立**，即“同号不同用途/世代
  的层级不得合并”的直接体现；按叶参考核对交叠为 `{2,3}`。
- 按原始叶号撤销叶 3、5 时，`login/q3` 的 `[0,4)` 切出 `[0,2) [2,3)`；`login/q4` 的
  `[2,4)` 切出 `[2,3)`（撤销按全局叶号生效，跨用途、跨世代都污染）。

## 小数据逐叶参考核对

`audit/reference.go` 提供 O(叶数) 的逐叶参考实现，与压缩实现互相对照：

- `RefCoverage`：逐叶判定有效（该叶存在该用途、签名验证通过、且未被撤销）。
- `RefOverlaps`：同层内任一对提交段按叶展开后的交叠。
- `RefLeafCheck`：覆盖叶集合、跨用途纠缠叶、被覆盖的已撤销叶。
- `TestRandomCoverageMatchesReference`（300 个随机场景）与
  `TestCoverageMatchesLeafReference` 保证压缩覆盖与逐叶参考逐位一致；
  并校验覆盖是**极大对齐段**（任意相邻两段再合并都不再是合法对齐段）。

## 高深度稀疏区间：一次增量撤销

`IncrementalRevoke` 从包含目标叶的最宽对齐段出发，代价只与“叶到段根”的二叉深度有关：

- 2^30 叶的段，撤销 1 个叶：**访问 31 个结点**（30 层祖先 + 叶本身），
  切分为 `[0,leaf)` 与 `[leaf+1,width)` 的规范对齐段（约 7 + 23 段），
  与整段宽度无关，而非逐叶扫描。
- `ApplyRevocation` 给出结构上的幸存段集合；`TestIncrementalRevokeMany` 连续撤销 40 个稀疏叶
  后仍保持对齐、互不重叠，且幸存叶 + 被撤销叶恰好铺满整段。

## 误接受类型

| Kind | 含义 |
| --- | --- |
| `unknown-credential` | 出示了签发日志中不存在的版本/层 |
| `wrong-era` | 在凭证被封装的世代之前就被接受 |
| `revoked-inherited-landmark` | 叶已被撤销（全局、按原始叶号，跨用途/世代） |
| `purpose-mismatch` | 叶存在但用途/队列/版本对不上（并指向真实层） |
| `unbound-version` | 离线完成的二次确认没有绑定任何早先版本 |
| `bound-version-mismatch` | 绑定的版本与早先实际消费的版本不符 |
| `double-consumption` | 同一版本被离线消费多次后再确认 |
| `bad-signature` | 合成签名状态非 verified |

每个被错误接受的记录都带 `Witness`，可用 `VerifyWitness` 独立重验。

## 目录

```
audit/
  span.go        对齐二叉段、规范分解、极大覆盖、补集
  model.go       合成输入模型（时代、凭证层、撤销、接受、目录）、Index 与版本链校验
  issuance.go    压缩签发日志、提交校验、增量撤销代价
  coverage.go    有效覆盖/未证范围、最小一致快照
  reference.go   逐叶参考实现
  sites.go       双站点：压缩区间 vs 原始叶号撤销的连接、跨站点聚合
  evaluate.go    误接受判定、离线绑定、见证构造与重验
  sign.go        ed25519 时代封装与目录签名（合成）
  synth.go       合成数据生成（目录/时间/站点/凭证/撤销/接受）
  fixture.go     公开样本加载、逐叶分层报告、合并屏障
cmd/audit/       本地审计 CLI
fixture.json     题面公开小样本
```
