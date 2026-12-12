# 有限域契约验证

- 实现提交 `37da50cb60db04be09a4b1bf2ea1b3addfa8120d`，工具 `k v0.4.1-65-gaa152f5 (runtime ad0b647c1a57)`
- [端到端程序](../tests/e2e.k) 通过。验证范围为单条 bcrypt 密码记录校验，接受 2b、2y 及使用现代无符号字节语义的 2a。检查编码尾位、成本参数和调用方上限，拒绝超过 72 字节的密码。只返回状态，未兼容历史符号扩展行为及 2x。纯 K 实验实现未经独立审计，未保证恒定时序或物理擦除。
- [独立判据及枚举](model.k) 生成 120 个观察值，期望为真的有 18 个，为假的有 102 个。
- 输入边界为Python bcrypt 5.1.0 固定记录，交叉六种长度、四个版本与正确、单字节替换、无效编码、非法成本和超预算。另测 UTF-8 密码、所有截断、非规范尾位、超长密码与重放。低成本只用于测试。
- 契约文件 SHA-256 为 `4ba142f7d11b8a73761c03b141bf83c5b3a1a8fdc86d40f5da696577c38358d9`。

## 结果

```text
states: 239 generated, 120 distinct, 0 left on queue, depth 2
actions (times enabled): Done=119 Evaluate=119
VERDICT: PASS
states: 241 generated, 121 distinct, 0 left on queue, depth 2
actions (times enabled): Done=120 Evaluate=120
VERDICT: PASS
```

TLC 穷举前 N−1 和全部 N 个观察值。每个编号由 K 测试程序的循环确定。每行包含编号、独立预期、实际判定与后置条件。模型校验判定相符且后置条件成立。检查对象是实际 K 代码在有限域内的结果表，不覆盖未枚举输入、真实并发交错、编译器正确性或外部服务行为。

## 反例

在临时副本把 `if cost > max_cost` 改为 `if cost >= max_cost` 后，第 0 号观察值出现反例。预期 1，实际 0，后置条件 0。模型中反转 Observed 判断也触发 ContractHolds 违规。原始源码未被更改。

## 复核

运行 `k run tests/e2e.k` 和 `k run verification/model.k`。正式复核使用 kense 主仓库的 [验证脚本](https://github.com/kense-labs/kense/blob/main/ecosystem/verify.py) 和 dmoka/skills 的 model-check-design 工具。
