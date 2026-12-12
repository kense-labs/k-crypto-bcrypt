# k-crypto-bcrypt

K0328 · 历史摘要兼容 · **实验性实现** · [MIT](LICENSE) · [生态目录](https://github.com/kense-labs/kense/tree/main/ecosystem)

单条 bcrypt 密码记录校验，接受 2b、2y 及使用现代无符号字节语义的 2a。检查编码尾位、成本参数和调用方上限，拒绝超过 72 字节的密码。只返回状态，未兼容历史符号扩展行为及 2x。纯 K 实验实现未经独立审计，未保证恒定时序或物理擦除。

## 使用与验证

在消费项目运行 `k add kense-labs/k-crypto-bcrypt` 和 `k lock`，然后在源码中使用 `import crypto_bcrypt;`。

[实现](crypto_bcrypt.k) · [端到端示例](tests/e2e.k) · [验证记录与反例](verification/README.md)

~~~sh
k install --locked --offline
k test --locked --offline
k verify
k build --locked --offline
~~~

Python bcrypt 5.1.0 固定记录，交叉六种长度、四个版本与正确、单字节替换、无效编码、非法成本和超预算。另测 UTF-8 密码、所有截断、非规范尾位、超长密码与重放。低成本只用于测试。

[设计](DESIGN.md)、[接口草案](API.md)和[验收规划](ACCEPTANCE.md)保留立项时的约定。已验证边界以当前证据为准。
