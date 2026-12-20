# k-crypto-bcrypt

K0328 · 历史摘要兼容 · **v0.2.0** · K `>=0.8.5` · [MIT](LICENSE) · [生态目录](https://github.com/kense-labs/kense/tree/main/ecosystem)

单条 bcrypt 密码记录校验，接受 2b、2y 及使用现代无符号字节语义的 2a。检查编码尾位、成本参数和调用方上限，拒绝超过 72 字节的密码。只返回状态，未兼容历史符号扩展行为及 2x。纯 K 实验实现未经独立审计，未保证恒定时序或物理擦除。

## 架构与安装

根门面 [`crypto_bcrypt.k`](crypto_bcrypt.k) 暴露公开类型与 API，核心实现隔离在 [`internal/`](internal/) 目录。

在消费项目运行以下命令安装并锁定兼容版本，随后在源码中 `import crypto_bcrypt;`：

```sh
k add kense-labs/k-crypto-bcrypt --version "^0.2.0"
k lock
k audit
```

## 本地验证与版本演进

[实现](crypto_bcrypt.k) · [端到端测试](tests/e2e.k) · [形式化验证与反例](verification/README.md) · [变更日志](CHANGELOG.md)

```sh
k task ci
# 或分步执行：
k install --locked --offline
k test --locked --offline
k verify
k build --locked --offline
k publish --dry-run
```

验证域：Python bcrypt 5.1.0 固定记录，交叉六种长度、四个版本与正确、单字节替换、无效编码、非法成本和超预算。另测 UTF-8 密码、所有截断、非规范尾位、超长密码与重放。低成本只用于测试。

[设计](DESIGN.md)、[接口草案](API.md)与[验收规划](ACCEPTANCE.md)保留立项约定；版本演进遵循 [SemVer 2.0.0](https://github.com/kense-labs/kense/blob/main/ecosystem/VERSIONING.md)。
