# k-mail-dmarc

K0529 · 邮件报告解析 · **v0.1.0** · K `>=0.8.5` · [MIT](LICENSE) · [生态目录](https://github.com/kense-labs/kense/tree/main/ecosystem)

RFC 7489 DMARC 对齐与处置裁决：评估 SPF/DKIM 严格与宽松域对齐，按策略 p=none/quarantine/reject 输出最终处置。

## 架构与安装

根门面 [`mail_dmarc.k`](mail_dmarc.k) 暴露公开类型与 API，核心实现隔离在 [`internal/`](internal/) 目录。

在消费项目运行以下命令安装并锁定兼容版本，随后在源码中 `import mail_dmarc;`：

```sh
k add kense-labs/k-mail-dmarc --version "^0.1.0"
k lock
k audit
```

## 本地验证与版本演进

[实现](mail_dmarc.k) · [端到端测试](tests/e2e.k) · [形式化验证与反例](verification/README.md) · [变更日志](CHANGELOG.md)

```sh
k task ci
# 或分步执行：
k install --locked --offline
k test --locked --offline
k verify
k build --locked --offline
k publish --dry-run
```

验证域：SPF/DKIM 通过状态、严格/宽松域对齐及三种 DMARC 策略组合。

[设计](DESIGN.md)、[接口草案](API.md)与[验收规划](ACCEPTANCE.md)保留立项约定；版本演进遵循 [SemVer 2.0.0](https://github.com/kense-labs/kense/blob/main/ecosystem/VERSIONING.md)。
