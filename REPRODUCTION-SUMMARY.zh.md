# 开发预览的脱敏复现摘要

## 选择和校验源码

预发布标签用于查看 425 源码及本次中文说明。若要检验与既有候选完全相同的源码，使用附件中的源码 tarball 或 Git bundle，并核对完整基线 `425d4b2dfdf926ecce01d3817c358cc8c6cefd67` 与树 `9fc9830ada2f1f1a09892cef63c99f91b920d478`。把六个附件下载至同一目录，可运行：

```sh
sha256sum -c ASSETS-SHA256SUMS
sha256sum -c SHA256SUMS
git bundle list-heads portable-scientific-workflow-v0.2.0.bundle
```

macOS 若未安装 `sha256sum`，可用 `shasum -a 256 -c` 核对对应文件。 `ASSETS-SHA256SUMS` 绑定另外五件资产，校验表自身的摘要见预发布说明。 `SOURCE-MANIFEST.json` 记录允许发布的路径、模式和内容标识。 `CANDIDATE.json` 的 A27/B16 流程是受控复现计划，依赖每道门槛在当前环境真实通过。

## 已经复核的结果

425 的公开源码检查通过 91 项，release 检查、文件模式和可重复打包均通过。独立审阅使用合成 I/O 运行九个视图并检查失败和拒绝路径。最后真实 Mac 运行使用 `ce3ade6`，A01–A03 通过，A04 停在 UID 1000 的入口访问；其后步骤未运行。完整状态及日志缺项处理见[私有开发预览状态](PREVIEW-STATUS.zh.md)。

## 数据与权限

附件提供源码、锁和资产元数据。项目按 [README](README.md) 的官方来源、许可与获取说明配置环境。实际运行时需要在受信机器上独立取得获授权的数据，并仅在私有范围生成或保管种子和派生真值。预览不提供这些运行产物。第三方声明保持在 [THIRD_PARTY.md](THIRD_PARTY.md)。当预检无法建立完整证据时，按该步骤的停止条件处理；不要用旧回执替代本次执行。
