# 私有开发预览状态

仓库目标为 [Piaopiao-star/portable-scientific-workflow](https://github.com/Piaopiao-star/portable-scientific-workflow)。

本版本按直接上传要求制作，供私有开发预览。源码基线是 `425d4b2dfdf926ecce01d3817c358cc8c6cefd67`，源码树为 `9fc9830ada2f1f1a09892cef63c99f91b920d478`。发布标签 `v0.2.0-preview.425d4b2` 用于标记该基线的中文说明提交。六件候选资产保持该基线的原字节。GitHub 对标签生成的源码 ZIP 和 tarball 对应含中文说明的发布提交；附件中的候选源码包和 Git bundle 对应上述 425 基线。确切发布提交见预发布说明或 `git rev-parse v0.2.0-preview.425d4b2^{commit}`。

## 技术验证范围

| 范围 | 已知状态 |
| --- | --- |
| 最后一次真实 Mac | 使用前一基线 `ce3ade6`。A01–A03 通过。A04 在 `frozen-reference` 视图由 UID 1000 检查入口执行访问时失败，退出码 1。其后 39 阶段未运行，未签发 `BOOTSTRAP_SHA256`。整体清理状态未知。 |
| 425 源码 | source 91 项及 release 检查通过。独立复核涵盖六资产、176 个文件的模式、603 个对象的单 ref、重复打包与 43 条流程参数。九个模式视图的正负控制使用匿名离线设施。 |
| 真实动态验证 | 425 的 Mac 权限、网络、Recovery 和完整流程尚未验证。旧 A04 无足够的运行期证据确定底层唯一原因，`noexec` 仍是未证实解释。 |

## 已知限制与排错

- 若诊断写入失败，或失败命令的 stdout/stderr 转发本身异常，可能丢失已知主因或真实子退出码。此行为已在离线对照中复现，本预览保留了该限制。定位失败时，请同时核对已有的命令起止、原始两流、退出回执及局部资源清理记录。若关键字段缺失，将其记为未知。
- 整体清理需要各实际阶段的证据。单个容器已经清理只能说明该对象的状态。
- 提交与 [官方工作流](VALIDATION.md) 仍分开。当前样例科学 public 轴 blocked，作者信息保留空白草稿。人工声明、托管、官方 CI、提案和投稿均未完成，`submission_ready=false`。上传与预发布不产生官方接收、正式科学结论或完整复现认证。

详见[脱敏复现摘要](REPRODUCTION-SUMMARY.zh.md)和[项目使用手册](README.md)。
