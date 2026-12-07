# 阶段 B 修复候选验证范围

| 检查 | lab-dev Linux x86_64 结果 |
|---|---|
| 来源口径 | 阶段 A 的历史接收记录报告核验 2,255 个源快照文件。这次 source check 比对 12 个冻结契约文件与各自原始摘要，记录该集合的摘要，并对当前 allowlist 记录实际文件数和树摘要。 |
| Harbor 结果 gate | 对照官方 0.28.0 wheel 的 `TrialResult`、`StepResult` 和 `Task.checksum`。合成 Oracle、Nop、ingest 正对照通过，历史成功样例仅重定位机器路径后也符合解析器字段；缺失/false validity、错误时间/agent/来源、trial/step exception、NaN、Inf、布尔和非法范围被拒绝。 [Harbor 0.28.0](https://pypi.org/project/harbor/0.28.0/) |
| Reviewer 准入 | 按固定 Codex 协议检查根线程和唯一完整 turn。合成控制拒绝复用 Judge、Lead、Builder、Reviewer 线程、fork 与继承历史、重复 turn、修改产物或原始回执。fresh 正对照只生成临时测试归档。 [Codex 0.174.0 协议](https://github.com/openai/codex/blob/rust-v0.174.0/codex-rs/protocol/src/protocol.rs) |
| 同一 Judge 重试 | 合成首次评分失败、第二次成功，保留旧编号目录和原 Judge/输出清单，控制器调用数为 0。篡改任务、公开树、镜像回执、Judge 或输出时拒绝。 |
| 启动器和 Docker endpoint | 所有入口通过默认、自定义、含空格路径测试，以及旧/缺失 Python 的前置错误测试。合成 Docker 探针拒绝 CLI 与 learner daemon ID 不同。 |
| 回归 | 17 项源码测试。当前候选从独立 Git checkout 和解包树执行 source/release 检查。 |
| 继承的科学证据 | 阶段 A 从原站核验 29/29 个对象，prepare 通过 23 项科学对照，且相同 profile/种子重建一致。固定 reference 用原 verifier 本地得到 reward=1。这次没有重跑科学准备、reference 或 verifier 计算。 |
| 候选 Docker 阶段 | Linux 报 blocked。build、app-server/隔离 fixture、官方 Harbor ALL lint/Oracle/Nop 和 frozen-output-ingest 均待独立 Mac arm64 验收。 |
| 正式 Judge / hard 审核 | 历史题唯一实际 Judge 的 reward=1，归类 easy。此次只运行合成 gate 测试，没有真实 Judge 或科学审核。 |

## Mac 复现

待独立复审后，在干净 Mac arm64 checkout 用 [README 的最短复现](README.md#最短复现) 逐条运行。候选目录下 `CANDIDATE.json` 的 `mac_validation_argv` 是精确参数数组。Mac 回交 bootstrap、四个 Docker 阶段、release check 的 JSON 与运行回执。Docker CLI context 和本机 learner socket 必须返回相同 daemon ID。Oracle replay 标签为 `oracle_output_reingest`。

候选摘要包含独立 commit、Git 状态、源树 SHA256、源码归档 SHA256、明确 allowlist 与检查收据。阶段 A 的原候选和本次源码检查使用不同目录。归档前后对比路径、文件长度、模式与摘要。
