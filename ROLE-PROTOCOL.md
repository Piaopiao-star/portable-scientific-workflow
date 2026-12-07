# 可信角色交接协议

Lead、Builder、Reviewer 与 run 控制器共享可信交接边界。Reviewer 收到含私有真值的科学证据包，只交给获授权的执行者。如通过远端模型或另一个工作区处理，须由操作者确保数据可使用。Judge 只接收 `public/` 与本次已审计的镜像，通过专门入口启动。

- Lead 写出检索问题、来源粒度、科学假设、验证与失败条件。每个 `sources.json` 条目至少含 HTTPS `url`、`retrieved_at`、`bytes`、`sha256`，对应实际取回内容。 `plan.md` 固定划分、防泄漏、语义、指标、门槛、公认等价解、错误示例、可行性与资源。
- Builder 先核对当前角色包。生成 `draft/task`、`private` 和手动核验记录时保留计划约束。 `handoff.md` 记录真值来源、许可证、构建上下文、测试路径和发现。 `scientific-controls.json` 含 `"status": "passed"` 以及足以复查的错误/合法等价控制结果。
- Reviewer 核验冻结计划、donor 或其他实验单位划分、数据权限、标签含义和缺失处理、科学控制、官方独立验证器、有效 Judge 失败模式、已知泄漏和结果局限。 `review.md` 写出逐项核查证据与理由。 `decision.json` 仅含 `task_identity` 和 `decision`，决议是 `approve`、`reject` 或 `rework`。
- 各角色在完成 turn 中写产物，再调用 `./scripts/workflow role-attest --request <request.json> --artifacts <产物目录>`，将命令打印的单行 JSON 作为该 turn 的最终回复。交回真实 rollout 和对应完成的 `turn_id`。可选 Orca launch 记录独立提供。凭据和原始运行日志不得包含于产物协议。导入器信任本机提供的原始证据来源，JSON 字段核验不是远程签名或反伪造证明。
- Reviewer 从新的 Codex 0.174.0 根线程开始，只用一轮完成评审。导入器从完整原始 rollout 的 `SessionMeta` 核验 root session ID、继承/附着字段和唯一开始/完成的 turn，并与本 run 中 Judge、Lead、Builder 及已使用 Reviewer 的线程比较。0.174.0 会省略为空的 fork 字段，无法识别的版本或缺少 root 证据会被拒绝。原始 rollout 和可选 launch 回执保留在可信主机，直到归档复核。归档重读原件，核对证据摘要、请求、决议、冻结任务和已接受的评分，然后去掉本机证据路径再写入归档。 [Codex 0.174.0 协议](https://github.com/openai/codex/blob/rust-v0.174.0/codex-rs/protocol/src/protocol.rs)
- Judge 输出冻结来自容器回收后的控制器。 `score` 另开 Harbor trial 用 byte-only ingest 上传输出，收集官方结果和独立验证器报表。角色手动导入没有途径代替独立评分或正式 Judge。

官方 profile 的角色包同时绑定固定上游、运行 profile、任务 taxonomy 和 seal。Builder 使用固定官方 generator 写 managed header，提交待冻结的任务字节和权威运行模式。用户保留作者字段，角色不得补造身份、履历或人类编写声明。已知联网标签泄漏的空间域示例仅用于工程复现，Reviewer 决议不改变其科学准入。

完整交付的 `tasks/` 和 `evidence/<run-id>/raw/` 各自保留用途和原始指纹。按外部可信 manifest SHA 验证归档。原生 Harbor job/ATIF、项目 Codex app-server JSON-RPC、独立 verifier 指标各按实际 producer 标注。原始轨迹不添加 canary，不改名冒充 ATIF。官方公网上的正式模型和官方质量/轨迹分析在当前候选中未执行。

### 官方静态与公网控制器入口

`workflow validate-official` 从本次封存任务独立运行固定 26 项及 rubric checker。检查结果及原始命令、脚本、日志摘要保留在本 run，控制器将结果摘要写入可信状态。官方空白作者恰好造成 7+1 项预期例外时，命令保留 exit 1 并报告 `user_author_draft`，工程结构可继续。 `accept`、`public-export` 与模型入口重核同一证据。任意 JSON 的 ready 字段不能推进状态。

`workflow fixture-public` 对本次审计镜像、实际公开视图和 Docker Engine 运行无模型探针。控制器绑定测量原件、policy 源和独立资源清理。只有已绑定记录及正式容器的第二次实时探针均满足时，`workflow judge` 才能准备 host-only 模型传输。实际模型时段仍独立计划。科学归档另需科学准入，已知泄漏和未审核来源均阻断。

## Reviewer 任务阶段

仍只配置四个角色。Reviewer 的 hard-review 保留原协议。官方科学准入使用同模型和工作量、另一条独立根线程，并从以下输入重新验证数据与网络适用范围。先取得本次冻结任务的实际独立 Judge、评分和工程证据，再审读科学准入，避免先审后才可收集校准的循环。

`scientific-review-export` 绑定封存来源、plan、config、实际 backend 和任务。Builder 在可信区封存 `authoring/evidence/admission/` 中的三类真实控制清单及对应原始文件。键分别是 `comparator`、`public_answer_recovery`、`scorer_sensitivity`，每个 JSON 含 `kind`、`status=completed`、`public_identity`、`truth_identity`、非空方法 `method` 和 `artifacts`，其中 artifacts 使用完整的任务内相对路径和已冻结 SHA256。所有原件须另外核查可发布范围，可信私有证据使用私有归档。

Reviewer 输出 `review.md` 和 `analysis.json`。后者绑定候选输入的 `context_sha256`、`outcome=approve|reject|rework`、实际 `calibration.judge` 与 `calibration.score` 摘要，以及三类 `controls` 的 `method`、相对输入 `evidence` 和 `conclusion=supported|failed|inconclusive`。批准若遗漏原始附件或有失败/未定控制，生产消费者拒绝。工作流核对独立 turn、输出、原件和技术证据后，才能分别确认科学有效性和已观察校准。已知 HumanPilot 风险在审读之前阻断。

`engineering-import-prepared` 是复现工程验收的来源种类。该命令以受信外部双摘要复核第二次 prepare，保留封存任务身份但新建工程 UUID。导入不产生角色记录、Judge 权限、科学评分或准入决议。工程轨迹的 `role_backed=false` 与动态证据来源 `live_controller` / `offline_synthetic` 是独立字段，实际无模型容器探针和离线 I/O 替身可得的技术结论不同。

## 冻结前公开风险与 Builder 阶段

Lead 可从 `examples/public-risk.template.json` 开始，填写目标类型、计分对象、`sources.json` 实际 SHA256、原站可见字段、公开答案恢复方法和绑定证据。盲预测、公开可复核重分析、其他明确目标、未定目标分别处理。没有可确定的实例摘要时保留空值与 pending。无预审证据的 `freeze-plan` 只产生 `plan_technical_draft`。前置 `workflow risk-review-export/import --scope plan` 使用全新独立 Reviewer 上下文，校实际来源、计划和网络 profile。如果 seed/public/scorer 实例到输入冻结时才确定，走 `--scope target` 重审该实例。旧 offline 决策不得沿用到新 public run。

`--scope target` 的角色包包括绑定封存身份的 `target-evidence.json`、题面和评分程序。来源重合而关系未证明时保持待定。确有证据的新目标可在 `recovery_scope` 对象中提交 `conclusion=independently_distinct_target`、`target_relation_sha256`、审读理由 `reason` 和引用的完整 `scorer_evidence`。原 HumanPilot 的公开恢复关系持续阻断。封存的私有计分真值不进入前置审读包。

官方 Builder 初次交接的 `scientific-controls.json` 写 `status=pending`，用于可信输入/实现交接。冻结、实际 build 和目标 preflight 完成后，用 `workflow controls-export` 取得同实例控制请求。在合适的独立 Builder turn 各执行一次错误与合法等价对照，写 `controls.json` 和原始附件，并执行 `workflow role-attest`。按真实 `controls-import --artifacts … --rollout … --turn-id …` 导入。正式 Judge 需要独立 risk 准入和同实例有效控制证据，不先要求 Judge 自己的校准成绩。
