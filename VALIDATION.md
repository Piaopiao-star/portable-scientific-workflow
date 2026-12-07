# v0.2.0 验证范围

发布候选绑定干净 Git 树、SHA256 源清单、tar 以及对应的执行记录。source 检查验证公开当前源码、历史 12 份固定科学/控制契约和 29 源对象锁。历史 2,255 项是原项目历史快照统计。原基线、旧 Mac 工程验收和新 profile 使用各自 task identity 与回执。

| 范围 | 状态或验收条件 |
|---|---|
| 官方结构 | 固定源原样运行 26 项检查及一项 repo rubric consistency。草稿仅允许六个作者 metadata 空值、任务作者镜像为空、README 履历缺失。命令 raw exit 1，完整官方通过 false |
| 科学 provenance | 三组 donor 固定划分，查询仅一 donor 四切片。参考标注与科学门槛沿用历史，保留合法等价和错误反例。结构不同的 comparator 先冻结验证选择，查询只做一次 |
| 科学 validity | 新公开查询输入可恢复公开标注，科学准入阻断。风险审计与 comparator 分开 |
| 作者 / 人类编写 / 提案 / 官方 review | 作者草稿，人工声明未提供，官方提案与 review 未提交 |
| 数据分发 | 原站锁支持本地准备，官方数据镜像与再分发未满足 |
| 新 Docker / 正式模型 | 新 Mac 复验待独立排期。正式公网控制器隔离未验证；模型试验和官方 LLM 轨迹分析未运行 |
| 官方 CI 兼容性 | `official_ci_compatibility=not_run` 和 `upstream_ci_resolution=docker_unpinned`。官方 hosted 分支的 0.24.0 与本项目 0.28.0 独立 |
| 发布状态 | `submission_ready=false`，`official_release_ready=false`。工具私有交付与示例科学准入独立 |

Mac 由可信操作者在新根按 README 执行，串行使用已有本机 Docker 和锁定依赖。沿用基础层或按摘要核验的下载缓存需要记录。严禁用旧项目镜像、种子或验收目录冒充新运行。题目目录的新 canonical 模式须配合实际非 root 容器读/执行和遍历证据。新 verifier 原生侧车的离线行为、存活期 cgroup、临时路径及真实 exec 事件特别核验。Docker 虚拟机与 sidecar 的资源单列，Docker Desktop 的 storage 仍没有实时 quota 证明。观察缺失不产生科学失败。

旧 c97 Mac 在 7,200 秒离线配置下完成工程复现并清理。曾有 24 份 Compose 临时配置写到运行根外。其 Harbor 基线 RAM 8/2 GiB，对应 RAM+swap 上限 16/4 GiB，实际 swap 用量未知。Oracle 底层 verifier exec 退出未知，原 Harbor 完成和 reward 保留。新版将三项证据分别收集。旧一次真实 Judge 的独立 reward=1、easy 和无 hard 审核结论不应用于新联网配置。
