# 来源迁移

只读基线为 `spatial-domain-001-r2-wallclock-easy-20261207`，没有独立项目 commit。REPORT、DELIVERY 和 2255 项源快照的固定 SHA256 随 [历史摘要](historical/source.json) 提供。开发机核对了快照列出的全部 2255 项字节数和 SHA256。该摘要逐项给出复制或改编文件的相对源路径和原始摘要。历史 Mac 路径映射保存在 `.private/source-locations.json`，仅供协调者核验。

| 原来源 | 目标 | 行为差异 |
|---|---|---|
| `scripts/fetch-spatial-inputs.py`、`evidence/data-provenance.json` | `examples/spatial-domain/data.lock.json`、`portable/runtime.py` | 29 项原站对象全部核验长度和 SHA256。缓存按摘要索引并重新读验，来源变更时明确失败。 |
| `scripts/prepare-spatial-inputs.py` | `examples/spatial-domain/prepare_inputs.py`、`portable/reproduce.py` | 路径参数化，支持私有确定性种子，新增 run manifest 封存和 task identity。donor 划分、筛选、空间邻接及标签语义来自原源。 |
| `delivery/spatial-domain` 的任务代码 | `examples/spatial-domain/task` | 指令、资源配置、reference、评分器和 verifier 的算法文件字节一致。Dockerfiles 的基础 digest 固定，pip 安装改为完整 wheel 哈希锁，verifier Dockerfile 改为显式 COPY。 |
| Mac `local_judge.py`、`docker_backend.py`、`probe.py` 与 `r2` | `portable/judge` | 保留 Mac controller 的 shell 沙箱、无 MCP/云工具、api 分离、Docker 限制、模型检查和以绝对时间为截止点的逻辑。移除未支持的 Linux launcher，路径来自可信封存、公开输入副本和本次 build receipt。新增 8 MiB RPC frame 上限、显式禁 fallback 与清理残留摘要。 |
| Mac `fixture.py`、`r2/judge_smoke.py`、`auth-only-preflight-r3` | `portable/judge/fixture.py`、`portable/auth/` | 保留实时 loopback Responses 和原位账户检查逻辑，改用候选本次镜像和锁定 Codex。Mac Seatbelt 规则仍禁止执行其他二进制和写入原位认证路径；候选不保存包含原位路径的 profile 文本，仅留其摘要。auth-only 用同构 app-server 配置播送模拟通知，限制方法、frame、整体超时及输出去敏。完整候选 fixture 待 Mac 重跑。 |
| Mac `image_audit.py` | `portable/images.py` | 从本次 docker build/inspect/save/export 重新校验实际 OCI 关系、基础层 DiffIDs、层摘要及合并根目录。拒绝未纳入审计的辅助文件系统层。使用固定路径与已知完整私有文件指纹的检查只涵盖可观察的导出内容。 |
| 历史 Harbor ingest 和验收脚本 | `portable/harbor_ingest.py`、`portable/acceptance.py` | Harbor 0.28.0 内按官方 CLI 启动，Nop/Oracle/ingest 串行。根据可信状态和字节 manifest 绑定输入、导入回执、输出与官方 reward。样本 replay 使用本次 Oracle 数据。 |
| 新工作流 | `portable/workflow.py`、`portable/live.py`、`scripts/workflow` | 通用领域配置、真实模型回执、Orca 和手动角色交接、阶段锁、显式 revision、独立评分和 hard 科学批准闸门。 |

历史已处理的问题包括 native learner 的断网边界、完整墙钟早期实现、独立 verifier 接线、真实本机认证、输出路径映射与官方 ingest 分数。候选不继承旧镜像 ID、可执行文件、认证、账号代理或历史题的隐藏数据。冻结任务的新 identity 由候选自己的文件、资源配置和种子 commitment 决定。

`.private/DO-NOT-PUBLISH-historical-acceptance.tar.gz` 保留完整历史验收记录包，10,224,586 bytes，SHA256 `2b8d8edb877ddf18fba0540ae7ad7d6ef9932a4947ee2eaf6aafff844e5903a1`。它是协调者查验原件的私有制品，不能随候选上传。历史原始矩阵和冻结科学接收大包仍由原只读来源管理。

## 阶段 B 修复

- Oracle、Nop、冻结输出 ingest 都保留原始 Harbor 0.28.0 trial、启动命令和摘要。判定同时核验实际 agent、配置、任务 checksum、目录、完成时间、有效 reward 和 trial/step exception。
- Reviewer 导入和 hard 归档复核完整原始 rollout 的线程独立性、请求与产物绑定。原始路径留在可信 run 记录，归档保存摘要及绑定字段。
- 评分器错误后可在保持原 Judge 和输出身份时重试，尝试按编号保留。科学变更仍走 revision。
- 启动器共享运行时根和解释器选择。Mac build、Harbor 与 learner 的 endpoint 使用同一 daemon 审计记录。

## v0.2.0 官方任务派生

该版本从无父发布根 `25d2c6c729c6c7ed4a9bfae56059cba024964b7c` 派生。空间域新模板位于 `tasks/life-sciences/biology/spatial-domain/`。原 `examples/spatial-domain/task/` 作为旧 7,200 秒离线模板保留。两者保留相同 29 项数据锁、生成算法、donor 切分、真值、参考求解器、私有评分器、四阈值和 1e-8 容差。新公开脚本保留解析和指标计算，移除了 query gate 常量和 grade 函数。官方测试入口改为严格检查二元 reward 后写入字面 0 或 1。官方测试镜像的依赖表增加 canary，工件父目录显式创建。

`portable/profiles.py` 固定 28,800/public 和 7,200/offline 两种定义。新配置、数据引用、封存、导出、镜像、官方评分及归档分别绑定 source 和 profile。 `portable/delivery.py` 复制冻结字节并以外部 SHA 做归档核验。 `portable/task_modes.py` 检查 0644/0755 标准执行视图。 `portable/harbor_observer.py` 为每次原生试验记录临时目录和实时容器/exec 证据，内存与 swap 合计值分别解释。

官方 26 检查、repo rubric consistency、README generator 和相对依赖固定于 `vendor/terminal-bench-science/`，并保留原许可证与官方文件锁。上游 commit `62f1ce929901a5bb2c44611d2f9125eed39e4ef9`，冻结补充摘要 `5186118baefe6966a7a63388dc6a59fa9326f229f509d2b0afab2c68a6bd7d3a`。Docker 官方 CI 未 pin Harbor，hosted 分支固定 0.24.0。本项目仍使用 0.28.0，当前 CI 兼容性为未运行。附录的 S1/E1–E4 对应科学准入、权限、版本记录、运行资源、临时目录和持续事件。

## 748 审阅修复

同一官方模板、Harbor 锁和科学数据下，R1–R6 修复 readiness 的信任根、已知公开数据泄漏范围、Harbor 工程观察门槛、原生 ATIF schema、通用官方检查和真实任务跨 owner 视图。R3 额外区分 JobConfig 2 和 TrialResult 1，并将实时公网控制绑定到认证 DNS 提供的两站四协议配对达到同一观察器窗口。G1 增加项目独立的每 run 网络命名空间与无模型检测入口。公网阶段只有在静态检查、原生验收、当前 run 的控制器回执和新网络命名空间探针都成立时才可进入。完整 Mac 动态、科学准入和正式模型的证据仍分别判定。
