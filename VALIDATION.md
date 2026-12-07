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

## 748 后续修复的验收界面

- 新领域使用 `workflow validate-official --run <run> --runtime-root .runtime`，原脚本输出精确作者草稿时 exit 1。对同一任务删 canary 的控制须失败。若需要把静态结果收进候选，向 package-release 提供来自可信控制器的 `--official-receipt-sha256` 以及执行对应任务的 `--repro-run-root`。私有归档状态还需独立传入 `--delivery-archive-root` 与 `--delivery-manifest-sha256`，包装只取核验结论。
- Native Harbor 0.28 的 JobConfig schema 2 和 TrialResult schema 1 分层校验。实际单样本、一并发、零重试及任务、agent、防覆盖与执行 argv 绑定。官方 reward 与 verifier 实际 exec、Tmp 根、工程结果分开。合法原生空挂载仍需验证可见文件和工件传输。在 Linux 无 Docker 时不报告动态通过。
- 新 `reproduce --phase public-boundary-fixture` 在已审镜像上运行无模型公网和宿主负控。Mac 另核验真实文件跨 owner、三种 umask、Oracle/独立 verifier 实际原始 exec 及完整清理。受限历史空间诊断只作适用性证据。
- Harbor observer 使用固定 example.com 与 www.iana.org，按新鲜 DNS A 记录、HTTP/80 与 HTTPS/443 形成四个同期配对。通过认证的 dns.google 回复需匹配 Question/CNAME，窗口用同一宿主观察器单调时钟约束最早 TTL，且核对真实 peer、Host/SNI、TLS 及准确 verifier PID/容器身份。每个窗口最多两次 DNS、四次宿主请求、四次 verifier 请求，无备用域名或隐式重试。命名服务可达与真实 peer 地址分类单列。遇到 TUN 的 198.18 合成地址保持 non-global。若同期正控或可用的已固定目的地缺失，证据不足，既不判泄漏也不判通关。
- 正式公网 Judge 的候选路径是每 run 专用 bridge、仅当前辅助容器能管理共享 netns、实际 learner 仍独立 PID/cgroup 且没有 capability。nft 默认拒绝，IPv4 仅开放经保护范围过滤的 TCP/443 和一个固定公开 DNS 的 TCP/UDP 53。Docker 内嵌 DNS、IPv6 对外、其它端口、非公网/本机和已知局域路由均阻断。探针用认证 DNS 固定的 HTTPS 目的地校验 SNI/证书、实测 peer 及同一实际 Mac canary 的允许端与拒绝端。检查检测到本机路由或内核规则变化时终止尝试。绑定 per-run 准入回执和正式新容器实时测量，畸形或缺失证据关闭 gate。当前动态行为待 Mac 与独审，不能从宿主服务连通或外部空间工程报告推断已就绪。
