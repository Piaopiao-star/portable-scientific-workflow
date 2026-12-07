# v0.2.0 验证范围

发布候选绑定干净 Git 树、SHA256 源清单、tar 以及对应的执行记录。source 检查验证公开当前源码、历史 12 份固定科学/控制契约和 29 源对象锁。历史 2,255 项是原项目历史快照统计。原基线、旧 Mac 工程验收和新 profile 使用各自 task identity 与回执。

| 范围 | 状态或验收条件 |
|---|---|
| 官方结构 | 固定源原样运行 26 项检查及一项 repo rubric consistency。草稿仅允许六个作者 metadata 空值、任务作者镜像为空、README 履历缺失。命令 raw exit 1，完整官方通过 false |
| 科学 provenance | 三组 donor 固定划分，查询仅一 donor 四切片。参考标注与科学门槛沿用历史，保留合法等价和错误反例。结构不同的 comparator 先冻结验证选择，查询只做一次 |
| 科学 validity | 新公开查询输入可恢复公开标注，科学准入阻断。风险审计与 comparator 分开 |
| 作者 / 人类编写 / 提案 / 官方 review | 作者草稿，人工声明未提供，官方提案与 review 未提交 |
| 数据分发 | 原站锁支持本地准备，官方数据镜像与再分发未满足 |
| 新 Docker / 正式模型 | 新 Mac 复验待独立排期。正式公网控制器隔离与 Mac 动态适用性未验证；模型试验和官方 LLM 轨迹分析未运行 |
| 官方 CI 兼容性 | `official_ci_compatibility=not_run` 和 `upstream_ci_resolution=docker_unpinned`。官方 hosted 分支的 0.24.0 与本项目 0.28.0 独立 |
| 发布状态 | `submission_ready=false`，`official_release_ready=false`。工具私有交付与示例科学准入独立 |

Mac 由可信操作者在新根按 README 执行，串行使用已有本机 Docker 和锁定依赖。沿用基础层或按摘要核验的下载缓存需要记录。严禁用旧项目镜像、种子或验收目录冒充新运行。题目目录的新 canonical 模式须配合实际非 root 容器读/执行和遍历证据。新 verifier 原生侧车的离线行为、存活期 cgroup、临时路径及真实 exec 事件特别核验。Docker 虚拟机与 sidecar 的资源单列，Docker Desktop 的 storage 仍没有实时 quota 证明。观察缺失不产生科学失败。

旧 c97 Mac 在 7,200 秒离线配置下完成工程复现并清理。曾有 24 份 Compose 临时配置写到运行根外。其 Harbor 基线 RAM 8/2 GiB，对应 RAM+swap 上限 16/4 GiB，实际 swap 用量未知。Oracle 底层 verifier exec 退出未知，原 Harbor 完成和 reward 保留。新版将三项证据分别收集。旧一次真实 Judge 的独立 reward=1、easy 和无 hard 审核结论不应用于新联网配置。

## 748 后续修复的验收界面

- 新领域使用 `workflow validate-official --run <run> --runtime-root .runtime`，原脚本输出精确作者草稿时 exit 1。对同一任务删 canary 的控制须失败。若需要把静态结果收进候选，向 package-release 提供来自可信控制器的 `--official-receipt-sha256` 以及执行对应任务的 `--repro-run-root`。私有归档状态还需独立传入 `--delivery-archive-root` 与 `--delivery-manifest-sha256`，包装只取核验结论。
- Native Harbor 0.28 的 JobConfig schema 2 和 TrialResult schema 1 分层校验。实际单样本、一并发、零重试及任务、agent、防覆盖与执行 argv 绑定。官方 reward 与 verifier 实际 exec、Tmp 根、工程结果分开。合法原生空挂载仍需验证可见文件和工件传输。在 Linux 无 Docker 时不报告动态通过。
- 新 `reproduce --phase public-boundary-fixture` 在已审镜像上运行无模型公网和宿主负控。Mac 另核验真实文件跨 owner、三种 umask、Oracle/独立 verifier 实际原始 exec 及完整清理。受限历史空间诊断只作适用性证据。
- Harbor observer 使用固定 example.com 与 www.iana.org，按新鲜 DNS A 记录、HTTP/80 与 HTTPS/443 形成四个同期配对。通过认证的 dns.google 回复需匹配 Question/CNAME，窗口用同一宿主观察器单调时钟约束最早 TTL，且核对真实 peer、Host/SNI、TLS 及准确 verifier PID/容器身份。每个窗口最多两次 DNS、四次宿主请求、四次 verifier 请求，无备用域名或隐式重试。命名服务可达与真实 peer 地址分类单列。遇到 TUN 的 198.18 合成地址保持 non-global。若同期正控或可用的已固定目的地缺失，证据不足，既不判泄漏也不判通关。
- 正式公网 Judge 的 backend 是每 run 专用 bridge 和共享 netns 的 IPv4 TCP/UDP，固定公共 resolver 独占目的端口 53，无公开入站监听与 IPv6 路径。所有保留/metadata/宿主地址/别名/point-to-point peer/LAN/bridge 拒绝先于通用允许。用 ifconfig 与 netstat 复核具体接口、受保护前缀及 split-default transit。观察器多次读取、比较规范化快照，路由变化或无法分类失效。有界采样存在间隔，由内核 nft 对目的地址持续实施策略。控制器先核实初始 nft 语义和顺序，再以实测规则指纹复核。
- G1 在实际 learner 验域名解析、按新鲜认证 DNS 固定 IP 的 HTTP 与 HTTPS、额外的固定 resolver TCP DNS、同窗口真实宿主 canary 及其余私网负控。相同观察器从认证 DNS 获取到实际终点 main 确认执行 UTC/单调时钟期限检查。剩余租约装不下计划时直接留证阻断，结束等于或晚于最短 TTL 不通过。无备用域名、重置 TTL 或隐式重试。源空间 r4 短残余 TTL 导致缺证的原始报告只作工程适用性参考。本项目 Mac 确实连通和安全的范围由本次动态结果决定。
- 官方运行、静态、网络和归档各技术轴从受信 controller 阶段原件重验。cold helper、真实 Engine、实际运行来源及 optional 私有交付摘要独立绑定。外置归档摘要通过可信操作者输出固定，本地记录无法替代签名。本机可信操作者和控制器路径在威胁边界之外。四技术轴通过不会产生科学或官方提交流程的声明。
- Reviewer 科学准入是独立阶段，保留冻结研究来源、科学控制、真实 Judge/评分、Review turn 与具体证据指向。未知 pending、已知恢复 blocked 和真实审读结论分列。科学有效性与校准分别判定。已有示例阻断不受 Reviewer 决议影响。
- 使用同一个新私有 seed 重新 prepare 两次，逐项对比 task/private/hashes/data。固定 comparator 在需要新 seed 的官方当次任务上按原方法执行一次，再独立纯 output ingest。复用只允许 data/truth/selection/output 字节等价的证据，历史 0 不映射到新种子或新官方运行。

## d165 独审修复的验收重点

| 项 | 本轮新增约束与证据 |
|---|---|
| D1 | 按锁定 Harbor 0.28.0 的 learner/verifier content hash 核原生角色上下文及实际选用的 Compose 项目。归档实际生成的 Compose、配置渲染和执行指令，核对角色、任务、Engine、解析到的镜像 ID、原始 OCI config 与有序 DiffID。独立 verifier 的构建输入来自测试上下文，经过核验的测试传输视图另列。 |
| D2 | 归档重读并重新分类两次初始与两次末端宿主路由样本、实际 bridge、Engine 与 namespace。以原件推导强制保护集合和有序规则，自洽但遗漏保留区、真实地址或 bridge 的摘要不会通过。 |
| D3 | 在同宿主时间域记录认证 DNS 原响应、开始/实际请求/末端 main 观察的 UTC 和单调时钟。容器单调钟只在该容器内验证经过时间。配对完整且末端严格早于最短 TTL 才能生效。 |
| D4 | 所有离线 I/O 替身带 `offline_synthetic` 来源，动态轴最多 `fixture_only`。仅在真实 Docker、观测和清理均通过时，无模型工程 fixture 可产生动态工程证据。 |
| D5 | 直接 LAN/bridge、接口地址与 P2P peer、保留区优先拒绝。物理出口需有唯一可证 on-link 网关，普通、未限定作用域的静态公网主机路由可沿该网关转运。TUN 转运仅接受稳定、活跃且带对端的 P2P 接口、匹配 ifindex 的 link#、无重叠同一网关的完整二分/四分组合。未知、非规范前缀、多 default、冲突、无法核验的静态或 scoped TUN 及运行时变化均停止，记录不支持的具体理由。 |
| H1 | 用新根、同 seed 的第二次 prepare 和运行根以外的双摘要创建新的工程 UUID，原 seal 字节保留。两链独立验实际 build、Oracle/Nop/纯输出 replay、G1、归档与打包。B 不继承 A 工程通过，无角色或科学归档权限。 |

Mac 以 [README 的两个公开入口](README.md#通用命令的工程验收入口) 和候选中 `mac_validation_argv`、`mac_engineering_validation_argv` 为准。任一非作者静态诊断、资源不符、实际 role/Engine/构建配置身份不符、网络证据不足、输出不符或清理残留应停止推进并保留前置通过及实际退出码。作者诊断保留原始 exit 1。每条链分别在运行根以外固定归档摘要再验证，重打同一包比对字节。root staging 转 UID 1000 用 022、027、077，保留坏模式负例；工程过程不得把历史 tar 的模式覆盖为本次执行模式。Docker Desktop 动态结果、当前机器 TUN 适用性、新 seed comparator/ingest 与实际跨 owner 模式均待新 Mac 验收。

## 13c 独审增量

- 原生 Compose 收录按序原件、非敏感插值、实际 renderer 和 Engine，重放固定 Harbor 合同使用的有限 merge。把运行身份和渲染后的资源、权限、用户、命令、网络与 OCI/inspect 核为同一链。未覆盖的 Compose 字段或外部 task Compose 拒绝。
- A 和 B 均使用外部固定的基础设施 preflight，实际目标独立重验权限和 live 边界。只有 `prepare-inputs` 可以作为新版本的 H1 无环输入。原始科学控制、评分、工程基线各自按阶段记录。Mac 真实无科学 canary 验证固定 Harbor 调用、资源、精确模式、live 拓扑、退出和清理，也运行一段 loopback no-model Judge 工具通路。
- Docker Desktop 与 Compose 的解析后程序、实际 installed wheel/Python 文件、真实加载的 agent、宿主进程 native loader 搜索上下文与可归属镜像需有证据。Mac 的签名/加载器若无法交出完整可核观察，结果暂不具备动态准入。测试中的替身不生成真实动态通过。
- 原生 launch 失败保留真实退出、控制器阶段与有效官方 reward 的区别。归档重验模式来源、实际运行前置证据和残留；历史来源清单缺项明确标 unknown。明确运行、准备与有界清理的不同时间窗。I02 所依赖的十题自定义提前计时接线不适用当前原生 Harbor 路径；I04 selector/本机库与 G3 正常返回内部失败是本项目防回归控制。

## 7a4 独审增量

| 项目 | 实现与证据范围 |
|---|---|
| K1 | 固定 canary 的真实公开入口和无模型 controller fixture 使用每 run 生成的匿名私有哨兵，公开树仍只有 marker。离线集成实际进入原生 Harbor launcher，替换外部 I/O 时保留 synthetic 来源。 |
| K2 | canary 执行前外置固定批准依赖。每个实际加载文件与新进程按来源、解析后路径、内容、argv、启动实例和装载原件核验。实时复用与历史归档共享证据判定。实际 Darwin 采集、共享缓存与 Docker/Compose 短命启动链需由 Mac 原件验证。 |
| K3 | 主异常、原生 child exit、loader 分类、观察原件和两类清理各自保留。未确认所有者或 Engine 清理便阻断下一阶段。缺载入证据时不可写成科学失败。 |
| K4 | 已知公开输入能恢复计分目标的原问题持续阻断。仅重用来源时审查实例目标、公开字段和 scorer 的具体关系，独立前置 Reviewer 需要核绑定的实例证据。 |

## 0f2 独审增量

- L1 两条 Mac 流程默认使用 bootstrap 生成的项目 venv，受信依赖回执含实际入口、prefix 和搜索路径。公开命令支持空格路径，未装 Harbor 或运行在 base Python 时拒绝原生预检。
- L2 从批准来源、任务/阶段和同一 attempt 路径重建两级完整启动参数，核实际 Python 及 owner 自报 argv 和原始启动记录。历史验证只读取封存原件。
- L3 收尾观察、清理索引及记录发布期间的取消单独保存。真实先前子退出与已知清理证据保持，收尾会继续尝试保存原件并按原主因失败。
- L4 已知评分核心末尾只追加未引用的无求值声明时，已知公开恢复关系继续阻断。可能有操作性变化或不同目标的实例须走独立范围审读。

## ec18 独审增量

- M1 受控操作中的 `SystemExit(0/None)` 被规范成失败退出，原始类型、代码、真实子退出与清理分开保存。公开 `--help` 保留退出 0。
- M2 最小恢复资格随外置依赖批准进入两个公开入口，绑定有范围的当前启动实例、指定程序、限定加载条件和本机 Engine。历史归档重验原件，无需访问审阅机当前安装。实际 Darwin helper/loader 和 Engine 验收待 Mac。完整工作装载图仍经事后准入检查。

## a9d9 独审增量

- N1 的两个本地进程测试显式传入一次性的离线 fixture，限本次匿名 warden 的子进程和会话。Linux 和 Darwin 各自使用已有的系统启动实例读取与原生 `ps`。无资格、旧启动实例和企图以 fixture 进入正式路径的调用均拒绝。当前源码回归结果只代表执行平台，Darwin 复测由独审者完成。

## Mac 首次 A01

- 5158473 的 A01 安装了 120 个锁定 wheel，随后因入口目录的生成字节码无法进入安装清单而退出 1。其余 42 阶段未运行。旧 pip 报告 117 个共享缓存命中与 3 个下载，缓存外写入集合未知。
- 生成脚本和字节码由固定 wheel、安装器及对应编译器验证并封存。新 runtime 的三个 pip 命令显式用局部缓存。Mac 现场复验与后续阶段以新候选的实际运行证据为准。
