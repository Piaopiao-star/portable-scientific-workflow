# 可移植科学工作流

> **私有开发预览**　产品源码基线为 `425d4b2`。最后真实 Mac A04 在 UID 1000 入口访问检查失败，425 仅通过离线与源码范围验证。请先读[当前验证状态和已知限制](PREVIEW-STATUS.zh.md)及[脱敏复现摘要](REPRODUCTION-SUMMARY.zh.md)。

这个候选用一个可信控制器把数据和计划冻结、任务实现、Harbor 验收、独立求解、官方评分及科学审核连接起来。默认配置采用固定 Terminal-Bench Science 规范。空间皮层示例可用于工程复现，其公开标签恢复实证阻断了联网任务的科学准入。Mac arm64 是首个端到端复现目标。Linux x86_64 可验证源码控制器、官方静态结构及独立的数据来源完整性，Intel Mac 及其他平台尚无端到端证据。

## 最短复现

Mac arm64 需要 Git、Bash 或兼容 shell、网络与运行在本机的 Docker Desktop（Linux arm64、cgroup v2、默认 seccomp、containerd image store）。Docker VM 应能容纳 8 GiB learner 加镜像构建和系统开销。Linux x86_64 使用 `linux-x86_64-source` 做源码和官方静态检查。新版两条端到端流程从 Mac 实机 bootstrap preflight 开始，Linux 在 Docker 运行边界前返回 exit 3。

```sh
set -e
./scripts/bootstrap --profile macos-arm64 --runtime-root .runtime
export PORTABLE_RUNTIME_ROOT="$PWD/.runtime"
./scripts/check --suite source --evidence evidence-local/source
mkdir -p .private
(umask 077 && .runtime/venv/bin/python -I -B -c 'import secrets; print(secrets.token_hex(16))' > .private/repro-seed.hex)
r() { ./scripts/reproduce --example spatial-domain --profile official-tbs-62f1ce92 --run-root runs/repro "$@"; }
./scripts/workflow preflight-dependencies --run runs/dependency-baseline --profile official-tbs-62f1ce92 > evidence-local/preflight-dependencies.stdout
# 验收者在 canary 启动前核依赖来源并在 run 外固定依赖批准摘要
: "${DEPENDENCY_SHA256:?需要独立固定的依赖批准摘要}"
./scripts/workflow preflight-bootstrap --run runs/bootstrap-preflight --profile official-tbs-62f1ce92 --dependency-run runs/dependency-baseline --dependency-sha256 "$DEPENDENCY_SHA256" > evidence-local/bootstrap-preflight.stdout
# 验收者核对 bootstrap 终态后在 run 外固定摘要，然后继续输入准备
: "${BOOTSTRAP_SHA256:?需要独立固定的 bootstrap preflight 摘要}"
r --phase prepare-inputs --seed-file .private/repro-seed.hex --bootstrap-run runs/bootstrap-preflight --bootstrap-sha256 "$BOOTSTRAP_SHA256"
./scripts/reproduce --example spatial-domain --profile official-tbs-62f1ce92 --run-root runs/repro-second-prepare --phase prepare-inputs --seed-file .private/repro-seed.hex --bootstrap-run runs/bootstrap-preflight --bootstrap-sha256 "$BOOTSTRAP_SHA256"
.runtime/venv/bin/python -I -B -c 'import json; from pathlib import Path; a,b=[json.loads(Path(f"runs/{n}/frozen/seal.json").read_text()) for n in ("repro","repro-second-prepare")]; assert all(a[k]==b[k] for k in ("task","private","hashes","data"))'
./scripts/workflow export-task --run runs/repro --output runs/repro-export
official_exit=0
r --phase official > evidence-local/official.stdout || official_exit=$?
test "$official_exit" -eq 1 && .runtime/venv/bin/python -I -B -c 'import json,sys; r=json.load(sys.stdin); assert r["status"]=="user_author_draft" and r["technical_structure"]=="passed_with_author_draft" and sum(c["exit"]==0 for c in r["raw_checks"])==24' < evidence-local/official.stdout || exit 1
r --phase helper
r --phase build
r --phase target-preflight --bootstrap-run runs/bootstrap-preflight --bootstrap-sha256 "$BOOTSTRAP_SHA256"
r --phase science-controls
r --phase fixture
r --phase public-boundary-fixture
r --phase baselines
r --phase frozen-output-ingest
r --phase comparator
r --phase comparator-ingest
./scripts/workflow archive --run runs/repro --delivery-root runs/repro-delivery > evidence-local/archive.stdout
official_sha=$(.runtime/venv/bin/python -I -B -c 'import json,sys; print(json.load(sys.stdin)["official_receipt_sha256"])' < evidence-local/official.stdout)
: "${A_ARCHIVE_SHA256:?从独立交付记录取 A 的归档 manifest SHA256}"
archive_sha=$A_ARCHIVE_SHA256
./scripts/workflow verify-archive --archive-root runs/repro-delivery --expected-manifest-sha256 "$archive_sha"
./scripts/check --suite release --evidence evidence-local/release
for candidate in dist/candidate-first dist/candidate-second; do
  ./scripts/package-release --version v0.2.0 --output "$candidate" --evidence-root evidence-local --repro-run-root runs/repro --official-receipt-sha256 "$official_sha" --delivery-archive-root runs/repro-delivery --delivery-manifest-sha256 "$archive_sha"
done
for asset in portable-scientific-workflow-v0.2.0.tar.gz CANDIDATE.json SHA256SUMS; do
  cmp "dist/candidate-first/$asset" "dist/candidate-second/$asset"
done
```

默认题目 profile 是 `official-tbs-62f1ce92`。旧离线题用 `--profile legacy-r2-7200-offline` 从全新 run 开始。已经封存的 run 拒绝不同 profile。Bootstrap 的参数选择宿主平台。官方草稿检查和通用流程的 `validate-official` 预期 exit 1，须核验 `RESULT.json` 显示 `user_author_draft`、`official_static_pass=false` 与 `technical_structure=passed_with_author_draft` 后才继续验收静态结构。其余失败留存原样输出并阻断。当前官方仓库、作者和发布状态在 [VALIDATION.md](VALIDATION.md)。

`prepare-inputs` 下载并核验 29 个固定原站对象，生成公开输入、独立私有真值及可信任务封存。回执 `example_preparation_inputs_v2` 标记 `science_controls=not_run`。本次目标 preflight 通过后，`science-controls` 独立执行并记录科学错误和合法等价控制。重复运行用新的 `--run-root`。可从私有路径传 `--seed-file` 固定 128 位十六进制种子。在同一锁和数值环境内，同一原站输入、种子重复生成相同内容。默认生成新种子并记录 commitment。新任务使用独立的 task identity，历史任务有自己的冻结摘要。

`helper` 校验固定 registry digest 的 Linux arm64 辅助镜像和本次 Docker engine。冷启动只拉取固定制品，已验证缓存透明记录。 `build` 从固定基础镜像和本次公开上下文重新构建，按本次镜像 ID 导出并审计各解码层和合并文件系统。可复用基础镜像缓存，每次重建候选的任务层。全新且经过审计的构建回执才允许后续阶段。 `fixture` 使用封闭网络与 loopback 的合成 Responses 测试真实 app-server 和容器边界。联网策略另由 `public-boundary-fixture` 测试，覆盖 API 停滞、两次工具调用共享截止时间、后代清理、聚合 OOM、输出超限、链接及认证协议。 `baselines` 依次运行 Harbor ALL lint、Oracle 和 Nop，核对 Harbor 0.28.0 实际 agent、任务 checksum、trial 目录、有效完成时间、`reward_valid=true`、trial/step 无异常，以及 Oracle=1、Nop=0。 `frozen-output-ingest` 另存本次 Oracle 的输出，以官方 Harbor trial 加项目适配器导入数据，核验导入前后字节和 reward=1。该路径不会执行模型或运行提交源码。

源码包发布入口要求独立 Git checkout 且状态干净。下载源码 tar 后可运行其余复现命令，打包时使用对应 commit 的干净 Git 副本。版本候选、校验和和源码包写到 `--output`。修复候选使用独立输出目录，旧版本包保留原处。

Mac 验收者在两条链外核验 bootstrap 的真实安装依赖清单、固定 marker 试验、非 root 模式、实际退出与清理，再固定 `BOOTSTRAP_SHA256`、源码、profile/backend、Engine 和操作者。运行时、镜像、Compose 或拓扑变化、过期、失败与残留会要求重做受影响验证。Bootstrap 不提供历史 live DNS pin。每条链围绕其新容器取得本次目标网络证据，正式 Judge 还会重新核 live 边界。

公开模式的路由观察在分类前保存两轮受限原件。Bootstrap 写当前运行的 `evidence/route-observations`。复核会在调用者的 `bootstrap-rechecks` 新建独立记录，绑定本次观察和旧的批准摘要，随私有归档验回。公开夹具和 Judge 写入本次保留的证据目录。重复工具观察使用固定头和逐帧压缩的原字节日志，归档同时核对物理和解压账目，沿用 24 GiB 完整交付预算。已执行阶段的回执和启动账本绑定各自新观察，不能用目标预检代替后续阶段的记录。失败仅保存已观察到的输出、错误和未执行项，原先缺失的窗口不可补写。支持单一可证物理 IPv4 默认出口和原有分流格式，也支持一组有限的双出口形式。后者要求无作用域的活跃 P2P 主路由、带接口作用域且具有已证直连网关的普通出口，以及八个规范 P2P 汇总前缀。公网具体例外只允许同一 P2P 下一跳的带作用域主机路由。分类在重算本机、peer、LAN、桥和保留地址后，逐段核对全表所有匹配动作，包含不同作用域的候选。未知动作、冲突、额外出口或观测不完整均会停止。

两种格式共用可信宿主 OS、控制器与 Docker 转运的前提。候选动作上界不要求供方签署转发保证或逐个查询发送方的接口作用域，也不作为公网可用或真实隔离的证据。已观察到的表外导流、保护目的可达或动态状态变化仍会阻断。

正式 Judge 的重复成功路由检查按原始字节追加到一个可离线核验的压缩记录，归档成员数不会随轮询次数增长。初始、审计及失败观察继续保留独立原件目录。

依赖批准在 canary 前完成。验收者核已固定源码、解释器发行包、锁定 wheel 及有效安装映射，以及本机受信 Docker、Compose、系统程序、加载上下文和共享缓存身份，再在 run 外保存 `dependency-baseline.json` 的摘要、适用候选、profile/backend、runtime 和 Engine。真实启动来源、逐进程 argv/退出和装载原件用于验证这份批准。短命子进程或共享缓存成员无法取得可归属证据时，保留原退出与清理结论并阻断验收。历史归档用封存的批准及原件重验。实时复用还核当前安装身份。

`preflight-dependencies` 记录本机 macOS 安装中 `/bin/bash`、`/bin/sh`、`/usr/bin/git`、`/usr/bin/uname` 的候选来源、用途、精确路径、节点和字节摘要。验收者须在外置台账核对本机系统安装来源、批准用途和这些精确身份，再固定摘要。有多个硬链接的同一普通可执行节点可以记录。来源待确认时停在依赖预检，路径、属主、链接数和自算摘要仅是观察。执行与实时复用比较已批准的路径、节点和内容，inode、链接数或用途变化须重新独审。历史验证只消费封存证据。项目安装和任务、私有、归档文件仍使用各自的严格链接规则。

同一外锚包含独立的最小恢复资格。验收者还应核实际 `/bin/ps`、控制器的 libproc、Docker 程序及其有限加载条件、批准的本机 Unix socket 和 Engine。每次 native attempt 只可回收本次 warden 启动实例关联的进程与本次 Engine 的精确对象。该资格在启动前固定，完整工作装载图缺失仍可使用已授权的清理。运行时若恢复程序、共享缓存、路径或端点变更，停止新恢复调用并保留未知状态及原因。

固定 canary 的 helper、镜像构建与三种文件视图由本次 bootstrap 的内部准备凭据绑定。内部模式归档仅供 frozen、export 和 archive 视图的 UID 1000 检查，正式交付仍使用完整 archive。依赖批准原件、原始 Docker 命令与各自的 stdout/stderr、退出状态以及受限容器清理凭据均可从 bootstrap 阶段的原件索引核对。只有完整 canary、收尾检查及终点拓扑复核成功后，验收者才可固定 `BOOTSTRAP_SHA256`。正式调用继续取得各自的 fresh 引用。

## 通用命令的工程验收入口

A 的两次 prepare 使用同一新私有种子。独立验收者核对 29 项固定来源回执与输入制备日志、私有与公开清单、逐项路径/模式/字节，以及 source、profile 和实际 backend。验收者在两个运行根以外固定第二次 prepare 的 `prepare.json` 与 `frozen/seal.json` 摘要，分别作为 `B_PREPARE_SHA256` 和 `B_SEAL_SHA256` 交给控制器。每条链产出归档后，验收者通过独立交付记录固定归档命令返回的 manifest SHA256。验证时从该记录输入，归档内部内容不能作为期望摘要的来源。

```sh
set -e
: "${B_PREPARE_SHA256:?需要独立固定的第二次 prepare 摘要}"
: "${B_SEAL_SHA256:?需要独立固定的第二次 seal 摘要}"
w() { phase=$1; shift; ./scripts/workflow "$phase" --run runs/engineering-B "$@"; }
w engineering-import-prepared --prepared-run runs/repro-second-prepare --prepare-receipt-sha256 "$B_PREPARE_SHA256" --prepared-seal-sha256 "$B_SEAL_SHA256"
b_official_exit=0
w validate-official > evidence-local/engineering-B-official.stdout || b_official_exit=$?
test "$b_official_exit" -eq 1 && .runtime/venv/bin/python -I -B -c 'import json,sys; r=json.load(sys.stdin); assert r["status"]=="user_author_draft" and r["technical_structure"]=="passed_with_author_draft" and sum(c["exit"]==0 for c in r["raw_checks"])==24' < evidence-local/engineering-B-official.stdout || exit 1
w prepare-helper --bootstrap-run runs/bootstrap-preflight --bootstrap-sha256 "$BOOTSTRAP_SHA256"
w build
w target-preflight --bootstrap-run runs/bootstrap-preflight --bootstrap-sha256 "$BOOTSTRAP_SHA256"
w accept
w public-export
w fixture-public
w oracle-output-ingest
w archive --delivery-root runs/engineering-B-delivery > evidence-local/engineering-B-archive.stdout
: "${B_ARCHIVE_SHA256:?从独立交付记录取 B 的归档 manifest SHA256}"
./scripts/workflow verify-archive --archive-root runs/engineering-B-delivery --expected-manifest-sha256 "$B_ARCHIVE_SHA256"
b_official_sha=$(.runtime/venv/bin/python -I -B -c 'import json,sys; print(json.load(sys.stdin)["official_receipt_sha256"])' < evidence-local/engineering-B-official.stdout)
for candidate in dist/candidate-workflow-first dist/candidate-workflow-second; do
  ./scripts/package-release --version v0.2.0 --output "$candidate" --evidence-root evidence-local --repro-run-root runs/engineering-B --official-receipt-sha256 "$b_official_sha" --delivery-archive-root runs/engineering-B-delivery --delivery-manifest-sha256 "$B_ARCHIVE_SHA256"
done
for asset in portable-scientific-workflow-v0.2.0.tar.gz CANDIDATE.json SHA256SUMS; do
  cmp "dist/candidate-workflow-first/$asset" "dist/candidate-workflow-second/$asset"
done
```

第二条链生成新 UUID，仅消费经过核验的制备输入和原 seal，工程阶段从零执行。私有真值限可信控制器。该入口不具备角色、Judge、评分、科学准入或正式 bench_output 权限。只在 A 对新 seed 计算一次固定 comparator 并走官方纯输出导入。验收记录如引用 A 的 comparator，须先逐项核对 task/scorer、public/data/private truth、source/profile/backend、预先冻结的选择、方法和输出摘要，并保留 A 的来源。B 的工程收据只涵盖 B 执行的阶段。

## 依赖、缓存和账号

[locks/upstream.json](locks/upstream.json) 保存官方渠道、制品 SHA256、版本和核查时间。Harbor 0.28.0、Codex 0.174.0 和 CPython 3.12.16 固定。准备、Harbor、科学镜像和 verifier 的 PyPI 脚本使用适用平台的完整精确版本和 wheel 哈希。哈希列表有多个上游制品时，由包管理器按本机 ABI 匹配。镜像基础层锁包含 OCI index、Linux arm64 manifest 与 config。基础环境的系统包以及镜像内置 pip 随基础镜像 digest 固定。Docker Desktop 作为 Mac 本机前置环境，由运行时探针验证功能与实际版本。

所有 `scripts/` 入口按 `--runtime-root`、`PORTABLE_RUNTIME_ROOT`、项目根下 `.runtime/` 的顺序选择运行时根。显式相对路径及环境变量中的相对路径以命令工作目录为准。路径含空格时应加引号。 `bootstrap` 安装环境时可使用锁定的独立 Python。完成安装后，A、B 和其他操作入口默认使用该根的 `venv/bin/python`，并以隔离模式加载当前项目。Harbor 预检逐项验证解释器入口、venv/base prefix、模块搜索路径和已装 Harbor。显式设置 `PORTABLE_BOOTSTRAP_PYTHON` 时，执行 Harbor 的入口仍要求同一已核运行时环境。安装前可用满足 3.12+ 的解释器运行无需 Harbor 的命令。运行时缺失或损坏时按错误提示运行 `bootstrap`。该根包含独立 Python、venv、Codex 和按摘要缓存的下载。 `bootstrap` 用缓存重新建 venv 并核验锁。数据缓存命中仍强制核验尺寸和摘要。上游对象不可读、尺寸变动、摘要不符时停止，错误包含原始 URL。只有明确处置损坏缓存后才重新取原站。

`bootstrap` 对 pip download、install 和 check 显式使用所选 runtime 内的 `pip-cache` 和该次创建的临时目录。它禁用 pip 版本检查与外部 pip 配置，保留固定索引、wheel 哈希与无索引安装约束。新 runtime 建立自己的缓存，复用同一 runtime 时仍重验 wheel 哈希。安装回执记录实际 argv 和 pip 输出中可识别的下载与缓存命中，宿主机完整写入集合未观测。

wheel 安装时由锁定 Python 脚本生成的 `venv/bin/__pycache__` 按实际文件封存。绑定会核验 wheel 原件、pip shebang 变换、脚本和缓存模式及完整字节码。正式启动前按同一规则重验，无法绑定来源、路径、类型或内容时停止相应阶段。

安装封存后，入口及上文使用该解释器的独立 Python 命令显式传入 `-B`。隔离启动的 Python 会忽略环境中的 `PYTHONDONTWRITEBYTECODE`，子进程也需要自己的 `-B`。依赖预检发现封存树增删或改写时停止。保留失败原件，在全新运行根复验。

例如可以为整组命令指定同一个含空格的运行时根。

```sh
export PORTABLE_RUNTIME_ROOT="$PWD/.runtime/mac arm64"
./scripts/bootstrap --profile macos-arm64
./scripts/check --suite source --evidence evidence-local/source
./scripts/reproduce --example spatial-domain --phase prepare-inputs --run-root runs/repro --bootstrap-run runs/bootstrap-preflight --bootstrap-sha256 "$BOOTSTRAP_SHA256"
```

安装不改全局 Python、登录状态、网络代理或共享 Docker daemon 设置。控制器在 learner 之外使用该机器已登录的 ChatGPT 账号，正式 Judge 的 `--auth-file` 指向本机原位账号文件。空白控制器工作目录、隔离 Codex home 和 macOS Seatbelt 策略延用历史设计。控制器内部只建立原位只读引用。learner 无账户文件、Docker socket、私有目录或家目录挂载。日志与产物默认保留于本机。打包无需登录，也不会调用真实 Judge。手动检查账户类型的命令只读账户状态，不开线程。

```sh
mkdir -p evidence-local
.runtime/venv/bin/python -B -m portable.auth.auth_preflight \
  --codex-bin .runtime/bin/codex --auth-file '<现有本机账号文件>' \
  --receipt evidence-local/auth-preflight.json
```

## 新领域和角色交接

```sh
./scripts/workflow init --config examples/domain.example.json --run runs/new-domain
./scripts/workflow role-export --role Lead --run runs/new-domain
```

官方配置声明领域、field、subfield、slug、科学问题、单句描述、tags、专家时间估计及固定 upstream SHA。示例配置只是起点。角色输入包在 `role-exports/`，`request.json` 绑定角色、版本、模型、时刻的输入清单、任务身份及产物文件名。读取包和 [ROLE-PROTOCOL.md](ROLE-PROTOCOL.md)，实际执行角色后通过 `role-import` 交回。Lead 和 Reviewer 固定 gpt-6-astra / ultra，Builder 和 Judge 固定 gpt-6.2-sol / high，provider 固定 openai。独立工程审计可单独记录，它不能替换 hard 科学 Reviewer。

| 角色 | 工作输入 | 要交回的科学产物 |
|---|---|---|
| Lead | 领域和问题 | `research.md`、`sources.json`、`plan.md` 和科学准入所需的 `public-risk.json` |
| Builder | 已冻结计划 | `handoff.md`、`scientific-controls.json`，并在可信工作区填充 `draft/task/` 与 `private/` |
| Judge | 指令、本次审计镜像、只读公开输入 | 独立容器产生 `submission/output/`；控制器产生线程、模型、用量、提交清单和隔离回执 |
| Reviewer | 完整冻结计划、任务、独立分数、真实 Judge/验收证据 | hard-review 的 `review.md`、`decision.json`，科学准入的 `review.md`、`analysis.json` |

手动模式中，将角色包交给本机或信任的执行者，在新的 Codex 会话中按指定模型实际运行。交回原始本机 rollout 的路径、完成 turn ID 和产物目录，导入器核验 session provider、实际 `turn_context.model` 与 `effort`、完成事件及线程独立性。它保留原始证据哈希和脱敏字段。未取得 launch 层的有效配置记为 `unknown`。原始 rollout 由操作者在可信本机读取和保存，不能使用自行拼写的 JSON 冒充真实会话。只有包导出时状态只表示已导出。

```sh
./scripts/workflow role-import --role Lead --run runs/new-domain \
  --request '<控制器导出的 request.json>' --artifacts '<角色产物目录>' \
  --rollout '<真实角色本机的 rollout.jsonl>' --turn-id '<完成的 Codex turn ID>'
./scripts/workflow risk-review-export --run runs/new-domain --scope plan
# 候选输入还未完全确定时可先冻结技术草稿，输入冻结后由独立 Reviewer 用 --scope target。
./scripts/workflow freeze-plan --run runs/new-domain
./scripts/workflow role-export --role Builder --run runs/new-domain
```

Orca 可选，通过 `--orca-cli` 指定 CLI，未指定时读取 `ORCA_CLI_COMMAND`，否则从 PATH 解析 `orca`。 `--orca-from` 使用当前协调者的 handle。角色导入可加 `--launch '<Orca worker-show --dispatch … --json --full 的本机输出>'`。校验已提供的 launch requested/effective 和同一真实会话的 turn。接管已有 Orca 会话时，空 launch 字段记录为 `unknown`，实际模型仍由原始 turn_context 核验。Orca 派发回执不会自动将科学阶段标为完成。

```sh
./scripts/workflow orca-dispatch --run runs/new-domain --role Builder \
  --orca-from '<本机协调者 handle>'
```

Builder 在自己的可信工作区编写标准 Harbor 任务。任务放在 `draft/task/`，导出到 `tasks/<domain>/<field>/<slug>/`。核心五项是 `task.toml`、`instruction.md`、`environment/`、`solution/` 与 `tests/`，另有 README 和 `authoring/`。普通文件 0644、两个入口 0755、目录 0755。普通 Python 文件交给解释器运行。准备时生成真实模式，冻结后 recheck 不修改。使用按摘要固定且与项目镜像/profile 合约兼容的基础镜像和依赖锁。私有真值和中间数据置于可信区，learner 镜像构建上下文仅含 `environment` 的显式文件。作者六项字段与两个可选引用字段留空，`[task].authors=[]`。Docker 镜像仍有真实 image ID 和 build receipt。固定官方 generator 生成 README managed header，正文保持 Difficulty、Reference solution、Verification 三节。作者补充材料及许可来源放 `authoring/`。导入 Builder 后再冻结并验收。

```sh
./scripts/workflow freeze-task --run runs/new-domain
./scripts/workflow validate-official --run runs/new-domain
./scripts/workflow prepare-helper --run runs/new-domain --bootstrap-run runs/bootstrap-preflight --bootstrap-sha256 "$BOOTSTRAP_SHA256"
./scripts/workflow build --run runs/new-domain
./scripts/workflow target-preflight --run runs/new-domain --bootstrap-run runs/bootstrap-preflight --bootstrap-sha256 "$BOOTSTRAP_SHA256"
./scripts/workflow controls-export --run runs/new-domain
# 完成同实例 Builder 控制并实际导入后，继续需科学准入的步骤。
./scripts/workflow accept --run runs/new-domain --runtime-root .runtime
./scripts/workflow public-export --run runs/new-domain
./scripts/workflow fixture-public --run runs/new-domain

# 正式 Judge 入口。正式 Judge 要求同 run 工程与公网边界证据，并在使用认证之前进行一次新鲜的 live 边界检查。
./scripts/workflow judge --run runs/new-domain --runtime-root .runtime --auth-file '<现有本机账号文件>'
./scripts/workflow score --run runs/new-domain --runtime-root .runtime
./scripts/workflow status --run runs/new-domain
```

Judge 使用新的空白 ephemeral 线程，`environments=[]`，禁止 provider fallback，仅声明隔离 `judge_shell`。控制器校验 thread/start 的 provider、model、effort 和协议实际行为，任何错误直接记录为未通过。正式评分只读取生成的 `output`，分数绑定原始试验回执、任务身份及输入输出字节。有效 reward=1 进入 easy，其他有效 reward 触发 hard。未完成、资源超限、模型错配或评分基础设施失败由独立状态表示。

hard 需要实际运行一个新 Reviewer 并附有效 approve。使用可核验的 Codex 0.174.0 独立根线程和该线程唯一一次完整 turn。原始 rollout 要保留到归档复核结束。可以手动导出/导入 Reviewer，也可用 Orca。科学可准入的 run 经 approve 后归入 `bench_output/`，有效 easy 归到 `easy/`。已知公开标签可恢复的示例只可导出本地未准入证据。reject/rework 保留结果并可通过显式 revision 返回 Builder 阶段，重新冻结、构建和验收。

```sh
./scripts/workflow role-export --role Reviewer --run runs/new-domain
./scripts/workflow archive --run runs/new-domain
./scripts/workflow revision --run runs/new-domain --reason '<返工理由>'
```

官方 profile 的科学准入使用 Reviewer 的独立 `scientific-admission` 阶段。先有本次冻结任务的实际模型及独立评分、科学控制、来源与工程证据，再导出审读输入。实际 Reviewer 在新根线程完成，科学阶段和 hard-review 分别核验；同一线程不可复用。已知 HumanPilot 恢复风险优先阻断，未知数据在缺审读或证据时为 pending。科学有效性、已观察校准、技术轴和官方提交流程分别记录。

```sh
./scripts/workflow scientific-review-export --run runs/new-domain
./scripts/workflow role-attest --request runs/new-domain/scientific-review-request/request.json --artifacts '<审读产物目录>'
./scripts/workflow scientific-review-import --run runs/new-domain --artifacts '<审读产物目录>' --rollout '<完整单轮Reviewer rollout>' --turn-id '<真实turn ID>'
```

## 文件、安全边界、错误恢复

| 目录或状态 | 用途 |
|---|---|
| `draft/`、`roles/`、`role-exports/` | 本机可信角色移交和任务草案 |
| `plan/`、`frozen/`、`private/` | 冻结计划、独立可信任务、私有数据和指纹。严格解析清单并拒绝符号链接、硬链接、特殊文件、同名/大小写冲突、路径越界 |
| `build/`、`acceptance/`、`public/` | 镜像构建和审计、官方验收、单独公开树 |
| `judge/`、`score-attempts/NNNN/` | 正式尝试和编号的独立评分。成功评分由受信状态指向。失败尝试保留原因与已生成的 Harbor 原始回执 |
| `revisions/`、`easy/`、`bench_output/` | 历史返工、已归档 easy、已获 Reviewer 通过的 hard |
| `evidence-local/`、`.runtime/`、`.private/`、`runs/`、`dist/` | Git 忽略目录，运行记录、私有数据及构建产物均保留本机 |

在 Mac 运行 Docker 阶段前，控制器比对当前 Docker CLI context 与本机 `unix://$HOME/.docker/run/docker.sock` 返回的 daemon ID。两者一致才继续。构建、Harbor Compose 和 learner 固定使用该本机 endpoint，并核对本次审计镜像回执记录的引擎 ID。可用 `docker info --format '{{.ID}}'` 和 `docker --host "unix://$HOME/.docker/run/docker.sock" info --format '{{.ID}}'` 核查当前配置。

官方 learner 配置为 28,800 秒完整墙钟及公开网络。旧 profile 为 7,200 秒及 offline。一次截止时间覆盖初始化 RPC、API 等待、模型思考、全部动态工具调用和封存校验。分配 4 CPU、聚合内存 8 GiB、swap 0、无 GPU，提交总量 1 GiB、公开输入至多 2 GiB。项目独立 runner 使用非 root、只读 rootfs 和公开挂载、capabilities 全丢弃；只挂载本次提交、输出别名和 scratch 可写。每次按唯一标签和精确容器 ID 回收，记录残留。验证器独立 120 秒、2 CPU、2 GiB。同一个 runtime 的 Oracle、Nop 和 ingest 通过锁串行执行。

合成 Engine fixture 用 Docker `network=none`。默认公网 fixture 使用本 run 专用 IPv4 TCP/UDP 命名空间，固定公共 resolver 独占 DNS 53，禁止 IPv6 和非公网目的。公网模型入口需要同 run 无模型证据及新建正式命名空间的实时验证。本候选尚未在 Mac 完成动态验收。项目 Judge 原轨迹是 Codex JSON-RPC JSONL，Harbor 原生轨迹和 job 按原格式保存。可用 `workflow native-analysis-input` 对真正的 Harbor 模型 trial 和 ATIF 文件核对外部摘要并生成本地 analyze argv，该命令不启动模型。模型 trial 与官方 LLM 质量/轨迹分析仍待实跑，认证原位使用。

Harbor 0.28.0 的原生 no-network 保留 DNS、ICMP 和本地 TCP 透明代理语义；sidecar 的 NET_ADMIN/NET_RAW 和缺少独立资源上限属于 Harbor 边界。主容器资源限制不涵盖宿主/控制器和 sidecar。Harbor 的内存上限和 MemorySwap 分别报告 RAM 与 RAM+swap 合计，实际使用未知时写 unknown。独立 runner 的 swap=0 与 Harbor 默认原生基线分开。每项 Harbor trial 使用 run-owned 临时目录并捕获存活期 Docker 事件，证据不足时保留 unknown。Docker Desktop 下配置的 storage_mb 以及提交字节门槛不构成实时磁盘 quota。镜像审计覆盖这次导出的可解码 tar 层、固定摘要和合并文件系统，并比对已知完整文件指纹。没有证明改写内容、片段、编码到其它文件的数据、第三方基础层信任与一切外部信息渠道均安全。

Linux 无 Docker 可用时 Docker 阶段返回 exit 3 和 `blocked`，使用新 Mac 环境运行同一命令验证。上游摘要故障先保留错误，按锁排查原站和缓存。受污染或中断的新任务运行保留证据，使用新 run 或显式 revision。只有程序完整回收后生成的提交清单可进入评分。若控制器被强制杀死，保留 `judge_running` 且不能路由，需在本机核查对应容器与日志后以新任务修订处理。

`score_invalid` 表示评分基础设施或结果校验失败。修复故障后再次执行同一条 `workflow score`。控制器复核任务封存、公开树、构建回执、原 Judge 完成记录和输出字节，再开新的评分尝试目录。原 Judge 线程、turn、资源预算和科学尝试次数保持一次，已归类的 run 会拒绝再次评分。需要改变数据、任务指令、评分器或科学门槛时执行显式 `revision`。它保留旧证据并返回 Builder 阶段，随后需要重新冻结与验收。

`archive --delivery-root <新目录>` 并列导出 `tasks/…` 与 `evidence/<run-id>/raw/…`，保留真实 submission 全树、运行脚本、最终回复、日志及原始模式。未完成/无效证据本地归档分别标识。跨电脑使用可信来源交付的 manifest SHA 执行：

```sh
./scripts/workflow verify-archive --archive-root '<交付根>' --expected-manifest-sha256 '<受信 SHA256>'
```

完整交付可能含真值、可泄题答案和运行原件，仅在受限本机保存。发布包使用明确 allowlist、Git 对象和 SHA256 验证，不含这些材料。官方模板和检查器附原 Apache 许可，项目新写代码不另行授予外部许可。[第三方声明](THIRD_PARTY.md)

## 空间域科学范围和历史证据

数据来自 [Maynard 等人的工作](https://doi.org/10.1038/s41593-020-00787-0)，固定 HumanPilot 提交与原始 S3 对象列在 [数据锁](examples/spatial-domain/data.lock.json)。三个 donor 分别用于训练、开发与查询，每个四切片，其中 held-out 结论只有一个 donor 的四切片。查询要预测七个语义层，开发 donor 使用合并的 L23，单纯将语义标签循环置换不是等价解。标注参考包括基因表达和组织形态，不能充当完全独立的组织学金标准，也不能推出跨队列、跨技术和跨领域泛化。新版坐标已实证可链接到公开标签。初始 4 小时专家估计是设计估计。新联网难度、科学有效性与人类作答耗时没有实测成功证据。[公开网络科学影响](PUBLIC-NETWORK-SCIENCE-IMPACT.md)数据和许可见 [THIRD_PARTY.md](THIRD_PARTY.md)。

历史实际唯一 Judge 的独立 Harbor reward=1，状态 easy，没有触发 hard 科学审核，也未进入 bench_output。冻结评分门槛仍为 Q≥0.55、F≥0.60、A≥0.35、F_min≥0.45，容差 1e-8。新复现对照不重跑历史 Judge。历史脱敏 usage、分数与原件哈希见 [historical/source.json](historical/source.json)。迁移差异与跑通范围见 [MIGRATION.md](MIGRATION.md) 和 [VALIDATION.md](VALIDATION.md)。
