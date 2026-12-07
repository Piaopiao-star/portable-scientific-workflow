# Codex 0.174.0 协议依据

本机二进制为 macOS arm64，SHA256 `5a636cfee64f3f39399a37ba9808fdeb737c6d90c5534dfa90deab7b8b9126c7`。在全新空 HOME 和 CODEX_HOME 中运行该二进制的 `app-server generate-json-schema --experimental`，保留 12 个相关原始 schema。四个方向的 schema 生成 [固定方法目录](method-directory.json)，其 SHA256 是 `2dede944f6ceacfcae9a6f2fe74d6672839f8a9aa7931c82e47a3ca73eac7d93`。目录包含 87 个服务端通知、10 个服务端请求、191 个客户端请求和 1 个客户端通知。目录只用于脱敏标记，准入由三个方法的独立白名单决定。

官方 annotated tag `rust-v0.174.0` 对应 commit `2d42293d1d32079068f1e4ed8aa70fdbf146ec01`。按 tag 和 commit 取回的源码摘要逐文件一致。记录了 tag 元数据和 [源码 SHA256](official-source-sha256.tsv)。

| 准入方法 | 固定版本的触发语义 |
|---|---|
| `configWarning` | stdio 连接完成 initialize 后的初始化通知调用会发送启动配置提醒。接收端丢弃提醒内容。 [消息分发](https://github.com/openai/codex/blob/2d42293d1d32079068f1e4ed8aa70fdbf146ec01/codex-rs/app-server/src/message_processor.rs#L879-L886) · [启动提醒](https://github.com/openai/codex/blob/2d42293d1d32079068f1e4ed8aa70fdbf146ec01/codex-rs/app-server/src/startup_warnings.rs#L15-L28) |
| `remoteControl/status/changed` | 初始化状态转换时，本地事件循环向该新连接发送当前状态快照。观察这条通知不执行远控动作。预检仍只监听 stdio。 [初始化状态快照](https://github.com/openai/codex/blob/2d42293d1d32079068f1e4ed8aa70fdbf146ec01/codex-rs/app-server/src/lib.rs#L1302-L1323) |
| `account/updated` | 连接初始化触发账户路由状态检测。同一认证身份的路由状态就绪时，服务器可向初始化中的连接报告账户状态。预检完全忽略通知内容，账户判断仅来自相应 ID 的 `account/read` 响应。 [连接初始化](https://github.com/openai/codex/blob/2d42293d1d32079068f1e4ed8aa70fdbf146ec01/codex-rs/app-server/src/message_processor.rs#L888-L904) · [账户路由通知](https://github.com/openai/codex/blob/2d42293d1d32079068f1e4ed8aa70fdbf146ec01/codex-rs/app-server/src/request_processors/account_processor/workspace_routing.rs#L234-L261) |

三个方法均属于生成的 [ServerNotification schema](generated/ServerNotification.json)，其对应分支要求 method 和 params。预检拒绝任何带有 id 字段的消息方法（包括 `id:null`），也拒绝带有 result/error 的方法信封及白名单之外的任何方法。包括已知但泛化的 `warning`、OAuth 进度、认证刷新请求、模型、线程、turn 和工具方法，均无兼容例外。

官方 schema 将 `refreshToken=true` 定义为主动刷新请求。本入口固定发送 false。账户路由缓存未命中时，固定版本可发送 backend accounts check，并可能进入上游内部恢复分支。r3 使用正式可信控制器的 seatbelt，允许该网络路径，并保留针对原位认证文件及临时别名的写入限制。独立的 auth-only 截止时间仍为 8 秒。旧真实 r2 回执记录到一条 `remoteControl/status/changed` 通知和一次泛化的 `rpc_error`，原因不可从旧回执判定。 [请求 schema](generated/v2/GetAccountParams.json) · [账户响应入口](https://github.com/openai/codex/blob/2d42293d1d32079068f1e4ed8aa70fdbf146ec01/codex-rs/app-server/src/request_processors/account_processor/workspace_routing.rs#L263-L289) · [缓存与路由请求](https://github.com/openai/codex/blob/2d42293d1d32079068f1e4ed8aa70fdbf146ec01/codex-rs/app-server/src/request_processors/account_processor/workspace_routing.rs#L413-L486)

错误 code 仅保留有符号 64 位整数，与固定版本 JSON-RPC 类型一致。固定版本在 `-32600` 时为服务关闭分支设置结构化 `serverShuttingDown`，并在 `account/read` 的政府工作区分支设置结构化 `governmentWorkspaceRequired`。仅当 method 阶段、code 与这些结构化值满足对应条件时写入该白名单 reason。错误文本、附带字段和其他原因全部舍弃，未知 reason 固定写作 `unknown`。分类不根据 code 推断认证过期或网络故障。 [固定错误码](https://github.com/openai/codex/blob/2d42293d1d32079068f1e4ed8aa70fdbf146ec01/codex-rs/app-server/src/error_code.rs#L1-L36) · [账户错误分支](https://github.com/openai/codex/blob/2d42293d1d32079068f1e4ed8aa70fdbf146ec01/codex-rs/app-server/src/request_processors/account_processor/workspace_routing.rs#L263-L284)
