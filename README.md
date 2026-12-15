# MDBX

语言：[简体中文](README.md) | [English](README.en.md)

这个目录包含 Monica MDBX 的 Rust workspace 和实现接入说明。

MDBX 是 Monica 的本地优先高级加密数据库核心。它为经过认证和版本化的 Collection、ObjectRecord 与二进制内容提供长期存储、类 Git 逻辑历史、同步冲突处理、快照恢复和 Tiga 安全策略。密码管理、网页收藏、邮件、Steam `mafile` 等属于可裁剪的领域 Adapter。

当前新建和升级后的文件统一为 **MDBX3**（`MDBX-3`，schema 17）。`MDBX-1`、`MDBX-1-DRAFT` 和 `MDBX-2` 可直接升级，无需中间客户端。见[兼容与迁移规范](docs/09-mdbx2-compatibility.zh-CN.md)。

本修订的 MDBX3 Runtime 预发布版本为 `3.0.0-alpha.1`。它写入 `MDBX-3`，并保留 `mdbx_ffi` namespace 与 Android `libmdbx_ffi.so` 文件名。客户端可通过新增的 `mdbx_runtime_manifest` 查询运行库、schema 和 ABI 身份；原有 bindings 与 build capability 接口保持不变。

Android 的单个 ELF SO 不能跨 ARM32、ARM64 和 x86_64 运行。MDBX3 正式构建会同时生成三个按 ABI 分发的薄包和一个兼容全量包；F-Droid/直接 APK 应使用多 APK variant，使每台设备只安装一个 SO。设计与资产结构见 `mdbx3-runtime-design/07-android-abi-distribution.zh-CN.md`。

**4ever And 4ever，4ever Monica**。新版本负责读取和升级旧库，保留用户数据和恢复材料。旧绑定兼容与文件迁移分别验证。升级后的库无需支持降级写回。

## Workspace 结构

- `crates/mdbx-core`
  - 核心领域类型。
- `crates/mdbx-crypto`
  - 加密、KDF、密钥材料处理。
- `crates/mdbx-sync`
  - 同步 payload 和 object payload 模型。
- `crates/mdbx-storage`
  - SQLite schema、vault 初始化、repo、搜索、快照、冲突、恢复、sync state。
- `crates/mdbx-ffi`
  - 基于 UniFFI 的通用跨语言边界，暴露 Vault、Collection Profile 和 ObjectRecord 操作；客户端特定 payload 语义仍由各领域 Adapter 负责。
- `crates/mdbx-cli`
  - 本地测试和开发用 CLI。
- crate-local `tests/`
  - 兼容性、crypto vector、并发、恢复场景跟随各 crate 放置。

## 从哪里开始

- **维护 Monica Android** 先查[应用调用路径、绑定差异与 Kotlin 示例](docs/android/README.zh-CN.md)，再查[构建、打包与接口参考](docs/android/MDBX2_ANDROID_INTEGRATION.zh-CN.md)。
- **开发新客户端** 按[客户端接入指南](CLIENT_INTEGRATION_GUIDE.zh-CN.md)完成首次打开、分页、授权、写入、重开和恢复。函数与错误见 [UniFFI 参考](crates/mdbx-ffi/README.zh-CN.md)。
- **修改核心或升级旧库** 查[文档索引](docs/README.zh-CN.md)、[兼容与迁移契约](docs/09-mdbx2-compatibility.zh-CN.md)和[运行库设计](mdbx3-runtime-design/README.md)。初版 SQL 和早期路线图用于追溯。

## 客户端支持等级

MDBX 支持需要明确标注：

- **只读支持**
  - 保证源库只读。`open_vault` 可能触发迁移或维护，源库预检用 `inspect_vault_migration`。需要浏览时使用已验证的只读路径或独立副本。
  - 显示文件夹、条目、附件元数据。
  - 不写表、不写 commit、不写 tombstone、不写 snapshot、不处理 conflict。
- **基础读写支持**
  - 创建和编辑条目、文件夹。
  - 正确维护 commit、object version、tombstone、snapshot、branch head、device head。
- **同步支持**
  - 合并 commit DAG，保留 tombstone，检测 conflict，安全应用 sync state。
- **完整 Monica 兼容支持**
  - 提供必备管理面板、诊断、快照结构预览、字段级历史、支持 MDBX 文件夹的新建/移动/复制流程。

完整清单见 `CLIENT_INTEGRATION_GUIDE.zh-CN.md`。

## 必备用户管理面板

完整客户端应该提供：

- MDBX 格式管理首页
- 数据库详情页
- 文件夹 / 结构管理
- 移动 / 复制目标选择
- 冲突管理
- 提交历史
- 快照
- 快照结构预览
- 诊断 / 维护
- 解锁与安全

点击“MDBX 格式管理”应该进入 MDBX 管理首页，不应该自动进入上次打开的某个数据库详情页。

普通用户界面不应该暴露 raw sync bundle、benchmark、底层 chunk 调试等开发者工具。这些工具可以放在开发者模式。

## 开发命令

在本目录执行：

```powershell
cargo test
```

本地开发 CLI：

```powershell
cargo run -p mdbx-cli -- --help
```

## 提交门禁

`master` 的 [CI](.github/workflows/ci.yml) 在 Linux、Rust 1.86.0 上运行四组任务。前三组覆盖格式与静态检查、测试和裁剪构建。第四组构建 `mdbx3-release` 动态库并核对[冻结的 MDBX2 绑定基线](crates/mdbx-ffi/abi/README.md)。下游新增符号和 Android 设备加载需要在客户端另行验证。

```text
cargo fmt --all -- --check
git diff --check <empty-tree> HEAD
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --no-fail-fast
cargo test -p mdbx-storage --no-default-features --features core
cargo check --workspace --all-targets
cargo check -p mdbx-cli --no-default-features --features core
cargo check -p mdbx-ffi --no-default-features
```

两项 `--no-default-features` 检查和 core profile 测试专门用于捕捉全 feature
构建会掩盖的裁剪构建破坏，不能因为 workspace 构建通过就跳过。

当前 `mdbx-cli` 是 Rust workspace 的开发/验证入口，已经覆盖：

- `init` / `unlock`
- project、entry、attachment 基础 CRUD
- `snapshot create/list/restore`
- `sync bundle/apply`
- `health`
- `capabilities` / `capabilities --json`
- `benchmark`
- `import-kdbx` / `export-kdbx`
- `import-kdbx-json` / `export-kdbx-json`

`import-kdbx` 读取 KDBX3/KDBX4，`export-kdbx` 写入使用 Argon2id 的 KDBX4。KDBX 密码仅从隐藏交互输入或 `--password-stdin` 获取；输出使用同目录临时文件发布，已有目标文件会被保留。`import-kdbx-json` / `export-kdbx-json` 继续提供原有 JSON 中间表示，命令和 feature 语义保持不变。配过解锁方式的 vault 在 CLI 普通操作中必须传入 `--unlock-password` 或 `--unlock-pin`；否则命令会拒绝继续，避免把生产写入静默降级到明文兼容路径。

`mdbx capabilities` 不打开 vault，报告当前二进制实际编译的 storage 与 sync 模块；`--json` 适合客户端安装检查。它只描述构建内容，不替代 Collection Adapter 注册、vault critical extension 检查或同步会话能力协商。

当前 CLI 还没有接入真实 FIDO/WebAuthn/security-key 交互，也没有生产级 session token / audit policy；硬件密钥在 storage core 中是 key material 抽象与策略测试，不应宣称为端到端硬件密钥客户端。

`mdbx-ffi` 提供通用 UniFFI 边界，适合非 Rust 客户端复用 MDBX 核心读写能力。它不是绕过 storage/repo 规则的低层 SQL 通道；新增跨端能力时应优先扩展 FFI facade，而不是让客户端直接写底层表。

导出方法、JSON payload 规则、binding 生成、iOS 打包注意事项和扩展规则见 `crates/mdbx-ffi/README.zh-CN.md`。

当前 Rust storage core 已验证的关键能力：

- 先只读检查并保留原格式备份。已认证的 MDBX2 在原凭据解锁并验证通过后升级；重复打开不会重复迁移。未知关键扩展阻止写入。
- Tiga2 将 Sky/Multi/Power 展开为版本化运行时策略，覆盖会话、显示、剪贴板、导出、附件、恢复、设备保证和审计。
- Tiga2 策略覆盖默认只能加强；精确降级例外、授权决定和审计事件进入同步，冲突采用更严格结果。
- 可写打开按迁移链升级到目标 schema。本修订为 17，接入时读取 `mdbx_runtime_manifest().current_schema_version`。旧弱覆盖与不合规解锁配置进入整改状态，不会突然锁死用户。
- snapshot 创建和恢复为原子操作；恢复会重建精确 active set、tags 和 attachment chunks，并为所有受影响对象记录统一 restore head 与 object version。
- CLI sync bundle 只使用 storage core 的标准 state payload 和 `SyncApplyRepo`，不再维护第二套直接 SQL apply 路径。

- snapshot 会携带并恢复 active `attachment_chunks`，旧 metadata-only snapshot 仍保持兼容。
- entry、project、attachment 已记录 `object_versions` 行快照，用于非快进三方合并。
- entry/project 不同字段并发修改会写入双 parent merge commit；同字段修改会产生 unresolved conflict。
- attachment 元数据可字段级合并；双方同时替换内容时会保留本地内容并生成 `content_hash` conflict。
- entry/project/attachment conflict resolution 已有 repo 写回 API；解决冲突会写 merge commit、更新对象 head、记录 object version，再标记 conflict resolved。attachment incoming-wins 不会在缺少本地内容材料时伪造远端内容。
- project、entry、attachment 的高风险用户可见 mutation 已包裹为原子事务，commit、对象行、head、object version 会一起成功或一起回滚。
- `project_tags` 已进入 sync state；新 payload 会携带每个 project 的完整 tag 集合，旧 payload 缺少 tag 字段时不会清空本地标签。用户可见 tag 修改应使用 tracked tag API；会话临时搜索索引不进入历史。
- 初始化 key epoch 使用 `mdbx-init-marker-v1` 随机 marker；配置或变更 unlock method 后会绑定 `mdbx-active-key-epoch-v1` active epoch wrapping。`rotate_key_epoch` 轮换活动密钥并保留旧 wrapper 供历史读取。同步顺序见 [UniFFI 接口](crates/mdbx-ffi/README.zh-CN.md)。
- 正式解锁后的新字段使用携带 epoch ID 的 `MDBXFE2` 外层 envelope；旧 `MDBXAE1` 密文继续读取，`field-key-epochs-v1` 关键扩展阻止旧 MDBX2 writer 覆盖新格式字段。

## 实现规则

除非正在修改 storage 层本身，否则客户端代码不要绕过 repo/storage API 直接写底层表。

兼容性和恢复能力属于实现要求，不是后续润色项。新增加密 envelope、表、索引、解锁方式和 Tiga 策略时，除非存在必须处理的关键安全问题，否则必须保持旧 vault 可读。

客户端代码不应该直接写：

- `commits`
- `commit_parents`
- `object_versions`
- `tombstones`
- `snapshots`
- `key_epochs`
- `conflicts`
- `device_heads`
- `branches`
- `project_tags`
- `tiga_policy_overrides`
- `tiga_policy_exceptions`
- `security_audit_events`

同库批量操作在限额内合成一个提交。超限拆批时记录分组身份和各批回执，每批单独提交。

Android 或其他客户端接入时，应通过 repo/storage API 处理 entry/project/attachment CRUD、tracked tag 修改和 conflict resolution。不要只更新 `conflicts.resolution`，也不要直接改 `project_tags` 后跳过 commit/sync state。

Monica for Android 的当前接入样板见 `docs/android/README.zh-CN.md`。

## 浏览历史与恢复条目

解锁后，`mdbx history list` 折叠同一 UTC 日内相邻不超过 15 分钟、同设备、同分支、同操作类型的连续保存。`--expanded` 展开连续编辑。两种视图都保留每次实际写入的 `commit_ids`。`--limit` 限制每页读取的原始提交数，范围为 1 到 100。用 `--cursor` 传入返回的 `next_cursor` 继续读取。跨页的同组记录需要客户端合并，`object_count` 只在当前页内去重。

`mdbx history usage` 统计保留版本数、对象数与加密快照字节数。`--entry <ID>` 限定条目。该值不含外部 Blob、索引和 WAL，不能视为可释放空间。

- `history show <commit>` 列出对象、操作、版本可用性和变更字段名。未知内容以 `other` 或 `payload` 表示。
- `history object <entry>` 列出该条目保留的版本。`history diff <entry> <from> <to>` 比较两个版本，输出字段名并隐藏字段值。
- `history restore <entry> <source> --expected-head <current> --operation-id <uuid> --field password` 对使用字面键 `password` 的载荷生成恢复提交。先验证 Adapter 的键名和编码，尤其是 Monica 的 `password_plain`。省略 `--field` 会恢复标题和内容。当前位置与策略由当前版本决定。提交前重新检查条目版本，原请求重试时复用同一个操作 ID。

UniFFI 客户端可调用 `list_history_activity`、`list_history_groups`、`describe_commit`、`list_object_history`、`compare_entry_revisions` 和 `restore_entry_content`。批量命令优先通过一次 `execute_write_operation` 提交。分批时用 `execute_grouped_write_operation`，为同一次操作保存一个 UUID 和每批的独立序号，重试时复用原序号与原命令。每批单独提交，列表按组显示，已成功的批次可通过回执确认。

## 兼容性检查

宣称完整支持前，客户端至少应该确认：

- 能打开 Monica 创建的 MDBX vault。
- 能创建嵌套文件夹，并把嵌套文件夹作为目标。
- 限额内的批量移动、复制、删除合成一次提交，分批操作可以追溯每批结果。
- tombstone 能防止删除对象被复活。
- 两个客户端读取同一 vault 数量一致。
- 能检测并展示冲突。
- 能创建快照，回滚快照需要二次确认。
- 诊断页能显示同步、健康、历史、tombstone、附件、dangling head 状态。
