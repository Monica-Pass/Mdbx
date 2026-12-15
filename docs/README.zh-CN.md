# MDBX 文档索引

[English](README.md) · [仓库首页](../README.md) · [客户端接入指南](../CLIENT_INTEGRATION_GUIDE.zh-CN.md) · [Monica Android 接入](android/README.zh-CN.md)

## 按任务查找

| 任务 | 先读 | 核对依据 |
| --- | --- | --- |
| 新客户端第一次打开、分页、保存和恢复 | [客户端接入指南](../CLIENT_INTEGRATION_GUIDE.zh-CN.md) | [UniFFI 边界](../crates/mdbx-ffi/README.zh-CN.md)与[集成测试](../crates/mdbx-ffi/tests/ffi_smoke.rs) |
| 在 Monica 增加功能或升级原生库 | [应用调用路径和版本差异](android/README.zh-CN.md) | [Kotlin 接口与打包](android/MDBX2_ANDROID_INTEGRATION.zh-CN.md)、目标应用的生成绑定和实际打包产物 |
| 修改格式、升级旧库或处理未知扩展 | [09 兼容与迁移](09-mdbx2-compatibility.zh-CN.md) | [迁移器](../crates/mdbx-storage/src/migration.rs)、[当前 schema](../crates/mdbx-storage/src/schema/)和[旧库夹具](../crates/mdbx-storage/tests/fixtures/) |
| 修改授权、解锁或数据披露 | [03 安全策略](03-security-spec.zh-CN.md)、[Glitter](TIGA-GLITTER.md)、[本地凭据使用租约](TIGA-CREDENTIAL-USE-LEASE.md) | [Tiga](../crates/mdbx-core/src/tiga/)与[安全接口](../crates/mdbx-ffi/src/security_facade.rs) |
| 新增领域类型或编辑旧数据 | [通用对象词汇](../CONTEXT.md)、[无损 JSON](LOSSLESS-JSON.md) | [对象接口](../crates/mdbx-ffi/src/object_facade.rs)、客户端 Adapter 的读写测试 |
| 修改同步、历史或恢复 | [02 存储与同步](02-storage-sync-spec.zh-CN.md)、[09 兼容与迁移](09-mdbx2-compatibility.zh-CN.md) | [同步接口](../crates/mdbx-ffi/src/sync_facade.rs)、[历史接口](../crates/mdbx-ffi/src/history_action_facade.rs)及[决策记录](adr/) |

## 版本与适用范围

**4ever And 4ever，4ever Monica**。新实现负责读取、保留并升级历史数据。遇到未知关键语义时停止写入，保留原件、密文和恢复材料。MDBX3 是运行库，当前写入格式为 `MDBX-3`，可直接升级 MDBX1 和 MDBX2。格式升级、内部 schema、Tiga 策略、业务 payload、同步协议和 UniFFI ABI 各自演进。具体版本取自目标构建和库检查结果。[运行库清单](../crates/mdbx-ffi/src/runtime_facade.rs)

[00 维护规则](00-agent-rules.zh-CN.md)说明如何处理冲突。01、02 保留初代产品和格式背景，后续补充条款按其标注的版本使用。03 的基础三档和 Glitter 专项契约各有适用范围。09 约束现行升级。API 可调用性由对应版本的导出、生成绑定及加载验证共同确定。发现实现与数据保护要求有差异时，保留失败样例并缩小可用范围。

## 历史与设计资料

- [01 产品目标](01-product-spec.zh-CN.md)、[04 早期路线图](04-roadmap-acceptance.zh-CN.md)、[05 RFC 组织方案](05-rfc-structure.zh-CN.md)、[06 初版 SQL](06-sqlite-schema-v1.zh-CN.md)、[07 任务拆分](07-low-end-model-task-breakdown.zh-CN.md)、[08 阶段计划](08-implementation-completion-plan.zh-CN.md)保留设计背景。旧任务顺序、DDL 和当时的完成状态仅用于追溯。
- [11 Monica Pass CLI 方案](11-monica-pass-cli-development.zh-CN.md)描述独立产品设想。本仓库开发工具见 [mdbx-cli](../crates/mdbx-cli/)。
- [MDBX3 运行库设计](../mdbx3-runtime-design/README.md)记录兼容目标和实施过程。[基准报告](benchmark-report.md)的结论限于报告中的构建、设备和数据集。
