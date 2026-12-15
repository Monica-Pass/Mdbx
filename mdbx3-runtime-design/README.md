# MDBX3 Runtime 设计目录

MDBX3 定义为第三代运行库，新建和升级后使用 `MDBX-3` 文件格式。Android 和 Linux 延用 `libmdbx_ffi.so`。原位替换的兼容范围以[冻结绑定基线](../crates/mdbx-ffi/abi/README.md)为准。应用采用额外导出或补丁时，先比对目标绑定和产物，并在每个目标 ABI 上验证加载与调用。见 [Monica 接入对照](../docs/android/README.zh-CN.md)。

早期设计和实施记录描述了沿用 MDBX-2 的阶段。当前格式以[兼容与迁移规范](../docs/09-mdbx2-compatibility.zh-CN.md)为准，旧 ABI 与文件写入代际分别验证。

## 冻结决策

1. 产品名称与运行库主版本为 MDBX3。
2. 新建和升级后的 `format_version` 统一为 `MDBX-3`。
3. MDBX1、MDBX1-DRAFT、MDBX2 均可直接升级至 MDBX3。
4. Android 应用内文件名、动态库名称和 UniFFI namespace 继续使用 `libmdbx_ffi.so` 与 `mdbx_ffi`。
5. MDBX3 SO 必须接受 MDBX2 生成的 bindings、参数、DTO、错误变体和调用顺序。
6. 新公开能力只能采用附加形式；既有函数、字段、枚举序号和返回语义保持稳定。
7. 体积优化只移除开发代码、重复实现和无法到达的代码，不移除已发布的用户能力。
8. Tiga、密钥管理、历史、同步、冲突、snapshot、附件和恢复属于完整构建的固定能力。

## 文件索引

| 文件 | 内容 |
|---|---|
| `SPEC.md` | 设计任务范围和完成条件 |
| `TODO.csv` | 任务状态事实文件 |
| `PROGRESS.md` | 调查证据、当前状态和恢复信息 |
| `01-drop-in-contract.zh-CN.md` | SO 原位替换、ABI、FFI 和数据库兼容契约 |
| `02-boundaries-and-decisions.zh-CN.md` | MDBX3 的限制、边界与设计决策 |
| `03-architecture-and-size.zh-CN.md` | 运行时结构、构建配置和体积控制 |
| `04-performance-and-experience.zh-CN.md` | 启动、读写、同步、内存和长操作体验 |
| `05-implementation-plan.zh-CN.md` | 分阶段实施顺序和提交边界 |
| `06-acceptance-matrix.zh-CN.md` | 兼容、ABI、安全、性能和发布验收矩阵 |
| `07-android-abi-distribution.zh-CN.md` | Android/F-Droid 单 ABI 薄包、全量包和跨架构边界 |
| `android-smoke/` | 只验证 APK linker、`libmdbx_ffi.so` basename 和 UniFFI contract 的最小 Android loader smoke 工程 |

## 规范优先级

本目录的实施记录和报告只描述对应修订。现行约束见[文档索引](../docs/README.zh-CN.md)和[兼容契约](../docs/09-mdbx2-compatibility.zh-CN.md)。接入时用目标源码、运行库清单、生成绑定及实际产物确认能力。正式发布前仍需完成真实设备与产品客户端验收。
