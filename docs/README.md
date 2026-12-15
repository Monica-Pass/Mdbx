# MDBX documentation

[简体中文](README.zh-CN.md) · [Repository](../README.en.md) · [Client integration](../CLIENT_INTEGRATION_GUIDE.md) · [Monica Android](android/README.md)

## Choose a task

| Task | Contract and implementation |
| --- | --- |
| Open, read, edit or recover a vault | [Client guide](../CLIENT_INTEGRATION_GUIDE.md), [UniFFI reference](../crates/mdbx-ffi/README.md), [facade tests](../crates/mdbx-ffi/tests/ffi_smoke.rs) |
| Upgrade an Android client | [Monica call paths and binding differences](android/README.md), [ABI baseline](../crates/mdbx-ffi/abi/README.md), generated bindings and packaged libraries |
| Change the file format or migrate old vaults | [09 compatibility](09-mdbx2-compatibility.md), [migrations](../crates/mdbx-storage/src/migration.rs), [schema](../crates/mdbx-storage/src/schema/), [fixtures](../crates/mdbx-storage/tests/fixtures/) |
| Change authorization or disclosure | [03 security](03-security-spec.md), [Glitter](TIGA-GLITTER.md), [credential-use leases](TIGA-CREDENTIAL-USE-LEASE.md), [Tiga](../crates/mdbx-core/src/tiga/) |
| Implement an Adapter | [Domain vocabulary](../CONTEXT.md), [lossless JSON](LOSSLESS-JSON.md), [object facade](../crates/mdbx-ffi/src/object_facade.rs) |
| Review sync or recovery | [02 storage and sync](02-storage-sync-spec.md), [09 compatibility](09-mdbx2-compatibility.md), [sync](../crates/mdbx-ffi/src/sync_facade.rs), [history](../crates/mdbx-ffi/src/history_action_facade.rs), [decisions](adr/) |

## Scope and precedence

**4ever And 4ever, 4ever Monica** means new implementations preserve and upgrade older data. Stop writes on unknown critical semantics and retain the original, ciphertext and recovery materials. MDBX3 is the runtime generation. It writes `MDBX-3` and directly upgrades MDBX1 and MDBX2. Check schema, Tiga policy, payload, sync and UniFFI versions independently. See the [runtime manifest](../crates/mdbx-ffi/src/runtime_facade.rs) and [maintenance rules](00-agent-rules.md).

[01 product goals](01-product-spec.md) and 02 include first-generation design and later amendments. Apply each clause within its stated version. Read 03 alongside the separate Glitter contract. Use 09 for upgrades. Verify callable features against the selected source revision, generated bindings and loaded artifact.

## Historical material

The [early roadmap](04-roadmap-acceptance.md), [RFC structure](05-rfc-structure.zh-CN.md), [first SQL draft](06-sqlite-schema-v1.zh-CN.md), [task breakdown](07-low-end-model-task-breakdown.zh-CN.md) and [implementation plan](08-implementation-completion-plan.zh-CN.md) document past decisions. The [Monica Pass proposal](11-monica-pass-cli-development.zh-CN.md) describes a separate product. For the workspace CLI see [mdbx-cli](../crates/mdbx-cli/). Read the [runtime design](../mdbx3-runtime-design/README.md) and [benchmark report](benchmark-report.md) within their recorded build and test scope.
