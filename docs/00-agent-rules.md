# MDBX maintenance and integration rules

[Documentation](README.md) · [简体中文](00-agent-rules.zh-CN.md)

## Decide which rules apply

1. Identify the target layer and revision. Use [09](09-mdbx2-compatibility.md) for upgrades, [03](03-security-spec.md) and profile-specific contracts for policy, and the target application for product behavior. The early task sequence, SQL draft and milestones in 04–08 provide historical context.
2. Distinguish design goals, available APIs and enabled product features. Check source, tests, build features, generated bindings and packaged libraries. Look up omitted methods in the corresponding facade. State the scope of actual verification.
3. Record the version, triggering case and affected data when implementation and contract disagree. Suspend affected operations if readability, authorization or lossless editing is uncertain. Retain recovery paths. Update affected guides, examples and regression evidence when interfaces change.

## Cross-version guarantees

- Keep normal open, edit and recovery available offline. Preserve Collection, ObjectRecord, attachment and stable ID relationships. `projects` and `entries` are storage names. Adapters own domain fields.
- New releases read and upgrade old vaults. Preserve unknown noncritical fields, ciphertext and recovery material. Block writes on unknown critical extensions. Downgrade writing is outside this guarantee. Verify [binding compatibility](../crates/mdbx-ffi/abi/README.md) separately.
- Use repositories or FFI and honor Tiga decisions. Preserve atomic batch boundaries, request identity and deletion evidence. Resolve concurrent changes to the same secret explicitly.
- Exercise applicable legacy, failure, retry and reopen paths. Tie performance claims to measured devices, datasets and methods. Separate tested outcomes from source observations and open questions.
