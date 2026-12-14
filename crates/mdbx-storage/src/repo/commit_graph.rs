use std::collections::HashSet;

use rusqlite::params;

use crate::connection::VaultConnection;
use crate::error::StorageResult;

/// Read-only commit DAG queries shared by synchronization, cleanup, and health.
pub(crate) struct CommitGraphRepo;

// UNION visits each ID once, including on converging branches or cyclic input.
const ANCESTORS: &str = "WITH RECURSIVE ancestors(commit_id) AS (
    VALUES (?1)
    UNION
    SELECT p.parent_commit_id FROM commit_parents p
    JOIN ancestors ON ancestors.commit_id = p.commit_id
)";

impl CommitGraphRepo {
    pub(crate) fn commit_exists(conn: &VaultConnection, commit_id: &str) -> StorageResult<bool> {
        let count: i64 = conn.inner().query_row(
            "SELECT COUNT(*) FROM commits WHERE commit_id = ?1",
            params![commit_id],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    pub(crate) fn parent_ids(
        conn: &VaultConnection,
        commit_id: &str,
    ) -> StorageResult<Vec<String>> {
        let mut stmt = conn.inner().prepare_cached(
            "SELECT parent_commit_id FROM commit_parents
             WHERE commit_id = ?1
             ORDER BY parent_commit_id",
        )?;
        let rows = stmt.query_map(params![commit_id], |row| row.get(0))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    pub(crate) fn is_ancestor(
        conn: &VaultConnection,
        ancestor: &str,
        descendant: &str,
    ) -> StorageResult<bool> {
        if ancestor == descendant {
            return Ok(true);
        }
        let mut stmt = conn.inner().prepare_cached(&format!(
            "{ANCESTORS} SELECT EXISTS(SELECT 1 FROM ancestors WHERE commit_id = ?2)"
        ))?;
        Ok(stmt.query_row(params![descendant, ancestor], |row| row.get(0))?)
    }

    pub(crate) fn nearest_known_common_parent(
        conn: &VaultConnection,
        left: &str,
        right: &str,
    ) -> StorageResult<Option<String>> {
        // Only the left side is unordered. Preserve the right-hand DFS order
        // when several common parents could be chosen as the merge base.
        let left_ancestors = Self::ancestor_set(conn, left)?;
        let mut stack = vec![right.to_string()];
        let mut seen = HashSet::new();
        while let Some(commit_id) = stack.pop() {
            if !seen.insert(commit_id.clone()) {
                continue;
            }
            if left_ancestors.contains(&commit_id) {
                return Ok(Some(commit_id));
            }
            stack.extend(Self::parent_ids(conn, &commit_id)?);
        }
        Ok(None)
    }

    fn ancestor_set(conn: &VaultConnection, head: &str) -> StorageResult<HashSet<String>> {
        let mut stmt = conn
            .inner()
            .prepare_cached(&format!("{ANCESTORS} SELECT commit_id FROM ancestors"))?;
        let rows = stmt.query_map([head], |row| row.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_ancestors_keep_merge_order_and_terminate_on_cycles() {
        let conn = VaultConnection::open_in_memory().unwrap();
        // A real vault's inventory trigger would reject the cycle below.
        conn.inner()
            .execute_batch(
                "CREATE TEMP TABLE commit_parents (
                commit_id TEXT, parent_commit_id TEXT, PRIMARY KEY (commit_id, parent_commit_id)
             );
             INSERT INTO commit_parents VALUES
             ('a', 'root'), ('b', 'root'), ('left', 'a'), ('left', 'b'),
             ('right', 'a'), ('right', 'b')",
            )
            .unwrap();
        assert!(CommitGraphRepo::is_ancestor(&conn, "root", "right").unwrap());
        assert!(CommitGraphRepo::is_ancestor(&conn, "left", "left").unwrap());
        assert!(!CommitGraphRepo::is_ancestor(&conn, "left", "right").unwrap());
        let common = |l, r| CommitGraphRepo::nearest_known_common_parent(&conn, l, r).unwrap();
        assert_eq!(common("left", "right").as_deref(), Some("b"));
        assert_eq!(common("left", "a").as_deref(), Some("a"));
        conn.inner()
            .execute("INSERT INTO commit_parents VALUES ('root', 'left')", [])
            .unwrap();
        assert!(!CommitGraphRepo::is_ancestor(&conn, "other", "right").unwrap());
        assert_eq!(common("left", "other"), None);
        assert_eq!(common("other", "right"), None);
    }
}
