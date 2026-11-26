use exhume_indexer::{ensure_evidence_row, ensure_tables, insert_partition, PartitionKind};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::SqlitePool;
use std::path::Path;

/// Prepare local storage only. Discovery belongs to an explicitly approved investigation step.
pub async fn open_investigation_index(
    target_path: &str,
    db_path: &Path,
    is_folder: bool,
    is_logical: bool,
) -> anyhow::Result<SqlitePool> {
    let options = SqliteConnectOptions::new()
        .filename(db_path)
        .create_if_missing(true)
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await?;
    ensure_tables(&pool).await?;
    exhume_agent::ensure_agent_tables(&pool).await?;
    let existing = sqlx::query_scalar::<_, String>("SELECT path FROM evidence ORDER BY id LIMIT 1")
        .fetch_optional(&pool)
        .await?;
    if let Some(existing) = existing {
        if std::fs::canonicalize(existing)? != std::fs::canonicalize(target_path)? {
            anyhow::bail!("Index belongs to a different evidence source");
        }
    }
    let evidence_id = sqlx::query_scalar::<_, i64>("SELECT id FROM evidence ORDER BY id LIMIT 1")
        .fetch_optional(&pool)
        .await?
        .unwrap_or(1);
    ensure_evidence_row(&pool, evidence_id, target_path, is_folder).await?;
    if is_folder || is_logical {
        let count =
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM partitions WHERE evidence_id = ?")
                .bind(evidence_id)
                .fetch_one(&pool)
                .await?;
        if count == 0 {
            let size = if is_folder {
                0
            } else {
                std::fs::metadata(target_path)?.len()
            };
            insert_partition(
                &pool,
                evidence_id,
                if is_folder {
                    PartitionKind::Folder
                } else {
                    PartitionKind::Logical
                },
                0,
                size / 512,
                512,
                size,
                None,
            )
            .await?;
        }
    }
    Ok(pool)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn opening_a_folder_prepares_storage_without_indexing_evidence() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("evidence");
        std::fs::create_dir(&source).unwrap();
        std::fs::write(source.join("message.txt"), b"acquired content").unwrap();
        let database = root.path().join("case.sqlite");

        for _ in 0..2 {
            let pool = open_investigation_index(source.to_str().unwrap(), &database, true, false)
                .await
                .unwrap();
            let files: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM system_files")
                .fetch_one(&pool)
                .await
                .unwrap();
            let partitions: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM partitions")
                .fetch_one(&pool)
                .await
                .unwrap();
            assert_eq!(
                files, 0,
                "startup must not discover evidence without a step"
            );
            assert_eq!(partitions, 1, "resuming must reuse the folder scope");
            pool.close().await;
        }
    }

    #[tokio::test]
    async fn opening_an_existing_index_rejects_a_different_source() {
        let root = tempfile::tempdir().unwrap();
        let first = root.path().join("first");
        let other = root.path().join("other");
        std::fs::create_dir(&first).unwrap();
        std::fs::create_dir(&other).unwrap();
        let database = root.path().join("case.sqlite");
        open_investigation_index(first.to_str().unwrap(), &database, true, false)
            .await
            .unwrap()
            .close()
            .await;
        let error = open_investigation_index(other.to_str().unwrap(), &database, true, false)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("different evidence source"));
    }
}
