use exhume_body::{Body, BodyOpenOptions};
use exhume_filesystem::detected_fs::{
    detect_filesystem, detect_filesystem_from_path, DetectedFs, ImageStream, KeyMaterial,
};
use exhume_filesystem::filesystem::FileCommon;
use exhume_filesystem::Filesystem;
use exhume_indexer::get_partition;
use log::error;
use sha2::{Digest, Sha256};
use sqlx::{Row, SqlitePool};
use std::path::{Path, PathBuf};

/// Interactive extraction is deliberately bounded; larger acquisitions need a separate step.
pub const MAX_EXTRACTION_BYTES: u64 = 512 * 1024 * 1024;

pub fn confined_source_path(root: &Path, relative: &str) -> Result<PathBuf, EvidenceIOError> {
    let root = root
        .canonicalize()
        .map_err(|e| EvidenceIOError(e.to_string()))?;
    let candidate = root
        .join(relative.trim_start_matches('/'))
        .canonicalize()
        .map_err(|e| EvidenceIOError(e.to_string()))?;
    if !candidate.starts_with(&root) || !candidate.is_file() {
        return Err(EvidenceIOError(
            "Evidence path escapes the selected folder or is not a file".into(),
        ));
    }
    Ok(candidate)
}

fn check_extraction_size(size: u64) -> Result<(), EvidenceIOError> {
    if size > MAX_EXTRACTION_BYTES {
        return Err(EvidenceIOError("File exceeds the 512 MiB interactive extraction limit; propose a bounded external-tool step".into()));
    }
    Ok(())
}

/// Errors originating from the evidence IO layer.
#[derive(Debug, thiserror::Error)]
#[error("EvidenceIOError: {0}")]
pub struct EvidenceIOError(pub String);

#[derive(Debug)]
pub struct ExtractedFile {
    pub content: Vec<u8>,
    pub file_name: String,
    pub absolute_path: String,
    pub dump_path: PathBuf,
    pub sha256: String,
    pub evidence_id: i64,
    pub partition_id: i64,
    pub database_file_id: i64,
}

/// Resolve a partition's byte offset and size from the index database.
///
/// Returns `(first_byte_addr, size_bytes)`.
pub async fn resolve_partition(
    pool: &SqlitePool,
    partition_id: i64,
    _image_path: &str,
) -> Result<(u64, u64), EvidenceIOError> {
    if let Some(partition) = get_partition(pool, partition_id).await.map_err(|e| {
        EvidenceIOError(format!(
            "Failed to resolve partition {}: {}",
            partition_id, e
        ))
    })? {
        return Ok((partition.first_byte_addr, partition.size_bytes));
    }

    Err(EvidenceIOError(format!(
        "Partition ID {} not found in partitions table",
        partition_id
    )))
}

/// Open a filesystem on a given partition, optionally using a FVEK from the DB.
pub async fn open_filesystem(
    image_path: &str,
    partition_id: i64,
    pool: &SqlitePool,
) -> Result<DetectedFs<ImageStream>, EvidenceIOError> {
    open_filesystem_with_options(image_path, partition_id, pool, &BodyOpenOptions::default()).await
}

/// Open with host-supplied container credentials; these are never read from
/// model arguments or persisted in the index.
pub async fn open_filesystem_with_options(
    image_path: &str,
    partition_id: i64,
    pool: &SqlitePool,
    options: &BodyOpenOptions,
) -> Result<DetectedFs<ImageStream>, EvidenceIOError> {
    // If it's a folder, use the folder path directly
    if Path::new(image_path).is_dir() {
        return detect_filesystem_from_path(image_path)
            .map_err(|e| EvidenceIOError(format!("Folder FS error: {}", e)));
    }

    let (offset, size) = resolve_partition(pool, partition_id, image_path).await?;

    // Look up optional FVEK
    let fvek_hex = get_partition(pool, partition_id)
        .await
        .ok()
        .flatten()
        .and_then(|partition| partition.fvek);

    let key_material = fvek_hex
        .and_then(|h| hex::decode(h).ok())
        .map(|fvek| KeyMaterial {
            bitlocker_fvek: Some(fvek),
        });

    let body = Body::open(image_path.to_string(), "auto", options).map_err(|error| {
        EvidenceIOError(format!(
            "Unable to open evidence source '{}': {error}",
            image_path
        ))
    })?;
    detect_filesystem(&body, offset, size, key_material)
        .map_err(|e| EvidenceIOError(format!("Filesystem detection failed: {}", e)))
}

/// Extract file bytes from evidence via the index database.
///
pub async fn extract_file_bytes(
    pool: &SqlitePool,
    image_path: &str,
    file_id: u64,
    partition_id: i64,
    extraction_dir: &Path,
) -> Result<ExtractedFile, EvidenceIOError> {
    extract_file_bytes_with_options(
        pool,
        image_path,
        file_id,
        partition_id,
        extraction_dir,
        &BodyOpenOptions::default(),
    )
    .await
}

pub async fn extract_file_bytes_with_options(
    pool: &SqlitePool,
    image_path: &str,
    file_id: u64,
    partition_id: i64,
    extraction_dir: &Path,
    options: &BodyOpenOptions,
) -> Result<ExtractedFile, EvidenceIOError> {
    extract_file_bytes_with_limit(
        pool,
        image_path,
        file_id,
        partition_id,
        extraction_dir,
        options,
        MAX_EXTRACTION_BYTES,
    )
    .await
}

/// Extract through the existing evidence access path with a stricter caller limit.
pub async fn extract_file_bytes_with_limit(
    pool: &SqlitePool,
    image_path: &str,
    file_id: u64,
    partition_id: i64,
    extraction_dir: &Path,
    options: &BodyOpenOptions,
    limit: u64,
) -> Result<ExtractedFile, EvidenceIOError> {
    let limit = limit.min(MAX_EXTRACTION_BYTES);
    let file_row = sqlx::query(
        "SELECT id, evidence_id, name, absolute_path FROM system_files WHERE identifier = ? AND partition_id = ? LIMIT 1",
    )
    .bind(i64::try_from(file_id).map_err(|_|EvidenceIOError("File identifier exceeds SQLite range".into()))?)
    .bind(partition_id)
    .fetch_one(pool)
    .await
    .map_err(|_| EvidenceIOError(format!("File ID {} not found in system_files", file_id)))?;

    let file_name: String = file_row.try_get("name").unwrap_or_default();
    let absolute_path: String = file_row.try_get("absolute_path").unwrap_or_default();
    let evidence_id: i64 = file_row.try_get("evidence_id").unwrap_or(0);
    let database_file_id: i64 = file_row.try_get("id").unwrap_or(0);

    let content = if image_path.is_empty() {
        return Err(EvidenceIOError("Empty image path provided".to_string()));
    } else if Path::new(image_path).is_dir() {
        let full_path = confined_source_path(Path::new(image_path), &absolute_path)?;
        if std::fs::metadata(&full_path)
            .map_err(|e| EvidenceIOError(e.to_string()))?
            .len()
            > limit
        {
            return Err(EvidenceIOError(
                "Source exceeds the caller extraction limit".into(),
            ));
        }
        check_extraction_size(
            std::fs::metadata(&full_path)
                .map_err(|e| EvidenceIOError(e.to_string()))?
                .len(),
        )?;
        use std::io::Read;
        let mut bytes = Vec::new();
        std::fs::File::open(&full_path)
            .and_then(|file| file.take(limit + 1).read_to_end(&mut bytes))
            .map_err(|e| EvidenceIOError(format!("Local evidence read failed: {e}")))?;
        if bytes.len() as u64 > limit {
            return Err(EvidenceIOError(
                "Source grew beyond the caller extraction limit".into(),
            ));
        }
        bytes
    } else {
        let mut fs = open_filesystem_with_options(image_path, partition_id, pool, options).await?;

        let file = fs.get_file(file_id).map_err(|e| {
            EvidenceIOError(format!("File lookup failed for id {}: {}", file_id, e))
        })?;

        check_extraction_size(file.size())?;
        if file.size() > limit {
            return Err(EvidenceIOError(
                "Source exceeds the caller extraction limit".into(),
            ));
        }

        fs.read_file_content(&file)
            .map_err(|e| EvidenceIOError(format!("Failed to read file bytes: {}", e)))?
    };

    if content.len() as u64 > limit {
        return Err(EvidenceIOError(
            "Extracted content exceeds the caller limit".into(),
        ));
    }
    let sha256 = hex::encode(Sha256::digest(&content));
    let safe_name = file_name.replace(|c: char| !c.is_alphanumeric() && c != '.', "_");
    let scoped_dir = extraction_dir
        .join(format!("evidence_{evidence_id}"))
        .join(format!("partition_{partition_id}"));
    std::fs::create_dir_all(&scoped_dir).map_err(|error| {
        EvidenceIOError(format!(
            "Failed to create extraction directory {}: {error}",
            scoped_dir.display()
        ))
    })?;
    let dump_filename = format!(
        "{}_{}_{}_{}",
        database_file_id,
        file_id,
        &sha256[..12],
        safe_name
    );
    let dump_path = scoped_dir.join(dump_filename);

    if dump_path.exists() {
        use std::io::Read;
        let mut persisted = Vec::new();
        std::fs::File::open(&dump_path)
            .and_then(|file| file.take(limit + 1).read_to_end(&mut persisted))
            .map_err(|e| EvidenceIOError(e.to_string()))?;
        if persisted.len() as u64 > limit {
            return Err(EvidenceIOError(
                "Existing extracted file exceeds the caller limit".into(),
            ));
        }
        if hex::encode(Sha256::digest(&persisted)) != sha256 {
            return Err(EvidenceIOError(
                "Existing extracted file failed SHA-256 verification".into(),
            ));
        }
    } else {
        let temp_path = scoped_dir.join(format!(".{}.tmp", crate::ui::unique_id("extract")));
        if let Err(error) = std::fs::write(&temp_path, &content)
            .and_then(|_| std::fs::rename(&temp_path, &dump_path))
        {
            let _ = std::fs::remove_file(&temp_path);
            error!("Failed to persist extracted file: {}", error);
            return Err(EvidenceIOError(format!(
                "Failed to persist extracted file: {error}"
            )));
        }
    }

    Ok(ExtractedFile {
        content,
        file_name,
        absolute_path,
        dump_path,
        sha256,
        evidence_id,
        partition_id,
        database_file_id,
    })
}

#[cfg(test)]
mod confinement_tests {
    use super::*;
    #[test]
    fn rejects_parent_escape_and_allows_selected_file() {
        let root = tempfile::tempdir().unwrap();
        let folder = root.path().join("evidence");
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(root.path().join("outside"), b"private").unwrap();
        std::fs::write(folder.join("inside"), b"evidence").unwrap();
        assert!(confined_source_path(&folder, "../outside").is_err());
        assert!(confined_source_path(&folder, "/inside").is_ok());
    }
    #[cfg(unix)]
    #[test]
    fn rejects_symlink_escape() {
        let root = tempfile::tempdir().unwrap();
        let folder = root.path().join("evidence");
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(root.path().join("outside"), b"private").unwrap();
        std::os::unix::fs::symlink(root.path().join("outside"), folder.join("link")).unwrap();
        assert!(confined_source_path(&folder, "link").is_err());
    }
}
