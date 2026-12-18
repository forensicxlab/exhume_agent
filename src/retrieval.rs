//! Host-owned evidence retrieval; source paths and candidate identities never
//! come from model/tool input. The SQLite specialist uses the same native API.
use crate::{
    agent::ExhumeAgent,
    index_specialist::{CandidateFile, IndexReader},
    ui::unique_id,
};
use anyhow::{bail, Context, Result};
use exhume_indexer::retrieval::{
    self, BuildOptions, BuildProgress, IndexStatus, RetrievalPacket, RetrievalRequest,
};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Instant,
};
use tokio::sync::mpsc::Sender;

/// The model sees the same four operation shapes accepted by the native adapter.
pub(crate) fn request_schema() -> serde_json::Value {
    use serde_json::json;
    let filters = json!({"type":"object","additionalProperties":false,"properties":{
        "partition_ids":{"type":"array","maxItems":128,"items":{"type":"integer","minimum":0}},
        "parser":{"type":"string","maxLength":128,"description":"Exact producer ID. Discover available producers with aggregate grouped by parser instead of schema exploration."},"kind":{"type":"string","maxLength":128,"description":"Canonical chat messages use mobile.communication.message. For message counts filter this kind; chat metadata, attachments, reactions and timer updates are different records."},
        "table":{"type":"string","enum":["system_files","artifact_objects"]},
        "start_ms":{"type":"integer"},"end_ms":{"type":"integer"}
    }});
    let reference = json!({"type":"object","additionalProperties":false,
        "properties":{"table":{"type":"string","enum":["system_files","artifact_objects"]},
        "row_id":{"type":"string","description":"Exact decimal record ID returned by the host; never convert to floating point."},
        "partition_id":{"type":"integer","minimum":0}},"required":["table","row_id","partition_id"]});
    json!({"description":"Native evidence retrieval without a specialist reasoning request. For message counts use aggregate with filters.kind=mobile.communication.message and group_by=parser; returned producer counts cover canonical records rather than search samples. Search/traverse requires a built current sidecar; records/aggregate can read canonical data directly. Host generates semantic query vectors using the configured embedding model.","oneOf":[
        {"type":"object","additionalProperties":false,"properties":{
            "operation":{"type":"string","enum":["search"]},"query":{"type":"string","minLength":1,"maxLength":4096},
            "filters":filters,"top_k":{"type":"integer","minimum":1,"maximum":100},
            "mode":{"type":"string","enum":["keyword","hybrid","semantic"],"description":"Use keyword by default. Hybrid/semantic requires configured embeddings."}},"required":["operation","query"]},
        {"type":"object","additionalProperties":false,"properties":{
            "operation":{"type":"string","enum":["records"]},"references":{"type":"array","minItems":1,"maxItems":32,"items":reference},"filters":filters},"required":["operation","references"]},
        {"type":"object","additionalProperties":false,"properties":{
            "operation":{"type":"string","enum":["traverse"]},"seed_ids":{"type":"array","minItems":1,"maxItems":32,"items":{"type":"string","description":"Exact graph node ID returned by the host."}},
            "hops":{"type":"integer","minimum":1,"maximum":3},"max_nodes":{"type":"integer","minimum":1,"maximum":200},"filters":filters},"required":["operation","seed_ids"]},
        {"type":"object","additionalProperties":false,"properties":{
            "operation":{"type":"string","enum":["aggregate"]},"group_by":{"type":"string","enum":["parser","kind","partition"]},"filters":filters},"required":["operation"]}
    ]})
}

/// SQLite may open its adjacent WAL, shared-memory and rollback-journal files.
/// Reject aliases for those paths too, before any writable connection is made.
fn reject_linked_sqlite_paths(path: &std::path::Path) -> Result<()> {
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let candidate = PathBuf::from(format!("{}{suffix}", path.display()));
        let metadata = match std::fs::symlink_metadata(&candidate) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        if metadata.file_type().is_symlink() {
            bail!(
                "SQLite derived output must not use symbolic links: {}",
                candidate.display()
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.nlink() > 1 {
                bail!(
                    "SQLite derived output must not use hard-linked files: {}",
                    candidate.display()
                );
            }
        }
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EvidencePacket {
    pub source_id: Option<String>,
    /// Case catalog ID; packet.evidence_id is local to the source index.
    pub evidence_id: i64,
    pub execution_id: String,
    pub packet: RetrievalPacket,
    pub candidate_files: Vec<CandidateFile>,
    pub setup_ms: u64,
    pub total_ms: u64,
}
pub(crate) struct CancelOnDrop(pub Arc<AtomicBool>);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}
fn millis(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}
fn filters(request: &RetrievalRequest) -> &retrieval::Filters {
    match request {
        RetrievalRequest::Search { filters, .. }
        | RetrievalRequest::Records { filters, .. }
        | RetrievalRequest::Traverse { filters, .. }
        | RetrievalRequest::Aggregate { filters, .. } => filters,
    }
}
impl ExhumeAgent {
    pub(crate) fn retrieval_path(&self) -> Result<PathBuf> {
        let parent = self
            .extraction_dir
            .canonicalize()
            .context("Derived evidence directory is unavailable")?;
        let source = std::path::Path::new(&self.image_path).canonicalize()?;
        if source.is_dir() && parent.starts_with(&source) {
            bail!("Retrieval output must be outside the original evidence folder");
        }
        let path = parent.join("retrieval.sqlite");
        reject_linked_sqlite_paths(&path)?;
        if path.exists() {
            let actual = path.canonicalize()?;
            if source.is_dir() && actual.starts_with(&source) {
                bail!("Retrieval output aliases the original evidence folder");
            }
            for original in [&source, &self.db_path.canonicalize()?] {
                if actual == *original {
                    bail!("Retrieval output aliases source evidence");
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    let a = std::fs::metadata(&actual)?;
                    let b = std::fs::metadata(original)?;
                    if a.dev() == b.dev() && a.ino() == b.ino() {
                        bail!("Retrieval output aliases source evidence");
                    }
                }
            }
        }
        Ok(path)
    }
    /// An explicit Build action may upgrade a derived legacy index's tracking
    /// metadata. Ordinary retrieval/status calls never open a writable source.
    pub(crate) async fn ensure_retrieval_publication_tracking(&self) -> Result<()> {
        let source = std::path::Path::new(&self.image_path).canonicalize()?;
        let index = self.db_path.canonicalize()?;
        if index == source || (source.is_dir() && index.starts_with(&source)) {
            bail!("Publication tracking may only modify a derived index outside original evidence");
        }
        reject_linked_sqlite_paths(&self.db_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let a = std::fs::metadata(&index)?;
            let b = std::fs::metadata(&source)?;
            if a.dev() == b.dev() && a.ino() == b.ino() {
                bail!("Publication tracking index aliases original evidence");
            }
        }
        let tracked = {
            let reader = IndexReader::lease(self, &[]).await?;
            reader.binding.publication_tracked
        };
        if tracked {
            return Ok(());
        }
        let storage_identity = crate::index_specialist::file_identity(&index)?;
        let writer = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                sqlx::sqlite::SqliteConnectOptions::new()
                    .filename(&index)
                    .create_if_missing(false)
                    .busy_timeout(std::time::Duration::from_secs(2)),
            )
            .await?;
        let result = async {
            let sources: Vec<(i64, String)> =
                sqlx::query_as("SELECT id,path FROM evidence ORDER BY id LIMIT 2")
                    .fetch_all(&writer)
                    .await?;
            if sources.len() != 1
                || sources[0].0 != self.evidence_id()
                || std::path::Path::new(&sources[0].1).canonicalize()? != source
            {
                bail!("Fresh publication writer belongs to another evidence source");
            }
            if storage_identity != crate::index_specialist::file_identity(&self.db_path)? {
                bail!("Index was replaced during publication migration");
            }
            exhume_indexer::publication::ensure_schema(&writer).await?;
            if storage_identity != crate::index_specialist::file_identity(&self.db_path)? {
                bail!("Index was replaced during publication migration");
            }
            Ok::<(), anyhow::Error>(())
        }
        .await;
        writer.close().await;
        result
    }
    pub async fn retrieval_status(&self, source_id: Option<&str>) -> Result<IndexStatus> {
        let agent = self.for_source(source_id)?;
        let path = agent.retrieval_path()?;
        if !path.exists() {
            // No evidence is returned. Avoid hashing/admitting a potentially
            // large legacy source simply to display an unavailable sidecar.
            return Ok(IndexStatus { limitations: vec!["Build a retrieval index to enable keyword and graph search. No evidence content was examined by this status check.".into()], ..Default::default() });
        }
        let mut reader = IndexReader::lease(&agent, &[]).await?;
        let status = retrieval::status(agent.pool(), &path, agent.evidence_id()).await?;
        reader.unchanged(&agent, &[]).await?;
        Ok(status)
    }
    pub async fn build_retrieval_index(
        &self,
        source_id: Option<&str>,
        cancel: Arc<AtomicBool>,
        progress: Option<Sender<BuildProgress>>,
    ) -> Result<IndexStatus> {
        let _cancellation = CancelOnDrop(cancel.clone());
        if cancel.load(Ordering::Acquire) {
            bail!("Retrieval indexing cancelled");
        }
        let agent = self.for_source(source_id)?;
        agent.ensure_retrieval_publication_tracking().await?;
        let mut reader = IndexReader::lease(&agent, &[]).await?;
        let status = retrieval::build(
            agent.pool(),
            &agent.retrieval_path()?,
            agent.evidence_id(),
            &BuildOptions::default(),
            cancel,
            progress,
        )
        .await?;
        reader.unchanged(&agent, &[]).await?;
        Ok(status)
    }
    pub async fn retrieve_evidence(
        &self,
        source_id: Option<&str>,
        request: &RetrievalRequest,
        cancel: Arc<AtomicBool>,
    ) -> Result<EvidencePacket> {
        let start = Instant::now();
        let _cancellation = CancelOnDrop(cancel.clone());
        if cancel.load(Ordering::Acquire) {
            bail!("Evidence retrieval cancelled");
        }
        let agent = self.for_source(source_id)?;
        let scope = &filters(request).partition_ids;
        let mut reader = IndexReader::lease(&agent, scope).await?;
        let setup_ms = millis(start);
        let mut packet = retrieval::retrieve(
            agent.pool(),
            &agent.retrieval_path()?,
            agent.evidence_id(),
            request,
            cancel,
        )
        .await?;
        reader.unchanged(&agent, scope).await?;
        let coverage_note = if reader.binding.runs.is_empty() || reader.binding.inventory.is_empty()
        {
            Some("Canonical indexing coverage is unknown or has no retained inventory report. Returned aggregates count current parsed records exactly; they do not establish completeness of the original evidence.".to_string())
        } else {
            let incomplete = reader
                .binding
                .runs
                .iter()
                .filter(|(_, _, status)| status != "complete")
                .take(16)
                .map(|(run, partition, status)| {
                    format!("run {run}, partition {partition}: {status}")
                })
                .collect::<Vec<_>>();
            (!incomplete.is_empty()).then(||format!("Canonical indexing coverage has reported limitations ({}). Returned aggregates count current parsed records exactly; they do not establish completeness of the original evidence.",incomplete.join("; ")))
        };
        if let Some(note) = coverage_note {
            packet.coverage.partial = true;
            packet.coverage.limitations.push(note.clone());
            packet.limitations.push(note);
        }
        if matches!(request, RetrievalRequest::Aggregate { .. }) {
            packet.limitations.push("Aggregate counts cover all matching canonical records within the selected scope, not top-k search passages. Counts are per indexed record; no cross-source identity deduplication is implied.".into());
        }
        let execution_id = unique_id("retrieval");
        let mut candidate_files = Vec::new();
        for passage in &packet.passages {
            let Some(file_id) = &passage.file_id else {
                continue;
            };
            if candidate_files.iter().any(|f: &CandidateFile| {
                f.index_row_id == *file_id && f.partition_id == passage.reference.partition_id
            }) {
                continue;
            }
            let Some(row_id) = file_id.parse::<i64>().ok() else {
                bail!("Invalid retrieved file identity");
            };
            let row = sqlx::query("SELECT id,partition_id,identifier,absolute_path FROM system_files WHERE id=? AND evidence_id=? AND partition_id=? AND is_dir=0 AND identifier>=0")
                .bind(row_id).bind(agent.evidence_id()).bind(passage.reference.partition_id).fetch_optional(agent.pool().as_ref()).await?;
            if let Some(row) = row {
                candidate_files.push(CandidateFile {
                    source_id: agent.source_id.clone(),
                    reference_id: unique_id("candidate"),
                    query_id: execution_id.clone(),
                    evidence_id: agent.scoped_evidence_id(),
                    partition_id: row.try_get("partition_id")?,
                    index_row_id: row_id.to_string(),
                    file_id: row.try_get::<i64, _>("identifier")?.to_string(),
                    path: row.try_get("absolute_path")?,
                });
            }
        }
        reader.unchanged(&agent, scope).await?;
        Ok(EvidencePacket {
            source_id: agent.source_id.clone(),
            evidence_id: agent.scoped_evidence_id(),
            execution_id,
            packet,
            candidate_files,
            setup_ms,
            total_ms: millis(start),
        })
    }
}
