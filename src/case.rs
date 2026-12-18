//! Case-owned derived state. Source indexes stay separate and read-only.
use crate::{
    agent::ExhumeAgent,
    config::AgentConfig,
    index_specialist::{IndexBinding, IndexReader},
    investigation::{CaseBrief, EvidenceSource, ProcessingDestination},
    policy::AgentOptions,
    ui::unique_id,
};
use anyhow::{bail, Context, Result};
use exhume_body::BodyOpenOptions;
use exhume_indexer::correlation::{self, Correlation, Observation, RecordReference};
use futures_util::TryStreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions},
    Row, SqlitePool,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseSourceInput {
    pub source_id: String,
    pub evidence_id: i64,
    pub index_evidence_id: i64,
    pub name: String,
    pub source_path: PathBuf,
    pub index_path: PathBuf,
    #[serde(default)]
    pub unavailable_reason: Option<String>,
    #[serde(default)]
    pub logical: bool,
    #[serde(default)]
    pub origin_group: Option<String>,
    /// Explicit destinations allowed to receive this source and derived values.
    #[serde(default)]
    pub allowed_destinations: Vec<ProcessingDestination>,
}
#[derive(Clone)]
pub(crate) struct CaseSource {
    pub input: CaseSourceInput,
    pub pool: Option<Arc<SqlitePool>>,
    pub unavailable: Option<String>,
    pub options: Arc<BodyOpenOptions>,
    pub index_identity: Option<String>,
}
struct CancelOnDrop(Arc<AtomicBool>);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}
pub struct CaseWorkspace {
    pub id: String,
    pub case_id: String,
    pub directory: PathBuf,
    pub(crate) pool: Arc<SqlitePool>,
    pub(crate) sources: BTreeMap<String, CaseSource>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CaseSourceStatus {
    pub source_id: String,
    pub evidence_id: i64,
    pub name: String,
    pub available: bool,
    pub reason: Option<String>,
    pub origin_group: Option<String>,
    pub generation: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CorrelationRecord {
    pub correlation: Correlation,
    pub review: String,
    pub rationale: String,
    pub validity: String,
    pub decisions: Vec<Value>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CaseSnapshot {
    pub workspace_id: String,
    pub case_id: String,
    pub sources: Vec<CaseSourceStatus>,
    pub observations: Vec<Observation>,
    pub correlations: Vec<CorrelationRecord>,
    pub truncated: bool,
    pub coverage: Vec<Value>,
    pub report_path: String,
}
/// Filesystem identifiers are strings to preserve values larger than JavaScript's safe integer range.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseFileMatch {
    pub source_id: String,
    pub evidence_id: i64,
    pub identifier: String,
    pub partition_id: i64,
    pub name: String,
    pub absolute_path: String,
}
/// Existing Thanatology file-viewer payload, returned only for exact safe IDs.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseFileTarget {
    pub evidence_id: i64,
    #[serde(rename = "Identifier")]
    pub identifier: i64,
    pub file_id: i64,
    pub file_size: i64,
    pub partition_id: i64,
    pub path: String,
    /// Original logical path when the viewer reads an extracted disk-image copy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_root_path: Option<String>,
}
fn record_citation(o: &Observation) -> Value {
    let passage = o
        .raw
        .get("body")
        .and_then(Value::as_str)
        .unwrap_or(&o.value);
    json!({"observation_id":o.id,"locator":format!("case-observation:{}",o.id),"source_id":o.reference.source_id,"evidence_id":o.reference.evidence_id,"generation":o.reference.generation,"table":o.reference.table,"row_id":o.reference.row_id,"partition_id":o.reference.partition_id,"file_id":o.reference.file_id,"kind":o.kind,"utc_ms":o.utc_ms,"time_precision_ms":o.time_precision_ms,"excerpt":passage.chars().take(512).collect::<String>(),"excerpt_truncated":passage.chars().count()>512})
}
fn index_identity(path: &std::path::Path) -> Result<String> {
    let metadata = std::fs::metadata(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(format!("{}:{}", metadata.dev(), metadata.ino()))
    }
    #[cfg(not(unix))]
    {
        Ok(format!(
            "{:?}",
            metadata.created().or_else(|_| metadata.modified())?
        ))
    }
}
impl CaseWorkspace {
    pub async fn open(
        case_id: String,
        directory: PathBuf,
        inputs: Vec<CaseSourceInput>,
        credentials: BTreeMap<String, Arc<BodyOpenOptions>>,
    ) -> Result<Arc<Self>> {
        if case_id.trim().is_empty()
            || case_id.len() > 128
            || inputs.is_empty()
            || inputs.len() > 16
        {
            bail!("Select 1–16 sources in one named case");
        }
        // Resolve the future store before creating anything. A misconfigured case
        // directory must never add derived files/tables to an original source.
        let absolute = if directory.is_absolute() {
            directory.clone()
        } else {
            std::env::current_dir()?.join(&directory)
        };
        let mut ancestor = absolute;
        let mut suffix = Vec::new();
        while !ancestor.exists() {
            suffix.push(
                ancestor
                    .file_name()
                    .context("Invalid case directory")?
                    .to_os_string(),
            );
            if !ancestor.pop() {
                bail!("Invalid case directory");
            }
        }
        let mut planned = ancestor.canonicalize()?;
        for part in suffix.into_iter().rev() {
            planned.push(part);
        }
        let state_path = planned.join("agent.sqlite");
        for input in &inputs {
            if let Ok(original) = input.source_path.canonicalize() {
                if original == state_path
                    || index_identity(&original)
                        .ok()
                        .zip(index_identity(&state_path).ok())
                        .is_some_and(|(a, b)| a == b)
                    || (original.is_dir() && planned.starts_with(original))
                {
                    bail!("Case state must be outside original evidence directories");
                }
            }
            if let Ok(index) = input.index_path.canonicalize() {
                if index == state_path
                    || index_identity(&index)
                        .ok()
                        .zip(index_identity(&state_path).ok())
                        .is_some_and(|(a, b)| a == b)
                {
                    bail!("Case state cannot reuse an evidence index");
                }
            }
        }
        tokio::fs::create_dir_all(&directory).await?;
        let directory = directory.canonicalize()?;
        let pool = Arc::new(
            SqlitePoolOptions::new()
                .max_connections(2)
                .connect_with(
                    SqliteConnectOptions::new()
                        .filename(directory.join("agent.sqlite"))
                        .create_if_missing(true)
                        .journal_mode(SqliteJournalMode::Wal)
                        .busy_timeout(Duration::from_secs(5)),
                )
                .await?,
        );
        crate::ensure_agent_tables(&pool).await?;
        sqlx::raw_sql("CREATE TABLE IF NOT EXISTS case_metadata(id INTEGER PRIMARY KEY CHECK(id=1),workspace_id TEXT NOT NULL,case_id TEXT NOT NULL); CREATE TABLE IF NOT EXISTS case_source_catalog(source_id TEXT NOT NULL,catalog_hash TEXT NOT NULL,json TEXT NOT NULL,PRIMARY KEY(source_id,catalog_hash)); CREATE TABLE IF NOT EXISTS case_collection_runs(id INTEGER PRIMARY KEY AUTOINCREMENT,json TEXT NOT NULL); CREATE TABLE IF NOT EXISTS case_observations(id TEXT PRIMARY KEY,source_id TEXT NOT NULL,generation TEXT NOT NULL,json TEXT NOT NULL); CREATE TABLE IF NOT EXISTS case_correlations(id TEXT PRIMARY KEY,json TEXT NOT NULL,review TEXT NOT NULL DEFAULT 'provisional',rationale TEXT NOT NULL DEFAULT '',decisions TEXT NOT NULL DEFAULT '[]');").execute(pool.as_ref()).await?;
        sqlx::query("INSERT OR IGNORE INTO case_metadata VALUES(1,?,?)")
            .bind(unique_id("case"))
            .bind(&case_id)
            .execute(pool.as_ref())
            .await?;
        let (id, stored): (String, String) =
            sqlx::query_as("SELECT workspace_id,case_id FROM case_metadata WHERE id=1")
                .fetch_one(pool.as_ref())
                .await?;
        if stored != case_id {
            bail!("Workspace belongs to another case");
        }
        let mut sources = BTreeMap::new();
        let mut ids = BTreeSet::new();
        let mut indexes = BTreeSet::new();
        for input in inputs {
            if input.source_id.is_empty()
                || input.source_id.len() > 64
                || !input
                    .source_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                || input.evidence_id <= 0
                || input.index_evidence_id <= 0
                || !ids.insert(input.evidence_id)
                || sources.contains_key(&input.source_id)
            {
                bail!("Case source IDs and evidence IDs must be unique and valid");
            }
            if let Ok(index) = input.index_path.canonicalize() {
                if index == directory.join("agent.sqlite") || !indexes.insert(index) {
                    bail!(
                        "Select distinct source indexes; the case store is not an evidence index"
                    );
                }
            }
            let available = async {
                if let Some(reason) = &input.unavailable_reason {
                    bail!("{reason}");
                }
                let original = input.source_path.canonicalize()?;
                let index = input.index_path.canonicalize()?;
                let p = SqlitePoolOptions::new()
                    .max_connections(1)
                    .connect_with(
                        SqliteConnectOptions::new()
                            .filename(&index)
                            .read_only(true)
                            .create_if_missing(false)
                            .busy_timeout(Duration::from_secs(2)),
                    )
                    .await?;
                let rows: Vec<(i64, String)> =
                    sqlx::query_as("SELECT id,path FROM evidence ORDER BY id LIMIT 2")
                        .fetch_all(&p)
                        .await?;
                if rows.len() != 1
                    || rows[0].0 != input.index_evidence_id
                    || PathBuf::from(&rows[0].1).canonicalize()? != original
                {
                    bail!("Index/source binding mismatch");
                }
                Ok::<_, anyhow::Error>(Arc::new(p))
            }
            .await;
            let (pool, unavailable) = match available {
                Ok(p) => (Some(p), None),
                Err(e) => (None, Some(e.to_string())),
            };
            let options = credentials
                .get(&input.source_id)
                .cloned()
                .unwrap_or_default();
            let storage_identity = index_identity(&input.index_path).ok();
            sources.insert(
                input.source_id.clone(),
                CaseSource {
                    input,
                    pool,
                    unavailable,
                    options,
                    index_identity: storage_identity,
                },
            );
        }
        if sources.values().all(|s| s.pool.is_none()) {
            bail!("No selected source index is available; index supported evidence before investigating");
        }
        for source in sources.values() {
            let descriptor = serde_json::to_string(&source.input)?;
            sqlx::query("INSERT OR IGNORE INTO case_source_catalog VALUES(?,?,?)")
                .bind(&source.input.source_id)
                .bind(correlation::digest(&descriptor))
                .bind(descriptor)
                .execute(pool.as_ref())
                .await?;
        }
        let workspace = Arc::new(Self {
            id,
            case_id,
            directory,
            pool,
            sources,
        });
        for id in workspace.sources.keys() {
            workspace.source_directory(id)?;
        }
        Ok(workspace)
    }
    /// Prepare only case-owned directories; never follow a source-directory link.
    fn source_directory(&self, id: &str) -> Result<PathBuf> {
        if !self.sources.contains_key(id) {
            bail!("Source is outside this case scope");
        }
        if self.directory.canonicalize()? != self.directory
            || std::fs::symlink_metadata(&self.directory)?
                .file_type()
                .is_symlink()
        {
            bail!("Case directory was replaced; reopen the case selection");
        }
        let mut parent = self.directory.clone();
        for component in ["sources", id] {
            let path = parent.join(component);
            match std::fs::symlink_metadata(&path) {
                Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
                Ok(_) => bail!("Case source directory must be a regular directory, not a link"),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    std::fs::create_dir(&path)
                        .context("Failed to prepare case source directory")?;
                }
                Err(error) => return Err(error.into()),
            }
            let resolved = path.canonicalize()?;
            if resolved.parent() != Some(parent.as_path()) {
                bail!("Case source directory escaped the workspace");
            }
            parent = resolved;
        }
        Ok(parent)
    }
    pub fn primary_evidence_id(&self) -> i64 {
        self.sources
            .values()
            .map(|s| s.input.evidence_id)
            .min()
            .unwrap_or(0)
    }
    pub fn source_inputs(&self) -> Vec<CaseSourceInput> {
        self.sources.values().map(|s| s.input.clone()).collect()
    }
    pub fn source_ids(&self) -> Vec<String> {
        self.sources.keys().cloned().collect()
    }
    pub fn check_destination(
        &self,
        source_ids: &[String],
        destination: &ProcessingDestination,
    ) -> Result<()> {
        for id in source_ids {
            let s = self
                .sources
                .get(id)
                .context("Source is outside this case scope")?;
            if !s.input.allowed_destinations.iter().any(|d| {
                d.provider == destination.provider
                    && d.endpoint == destination.endpoint
                    && (d.model.is_empty() || d.model == destination.model)
                    && d.authentication_mode == destination.authentication_mode
                    && d.account_id == destination.account_id
            }) {
                bail!("Source {id} does not permit this model destination; derived correlations inherit source restrictions");
            }
        }
        Ok(())
    }
    pub(crate) fn resolve(&self, root: &ExhumeAgent, id: &str) -> Result<ExhumeAgent> {
        let source = self
            .sources
            .get(id)
            .context("Source is outside this case scope")?;
        if source.index_identity.as_ref() != index_identity(&source.input.index_path).ok().as_ref()
        {
            bail!("Source index was removed or replaced; reopen the case selection");
        }
        let mut agent = root.clone();
        agent.pool = source
            .pool
            .clone()
            .context("Selected source index is unavailable")?;
        agent.image_path = source.input.source_path.display().to_string();
        agent.db_path = source.input.index_path.clone();
        agent.index_identity = Some(crate::index_specialist::file_identity(&agent.db_path)?);
        agent.options.evidence_id = source.input.index_evidence_id;
        agent.is_folder = source.input.source_path.is_dir();
        agent.is_logical = source.input.logical;
        agent.body_open_options = source.options.clone();
        agent.extraction_dir = self.source_directory(id)?;
        agent.source_id = Some(id.into());
        Ok(agent)
    }
    pub async fn agent(
        self: &Arc<Self>,
        config: AgentConfig,
        mut options: AgentOptions,
        ui: Option<crate::ui::UiHandle>,
    ) -> Result<ExhumeAgent> {
        let first = self
            .sources
            .values()
            .find(|s| s.pool.is_some())
            .context("No available evidence")?;
        options.evidence_id = first.input.index_evidence_id;
        let mut agent = ExhumeAgent::new_with_options(
            config,
            first.input.source_path.display().to_string(),
            first.input.index_path.clone(),
            first.pool.clone().context("No index")?,
            first.input.logical,
            true,
            ui,
            options,
        );
        agent.state_pool = self.pool.clone();
        agent.case = Some(self.clone());
        agent.source_id = Some(first.input.source_id.clone());
        agent.extraction_dir = self.source_directory(&first.input.source_id)?;
        Ok(agent)
    }
    pub(crate) async fn validate(&self, root: &ExhumeAgent, brief: &CaseBrief) -> Result<()> {
        if brief.evidence.len() != self.sources.len() {
            bail!("Case scope changed; reopen and approve the selected source set");
        }
        for source in self.sources.values() {
            let approved = brief
                .evidence
                .iter()
                .find(|e| e.id == source.input.evidence_id)
                .context("Case brief source membership differs")?;
            if std::path::Path::new(&approved.path) != source.input.source_path {
                bail!("Case brief source identity differs");
            }
            if source.pool.is_some() {
                let agent = self.resolve(root, &source.input.source_id)?;
                crate::runtime::verify_index_binding(&agent, None).await?;
            }
        }
        Ok(())
    }
    pub(crate) fn evidence(&self) -> Vec<EvidenceSource> {
        self.sources
            .values()
            .map(|s| EvidenceSource {
                id: s.input.evidence_id,
                path: s.input.source_path.display().to_string(),
                role: s.input.name.clone(),
                sha256: None,
                size_bytes: std::fs::metadata(&s.input.source_path)
                    .ok()
                    .map(|m| m.len()),
                modified_unix_secs: None,
            })
            .collect()
    }
    async fn generation(
        &self,
        root: &ExhumeAgent,
        id: &str,
    ) -> Result<(ExhumeAgent, IndexBinding, String)> {
        let agent = self.resolve(root, id)?;
        let reader = IndexReader::lease(&agent, &[]).await?;
        let metadata = std::fs::metadata(&agent.image_path)?;
        let identity = json!({"size":metadata.len(),"modified":metadata.modified().ok().and_then(|v|v.duration_since(std::time::UNIX_EPOCH).ok()).map(|v|v.as_nanos().to_string())});
        let generation = correlation::digest(serde_json::to_vec(
            &json!({"binding":reader.binding,"source_id":id,"origin_group":self.sources[id].input.origin_group,"identity":identity,"index_identity":self.sources[id].index_identity}),
        )?);
        Ok((agent, reader.binding.clone(), generation))
    }
    /// Collect bounded canonical records as derived observations. No source writes.
    pub async fn collect(
        &self,
        root: &ExhumeAgent,
        source_ids: &[String],
        max_records: usize,
        start_ms: Option<i64>,
        end_ms: Option<i64>,
    ) -> Result<Value> {
        if source_ids.is_empty()
            || source_ids.len() > 16
            || max_records == 0
            || max_records > 200
            || start_ms.zip(end_ms).is_some_and(|(a, b)| a > b)
        {
            bail!("Invalid case record scope or limits");
        }
        let mut count = 0;
        let mut collected_bytes = 0usize;
        let mut budget_exhausted = false;
        let mut limitations = Vec::new();
        let mut truncated = false;
        for id in source_ids {
            if budget_exhausted {
                break;
            }
            let source = self.sources.get(id).context("Unknown case source")?;
            let (agent, bound, generation) = match self.generation(root, id).await {
                Ok(v) => v,
                Err(e) => {
                    limitations.push(format!("{id}: {e}"));
                    continue;
                }
            };
            let mut reader = IndexReader::lease(&agent, &[]).await?;
            let output=reader.query("SELECT ao.id,ao.partition_id,ao.file_id,ao.json,sf.identifier,sf.absolute_path FROM artifact_objects ao LEFT JOIN system_files sf ON sf.id=ao.file_id AND sf.evidence_id=ao.evidence_id AND sf.partition_id=ao.partition_id WHERE ao.kind='mobile.communication.message' ORDER BY ao.id LIMIT ?",&[json!(max_records+1)],max_records+1,root.policy().query_timeout_secs).await;
            let output = match output {
                Ok(v) => v,
                Err(e) => {
                    limitations.push(format!("{id}: {e}"));
                    continue;
                }
            };
            reader.unchanged(&agent, &[]).await?;
            truncated |= output["truncated"] == true;
            let rows = output["rows"]
                .as_array()
                .context("Invalid native record result")?;
            if rows.len() > max_records {
                truncated = true;
            }
            let mut message_ids = Vec::new();
            let mut transaction = self.pool.begin().await?;
            for row in rows.iter().take(max_records) {
                if budget_exhausted {
                    break;
                }
                let raw: Value = match row["json"]
                    .as_str()
                    .and_then(|v| serde_json::from_str(v).ok())
                {
                    Some(v) => v,
                    None => {
                        limitations.push(format!(
                            "{id}: malformed or truncated message JSON at {}",
                            row["id"]
                        ));
                        continue;
                    }
                };
                let time = raw
                    .pointer("/timestamps/message/unix_ms")
                    .and_then(Value::as_i64);
                if start_ms.is_some_and(|a| time.is_none_or(|t| t < a))
                    || end_ms.is_some_and(|b| time.is_none_or(|t| t > b))
                {
                    continue;
                }
                let reference = RecordReference {
                    source_id: id.clone(),
                    evidence_id: source.input.evidence_id,
                    generation: generation.clone(),
                    table: "artifact_objects".into(),
                    row_id: row["id"].to_string(),
                    partition_id: row["partition_id"].as_i64(),
                    file_id: row["identifier"].as_i64().map(|i| i.to_string()),
                    path: row["absolute_path"].as_str().map(str::to_string),
                };
                let observations = match correlation::message_observations(
                    reference,
                    raw,
                    source.input.origin_group.clone(),
                ) {
                    Ok(v) => v,
                    Err(e) => {
                        limitations.push(format!("{id}: {e}"));
                        continue;
                    }
                };
                if let Some(row_id) = row["id"].as_i64() {
                    message_ids.push(row_id);
                }
                for o in observations {
                    let encoded = serde_json::to_string(&o)?;
                    if count >= 10000
                        || collected_bytes.saturating_add(encoded.len()) > 16 * 1024 * 1024
                    {
                        budget_exhausted = true;
                        truncated = true;
                        break;
                    }
                    collected_bytes += encoded.len();
                    sqlx::query("INSERT OR IGNORE INTO case_observations VALUES(?,?,?,?)")
                        .bind(&o.id)
                        .bind(id)
                        .bind(&generation)
                        .bind(encoded)
                        .execute(&mut *transaction)
                        .await?;
                    count += 1;
                }
            }
            // No write transaction is kept open while waiting on a model.
            transaction.commit().await?;
            if !message_ids.is_empty() && !budget_exhausted {
                let selected = message_ids
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                let sql=format!("SELECT r.id,r.app,r.file_name,r.local_path,r.mime,r.resolved_file_id,sf.partition_id,sf.identifier,sf.absolute_path FROM artifact_attachment_refs r LEFT JOIN system_files sf ON sf.id=r.resolved_file_id AND sf.evidence_id=r.evidence_id AND sf.partition_id=r.partition_id WHERE r.artifact_object_id IN ({selected}) ORDER BY r.id LIMIT {}",max_records+1);
                match reader
                    .query(&sql, &[], max_records, root.policy().query_timeout_secs)
                    .await
                {
                    Ok(result) => {
                        reader.unchanged(&agent, &[]).await?;
                        truncated |= result["truncated"] == true;
                        for row in result["rows"].as_array().into_iter().flatten() {
                            let Some(name) = row["file_name"].as_str().filter(|s| !s.is_empty())
                            else {
                                continue;
                            };
                            let reference = RecordReference {
                                source_id: id.clone(),
                                evidence_id: source.input.evidence_id,
                                generation: generation.clone(),
                                table: "artifact_attachment_refs".into(),
                                row_id: row["id"].to_string(),
                                partition_id: row["partition_id"].as_i64(),
                                file_id: row["identifier"].as_i64().map(|v| v.to_string()),
                                path: row["absolute_path"].as_str().map(str::to_string),
                            };
                            let observation=Observation{id:correlation::digest(format!("{id}:{generation}:attachment:{}",row["id"])),reference,kind:"attachment".into(),namespace:row["app"].as_str().unwrap_or("unknown-app").into(),value:name.into(),raw:row.clone(),raw_json:serde_json::to_string_pretty(row)?,utc_ms:None,raw_timestamp:Value::Null,time_precision_ms:None,origin_group:source.input.origin_group.clone(),limitations:vec!["Attachment name is metadata only; matching names do not establish equal content. Hashing requires explicit file approval.".into()]};
                            let encoded = serde_json::to_string(&observation)?;
                            if count >= 10000
                                || collected_bytes.saturating_add(encoded.len()) > 16 * 1024 * 1024
                            {
                                budget_exhausted = true;
                                truncated = true;
                                break;
                            }
                            collected_bytes += encoded.len();
                            sqlx::query("INSERT OR IGNORE INTO case_observations VALUES(?,?,?,?)")
                                .bind(&observation.id)
                                .bind(id)
                                .bind(&generation)
                                .bind(encoded)
                                .execute(self.pool.as_ref())
                                .await?;
                            count += 1;
                        }
                    }
                    Err(e) => {
                        limitations.push(format!("{id}: attachment references unavailable: {e}"))
                    }
                }
            }
            if bound.inventory.is_empty() || bound.runs.iter().any(|(_, _, s)| s != "complete") {
                limitations.push(format!("{id}: indexing coverage is incomplete or unknown"));
            }
        }
        if budget_exhausted {
            limitations.push("Collection stopped at 10,000 observations or 16 MiB; remaining source records were not examined.".into());
        }
        let result = json!({"status":if truncated||!limitations.is_empty(){"partial"}else{"success"},"source_ids":source_ids,"max_records_per_source":max_records,"start_ms":start_ms,"end_ms":end_ms,"observations_collected":count,"truncated":truncated,"limitations":limitations,"recorded_at_unix_secs":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs()});
        sqlx::query("INSERT INTO case_collection_runs(json) VALUES(?)")
            .bind(serde_json::to_string(&result)?)
            .execute(self.pool.as_ref())
            .await?;
        Ok(result)
    }
    /// Search each validated source independently; source IDs remain part of every result.
    pub async fn search_files(
        &self,
        root: &ExhumeAgent,
        query: &str,
    ) -> Result<Vec<CaseFileMatch>> {
        if query.len() > 256 {
            bail!("File search exceeds 256 characters");
        }
        let escaped = query
            .trim()
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_");
        if escaped.is_empty() {
            return Ok(vec![]);
        }
        let mut output = Vec::new();
        for (id, source) in &self.sources {
            let Ok((agent, _, _)) = self.generation(root, id).await else {
                continue;
            };
            let mut reader = IndexReader::lease(&agent, &[]).await?;
            let result=reader.query("SELECT CAST(identifier AS TEXT) AS identifier,partition_id,name,absolute_path FROM system_files WHERE name LIKE ? ESCAPE '\\' OR absolute_path LIKE ? ESCAPE '\\' ORDER BY name,id LIMIT 12",&[json!(format!("%{escaped}%")),json!(format!("%{escaped}%"))],12,root.policy().query_timeout_secs).await?;
            reader.unchanged(&agent, &[]).await?;
            for row in result["rows"].as_array().into_iter().flatten() {
                output.push(CaseFileMatch {
                    source_id: id.clone(),
                    evidence_id: source.input.evidence_id,
                    identifier: row["identifier"]
                        .as_str()
                        .context("Invalid file identifier")?
                        .into(),
                    partition_id: row["partition_id"].as_i64().context("Invalid partition")?,
                    name: row["name"].as_str().unwrap_or("").into(),
                    absolute_path: row["absolute_path"].as_str().unwrap_or("").into(),
                });
                if output.len() == 48 {
                    return Ok(output);
                }
            }
        }
        Ok(output)
    }

    /// Resolve a stored observation to a current source file; callers cannot supply arbitrary paths.
    pub async fn record_file(
        &self,
        root: &ExhumeAgent,
        observation_id: &str,
    ) -> Result<CaseFileTarget> {
        let snapshot = self.snapshot(root).await?;
        let observation = snapshot
            .observations
            .iter()
            .find(|o| o.id == observation_id)
            .context("Unknown case observation")?;
        let reference = &observation.reference;
        let (agent, _, generation) = self.generation(root, &reference.source_id).await?;
        if generation != reference.generation {
            bail!("Recheck stale source records before opening a file");
        }
        let source = &self.sources[&reference.source_id];
        if source.input.evidence_id != source.input.index_evidence_id {
            bail!("This imported index uses a different evidence ID; open its source with an index-aware viewer");
        }
        let identifier = reference
            .file_id
            .as_ref()
            .context("Record has no resolved source file")?
            .parse::<i64>()?;
        let partition = reference
            .partition_id
            .context("Record has no source partition")?;
        let mut reader = IndexReader::lease(&agent, &[partition]).await?;
        let result=reader.query("SELECT id,identifier,partition_id,size,absolute_path FROM system_files WHERE identifier=? AND partition_id=? LIMIT 2",&[json!(identifier),json!(partition)],2,root.policy().query_timeout_secs).await?;
        reader.unchanged(&agent, &[partition]).await?;
        let rows = result["rows"]
            .as_array()
            .context("Invalid source file response")?;
        if rows.len() != 1 {
            bail!("Source file is missing or ambiguous");
        }
        let row = &rows[0];
        for value in [
            row["id"].as_i64(),
            row["identifier"].as_i64(),
            row["partition_id"].as_i64(),
            row["size"].as_i64(),
            Some(source.input.evidence_id),
        ] {
            if value.is_none_or(|v| v.unsigned_abs() > 9_007_199_254_740_991) {
                bail!("File viewer cannot safely represent this exact identifier or size; use the raw source reference");
            }
        }
        let original_path = row["absolute_path"]
            .as_str()
            .context("Invalid file path")?
            .to_string();
        // A case preview must use this source's reader and credentials, never
        // the desktop's global filesystem or an unconfined indexed host path.
        let extracted = crate::evidence_io::extract_file_bytes_with_limit(
            agent.pool(),
            &agent.image_path,
            u64::try_from(identifier)?,
            partition,
            &agent.extraction_dir,
            &agent.body_open_options,
            20 * 1024 * 1024,
        )
        .await?;
        if self.generation(root, &reference.source_id).await?.2 != generation {
            bail!("Source changed during file preview extraction");
        }
        if Some(extracted.content.len() as i64) != row["size"].as_i64() {
            bail!("Extracted file size differs from the index; recheck this source before viewing");
        }
        if observation.kind == "file_hash" && observation.value != extracted.sha256 {
            bail!("Source bytes no longer match the recorded SHA-256 digest");
        }
        let evidence_root_path = Some(
            extracted
                .dump_path
                .parent()
                .context("Missing preview directory")?
                .display()
                .to_string(),
        );
        let path = extracted.dump_path.display().to_string();
        let source_path = Some(original_path);
        Ok(CaseFileTarget {
            evidence_id: source.input.evidence_id,
            identifier,
            file_id: row["id"].as_i64().context("Invalid file row ID")?,
            file_size: row["size"].as_i64().context("Invalid file size")?,
            partition_id: partition,
            path,
            source_path,
            evidence_root_path,
        })
    }

    pub async fn hash_attachments(
        &self,
        root: &ExhumeAgent,
        source_ids: &[String],
        observation_ids: &[String],
    ) -> Result<Value> {
        if observation_ids.is_empty() || observation_ids.len() > 10 {
            bail!("Select 1–10 exact attachment references");
        }
        let snapshot = self.snapshot(root).await?;
        let mut output = Vec::new();
        for id in observation_ids {
            let o = snapshot
                .observations
                .iter()
                .find(|o| &o.id == id && o.kind == "attachment")
                .context("Unknown attachment reference")?;
            if !source_ids.contains(&o.reference.source_id) {
                bail!("Attachment is outside approved source tuples");
            }
            let (agent, _, generation) = self.generation(root, &o.reference.source_id).await?;
            if generation != o.reference.generation {
                bail!("Attachment source generation changed");
            }
            let file_id = o
                .reference
                .file_id
                .as_ref()
                .context("Attachment is not resolved to an indexed file")?
                .parse::<u64>()?;
            let partition_id = o
                .reference
                .partition_id
                .context("Missing attachment partition")?;
            let extracted = crate::evidence_io::extract_file_bytes_with_limit(
                agent.pool(),
                &agent.image_path,
                file_id,
                partition_id,
                &agent.extraction_dir,
                &agent.body_open_options,
                20 * 1024 * 1024,
            )
            .await?;
            if self.generation(root, &o.reference.source_id).await?.2 != generation {
                bail!("Source changed during attachment hashing");
            }
            let raw = json!({"algorithm":"sha256","digest":extracted.sha256,"bytes":extracted.content.len(),"original_attachment":o.raw,"hashed_at_unix_secs":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs()});
            let hash=Observation{id:correlation::digest(format!("{}:sha256:{}",o.id,extracted.sha256)),reference:o.reference.clone(),kind:"file_hash".into(),namespace:"sha256".into(),value:extracted.sha256.clone(),raw:raw.clone(),raw_json:serde_json::to_string_pretty(&raw)?,utc_ms:None,raw_timestamp:Value::Null,time_precision_ms:None,origin_group:o.origin_group.clone(),limitations:vec!["Digest verifies the bytes examined at this operation. Equal content does not establish transfer direction or independent provenance.".into()]};
            sqlx::query("INSERT OR IGNORE INTO case_observations VALUES(?,?,?,?)")
                .bind(&hash.id)
                .bind(&hash.reference.source_id)
                .bind(&generation)
                .bind(serde_json::to_string(&hash)?)
                .execute(self.pool.as_ref())
                .await?;
            output.push(hash);
        }
        Ok(
            json!({"status":"success","hashes":output,"limitations":["Only the explicitly selected resolved attachments were hashed; no model was contacted."]}),
        )
    }

    pub async fn snapshot(&self, root: &ExhumeAgent) -> Result<CaseSnapshot> {
        let mut sources = Vec::new();
        let mut generations = BTreeMap::new();
        for (id, s) in &self.sources {
            let current = self.generation(root, id).await;
            let (generation, reason) = match current {
                Ok((_, _, g)) => {
                    generations.insert(id.clone(), g.clone());
                    (Some(g), None)
                }
                Err(e) => (None, Some(e.to_string())),
            };
            sources.push(CaseSourceStatus {
                source_id: id.clone(),
                evidence_id: s.input.evidence_id,
                name: s.input.name.clone(),
                available: generation.is_some(),
                reason: s.unavailable.clone().or(reason),
                origin_group: s.input.origin_group.clone(),
                generation,
            });
        }
        let placeholders = self
            .sources
            .keys()
            .map(|_| "?")
            .collect::<Vec<_>>()
            .join(",");
        let sql=format!("SELECT json FROM case_observations WHERE source_id IN ({placeholders}) ORDER BY rowid DESC LIMIT 10001");
        let mut query = sqlx::query_scalar::<_, String>(&sql);
        for id in self.sources.keys() {
            query = query.bind(id);
        }
        let mut stream = query.fetch(self.pool.as_ref());
        let mut observations = Vec::new();
        let mut bytes = 0usize;
        let mut observations_truncated = false;
        while let Some(row) = stream.try_next().await? {
            bytes = bytes.saturating_add(row.len());
            if bytes > 16 * 1024 * 1024 || observations.len() == 10000 {
                observations_truncated = true;
                break;
            }
            let mut observation = serde_json::from_str::<Observation>(&row)?;
            if observation.raw_json.is_empty() {
                observation.raw_json = serde_json::to_string_pretty(&observation.raw)?;
            }
            observations.push(observation);
        }
        drop(stream);
        let by_id: BTreeMap<_, _> = observations.iter().map(|o| (o.id.as_str(), o)).collect();
        let rows = sqlx::query(
            "SELECT json,review,rationale,decisions FROM case_correlations ORDER BY id LIMIT 2001",
        )
        .fetch_all(self.pool.as_ref())
        .await?;
        let mut correlations = Vec::new();
        let truncated = observations_truncated || rows.len() > 2000;
        for row in rows.into_iter().take(2000) {
            let c: Correlation = serde_json::from_str(&row.try_get::<String, _>("json")?)?;
            let (Some(left), Some(right)) =
                (by_id.get(c.left.as_str()), by_id.get(c.right.as_str()))
            else {
                continue;
            };
            let valid = [left, right]
                .iter()
                .all(|o| generations.get(&o.reference.source_id) == Some(&o.reference.generation));
            correlations.push(CorrelationRecord {
                correlation: c,
                review: row.try_get("review")?,
                rationale: row.try_get("rationale")?,
                validity: if valid { "current" } else { "stale" }.into(),
                decisions: serde_json::from_str(&row.try_get::<String, _>("decisions")?)?,
            });
        }
        let coverage = sqlx::query_scalar::<_, String>(
            "SELECT json FROM case_collection_runs ORDER BY id DESC LIMIT 10",
        )
        .fetch_all(self.pool.as_ref())
        .await?
        .into_iter()
        .map(|row| serde_json::from_str::<Value>(&row))
        .collect::<std::result::Result<Vec<_>, _>>()?
        .into_iter()
        .filter(|v| {
            v["source_ids"].as_array().is_some_and(|ids| {
                ids.iter()
                    .all(|id| id.as_str().is_some_and(|id| self.sources.contains_key(id)))
            })
        })
        .collect();
        Ok(CaseSnapshot {
            workspace_id: self.id.clone(),
            case_id: self.case_id.clone(),
            sources,
            observations,
            correlations,
            truncated,
            coverage,
            report_path: self.directory.join("correlations.md").display().to_string(),
        })
    }
    /// Bounded context for a case lead, including manually run comparisons and reviews.
    /// Callers must check processing permissions for the full selected case first.
    pub async fn investigation_context(&self, root: &ExhumeAgent) -> Result<Value> {
        let snapshot = self.snapshot(root).await?;
        let links=snapshot.correlations.iter().take(20).map(|m|json!({"correlation":m.correlation,"review":m.review,"validity":m.validity,"review_rationale_excerpt":m.rationale.chars().take(256).collect::<String>()})).collect::<Vec<_>>();
        let cited = snapshot
            .correlations
            .iter()
            .take(20)
            .flat_map(|m| [m.correlation.left.as_str(), m.correlation.right.as_str()])
            .collect::<BTreeSet<_>>();
        let citations = snapshot
            .observations
            .iter()
            .filter(|o| cited.contains(o.id.as_str()))
            .map(record_citation)
            .collect::<Vec<_>>();
        let sources=snapshot.sources.iter().map(|s|json!({"source_id":s.source_id,"evidence_id":s.evidence_id,"available":s.available,"generation":s.generation,"origin_group":s.origin_group,"reason_excerpt":s.reason.as_deref().map(|v|v.chars().take(256).collect::<String>())})).collect::<Vec<_>>();
        let coverage=snapshot.coverage.first().map(|v|json!({"status":v["status"],"source_ids":v["source_ids"],"max_records_per_source":v["max_records_per_source"],"observations_collected":v["observations_collected"],"truncated":v["truncated"],"limitations":v["limitations"].as_array().into_iter().flatten().take(16).filter_map(Value::as_str).map(|s|s.chars().take(256).collect::<String>()).collect::<Vec<_>>()}));
        let mut value = json!({"workspace_id":self.id,"sources":sources,"last_collection":coverage,"correlations":links,"record_citations":citations,"truncated":snapshot.truncated||snapshot.correlations.len()>20,"limitations":["Recorded matches and human review decisions are context, not verified conclusions. Stale links need fresh checks. Raw records and all decisions remain in the native case workspace."]});
        while serde_json::to_vec(&value)?.len() > 65536 {
            value["truncated"] = json!(true);
            let records = value["record_citations"]
                .as_array_mut()
                .context("Invalid citation context")?;
            if records.pop().is_none() {
                let links = value["correlations"]
                    .as_array_mut()
                    .context("Invalid link context")?;
                if links.pop().is_none() {
                    bail!("Case context exceeds bounded summary size");
                }
            }
        }
        Ok(value)
    }

    pub async fn correlate_sources(
        &self,
        root: &ExhumeAgent,
        source_ids: &[String],
        window_ms: u64,
        max_matches: usize,
    ) -> Result<Value> {
        if source_ids.is_empty() || source_ids.iter().any(|id| !self.sources.contains_key(id)) {
            bail!("Source outside case scope");
        }
        let snapshot = self.snapshot(root).await?;
        let generation: BTreeMap<_, _> = snapshot
            .sources
            .iter()
            .filter_map(|s| s.generation.as_ref().map(|g| (&s.source_id, g)))
            .collect();
        let observations = snapshot
            .observations
            .into_iter()
            .filter(|o| {
                source_ids.contains(&o.reference.source_id)
                    && generation
                        .get(&o.reference.source_id)
                        .is_some_and(|g| **g == o.reference.generation)
            })
            .collect::<Vec<_>>();
        let observations = Arc::new(observations);
        let worker_records = observations.clone();
        let cancel = Arc::new(AtomicBool::new(false));
        let _guard = CancelOnDrop(cancel.clone());
        let matched = tokio::task::spawn_blocking(move || {
            correlation::correlate(&worker_records, window_ms, max_matches, || {
                cancel.load(Ordering::Relaxed)
            })
        })
        .await??;
        // A lead needs source locators and passages to interpret the rule output.
        // Bound that payload independently of the persisted/UI match inventory.
        let cited = matched
            .matches
            .iter()
            .take(20)
            .flat_map(|m| [m.left.as_str(), m.right.as_str()])
            .collect::<BTreeSet<_>>();
        let record_citations = observations
            .iter()
            .filter(|o| cited.contains(o.id.as_str()))
            .map(record_citation)
            .collect::<Vec<_>>();
        let citations_truncated = matched.matches.len() > 20
            || record_citations
                .iter()
                .any(|c| c["excerpt_truncated"] == true);
        let mut tx = self.pool.begin().await?;
        for c in &matched.matches {
            sqlx::query("INSERT OR IGNORE INTO case_correlations(id,json) VALUES(?,?)")
                .bind(&c.id)
                .bind(serde_json::to_string(c)?)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(
            json!({"status":if matched.truncated||snapshot.truncated||citations_truncated{"partial"}else{"success"},"record_citations":record_citations,"citations_truncated":citations_truncated,"matches":matched.matches,"comparisons":matched.comparisons,"truncated":matched.truncated||snapshot.truncated,"limitations":["Matches are provisional and do not establish independent corroboration, identity, or causation."]}),
        )
    }
    pub async fn review(
        &self,
        root: &ExhumeAgent,
        id: &str,
        review: &str,
        rationale: &str,
    ) -> Result<()> {
        if !["accepted", "rejected", "needs_corroboration"].contains(&review)
            || rationale.len() > 4096
        {
            bail!("Invalid correlation review");
        }
        let s = self.snapshot(root).await?;
        let record = s
            .correlations
            .iter()
            .find(|c| c.correlation.id == id)
            .context("Correlation is outside this source scope")?;
        if record.validity != "current" && review == "accepted" {
            bail!("Stale correlations require fresh source checks before acceptance");
        }
        let mut decisions = record.decisions.clone();
        decisions.push(json!({"review":review,"rationale":rationale,"recorded_at":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs()}));
        sqlx::query("UPDATE case_correlations SET review=?,rationale=?,decisions=? WHERE id=?")
            .bind(review)
            .bind(rationale)
            .bind(serde_json::to_string(&decisions)?)
            .bind(id)
            .execute(self.pool.as_ref())
            .await?;
        Ok(())
    }
    pub async fn export(&self, root: &ExhumeAgent) -> Result<String> {
        let s = self.snapshot(root).await?;
        let by_id: BTreeMap<_, _> = s.observations.iter().map(|o| (&o.id, o)).collect();
        let mut text=format!("# Case {} — correlations\n\nWorkspace: {}\n\nMatches remain provisional unless reviewed. Source independence and causation are not established by matching.\n\n",self.case_id,self.id);
        for source in &s.sources {
            text.push_str(&format!(
                "- Source {}: {} · {} · {}\n",
                source.source_id,
                source.name,
                if source.available {
                    "available"
                } else {
                    "unavailable"
                },
                source.reason.as_deref().unwrap_or("")
            ));
        }
        text.push_str(&format!(
            "\nDisplay bounded: {}\n\nCollection coverage:\n\n```json\n{}\n```\n",
            s.truncated,
            serde_json::to_string_pretty(&s.coverage)?
        ));
        let descriptors=sqlx::query_as::<_,(String,String)>("SELECT source_id,json FROM case_source_catalog ORDER BY source_id,catalog_hash LIMIT 256").fetch_all(self.pool.as_ref()).await?;
        text.push_str("\n## Source catalog history (no credentials)\n");
        for (id, descriptor) in descriptors {
            if self.sources.contains_key(&id) {
                text.push_str(&format!("\n```json\n{descriptor}\n```\n"));
            }
        }
        for c in &s.correlations {
            text.push_str(&format!(
                "\n## {}\n\n{} · {} · rule {} / {}\n\n{}\n\nReview rationale: {}\n",
                c.correlation.id,
                c.review,
                c.validity,
                c.correlation.rule,
                c.correlation.rule_version,
                c.correlation.explanation,
                c.rationale
            ));
            text.push_str(&format!(
                "\nRule result and limitations:\n\n```json\n{}\n```\n",
                serde_json::to_string_pretty(&c.correlation)?
            ));
            text.push_str(&format!(
                "\nDecision history:\n\n```json\n{}\n```\n",
                serde_json::to_string_pretty(&c.decisions)?
            ));
            for id in [&c.correlation.left, &c.correlation.right] {
                if let Some(o) = by_id.get(id) {
                    text.push_str(&format!("\nSource: `{}`\n\nRaw timestamp: `{}`\n\nUTC milliseconds: `{:?}`\n\nRecord:\n\n```json\n{}\n```\n",serde_json::to_string(&o.reference)?,o.raw_timestamp,o.utc_ms,serde_json::to_string_pretty(&o.raw)?));
                }
            }
        }
        let path = PathBuf::from(s.report_path);
        let target = path.clone();
        tokio::task::spawn_blocking(move || {
            use std::io::Write;
            let mut tmp =
                tempfile::NamedTempFile::new_in(target.parent().context("No report directory")?)?;
            tmp.write_all(text.as_bytes())?;
            tmp.persist(&target).map_err(|e| e.error)?;
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        Ok(path.display().to_string())
    }
}

pub(crate) struct CaseTool {
    pub agent: ExhumeAgent,
    pub operation: &'static str,
}
impl rig::tool::ToolDyn for CaseTool {
    fn name(&self) -> String {
        self.operation.into()
    }
    fn definition<'a>(
        &'a self,
        _prompt: String,
    ) -> rig::wasm_compat::WasmBoxedFuture<'a, rig::completion::ToolDefinition> {
        Box::pin(async move {
            let ids = self
                .agent
                .case
                .as_ref()
                .map(|c| c.source_ids())
                .unwrap_or_default();
            rig::completion::ToolDefinition{name:self.name(),description:if self.operation=="hash_case_attachments" {"Hash exactly approved resolved attachments (1–10, 20 MiB each) using SHA-256. Native file reads; no model. Requires exact observation_ids selectors approved by the investigator."} else if self.operation=="collect_case_observations"{"Collect bounded canonical parsed chat.v1 messages and identifiers from selected source indexes, preserving source generations and raw timestamps. No source writes. Unsupported/missing data is a limitation."}else{"Run deterministic comparisons on previously collected current observations from the selected sources. Equal values and nearby message times create provisional links, not identity or independent corroboration."}.into(),parameters:json!({"type":"object","additionalProperties":false,"properties":{"observation_ids":{"type":"array","maxItems":10,"items":{"type":"string"}},"source_ids":{"type":"array","minItems":1,"maxItems":16,"items":{"type":"string","enum":ids}},"max_records":{"type":"integer","minimum":1,"maximum":200},"window_ms":{"type":"integer","minimum":0,"maximum":86400000},"max_matches":{"type":"integer","minimum":1,"maximum":100},"start_ms":{"type":["integer","null"]},"end_ms":{"type":["integer","null"]}},"required":["source_ids"]})}
        })
    }
    fn call<'a>(
        &'a self,
        args: String,
    ) -> rig::wasm_compat::WasmBoxedFuture<'a, std::result::Result<String, rig::tool::ToolError>>
    {
        Box::pin(async move {
            let execute = async {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Args {
                    source_ids: Vec<String>,
                    observation_ids: Option<Vec<String>>,
                    max_records: Option<usize>,
                    window_ms: Option<u64>,
                    max_matches: Option<usize>,
                    start_ms: Option<i64>,
                    end_ms: Option<i64>,
                }
                let parsed: Args = serde_json::from_str(&args)?;
                if parsed.max_matches.is_some_and(|v| v == 0 || v > 100) {
                    bail!("Case tool match limit must be 1–100");
                }
                let case = self.agent.case.as_ref().context("No case workspace")?;
                let state = self.agent.investigation().await?.snapshot().await?;
                if !state.executions.iter().any(|e| {
                    e.tool_name == self.operation
                        && e.outcome.is_none()
                        && e.parameters
                            == serde_json::from_str::<Value>(&args).unwrap_or(Value::Null)
                }) {
                    bail!("Case tool requires a matching parent execution permit");
                }
                if self.operation == "hash_case_attachments"
                    && !state.steps.iter().any(|s| {
                        s.state == crate::investigation::StepState::Running
                            && s.proposal
                                .source_selectors
                                .get(self.operation)
                                .and_then(|v| v.get("observation_ids"))
                                .is_some_and(|ids| ids.contains(&json!(parsed.observation_ids)))
                    })
                {
                    bail!("Hashing requires explicitly approved exact observation_ids");
                }
                let value = if self.operation == "hash_case_attachments" {
                    case.hash_attachments(
                        &self.agent,
                        &parsed.source_ids,
                        &parsed
                            .observation_ids
                            .context("Exact observation_ids required")?,
                    )
                    .await?
                } else if self.operation == "collect_case_observations" {
                    case.collect(
                        &self.agent,
                        &parsed.source_ids,
                        parsed.max_records.unwrap_or(200),
                        parsed.start_ms,
                        parsed.end_ms,
                    )
                    .await?
                } else {
                    case.correlate_sources(
                        &self.agent,
                        &parsed.source_ids,
                        parsed.window_ms.unwrap_or(300_000),
                        parsed.max_matches.unwrap_or(100),
                    )
                    .await?
                };
                Ok::<String, anyhow::Error>(serde_json::to_string(&value)?)
            }
            .await;
            execute.map_err(|e| rig::tool::ToolError::ToolCallError(e.into()))
        })
    }
}
