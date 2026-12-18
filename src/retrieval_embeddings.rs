//! Explicit, bounded embedding inference for derived evidence search.
use crate::{auth::AuthMode, config::AgentConfig, investigation::ProcessingDestination};
use anyhow::{bail, Context, Result};
use futures_util::StreamExt;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

const MAX_REPLY: usize = 4 * 1024 * 1024;

fn endpoint(config: &AgentConfig, operation: &str) -> Result<reqwest::Url> {
    if config.provider != "ollama" || config.auth_mode != AuthMode::ApiKey {
        bail!("Semantic search requires an explicit Ollama embedding model using local service authentication");
    }
    let mut url = reqwest::Url::parse(&config.endpoint)?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        bail!("Invalid embedding service URL");
    }
    let base = url.path().trim_end_matches('/');
    let base = base
        .strip_suffix("/v1")
        .or_else(|| base.strip_suffix("/api"))
        .unwrap_or(base);
    let path = format!("{base}/api/{operation}");
    url.set_path(&path);
    Ok(url)
}

pub fn destination(config: &AgentConfig) -> Result<ProcessingDestination> {
    if config.model.trim().is_empty() || config.model.len() > 256 {
        bail!("Select an explicit embedding model");
    }
    let mut destination = crate::team::destination(config)?;
    destination.endpoint = endpoint(config, "embed")?
        .to_string()
        .trim_end_matches('/')
        .into();
    Ok(destination)
}

async fn bounded_json(
    response: reqwest::Response,
    cancel: &AtomicBool,
) -> Result<serde_json::Value> {
    let status = response.status();
    if !status.is_success() {
        bail!("Embedding service returned HTTP {status}");
    }
    let mut bytes = Vec::new();
    let mut stream = response.bytes_stream();
    loop {
        if cancel.load(Ordering::Relaxed) {
            bail!("Embedding inference cancelled");
        }
        let chunk = tokio::select! {
            chunk = stream.next() => chunk,
            _ = tokio::time::sleep(Duration::from_millis(100)) => continue,
        };
        let Some(chunk) = chunk else {
            break;
        };
        let chunk = chunk?;
        if bytes.len().saturating_add(chunk.len()) > MAX_REPLY {
            bail!("Embedding response exceeds 4 MiB");
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(serde_json::from_slice(&bytes)?)
}

async fn send(request: reqwest::RequestBuilder, cancel: &AtomicBool) -> Result<reqwest::Response> {
    let response = request.send();
    tokio::pin!(response);
    loop {
        if cancel.load(Ordering::Relaxed) {
            bail!("Embedding inference cancelled");
        }
        tokio::select! {
            result = &mut response => return Ok(result?),
            _ = tokio::time::sleep(Duration::from_millis(100)) => {}
        }
    }
}

/// A profile binds vectors to the model's installed digest, not a mutable tag alone.
pub async fn profile(config: &AgentConfig, cancel: Arc<AtomicBool>) -> Result<String> {
    destination(config)?;
    let value = bounded_json(
        send(
            crate::auth::http_client()
                .await?
                .get(endpoint(config, "tags")?)
                .timeout(Duration::from_secs(120)),
            &cancel,
        )
        .await?,
        &cancel,
    )
    .await?;
    let models = value
        .get("models")
        .and_then(|v| v.as_array())
        .context("Ollama returned no model catalog")?;
    let tagged = format!("{}:latest", config.model);
    let digest = models
        .iter()
        .find(|m| {
            let name = m.get("name").and_then(|v| v.as_str()).unwrap_or("");
            name == config.model || name == tagged
        })
        .and_then(|m| m.get("digest"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty() && s.len() <= 256)
        .context("Embedding model is not installed or has no immutable digest")?;
    Ok(format!(
        "ollama-v1:{}",
        hex::encode(Sha256::digest(serde_json::to_vec(&(
            destination(config)?,
            digest,
        ))?))
    ))
}

#[derive(Deserialize)]
struct EmbeddingResponse {
    embeddings: Vec<Vec<f32>>,
}

/// Input must already have been authorized against every contributing source.
pub async fn embed(
    config: &AgentConfig,
    inputs: &[String],
    cancel: Arc<AtomicBool>,
) -> Result<Vec<Vec<f32>>> {
    destination(config)?;
    if inputs.is_empty()
        || inputs.len() > 32
        || inputs.iter().any(|s| s.is_empty() || s.len() > 65_536)
        || inputs.iter().map(String::len).sum::<usize>() > 262_144
    {
        bail!("Embedding batch exceeds input limits");
    }
    if cancel.load(Ordering::Relaxed) {
        bail!("Embedding inference cancelled");
    }
    let request = crate::auth::http_client()
        .await?
        .post(endpoint(config, "embed")?)
        .timeout(Duration::from_secs(120))
        .json(&serde_json::json!({
            "model":config.model,"input":inputs,"truncate":false,"keep_alive":"5m",
        }))
        .send();
    tokio::pin!(request);
    let response = loop {
        tokio::select! {
            result = &mut request => break result?,
            _ = tokio::time::sleep(Duration::from_millis(100)) => {
                if cancel.load(Ordering::Relaxed) { bail!("Embedding inference cancelled"); }
            }
        }
    };
    let result: EmbeddingResponse = serde_json::from_value(bounded_json(response, &cancel).await?)?;
    let dimensions = result.embeddings.first().map_or(0, Vec::len);
    if result.embeddings.len() != inputs.len()
        || dimensions == 0
        || dimensions > 4096
        || result.embeddings.iter().any(|v| {
            v.len() != dimensions || v.iter().any(|n| !n.is_finite()) || v.iter().all(|n| *n == 0.0)
        })
    {
        bail!("Embedding service returned invalid or mismatched vectors");
    }
    Ok(result.embeddings)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn embedding_adapter_uses_explicit_model_and_rejects_mismatched_results() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for index in 0..3 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut bytes = Vec::new();
                let mut block = [0; 1024];
                let (headers, body_start, length) = loop {
                    let read = socket.read(&mut block).await.unwrap();
                    assert!(read > 0);
                    bytes.extend_from_slice(&block[..read]);
                    assert!(bytes.len() <= 16_384);
                    if let Some(position) = bytes.windows(4).position(|v| v == b"\r\n\r\n") {
                        let headers = String::from_utf8(bytes[..position].to_vec()).unwrap();
                        let length = headers
                            .lines()
                            .find_map(|line| {
                                line.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse::<usize>().unwrap())
                            })
                            .unwrap_or(0);
                        break (headers, position + 4, length);
                    }
                };
                while bytes.len() < body_start + length {
                    let read = socket.read(&mut block).await.unwrap();
                    assert!(read > 0);
                    bytes.extend_from_slice(&block[..read]);
                }
                assert!(!headers.to_ascii_lowercase().contains("authorization:"));
                let body = if index == 0 {
                    assert!(headers.starts_with("GET /api/tags "));
                    r#"{"models":[{"name":"embed:latest","digest":"fixed-model-digest"}]}"#
                } else {
                    assert!(headers.starts_with("POST /api/embed "));
                    let request: serde_json::Value =
                        serde_json::from_slice(&bytes[body_start..body_start + length]).unwrap();
                    assert_eq!(request["model"], "embed:latest");
                    assert_eq!(request["truncate"], false);
                    r#"{"embeddings":[[1.0,0.0],[0.0,1.0]]}"#
                };
                socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
            }
        });
        let config = AgentConfig {
            provider: "ollama".into(),
            endpoint: format!("http://{address}/v1"),
            model: "embed:latest".into(),
            api_key: String::new(),
            auth_mode: AuthMode::ApiKey,
            account_id: None,
            runtime_path: None,
            llm_endpoint: None,
            image_endpoint: None,
            audio_endpoint: None,
        };
        let cancel = Arc::new(AtomicBool::new(false));
        assert!(profile(&config, cancel.clone())
            .await
            .unwrap()
            .starts_with("ollama-v1:"));
        assert_eq!(
            embed(
                &config,
                &[
                    "first fixture passage".into(),
                    "second fixture passage".into()
                ],
                cancel.clone()
            )
            .await
            .unwrap(),
            vec![vec![1.0, 0.0], vec![0.0, 1.0]]
        );
        assert!(embed(&config, &["one passage".into()], cancel.clone())
            .await
            .is_err());
        cancel.store(true, Ordering::Relaxed);
        assert!(embed(&config, &["cancelled passage".into()], cancel)
            .await
            .is_err());
        server.await.unwrap();
    }
    #[test]
    fn embedding_destination_keeps_the_selected_origin_and_path() {
        let mut config = AgentConfig {
            provider: "ollama".into(),
            endpoint: "http://localhost:11434/v1".into(),
            model: "embed:latest".into(),
            auth_mode: AuthMode::ApiKey,
            api_key: String::new(),
            account_id: None,
            runtime_path: None,
            llm_endpoint: None,
            image_endpoint: None,
            audio_endpoint: None,
        };
        assert_eq!(
            destination(&config).unwrap().endpoint,
            "http://localhost:11434/api/embed"
        );
        config.endpoint = "https://example.test/private/api/".into();
        assert_eq!(
            destination(&config).unwrap().endpoint,
            "https://example.test/private/api/embed"
        );
        config.endpoint = "https://user:secret@example.test".into();
        assert!(destination(&config).is_err());
        config.provider = "openai".into();
        assert!(destination(&config).is_err());
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct EmbeddingBuild {
    pub profile: String,
    pub embedded: usize,
    pub partial: bool,
}

impl crate::agent::ExhumeAgent {
    async fn embedding_config(
        &self,
        source_id: Option<&str>,
        case_query: bool,
    ) -> Result<AgentConfig> {
        // Validate source membership before constructing any processing request.
        self.for_source(source_id)?;
        let team = self
            .configured_team()
            .context("Configure investigation models first")?;
        let selection =
            team.config.embedding_model.as_ref().context(
                "Configure an embedding model in Investigation models → Indexing options",
            )?;
        let config = team.config.resolve(selection, &team.secrets)?;
        let destination = destination(&config)?;
        self.investigation()
            .await?
            .authorize_processing(&destination)
            .await?;
        if let Some(case) = self.case_workspace() {
            let sources = if case_query {
                case.source_ids()
            } else {
                vec![source_id.context("Select a case source")?.to_string()]
            };
            case.check_destination(&sources, &destination)?;
        }
        Ok(config)
    }

    /// Generate local-service vectors in resumable batches after lexical publication.
    pub async fn build_retrieval_embeddings(
        &self,
        source_id: Option<&str>,
        cancel: Arc<AtomicBool>,
        progress: Option<tokio::sync::mpsc::Sender<exhume_indexer::retrieval::BuildProgress>>,
    ) -> Result<EmbeddingBuild> {
        use exhume_indexer::retrieval;
        let _cancellation = crate::retrieval::CancelOnDrop(cancel.clone());
        let config = self.embedding_config(source_id, false).await?;
        let agent = self.for_source(source_id)?;
        agent.ensure_retrieval_publication_tracking().await?;
        let mut reader = crate::index_specialist::IndexReader::lease(&agent, &[]).await?;
        let path = agent.retrieval_path()?;
        let profile_id = profile(&config, cancel.clone()).await?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1800);
        let mut embedded = 0;
        loop {
            if cancel.load(Ordering::Relaxed) {
                bail!("Embedding indexing cancelled; completed batches retained");
            }
            if tokio::time::Instant::now() >= deadline {
                bail!("Embedding indexing deadline reached; resume to continue");
            }
            reader.unchanged(&agent, &[]).await?;
            let batch = retrieval::embedding_inputs(
                agent.pool(),
                &path,
                agent.evidence_id(),
                &profile_id,
                16,
            )
            .await?;
            if batch.inputs.is_empty() {
                break;
            }
            let inputs = batch
                .inputs
                .iter()
                .map(|v| v.text.clone())
                .collect::<Vec<_>>();
            let vectors = embed(&config, &inputs, cancel.clone()).await?;
            if profile(&config, cancel.clone()).await? != profile_id {
                bail!("Installed embedding model changed; rebuild using its current profile");
            }
            let values = batch
                .inputs
                .into_iter()
                .zip(vectors)
                .map(|(input, vector)| retrieval::EmbeddingValue {
                    passage_id: input.passage_id,
                    vector,
                })
                .collect::<Vec<_>>();
            embedded += retrieval::store_embeddings(
                agent.pool(),
                &path,
                agent.evidence_id(),
                &batch.generation,
                &profile_id,
                &values,
            )
            .await?;
            if let Some(progress) = &progress {
                let _ = progress.try_send(retrieval::BuildProgress {
                    records: embedded,
                    passages: embedded,
                    phase: "embeddings".into(),
                });
            }
            if embedded >= 50_000 {
                return Ok(EmbeddingBuild {
                    profile: profile_id,
                    embedded,
                    partial: true,
                });
            }
        }
        reader.unchanged(&agent, &[]).await?;
        let state = retrieval::status(agent.pool(), &path, agent.evidence_id()).await?;
        if state.stale
            || !state
                .embedding_coverage
                .iter()
                .any(|coverage| coverage.profile == profile_id && coverage.complete)
        {
            bail!("Embedding coverage changed before completion; resume indexing for the current generation");
        }
        Ok(EmbeddingBuild {
            profile: profile_id,
            embedded,
            partial: false,
        })
    }

    /// Native keyword search needs no inference; semantic requests use the explicitly configured destination.
    pub async fn retrieve_evidence_with_embeddings(
        &self,
        source_id: Option<&str>,
        mut request: exhume_indexer::retrieval::RetrievalRequest,
        cancel: Arc<AtomicBool>,
    ) -> Result<crate::retrieval::EvidencePacket> {
        let _cancellation = crate::retrieval::CancelOnDrop(cancel.clone());
        use exhume_indexer::retrieval::{QueryEmbedding, RetrievalRequest, SearchMode};
        if let RetrievalRequest::Search {
            query,
            mode,
            embedding,
            ..
        } = &mut request
        {
            if !matches!(mode, SearchMode::Keyword) {
                if query.is_empty() || query.len() > 4096 {
                    bail!("Semantic query exceeds input limits");
                }
                let config = self.embedding_config(source_id, true).await?;
                let profile_id = profile(&config, cancel.clone()).await?;
                let state = self.retrieval_status(source_id).await?;
                if !state.embedding_profiles.contains(&profile_id) {
                    bail!("Build embeddings for the configured model before semantic search");
                }
                let mut vectors =
                    embed(&config, std::slice::from_ref(query), cancel.clone()).await?;
                if profile(&config, cancel.clone()).await? != profile_id {
                    bail!("Installed embedding model changed during query inference; retry with its current profile");
                }
                *embedding = Some(QueryEmbedding {
                    profile: profile_id,
                    vector: vectors
                        .pop()
                        .context("Embedding service returned no query vector")?,
                });
            } else if embedding.is_some() {
                bail!("Keyword search does not accept a query embedding");
            }
        }
        self.retrieve_evidence(source_id, &request, cancel).await
    }
}
