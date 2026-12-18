//! Versioned, secret-free configuration shared by desktop and terminal clients.
use crate::{auth::AuthMode, config::AgentConfig, investigation::ProcessingDestination};
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Connection {
    pub id: String,
    pub name: String,
    pub provider: String,
    pub endpoint: String,
    pub auth_mode: AuthMode,
    pub account_id: Option<String>,
    pub runtime_path: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelSelection {
    pub connection_id: String,
    pub model: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpecialistCategory {
    Image,
    Audio,
    Document,
    IndexSqlite,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpecialistProfile {
    pub id: String,
    pub name: String,
    pub category: SpecialistCategory,
    pub description: String,
    pub model: ModelSelection,
    /// Audio transcription model. Required for audio profiles.
    pub preprocessing_model: Option<ModelSelection>,
    pub enabled: bool,
    pub default_for_category: bool,
    pub max_duration_secs: u64,
    pub max_follow_ups: usize,
    pub max_output_bytes: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DocumentTools {
    pub pdfinfo: String,
    pub pdftotext: String,
    pub pdftoppm: String,
    pub tesseract: String,
}
impl Default for DocumentTools {
    fn default() -> Self {
        Self {
            pdfinfo: "pdfinfo".into(),
            pdftotext: "pdftotext".into(),
            pdftoppm: "pdftoppm".into(),
            tesseract: "tesseract".into(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeamConfig {
    pub schema_version: u32,
    pub connections: Vec<Connection>,
    pub lead: ModelSelection,
    pub specialists: Vec<SpecialistProfile>,
    #[serde(default)]
    pub document_tools: DocumentTools,
    /// Optional explicit model used to build and query derived semantic search.
    #[serde(default)]
    pub embedding_model: Option<ModelSelection>,
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 48
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

impl TeamConfig {
    pub fn from_legacy(config: &AgentConfig) -> Self {
        Self {
            schema_version: 2,
            connections: vec![Connection {
                id: "legacy".into(),
                name: "Existing connection".into(),
                provider: config.provider.clone(),
                endpoint: config.endpoint.clone(),
                auth_mode: config.auth_mode,
                account_id: config.account_id.clone(),
                runtime_path: config.runtime_path.clone(),
            }],
            lead: ModelSelection {
                connection_id: "legacy".into(),
                model: config.model.clone(),
            },
            specialists: vec![Self::index_profile(ModelSelection {
                connection_id: "legacy".into(),
                model: config.model.clone(),
            })],
            document_tools: DocumentTools::default(),
            embedding_model: None,
        }
    }

    fn index_profile(model: ModelSelection) -> SpecialistProfile {
        SpecialistProfile { id: "index_sqlite".into(), name: "SQLite index specialist".into(),
            category: SpecialistCategory::IndexSqlite, description: "Retrieve cited records and candidate files from the Exhume forensic index within the approved scope.".into(),
            model, preprocessing_model: None, enabled: true, default_for_category: true,
            max_duration_secs: 120, max_follow_ups: 3, max_output_bytes: 65536 }
    }

    /// Upgrade existing profiles without changing their destinations. The index role
    /// initially uses the explicitly selected lead connection/model, independently editable.
    pub fn migrate(mut self) -> Self {
        if self.schema_version == 1 {
            self.schema_version = 2;
            if !self
                .specialists
                .iter()
                .any(|p| p.category == SpecialistCategory::IndexSqlite)
            {
                let mut profile = Self::index_profile(self.lead.clone());
                let mut suffix = 2;
                while self.specialists.iter().any(|p| p.id == profile.id) {
                    profile.id = format!("index_sqlite_{suffix}");
                    suffix += 1;
                }
                self.specialists.push(profile);
            }
        }
        self
    }

    pub fn index_specialist(&self) -> Result<&SpecialistProfile> {
        self.specialists
            .iter()
            .find(|p| {
                p.enabled && p.default_for_category && p.category == SpecialistCategory::IndexSqlite
            })
            .ok_or_else(|| anyhow::anyhow!("Configure an enabled default SQLite index specialist"))
    }

    pub fn validate(&self) -> Result<()> {
        self.validate_configuration(true)
    }

    /// Validate metadata for editing or recovering an incomplete account connection.
    /// All structural, endpoint, model, role and capability checks still apply.
    /// Missing account selections, conflicting model account assignments and unsupported
    /// connection authentication modes remain editable; call `validate` before saving
    /// or executing this configuration.
    pub fn validate_draft(&self) -> Result<()> {
        self.validate_configuration(false)
    }

    fn validate_configuration(&self, enforce_account_authentication: bool) -> Result<()> {
        if self.schema_version != 2
            || self.connections.is_empty()
            || self.connections.len() > 64
            || self.specialists.len() > 64
        {
            bail!("Unsupported or oversized team configuration");
        }
        let mut ids = BTreeSet::new();
        for c in &self.connections {
            if !valid_id(&c.id)
                || !ids.insert(&c.id)
                || c.name.trim().is_empty()
                || c.name.len() > 128
            {
                bail!("Connection IDs must be unique lowercase identifiers and names must contain 1–128 bytes");
            }
            if !matches!(
                c.provider.as_str(),
                "openai" | "ollama" | "mistral" | "claude" | "anthropic"
            ) {
                bail!("Unsupported connection provider");
            }
            if enforce_account_authentication && c.auth_mode == AuthMode::Subscription {
                if c.provider == "ollama" {
                    bail!("Connection '{}' does not support connected-account authentication; use API key / local service authentication", c.name);
                }
                if matches!(c.provider.as_str(), "openai" | "mistral")
                    && c.account_id
                        .as_deref()
                        .is_none_or(|id| id.trim().is_empty())
                {
                    bail!("Select a connected account for connection '{}' before saving investigation models", c.name);
                }
            }
            let url = reqwest::Url::parse(&c.endpoint)?;
            if !matches!(url.scheme(), "http" | "https")
                || url.host_str().is_none()
                || !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
            {
                bail!("Connection endpoint must be HTTP(S) without credentials, query or fragment");
            }
        }
        self.resolve(&self.lead, &BTreeMap::new())?;
        let mut ids = BTreeSet::new();
        let mut defaults = BTreeSet::new();
        for p in &self.specialists {
            if !valid_id(&p.id)
                || !ids.insert(&p.id)
                || p.name.trim().is_empty()
                || p.name.len() > 128
                || p.description.trim().is_empty()
                || p.description.len() > 4096
            {
                bail!("Specialists need unique lowercase IDs, names and descriptions");
            }
            if p.max_duration_secs == 0
                || p.max_duration_secs > 300
                || p.max_follow_ups > 8
                || !(1024..=262_144).contains(&p.max_output_bytes)
            {
                bail!("Specialist limits exceed supported bounds");
            }
            if p.enabled && p.default_for_category && !defaults.insert(format!("{:?}", p.category))
            {
                bail!("Only one enabled default per specialist category is allowed");
            }
            let config = self.resolve(&p.model, &BTreeMap::new())?;
            if p.category == SpecialistCategory::Image
                && (config.auth_mode != AuthMode::ApiKey
                    || !matches!(config.provider.as_str(), "openai" | "mistral" | "ollama"))
            {
                bail!("Image specialist requires a supported vision API adapter");
            }
            if p.category == SpecialistCategory::Audio {
                let selection = p.preprocessing_model.as_ref().ok_or_else(|| {
                    anyhow::anyhow!("Audio specialist requires a transcription model")
                })?;
                let config = self.resolve(selection, &BTreeMap::new())?;
                if config.auth_mode != AuthMode::ApiKey {
                    bail!("Audio specialist '{}' uses connected-account sign-in for transcription (connection '{}'). This adapter cannot transcribe audio with that authentication. Keep the connected account for reasoning and select an Ollama or OpenAI-compatible API key / local service connection for transcription.", p.name, selection.connection_id);
                }
                if !matches!(config.provider.as_str(), "openai" | "ollama") {
                    bail!("Audio specialist '{}' uses provider '{}' for transcription, which has no transcription adapter here. Select an Ollama or OpenAI-compatible transcription service connection.", p.name, config.provider);
                }
            } else if p.preprocessing_model.is_some() {
                bail!("Only audio specialists use a preprocessing model");
            }
        }
        self.index_specialist()?;
        if let Some(selection) = &self.embedding_model {
            let config = self.resolve(selection, &BTreeMap::new())?;
            crate::retrieval_embeddings::destination(&config)?;
        }
        for path in [
            &self.document_tools.pdfinfo,
            &self.document_tools.pdftotext,
            &self.document_tools.pdftoppm,
            &self.document_tools.tesseract,
        ] {
            if path.trim().is_empty() || path.len() > 4096 || path.contains('\0') {
                bail!("Invalid document executable path");
            }
        }
        if enforce_account_authentication {
            self.validate_model_account_bindings()?;
        }
        Ok(())
    }

    fn validate_model_account_bindings(&self) -> Result<()> {
        let mut bindings = BTreeMap::new();
        let assignments = std::iter::once(&self.lead).chain(
            self.specialists
                .iter()
                .filter(|profile| profile.enabled)
                .flat_map(|profile| {
                    std::iter::once(&profile.model).chain(profile.preprocessing_model.iter())
                }),
        );
        for assignment in assignments {
            let config = self.resolve(assignment, &BTreeMap::new())?;
            if config.auth_mode != AuthMode::Subscription {
                continue;
            }
            let provider = if config.provider == "anthropic" {
                "claude".into()
            } else {
                config.provider.clone()
            };
            let key = (
                provider,
                config.processing_destination()?,
                config.model.clone(),
            );
            let connection = self
                .connections
                .iter()
                .find(|c| c.id == assignment.connection_id)
                .ok_or_else(|| anyhow::anyhow!("Unknown model connection"))?;
            if let Some((account_id, previous_connection)) = bindings.get(&key) {
                if account_id != &config.account_id {
                    bail!("Model '{}' for provider '{}' at '{}' is assigned to different accounts through connections '{}' and '{}'. Use one account per provider/model assignment.", key.2, key.0, key.1, previous_connection, connection.name);
                }
            } else {
                bindings.insert(key, (config.account_id, connection.name.clone()));
            }
        }
        Ok(())
    }

    /// Credentials are injected by a trusted host and never serialized with profiles.
    pub fn resolve(
        &self,
        selection: &ModelSelection,
        secrets: &BTreeMap<String, String>,
    ) -> Result<AgentConfig> {
        let c = self
            .connections
            .iter()
            .find(|c| c.id == selection.connection_id)
            .ok_or_else(|| anyhow::anyhow!("Unknown model connection"))?;
        if selection.model.trim().is_empty() || selection.model.len() > 256 {
            bail!("Select an explicit model");
        }
        Ok(AgentConfig {
            provider: c.provider.clone(),
            endpoint: c.endpoint.clone(),
            model: selection.model.clone(),
            api_key: secrets.get(&c.id).cloned().unwrap_or_default(),
            auth_mode: c.auth_mode,
            account_id: c.account_id.clone(),
            runtime_path: c.runtime_path.clone(),
            llm_endpoint: None,
            image_endpoint: None,
            audio_endpoint: None,
        })
    }

    pub fn revision(&self) -> Result<String> {
        Ok(hex::encode(Sha256::digest(serde_json::to_vec(self)?)))
    }
}

pub fn destination(config: &AgentConfig) -> Result<ProcessingDestination> {
    Ok(ProcessingDestination {
        provider: config.provider.clone(),
        endpoint: config.processing_destination()?,
        model: config.model.clone(),
        authentication_mode: serde_json::to_value(config.auth_mode)?
            .as_str()
            .unwrap_or_default()
            .into(),
        account_id: config.account_id.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shipped_example_is_valid() {
        serde_json::from_str::<TeamConfig>(include_str!("../examples/team.json"))
            .unwrap()
            .validate()
            .unwrap();
    }
    fn team() -> TeamConfig {
        TeamConfig::from_legacy(&serde_json::from_value(serde_json::json!({"provider":"ollama","endpoint":"http://localhost:11434","model":"test"})).unwrap())
    }
    #[test]
    fn connections_are_explicit_and_secrets_never_enter_config() {
        let mut team = team();
        team.validate().unwrap();
        let key = "secret-marker";
        assert_eq!(
            team.resolve(&team.lead, &BTreeMap::from([("legacy".into(), key.into())]))
                .unwrap()
                .api_key,
            key
        );
        assert!(!serde_json::to_string(&team).unwrap().contains(key));
        team.connections.push(team.connections[0].clone());
        assert!(team.validate().is_err());
    }
    #[test]
    fn revision_changes_with_model_and_unknown_connections_fail() {
        let mut team = team();
        let old = team.revision().unwrap();
        team.lead.model = "other".into();
        assert_ne!(old, team.revision().unwrap());
        team.lead.connection_id = "missing".into();
        assert!(team.validate().is_err());
    }

    #[test]
    fn subscription_connections_require_an_account_for_openai_and_mistral() {
        for provider in ["openai", "mistral"] {
            for account_id in [None, Some("".into()), Some("   ".into())] {
                let mut team = team();
                team.connections[0].provider = provider.into();
                team.connections[0].auth_mode = AuthMode::Subscription;
                team.connections[0].account_id = account_id;
                team.validate_draft().unwrap();
                let error = team.validate().unwrap_err().to_string();
                assert!(error.contains("Select a connected account"));
                assert!(error.contains(&team.connections[0].name));
            }
            let mut team = team();
            team.connections[0].provider = provider.into();
            team.connections[0].auth_mode = AuthMode::Subscription;
            team.connections[0].account_id = Some("synthetic-account".into());
            team.validate_draft().unwrap();
            team.validate().unwrap();
        }
    }

    #[test]
    fn recoverable_account_drafts_do_not_relax_structure_model_or_endpoint_validation() {
        let mut incomplete = team();
        incomplete.connections[0].provider = "openai".into();
        incomplete.connections[0].auth_mode = AuthMode::Subscription;
        incomplete.connections[0].account_id = None;
        incomplete.validate_draft().unwrap();
        assert!(incomplete.validate().is_err());

        let mut invalid = incomplete.clone();
        invalid.connections[0].endpoint = "https://user:secret@example.invalid/v1".into();
        assert!(invalid.validate_draft().is_err());
        let mut invalid = incomplete.clone();
        invalid.lead.connection_id = "unknown".into();
        assert!(invalid.validate_draft().is_err());
        let mut invalid = incomplete.clone();
        invalid.lead.model.clear();
        assert!(invalid.validate_draft().is_err());
        let mut invalid = incomplete.clone();
        invalid.specialists.clear();
        assert!(invalid.validate_draft().is_err());
        let mut invalid = incomplete;
        invalid.specialists[0].max_duration_secs = 0;
        assert!(invalid.validate_draft().is_err());
    }

    fn multiple_account_team() -> TeamConfig {
        let mut team = team();
        team.connections[0].provider = "openai".into();
        team.connections[0].name = "Primary account".into();
        team.connections[0].auth_mode = AuthMode::Subscription;
        team.connections[0].account_id = Some("account-one".into());
        let mut secondary = team.connections[0].clone();
        secondary.id = "secondary".into();
        secondary.name = "Secondary account".into();
        secondary.account_id = Some("account-two".into());
        // Subscription routing is pinned; a cosmetic URL change cannot evade binding.
        secondary.endpoint = "https://alternate.invalid/v1".into();
        team.connections.push(secondary);
        let mut document = team.specialists[0].clone();
        document.id = "document".into();
        document.category = SpecialistCategory::Document;
        document.default_for_category = false;
        document.model.connection_id = "secondary".into();
        team.specialists.push(document);
        team
    }

    #[test]
    fn subscription_model_account_conflicts_remain_editable_but_cannot_execute() {
        let mut team = multiple_account_team();
        team.validate_draft().unwrap();
        let error = team.validate().unwrap_err().to_string();
        assert!(error.contains("different accounts"));
        assert!(error.contains("Primary account"));
        assert!(error.contains("Secondary account"));
        assert!(error.contains("https://api.openai.com/v1"));
        team.connections[1].account_id = team.connections[0].account_id.clone();
        team.validate().unwrap();
    }

    #[test]
    fn different_models_providers_and_disabled_roles_do_not_share_account_bindings() {
        let mut team = multiple_account_team();
        team.specialists[1].model.model = "another-model".into();
        team.validate().unwrap();
        team.specialists[1].model.model = team.lead.model.clone();
        team.specialists[1].enabled = false;
        team.validate().unwrap();
        team.specialists[1].enabled = true;
        team.connections[1].provider = "mistral".into();
        team.validate().unwrap();
    }

    #[test]
    fn native_claude_aliases_share_the_same_model_account_binding() {
        let mut team = multiple_account_team();
        team.connections[0].provider = "claude".into();
        team.connections[1].provider = "anthropic".into();
        assert!(team
            .validate()
            .unwrap_err()
            .to_string()
            .contains("different accounts"));
        team.validate_draft().unwrap();
        team.connections[1].account_id = team.connections[0].account_id.clone();
        team.validate().unwrap();
    }

    #[test]
    fn local_services_reject_subscription_authentication_without_changing_native_account_contracts()
    {
        let mut local = team();
        local.connections[0].auth_mode = AuthMode::Subscription;
        local.connections[0].account_id = Some("synthetic-account".into());
        local.validate_draft().unwrap();
        assert!(local
            .validate()
            .unwrap_err()
            .to_string()
            .contains("does not support connected-account authentication"));
        local.connections[0].auth_mode = AuthMode::ApiKey;
        local.validate().unwrap();
        for provider in ["claude", "anthropic"] {
            let mut team = team();
            team.connections[0].provider = provider.into();
            team.connections[0].auth_mode = AuthMode::Subscription;
            team.connections[0].account_id = None;
            team.validate().unwrap();
        }
    }

    #[test]
    fn audio_can_reason_with_a_connected_account_but_transcribes_with_a_separate_api() {
        let config = serde_json::from_value(serde_json::json!({"provider":"openai","endpoint":"https://api.openai.com/v1","model":"reasoning-model","auth_mode":"subscription","account_id":"synthetic-account"})).unwrap();
        let mut team = TeamConfig::from_legacy(&config);
        let mut audio = team.specialists[0].clone();
        audio.id = "audio".into();
        audio.name = "Audio specialist".into();
        audio.category = SpecialistCategory::Audio;
        audio.preprocessing_model = Some(team.lead.clone());
        team.specialists.push(audio);
        let error = team.validate().unwrap_err().to_string();
        assert!(error.contains("connected-account sign-in for transcription"));
        assert!(error.contains("Keep the connected account for reasoning"));

        let mut transcription = team.connections[0].clone();
        transcription.id = "transcription".into();
        transcription.auth_mode = AuthMode::ApiKey;
        transcription.account_id = None;
        team.connections.push(transcription);
        team.specialists[1].preprocessing_model = Some(ModelSelection {
            connection_id: "transcription".into(),
            model: "gpt-transcribe".into(),
        });
        team.validate().unwrap();
        assert_eq!(
            team.resolve(&team.specialists[1].model, &BTreeMap::new())
                .unwrap()
                .auth_mode,
            AuthMode::Subscription
        );

        team.connections[1].provider = "ollama".into();
        team.connections[1].endpoint = "http://localhost:11434".into();
        team.specialists[1]
            .preprocessing_model
            .as_mut()
            .unwrap()
            .model = "lfm3-audio:latest".into();
        team.validate().unwrap();

        team.connections[1].provider = "mistral".into();
        let error = team.validate().unwrap_err().to_string();
        assert!(error.contains("provider 'mistral'"));
        assert!(error.contains("no transcription adapter"));
    }
}

#[cfg(test)]
mod migration_tests {
    use super::*;
    #[test]
    fn old_teams_gain_an_independent_index_role_and_missing_v2_defaults_fail() {
        let config=serde_json::from_value(serde_json::json!({"provider":"ollama","endpoint":"http://localhost:11434","model":"lead"})).unwrap();
        let mut old = TeamConfig::from_legacy(&config);
        old.schema_version = 1;
        old.specialists.clear();
        let mut migrated = old.migrate();
        migrated.validate().unwrap();
        assert_eq!(migrated.schema_version, 2);
        assert_eq!(migrated.index_specialist().unwrap().model.model, "lead");
        migrated.specialists[0].model.model = "sql-model".into();
        assert_eq!(migrated.lead.model, "lead");
        migrated.specialists[0].enabled = false;
        assert!(migrated.validate().is_err());
    }
}
