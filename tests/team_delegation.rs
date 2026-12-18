use exhume_agent::{
    agent::ExhumeAgent,
    config::AgentConfig,
    execution,
    investigation::{HumanDecision, StepLimits, StepProposal},
    policy::{AgentOptions, AgentPolicy},
    tasks::{self, TaskTool},
    team::{Connection, ModelSelection, SpecialistCategory, SpecialistProfile, TeamConfig},
};
use rig::tool::ToolDyn;
use serde_json::{json, Value};
use std::{collections::BTreeMap, sync::Arc};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn read_request(socket: &mut tokio::net::TcpStream) -> Value {
    let mut bytes = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        let n = socket.read(&mut chunk).await.unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&chunk[..n]);
        assert!(bytes.len() < 1024 * 1024);
        if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            let header = String::from_utf8_lossy(&bytes[..end]);
            let len = header
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .and_then(|v| v.trim().parse::<usize>().ok())
                })
                .unwrap();
            if bytes.len() >= end + 4 + len {
                return serde_json::from_slice(&bytes[end + 4..end + 4 + len]).unwrap();
            }
        }
    }
}
fn answer(valid: bool) -> Value {
    json!({"summary":"The invoice lists 100 EUR.","findings":[{"interpretation":"The listed total is 100 EUR.","citations":[{"locator":if valid {"line:1"}else{"page:999"},"quote":"100 EUR"}]}],"limitations":[]})
}
async fn reply(socket: &mut tokio::net::TcpStream, text: Value) {
    let body=json!({"model":"document-model","choices":[{"finish_reason":"stop","message":{"content":text.to_string()}}]}).to_string();
    socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
}

async fn agent_with_budget(root: &std::path::Path, endpoint: String, budget: u64) -> ExhumeAgent {
    agent_with_endpoints(root, endpoint, budget, "http://127.0.0.1:1/v1".into()).await
}

async fn agent_with_endpoints(
    root: &std::path::Path,
    endpoint: String,
    budget: u64,
    lead_endpoint: String,
) -> ExhumeAgent {
    let source = root.join("source");
    std::fs::create_dir(&source).unwrap();
    std::fs::write(source.join("invoice.txt"), b"Total 100 EUR\n").unwrap();
    let db = root.join("case.db");
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(&db)
                .create_if_missing(true),
        )
        .await
        .unwrap();
    exhume_indexer::ensure_tables(&pool).await.unwrap();
    exhume_indexer::ensure_evidence_row(&pool, 1, &source.display().to_string(), false)
        .await
        .unwrap();
    sqlx::query("INSERT INTO partitions(id,evidence_id,kind) VALUES(2,1,'folder')")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO system_files(evidence_id,partition_id,identifier,absolute_path,name,ftype,size,path_key,metadata) VALUES(1,2,10,'/invoice.txt','invoice.txt','file',14,'/invoice.txt','{}')").execute(&pool).await.unwrap();
    let config:AgentConfig=serde_json::from_value(json!({"provider":"openai","model":"lead-model","endpoint":lead_endpoint,"api_key":"lead-key"})).unwrap();
    let mut team = TeamConfig::from_legacy(&config);
    team.connections.push(Connection {
        id: "documents".into(),
        name: "Independent document endpoint".into(),
        provider: "openai".into(),
        endpoint,
        auth_mode: Default::default(),
        account_id: None,
        runtime_path: None,
    });
    team.specialists[0].model = ModelSelection {
        connection_id: "documents".into(),
        model: "index-model".into(),
    };
    team.specialists.push(SpecialistProfile {
        id: "documents".into(),
        name: "Document specialist".into(),
        category: SpecialistCategory::Document,
        description: "Interpret invoice totals".into(),
        model: ModelSelection {
            connection_id: "documents".into(),
            model: "document-model".into(),
        },
        preprocessing_model: None,
        enabled: true,
        default_for_category: true,
        max_duration_secs: budget,
        max_follow_ups: 2,
        max_output_bytes: 65536,
    });
    let agent = ExhumeAgent::new_with_options(
        config,
        source.display().to_string(),
        db,
        Arc::new(pool),
        false,
        true,
        None,
        AgentOptions {
            session_id: "team-test".into(),
            evidence_id: 1,
            policy: AgentPolicy::default(),
        },
    )
    .with_team(
        team,
        BTreeMap::from([
            ("legacy".into(), "lead-key".into()),
            ("documents".into(), "document-key".into()),
        ]),
    )
    .unwrap();
    agent
        .save_message(&rig::message::Message::user("LEAD-ONLY-HISTORY-MARKER"))
        .await
        .unwrap();
    let mut brief = agent.case_template().unwrap();
    brief.objective = "Review invoice".into();
    brief.processing_policy.allowed_destinations =
        TaskTool::destinations(agent.configured_team().unwrap(), None).unwrap();
    let store = agent.investigation().await.unwrap();
    store.set_case_brief(brief).await.unwrap();
    store
        .propose_steps(vec![StepProposal {
            id: "documents-step".into(),
            question: "What total is listed?".into(),
            rationale: "Read selected invoice".into(),
            evidence_ids: vec![1],
            permitted_tools: vec!["delegate_task".into(), "follow_up_task".into()],
            limits: StepLimits {
                max_tool_calls: 8,
                max_retries_per_tool: 2,
                max_duration_secs: 120,
                max_output_bytes: 1024 * 1024,
            },
            stop_conditions: vec![],
            recommended: true,
            estimated_effort: "bounded".into(),
            limitations: vec![],
            tool_dependencies: BTreeMap::new(),
            source_selectors: ["delegate_task", "follow_up_task"]
                .into_iter()
                .map(|operation| {
                    (
                        operation.into(),
                        BTreeMap::from([
                            ("specialist_id".into(), vec![json!("documents")]),
                            ("file_id".into(), vec![json!(10)]),
                            ("partition_id".into(), vec![json!(2)]),
                        ]),
                    )
                })
                .collect(),
            capability_gap: None,
        }])
        .await
        .unwrap();
    store
        .decide_step(
            "documents-step",
            HumanDecision::Approve,
            "test-investigator",
            "Synthetic fixture",
        )
        .await
        .unwrap();
    store.begin_step("documents-step", "turn").await.unwrap();
    agent
}
async fn agent(root: &std::path::Path, endpoint: String) -> ExhumeAgent {
    agent_with_budget(root, endpoint, 30).await
}

async fn invoke(agent: &ExhumeAgent, operation: &'static str, args: Value) -> Value {
    let store = agent.investigation().await.unwrap();
    let state = store.snapshot().await.unwrap();
    let turn = state
        .steps
        .iter()
        .find(|s| s.state == exhume_agent::investigation::StepState::Running)
        .unwrap()
        .turn_id
        .as_deref()
        .unwrap();
    let dest = TaskTool::destinations(agent.configured_team().unwrap(), Some("documents")).unwrap();
    let permit = store
        .authorize_tool(turn, operation, args.clone(), &[1], dest.first())
        .await
        .unwrap();
    let output = TaskTool {
        agent: agent.clone(),
        operation,
    }
    .call(args.to_string())
    .await;
    let outcome = execution::classify(operation, output.map_err(|e| e.to_string()));
    let output = serde_json::from_str(&outcome.output).unwrap_or(json!({"error":outcome.output}));
    store.complete_tool(permit, outcome).await.unwrap();
    output
}
fn args() -> Value {
    json!({"specialist_id":"documents","file_id":10,"partition_id":2,"objective":"What total is listed?"})
}

#[tokio::test]
async fn routes_to_independent_endpoint_isolates_tasks_and_retains_follow_up_history() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        for expected in [2, 4, 2] {
            let (mut socket, _) = listener.accept().await.unwrap();
            let request = read_request(&mut socket).await;
            assert_eq!(request["model"], "document-model");
            assert_eq!(request["messages"].as_array().unwrap().len(), expected);
            assert!(!request.to_string().contains("LEAD-ONLY-HISTORY-MARKER"));
            assert!(request.get("tools").is_none());
            reply(&mut socket, answer(true)).await;
        }
    });
    let root = tempfile::tempdir().unwrap();
    let agent = agent(root.path(), endpoint).await;
    let first = invoke(&agent, "delegate_task", args()).await;
    assert_eq!(first["status"], "success");
    let task_id = first["task"]["id"].as_str().unwrap();
    let mut follow = args();
    follow["task_id"] = json!(task_id);
    follow["objective"] = json!("Confirm that amount");
    let second = invoke(&agent, "follow_up_task", follow).await;
    assert_eq!(second["task"]["follow_ups"], 1);
    assert_eq!(second["task"]["id"], task_id);
    let fresh = invoke(&agent, "delegate_task", args()).await;
    assert_ne!(fresh["task"]["id"], task_id);
    let tasks = tasks::list(agent.pool(), agent.session_id()).await.unwrap();
    assert_eq!(tasks.len(), 2);
    assert!(tasks
        .iter()
        .all(|t| t.status == "completed" && t.source_sha256.is_some()));
    let transcript = tasks::transcript(agent.pool(), agent.session_id(), task_id)
        .await
        .unwrap();
    assert_eq!(
        transcript["conversation"]["messages"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
    assert!(tasks::transcript(agent.pool(), "another-session", task_id)
        .await
        .is_err());
    server.await.unwrap();
}

#[tokio::test]
async fn fabricated_citations_fail_and_raw_response_is_retained() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        read_request(&mut socket).await;
        reply(&mut socket, answer(false)).await;
    });
    let root = tempfile::tempdir().unwrap();
    let agent = agent(root.path(), endpoint).await;
    let result = invoke(&agent, "delegate_task", args()).await;
    assert_eq!(result["status"], "failed");
    assert!(result["task"]["error"]
        .as_str()
        .unwrap()
        .contains("citation"));
    assert!(result["task"]["result"].is_null());
    let transcript = tasks::transcript(
        agent.pool(),
        agent.session_id(),
        result["task"]["id"].as_str().unwrap(),
    )
    .await
    .unwrap();
    assert!(transcript.to_string().contains("page:999"));
    server.await.unwrap();
}

#[tokio::test]
async fn source_selectors_and_execution_permits_are_required() {
    let root = tempfile::tempdir().unwrap();
    let agent = agent(root.path(), "http://127.0.0.1:1/v1".into()).await;
    assert!(TaskTool {
        agent: agent.clone(),
        operation: "delegate_task"
    }
    .call(args().to_string())
    .await
    .is_err());
    let mut other = args();
    other["file_id"] = json!(999);
    assert!(agent
        .investigation()
        .await
        .unwrap()
        .authorize_tool("turn", "delegate_task", other, &[1], None)
        .await
        .is_err());
    assert!(tasks::list(agent.pool(), agent.session_id())
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn follow_up_rejects_changed_source_before_inference() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        read_request(&mut socket).await;
        reply(&mut socket, answer(true)).await;
    });
    let root = tempfile::tempdir().unwrap();
    let agent = agent(root.path(), endpoint).await;
    let result = invoke(&agent, "delegate_task", args()).await;
    server.await.unwrap();
    std::fs::write(
        root.path().join("source/invoice.txt"),
        b"Changed total 999 EUR",
    )
    .unwrap();
    let mut follow = args();
    follow["task_id"] = result["task"]["id"].clone();
    let result = invoke(&agent, "follow_up_task", follow).await;
    assert_eq!(result["status"], "failed");
    assert!(result["task"]["error"]
        .as_str()
        .unwrap()
        .contains("source changed"));
    assert!(result["task"]["result"].is_null());
}

#[tokio::test]
async fn task_deadline_is_persisted_as_failure() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        read_request(&mut socket).await;
        std::future::pending::<()>().await;
    });
    let root = tempfile::tempdir().unwrap();
    let agent = agent_with_budget(root.path(), endpoint, 1).await;
    let result = invoke(&agent, "delegate_task", args()).await;
    server.abort();
    assert_eq!(result["status"], "failed");
    assert!(result["task"]["error"]
        .as_str()
        .unwrap()
        .contains("time budget"));
    assert!(result["task"]["elapsed_ms"].as_u64().unwrap() >= 1000);
    assert_eq!(
        tasks::list(agent.pool(), agent.session_id()).await.unwrap()[0].status,
        "failed"
    );
}

#[tokio::test]
async fn follow_up_in_a_later_step_requires_explicit_task_approval() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut socket, _) = listener.accept().await.unwrap();
            read_request(&mut socket).await;
            reply(&mut socket, answer(true)).await;
        }
    });
    let root = tempfile::tempdir().unwrap();
    let agent = agent(root.path(), endpoint).await;
    let first = invoke(&agent, "delegate_task", args()).await;
    let task_id = first["task"]["id"].as_str().unwrap();
    let store = agent.investigation().await.unwrap();
    let mut proposal = store.snapshot().await.unwrap().steps[0].proposal.clone();
    store.finish_step("turn", Default::default()).await.unwrap();
    proposal.id = "follow-up-step".into();
    store.propose_steps(vec![proposal.clone()]).await.unwrap();
    store
        .decide_step(
            &proposal.id,
            HumanDecision::Approve,
            "investigator",
            "Follow up selected invoice",
        )
        .await
        .unwrap();
    store.begin_step(&proposal.id, "follow-turn").await.unwrap();
    let mut follow = args();
    follow["task_id"] = json!(task_id);
    let rejected = invoke(&agent, "follow_up_task", follow.clone()).await;
    assert!(rejected["error"]
        .as_str()
        .unwrap()
        .contains("explicit task_id"));
    store
        .finish_step("follow-turn", Default::default())
        .await
        .unwrap();
    proposal.id = "explicit-follow-up-step".into();
    proposal
        .source_selectors
        .get_mut("follow_up_task")
        .unwrap()
        .insert("task_id".into(), vec![json!(task_id)]);
    store.propose_steps(vec![proposal.clone()]).await.unwrap();
    store
        .decide_step(
            &proposal.id,
            HumanDecision::Approve,
            "investigator",
            "Approve exact prior task",
        )
        .await
        .unwrap();
    store
        .begin_step(&proposal.id, "explicit-follow-turn")
        .await
        .unwrap();
    let result = invoke(&agent, "follow_up_task", follow).await;
    assert_eq!(result["status"], "success");
    assert_eq!(result["task"]["step_id"], "documents-step");
    assert_eq!(result["task"]["last_step_id"], "explicit-follow-up-step");
    server.await.unwrap();
}

#[tokio::test]
async fn readable_empty_text_is_distinct_from_corruption_and_provider_failure() {
    let root = tempfile::tempdir().unwrap();
    let agent = agent(root.path(), "http://127.0.0.1:1/v1".into()).await;
    std::fs::write(root.path().join("source/invoice.txt"), b"").unwrap();
    let result = invoke(&agent, "delegate_task", args()).await;
    assert_eq!(result["status"], "success");
    assert_eq!(result["task"]["result"]["findings"], json!([]));
    assert!(result["task"]["result"]["summary"]
        .as_str()
        .unwrap()
        .contains("No readable text"));
}

async fn index_agent(root: &std::path::Path, endpoint: String, calls: usize) -> ExhumeAgent {
    let agent = agent(root, endpoint).await;
    let store = agent.investigation().await.unwrap();
    store.finish_step("turn", Default::default()).await.unwrap();
    let mut proposal = store.snapshot().await.unwrap().steps[0].proposal.clone();
    proposal.id = "index-step".into();
    proposal.permitted_tools = vec!["delegate_index_task".into(), "follow_up_index_task".into()];
    proposal.limits.max_tool_calls = calls;
    proposal.source_selectors = ["delegate_index_task", "follow_up_index_task"]
        .into_iter()
        .map(|op| {
            (
                op.into(),
                BTreeMap::from([
                    ("specialist_id".into(), vec![json!("index_sqlite")]),
                    ("evidence_id".into(), vec![json!(1)]),
                    ("partition_ids".into(), vec![json!([2])]),
                ]),
            )
        })
        .collect();
    store.propose_steps(vec![proposal]).await.unwrap();
    store
        .decide_step(
            "index-step",
            HumanDecision::Approve,
            "investigator",
            "Read the approved index scope",
        )
        .await
        .unwrap();
    store.begin_step("index-step", "index-turn").await.unwrap();
    agent
}
async fn invoke_index(
    agent: &ExhumeAgent,
    operation: &'static str,
    task_id: Option<&str>,
) -> Value {
    let args = json!({"specialist_id":"index_sqlite","evidence_id":1,"partition_ids":[2],"objective":"Find the invoice","context":"SQL-CONTEXT-MARKER","task_id":task_id});
    let store = agent.investigation().await.unwrap();
    let dest =
        TaskTool::destinations(agent.configured_team().unwrap(), Some("index_sqlite")).unwrap();
    let permit = store
        .authorize_tool("index-turn", operation, args.clone(), &[1], dest.first())
        .await
        .unwrap();
    let raw = TaskTool {
        agent: agent.clone(),
        operation,
    }
    .call(args.to_string())
    .await;
    let outcome = execution::classify(operation, raw.map_err(|e| e.to_string()));
    let value = serde_json::from_str(&outcome.output).unwrap_or(json!({"error":outcome.output}));
    store.complete_tool(permit, outcome).await.unwrap();
    value
}
async fn query_reply(socket: &mut tokio::net::TcpStream) {
    let body=json!({"model":"index-model","choices":[{"finish_reason":"tool_calls","message":{"content":null,"tool_calls":[{"id":"sql-call","type":"function","function":{"name":"query_index","arguments":json!({"sql":"SELECT id AS index_row_id, identifier, name FROM system_files WHERE name = ?","params":["invoice.txt"]}).to_string()}}]}}]}).to_string();
    socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
}

#[tokio::test]
async fn typed_index_records_execute_without_a_specialist_provider_call() {
    let root = tempfile::tempdir().unwrap();
    // A provider connection to this endpoint cannot succeed. Native retrieval
    // must finish using only the scoped SQLite data.
    let agent = index_agent(root.path(), "http://127.0.0.1:1/v1".into(), 4).await;
    let args = json!({"specialist_id":"index_sqlite","evidence_id":1,"partition_ids":[2],"objective":"Find the invoice",
        "retrieval":{"operation":"records","references":[{"table":"system_files","row_id":"1","partition_id":2}]}});
    let store = agent.investigation().await.unwrap();
    let permit = store
        .authorize_tool(
            "index-turn",
            "delegate_index_task",
            args.clone(),
            &[1],
            None,
        )
        .await
        .unwrap();
    let raw = TaskTool {
        agent: agent.clone(),
        operation: "delegate_index_task",
    }
    .call(args.to_string())
    .await
    .unwrap();
    let value: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(value["task"]["status"], "completed", "{value}");
    assert_eq!(value["task"]["execution_engine"], "native");
    assert_eq!(value["task"]["timings"]["provider_calls"], 0);
    assert_eq!(
        value["task"]["retrieval_packet"]["packet"]["passages"][0]["reference"]["row_id"],
        "1"
    );
    assert_eq!(value["task"]["candidate_files"][0]["file_id"], "10");
    store
        .complete_tool(permit, execution::classify("delegate_index_task", Ok(raw)))
        .await
        .unwrap();
    assert!(store.snapshot().await.unwrap().providers.is_empty());
}

#[tokio::test]
async fn typed_retrieval_cannot_expand_the_delegated_partition_scope() {
    let root = tempfile::tempdir().unwrap();
    let agent = index_agent(root.path(), "http://127.0.0.1:1/v1".into(), 4).await;
    let args = json!({"specialist_id":"index_sqlite","evidence_id":1,"partition_ids":[2],"objective":"Find the invoice",
        "retrieval":{"operation":"aggregate","filters":{"partition_ids":[3]}}});
    let store = agent.investigation().await.unwrap();
    let permit = store
        .authorize_tool(
            "index-turn",
            "delegate_index_task",
            args.clone(),
            &[1],
            None,
        )
        .await
        .unwrap();
    let raw = TaskTool {
        agent: agent.clone(),
        operation: "delegate_index_task",
    }
    .call(args.to_string())
    .await
    .unwrap();
    let value: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(value["task"]["status"], "failed");
    assert!(value["task"]["error"]
        .as_str()
        .unwrap()
        .contains("delegated scope"));
    store
        .complete_tool(permit, execution::classify("delegate_index_task", Ok(raw)))
        .await
        .unwrap();
    assert!(store.snapshot().await.unwrap().providers.is_empty());
}

#[tokio::test]
async fn typed_search_traverse_and_aggregate_use_native_index_execution() {
    let node = exhume_indexer::retrieval::record_node_id(
        1,
        &exhume_indexer::retrieval::RecordLocator {
            table: exhume_indexer::retrieval::RecordTable::SystemFiles,
            row_id: "1".into(),
            partition_id: 2,
        },
    );
    for request in [
        json!({"operation":"search","query":"invoice"}),
        json!({"operation":"traverse","seed_ids":[node]}),
        json!({"operation":"aggregate"}),
    ] {
        let root = tempfile::tempdir().unwrap();
        let agent = index_agent(root.path(), "http://127.0.0.1:1/v1".into(), 4).await;
        let status = agent
            .build_retrieval_index(
                None,
                Arc::new(std::sync::atomic::AtomicBool::new(false)),
                None,
            )
            .await
            .unwrap();
        assert!(status.available);
        let args = json!({"specialist_id":"index_sqlite","evidence_id":1,"partition_ids":[2],"objective":"Find indexed invoice material","retrieval":request});
        let store = agent.investigation().await.unwrap();
        let permit = store
            .authorize_tool(
                "index-turn",
                "delegate_index_task",
                args.clone(),
                &[1],
                None,
            )
            .await
            .unwrap();
        let raw = TaskTool {
            agent: agent.clone(),
            operation: "delegate_index_task",
        }
        .call(args.to_string())
        .await
        .unwrap();
        let value: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(value["task"]["status"], "completed", "{value}");
        assert_eq!(value["task"]["timings"]["provider_calls"], 0);
        assert!(value["task"]["executions"].as_array().unwrap().is_empty());
        store
            .complete_tool(permit, execution::classify("delegate_index_task", Ok(raw)))
            .await
            .unwrap();
        assert!(store.snapshot().await.unwrap().providers.is_empty());
    }
}
#[tokio::test]
async fn index_role_executes_cited_queries_resolves_file_ids_and_charges_parent_budget() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let request = read_request(&mut socket).await;
        assert_eq!(request["model"], "index-model");
        assert!(request.to_string().contains("SQL-CONTEXT-MARKER"));
        assert!(!request.to_string().contains("LEAD-ONLY-HISTORY-MARKER"));
        assert_eq!(request["tools"].as_array().unwrap().len(), 1);
        query_reply(&mut socket).await;
        let (mut socket, _) = listener.accept().await.unwrap();
        let request = read_request(&mut socket).await;
        let messages = request["messages"].as_array().unwrap();
        let result: Value =
            serde_json::from_str(messages.last().unwrap()["content"].as_str().unwrap()).unwrap();
        let candidate = &result["candidate_files"][0];
        assert_eq!(candidate["index_row_id"], "1");
        assert_eq!(candidate["file_id"], "10");
        reply(&mut socket,json!({"summary":"An indexed invoice was found.","findings":[{"interpretation":"The index contains invoice.txt.","citations":[{"locator":format!("query:{}",candidate["query_id"].as_str().unwrap()),"quote":"invoice.txt"}]}],"candidate_reference_ids":[candidate["reference_id"]],"limitations":[]})).await;
    });
    let root = tempfile::tempdir().unwrap();
    let agent = index_agent(root.path(), endpoint, 4).await;
    let result = invoke_index(&agent, "delegate_index_task", None).await;
    assert_eq!(result["status"], "partial");
    assert_eq!(result["task"]["target"]["kind"], "index");
    assert!(result["task"]["file_id"].is_null());
    assert_eq!(result["task"]["candidate_files"][0]["file_id"], "10");
    let state = agent
        .investigation()
        .await
        .unwrap()
        .snapshot()
        .await
        .unwrap();
    assert_eq!(
        state
            .executions
            .iter()
            .filter(|e| e.step_id == "index-step")
            .count(),
        2
    );
    assert!(state
        .executions
        .iter()
        .filter(|e| e.step_id == "index-step")
        .all(|e| e.outcome.is_some()));
    server.await.unwrap();
}
#[tokio::test]
async fn index_role_cannot_answer_without_a_query_or_forge_candidate_references() {
    for query_first in [false, true] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            if query_first {
                let (mut socket, _) = listener.accept().await.unwrap();
                read_request(&mut socket).await;
                query_reply(&mut socket).await;
            }
            let (mut socket, _) = listener.accept().await.unwrap();
            read_request(&mut socket).await;
            reply(&mut socket,json!({"summary":"Invented answer","findings":[],"candidate_reference_ids":["invented-file"],"limitations":[]})).await;
        });
        let root = tempfile::tempdir().unwrap();
        let agent = index_agent(root.path(), endpoint, 4).await;
        let result = invoke_index(&agent, "delegate_index_task", None).await;
        assert_eq!(result["status"], "failed");
        let error = result["task"]["error"].as_str().unwrap();
        assert!(
            error.contains(if query_first {
                "Invented candidate"
            } else {
                "without a successful query"
            }),
            "{error}"
        );
        server.await.unwrap();
    }
}
#[tokio::test]
async fn nested_sql_cannot_escape_parent_call_budget() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        read_request(&mut socket).await;
        query_reply(&mut socket).await;
    });
    let root = tempfile::tempdir().unwrap();
    let agent = index_agent(root.path(), endpoint, 1).await;
    let result = invoke_index(&agent, "delegate_index_task", None).await;
    assert_eq!(result["status"], "failed");
    assert!(result["task"]["error"]
        .as_str()
        .unwrap()
        .contains("call budget"));
    server.await.unwrap();
}
#[tokio::test]
async fn file_specialists_reject_case_context_before_dispatch() {
    let root = tempfile::tempdir().unwrap();
    let agent = agent(root.path(), "http://127.0.0.1:1/v1".into()).await;
    let mut request = args();
    request["context"] = json!("Do not transmit this case narrative");
    let result = invoke(&agent, "delegate_task", request).await;
    assert!(result["error"]
        .as_str()
        .unwrap()
        .contains("case context is reserved"));
    assert!(tasks::list(agent.pool(), agent.session_id())
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn index_follow_up_rejects_a_changed_inventory_before_contacting_the_model() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        read_request(&mut socket).await;
        query_reply(&mut socket).await;
        let (mut socket, _) = listener.accept().await.unwrap();
        read_request(&mut socket).await;
        reply(&mut socket,json!({"summary":"The query completed.","findings":[],"candidate_reference_ids":[],"limitations":[]})).await;
    });
    let root = tempfile::tempdir().unwrap();
    let agent = index_agent(root.path(), endpoint, 5).await;
    let first = invoke_index(&agent, "delegate_index_task", None).await;
    server.await.unwrap();
    assert_eq!(first["task"]["status"], "completed");
    sqlx::query("INSERT INTO index_runs(evidence_id,partition_id,status) VALUES(1,2,'complete')")
        .execute(agent.pool().as_ref())
        .await
        .unwrap();
    let result = invoke_index(&agent, "follow_up_index_task", first["task"]["id"].as_str()).await;
    assert_eq!(result["status"], "failed");
    assert!(result["task"]["error"]
        .as_str()
        .unwrap()
        .contains("Index binding changed"));
}

#[tokio::test]
async fn lead_delegates_to_sqlite_without_human_step_approval() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let request = read_request(&mut socket).await;
        assert_eq!(request["model"], "lead-model");
        let body = json!({"model":"lead-model","choices":[{"finish_reason":"tool_calls","message":{"content":null,"tool_calls":[{"id":"delegate","type":"function","function":{"name":"delegate_index_task","arguments":json!({"specialist_id":"index_sqlite","evidence_id":1,"partition_ids":[],"objective":"Find the indexed invoice","context":"Check the available index","strategy":"sql","sql_justification":"The search sidecar is unavailable and native record retrieval requires a known row ID; bounded SQL resolves the requested filename without building a new index."}).to_string()}}]}}]}).to_string();
        socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
        drop(socket);
        let (mut socket, _) = listener.accept().await.unwrap();
        let request = read_request(&mut socket).await;
        assert_eq!(request["model"], "index-model");
        query_reply(&mut socket).await;
        drop(socket);
        let (mut socket, _) = listener.accept().await.unwrap();
        let request = read_request(&mut socket).await;
        let result: Value = serde_json::from_str(
            request["messages"].as_array().unwrap().last().unwrap()["content"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        let candidate = &result["candidate_files"][0];
        reply(&mut socket,json!({"summary":"An indexed invoice was found.","findings":[{"interpretation":"The index contains invoice.txt.","citations":[{"locator":format!("query:{}",candidate["query_id"].as_str().unwrap()),"quote":"invoice.txt"}]}],"candidate_reference_ids":[candidate["reference_id"]],"limitations":[]})).await;
        drop(socket);
        let (mut socket, _) = listener.accept().await.unwrap();
        let request = read_request(&mut socket).await;
        assert_eq!(request["model"], "lead-model");
        let body = json!({"model":"lead-model","choices":[{"finish_reason":"tool_calls","message":{"content":null,"tool_calls":[{"id":"finish","type":"function","function":{"name":"finish_investigation_step","arguments":json!({"checkpoint":{},"next_steps":[],"request_complete":true}).to_string()}}]}}]}).to_string();
        socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
    });
    let root = tempfile::tempdir().unwrap();
    let agent = agent_with_endpoints(root.path(), endpoint.clone(), 30, endpoint).await;
    agent
        .investigation()
        .await
        .unwrap()
        .finish_step("turn", Default::default())
        .await
        .unwrap();
    let session = exhume_agent::session::AgentSession::open(agent)
        .await
        .unwrap();
    let mut brief = session.snapshot().await.unwrap().case_template.unwrap();
    brief.objective = "Locate the indexed invoice".into();
    session
        .prepare_case_with_configured_destinations(brief)
        .await
        .unwrap();
    let before = session
        .investigation_snapshot()
        .await
        .unwrap()
        .decisions
        .len();
    session
        .submit("Find the indexed invoice", None)
        .await
        .unwrap();
    server.await.unwrap();
    let state = session.investigation_snapshot().await.unwrap();
    assert_eq!(state.decisions.len(), before + 1);
    assert_eq!(state.decisions.last().unwrap().decision, "PolicyAuthorized");
    assert_eq!(
        state.steps.last().unwrap().state,
        exhume_agent::investigation::StepState::Checkpoint
    );
    let operations = state
        .executions
        .iter()
        .map(|e| e.tool_name.as_str())
        .collect::<Vec<_>>();
    assert_eq!(operations, vec!["delegate_index_task", "index_query"]);
    assert!(state.executions.iter().all(|e| e.outcome.is_some()));
}
