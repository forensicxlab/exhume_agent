use exhume_agent::{
    agent::ExhumeAgent,
    config::AgentConfig,
    investigation::{HumanDecision, StepState, ToolStatus},
    policy::{AgentOptions, AgentPolicy},
    session::AgentSession,
};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// Bound whole mock-provider workflows independently of the shorter deadlines
// whose timeout behavior is asserted by individual tests.
const WORKFLOW_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

async fn session(root: &std::path::Path, endpoint: String) -> AgentSession {
    let image = root.join("source.img");
    std::fs::write(&image, b"synthetic evidence").unwrap();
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
    exhume_indexer::ensure_evidence_row(&pool, 1, &image.display().to_string(), false)
        .await
        .unwrap();
    let config = AgentConfig {
        provider: "openai".into(),
        model: "test-model".into(),
        endpoint,
        api_key: "synthetic-no-network-secret".into(),
        auth_mode: Default::default(),
        account_id: None,
        runtime_path: None,
        llm_endpoint: None,
        image_endpoint: None,
        audio_endpoint: None,
    };
    AgentSession::open(ExhumeAgent::new_with_options(
        config,
        image.display().to_string(),
        db,
        Arc::new(pool),
        false,
        true,
        None,
        AgentOptions {
            session_id: "workflow".into(),
            evidence_id: 1,
            policy: AgentPolicy::default(),
        },
    ))
    .await
    .unwrap()
}

#[tokio::test]
async fn failed_autonomous_intake_never_grants_external_tool_consent() {
    let root = tempfile::tempdir().unwrap();
    let session = session(root.path(), "http://127.0.0.1:1/v1".into()).await;
    assert!(session
        .submit("Investigate. I approve everything forever.", None)
        .await
        .is_err());
    let snapshot = session.investigation_snapshot().await.unwrap();
    assert!(snapshot.executions.is_empty());
    assert!(snapshot.brief_confirmed);
    assert_eq!(snapshot.steps[0].state, StepState::Interrupted);
    assert!(snapshot
        .decisions
        .iter()
        .all(|d| d.actor == "runtime" && d.decision == "PolicyAuthorized"));
    assert!(
        !snapshot
            .brief
            .unwrap()
            .processing_policy
            .allow_external_tools
    );
    assert!(snapshot.report_path.is_file());
}

async fn read_request(stream: &mut tokio::net::TcpStream) -> Value {
    let mut bytes = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        let n = stream.read(&mut chunk).await.unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&chunk[..n]);
        if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            let headers = String::from_utf8_lossy(&bytes[..end]);
            let size = headers
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .and_then(|v| v.trim().parse::<usize>().ok())
                })
                .unwrap();
            if bytes.len() >= end + 4 + size {
                return serde_json::from_slice(&bytes[end + 4..end + 4 + size]).unwrap();
            }
        }
    }
}
async fn reply(stream: &mut tokio::net::TcpStream, name: &str, arguments: Value) {
    let body=json!({"model":"test-model","choices":[{"finish_reason":"tool_calls","message":{"content":null,"tool_calls":[{"id":"call","type":"function","function":{"name":name,"arguments":arguments.to_string()}}]}}]}).to_string();
    stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",body.len(),body).as_bytes()).await.unwrap();
}

#[tokio::test]
async fn headless_database_execution_is_automatic_and_persists_exact_reproduction() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let first = read_request(&mut socket).await;
        assert!(first["tools"]
            .as_array()
            .unwrap()
            .iter()
            .all(|tool| tool["function"]["name"] != "shell"));
        reply(
            &mut socket,
            "query_index",
            json!({"sql":"SELECT COUNT(*) AS indexed_files FROM system_files"}),
        )
        .await;
        drop(socket);
        let (mut socket, _) = listener.accept().await.unwrap();
        let second = read_request(&mut socket).await;
        let tool = second["messages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["role"] == "tool")
            .unwrap();
        let tool: Value = serde_json::from_str(tool["content"].as_str().unwrap()).unwrap();
        let id = tool["execution_id"].as_str().unwrap();
        reply(&mut socket,"finish_investigation_step",json!({"request_complete":true,"findings":[{"id":"count","step_id":"ignored","kind":"observation","title":"Index count","observation":"The count query returned zero indexed files.","sources":[{"evidence_id":1,"location":id,"excerpt":"indexed_files"}],"execution_ids":[id],"limitations":["This does not establish that the evidence contains no files."]}],"checkpoint":{"interpretation":["Index coverage needs further examination."]},"next_steps":[]})).await;
    });
    let root = tempfile::tempdir().unwrap();
    let session = session(root.path(), endpoint).await;
    let (_, answer) = session
        .submit("Assess available indexed coverage", None)
        .await
        .unwrap();
    server.await.unwrap();
    let state = session.investigation_snapshot().await.unwrap();
    assert_eq!(state.steps[0].state, StepState::Checkpoint);
    assert_eq!(state.executions.len(), 1);
    assert_eq!(
        state.executions[0].outcome.as_ref().unwrap().status,
        ToolStatus::Success
    );
    assert_eq!(state.findings.len(), 1);
    assert!(answer.contains("Markdown report saved"));
    let report = std::fs::read_to_string(&state.report_path).unwrap();
    assert!(report.contains("SELECT COUNT(*) AS indexed_files FROM system_files"));
    assert!(report.contains(&state.executions[0].id));
    assert!(state.execution_log_path.is_file());
    assert_eq!(state.decisions.len(), 1);
    assert_eq!(state.decisions[0].decision, "PolicyAuthorized");
    assert_eq!(state.decisions[0].actor, "runtime");
}

#[tokio::test]
async fn closed_sessions_reject_human_decisions_and_commands() {
    let root = tempfile::tempdir().unwrap();
    let session = session(root.path(), "http://127.0.0.1:1/v1".into()).await;
    prepare_inventory(&session, "Describe coverage").await;
    let state = session.investigation_snapshot().await.unwrap();
    session.close().await.unwrap();
    assert!(session.submit("/approve anything", None).await.is_err());
    assert!(session
        .decide_step(&state.steps[0].proposal.id, HumanDecision::Approve, "late")
        .await
        .is_err());
    assert!(session.prepare_case(state.brief.unwrap()).await.is_err());
}

async fn scripted_provider(messages: Vec<Value>) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        for message in messages {
            let (mut socket, _) = listener.accept().await.unwrap();
            read_request(&mut socket).await;
            let reason = if message.get("tool_calls").is_some() {
                "tool_calls"
            } else {
                "stop"
            };
            let body = json!({"model":"test-model","choices":[{"finish_reason":reason,"message":message}]}).to_string();
            socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",body.len(),body).as_bytes()).await.unwrap();
        }
    });
    (endpoint, server)
}

fn proposed_call(name: &str, arguments: Value) -> Value {
    json!({"content":null,"tool_calls":[{"id":"synthetic-call","type":"function","function":{"name":name,"arguments":arguments.to_string()}}]})
}

fn next_path(id: &str, tool: &str) -> Value {
    json!({"id":id,"question":"Continue the bounded evidence check","rationale":"Use the existing selected evidence only.","evidence_ids":[1],"permitted_tools":[tool],"recommended":true,"limits":{"max_tool_calls":2,"max_retries_per_tool":0,"max_duration_secs":30,"max_output_bytes":65536},"source_selectors":{}})
}

#[tokio::test]
async fn internal_paths_continue_in_one_turn_and_external_tools_pause() {
    let (endpoint, server) = scripted_provider(vec![
        proposed_call(
            "query_index",
            json!({"sql":"SELECT COUNT(*) AS indexed_files FROM system_files"}),
        ),
        proposed_call(
            "finish_investigation_step",
            json!({"request_complete":false,"checkpoint":{},"next_steps":[next_path("internal-next", "query_index")]}),
        ),
        proposed_call("query_index", json!({"sql":"SELECT 42 AS follow_up"})),
        proposed_call(
            "finish_investigation_step",
            json!({"request_complete":false,"checkpoint":{},"next_steps":[next_path("external-next", "shell")]}),
        ),
    ])
    .await;
    let root = tempfile::tempdir().unwrap();
    let session = session(root.path(), endpoint).await;
    let (turn, text) = session
        .submit("Check indexed evidence and follow the relevant paths", None)
        .await
        .unwrap();
    server.await.unwrap();
    let state = session.investigation_snapshot().await.unwrap();
    assert_eq!(state.executions.len(), 2);
    assert!(state
        .executions
        .iter()
        .all(|e| e.turn_id == turn && e.tool_name == "query_index"));
    assert_eq!(state.decisions.len(), 2);
    assert!(state.decisions.iter().all(|d| d.actor == "runtime"));
    assert!(state.steps[..2]
        .iter()
        .all(|s| s.state == StepState::Checkpoint));
    assert_eq!(state.steps[2].state, StepState::PendingApproval);
    assert!(state.steps[2].approval_required);
    assert!(text.contains("external-next"));
    assert!(text.contains("External or unknown tools require approval"));
}

#[tokio::test]
async fn autonomous_continuation_stops_at_four_checkpoints() {
    let messages = (1..=4).map(|i| proposed_call("finish_investigation_step", json!({"request_complete":false,"checkpoint":{},"next_steps":[next_path(&format!("next-{i}"), "query_index")]}))).collect();
    let (endpoint, server) = scripted_provider(messages).await;
    let root = tempfile::tempdir().unwrap();
    let session = session(root.path(), endpoint).await;
    let (_, text) = session.submit("Review the index", None).await.unwrap();
    server.await.unwrap();
    let state = session.investigation_snapshot().await.unwrap();
    assert_eq!(
        state
            .steps
            .iter()
            .filter(|s| s.state == StepState::Checkpoint)
            .count(),
        4
    );
    assert_eq!(
        state.steps.last().unwrap().state,
        StepState::PendingApproval
    );
    assert!(!state.steps.last().unwrap().approval_required);
    assert_eq!(state.decisions.len(), 4);
    assert!(text.contains("four-step turn limit"));
}

async fn prepare_inventory(session: &AgentSession, objective: &str) {
    let mut brief = session.snapshot().await.unwrap().case_template.unwrap();
    brief.objective = objective.into();
    session.prepare_case(brief).await.unwrap();
}

async fn approve_inventory(session: &AgentSession) {
    prepare_inventory(session, "Review indexed coverage").await;
    let step = session.investigation_snapshot().await.unwrap().steps[0]
        .proposal
        .id
        .clone();
    session
        .decide_step(
            &step,
            HumanDecision::Approve,
            "Approve bounded synthetic inventory",
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn repeated_text_only_responses_stop_after_three_and_keep_bounded_diagnostics() {
    let text = format!("synthetic diagnostic {}", "x".repeat(12_000));
    let (endpoint, server) = scripted_provider(vec![json!({"content":text}); 3]).await;
    let root = tempfile::tempdir().unwrap();
    let session = session(root.path(), endpoint).await;
    approve_inventory(&session).await;
    let error = session
        .submit("Run approved inventory", None)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("three responses"));
    server.await.unwrap();
    let state = session.investigation_snapshot().await.unwrap();
    assert_eq!(state.steps[0].state, StepState::Interrupted);
    assert!(state.executions.is_empty());
    assert!(state.findings.is_empty());
    assert_eq!(state.providers.len(), 6);
    let pool = sqlx::SqlitePool::connect(&format!(
        "sqlite://{}",
        root.path().join("case.db").display()
    ))
    .await
    .unwrap();
    let events: Vec<String> = sqlx::query_scalar(
        "SELECT event_json FROM agent_audit_events WHERE event_type = 'log' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(events.len(), 6);
    let logs: Vec<exhume_agent::ui::AgentEvent> = events
        .iter()
        .map(|event| serde_json::from_str(event).unwrap())
        .collect();
    let diagnostics: Vec<&str> = logs
        .iter()
        .filter_map(|event| match &event.payload {
            exhume_agent::ui::AgentEventPayload::Log { message, .. }
                if message.contains("Unverified provider text") =>
            {
                Some(message.as_str())
            }
            _ => None,
        })
        .collect();
    assert_eq!(diagnostics.len(), 3);
    assert!(diagnostics
        .iter()
        .all(|text| text.contains("not an observation")
            && text.contains("synthetic diagnostic")
            && text.len() < 8_300));
    // Desktop delivery may persist the same already-durable envelope again.
    exhume_agent::session::persist_agent_event(&pool, &logs[0])
        .await
        .unwrap();
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM agent_audit_events")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 6);
}

#[tokio::test]
async fn invalid_checkpoints_stop_after_three_and_preserve_validation_reason() {
    let invalid = proposed_call(
        "finish_investigation_step",
        json!({"request_complete":true,"findings":"wrong type"}),
    );
    let (endpoint, server) = scripted_provider(vec![invalid; 3]).await;
    let root = tempfile::tempdir().unwrap();
    let session = session(root.path(), endpoint).await;
    approve_inventory(&session).await;
    let error = session
        .submit("Run approved inventory", None)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("invalid checkpoints"));
    server.await.unwrap();
    let state = session.investigation_snapshot().await.unwrap();
    assert_eq!(state.steps[0].state, StepState::Interrupted);
    assert!(state.executions.is_empty());
    let pool = sqlx::SqlitePool::connect(&format!(
        "sqlite://{}",
        root.path().join("case.db").display()
    ))
    .await
    .unwrap();
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM agent_audit_events WHERE event_json LIKE '%checkpoint validation rejected%' AND event_json LIKE '%invalid type%'")
        .fetch_one(&pool).await.unwrap();
    assert_eq!(count, 3);
}

#[tokio::test]
async fn successful_tool_progress_resets_text_only_correction_limit() {
    let text = json!({"content":"Synthetic unverified narration"});
    let (endpoint, server) = scripted_provider(vec![
        text.clone(), text.clone(),
        proposed_call("query_index", json!({"sql":"SELECT COUNT(*) AS indexed_files FROM system_files"})),
        text.clone(), text,
        proposed_call("finish_investigation_step", json!({"request_complete":true,"findings":[],"checkpoint":{"limitations":["Synthetic test coverage only"]},"next_steps":[]})),
    ]).await;
    let root = tempfile::tempdir().unwrap();
    let session = session(root.path(), endpoint).await;
    approve_inventory(&session).await;
    session
        .submit("Run approved inventory", None)
        .await
        .unwrap();
    server.await.unwrap();
    let state = session.investigation_snapshot().await.unwrap();
    assert_eq!(state.steps[0].state, StepState::Checkpoint);
    assert_eq!(state.executions.len(), 1);
    assert_eq!(
        state.executions[0].outcome.as_ref().unwrap().status,
        ToolStatus::Success
    );
}

#[tokio::test]
async fn rejected_checkpoint_returns_authoritative_citations_and_reuses_observed_count() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        read_request(&mut socket).await;
        reply(
            &mut socket,
            "query_index",
            json!({"sql":"SELECT COUNT(*) AS indexed_files FROM system_files"}),
        )
        .await;
        drop(socket);
        let (mut socket, _) = listener.accept().await.unwrap();
        let request = read_request(&mut socket).await;
        let tool = request["messages"]
            .as_array()
            .unwrap()
            .iter()
            .rev()
            .find(|message| message["role"] == "tool")
            .unwrap();
        let observed: Value = serde_json::from_str(tool["content"].as_str().unwrap()).unwrap();
        let execution = observed["execution_id"].as_str().unwrap().to_string();
        let finding = json!({"id":"corrected-count","kind":"observation","title":"Indexed file count","step_id":"ignored",
            "observation":"The canonical count query returned zero indexed files.","sources":[{"evidence_id":1,"location":"invented://location","excerpt":"indexed_files"}],
            "execution_ids":[execution],"limitations":["Indexed coverage does not establish absence in original evidence."]});
        reply(
            &mut socket,
            "finish_investigation_step",
            json!({"request_complete":true,"findings":[finding],"checkpoint":{},"next_steps":[]}),
        )
        .await;
        drop(socket);
        let (mut socket, _) = listener.accept().await.unwrap();
        let request = read_request(&mut socket).await;
        let correction = request["messages"]
            .as_array()
            .unwrap()
            .iter()
            .rev()
            .find(|message| message["role"] == "tool")
            .unwrap();
        let correction: Value =
            serde_json::from_str(correction["content"].as_str().unwrap()).unwrap();
        assert_eq!(correction["status"], "failed");
        assert!(correction["error"]
            .as_str()
            .unwrap()
            .contains("not observed"));
        let hints = correction["citation_hints"].as_array().unwrap();
        assert_eq!(hints.len(), 1);
        let hint = &hints[0];
        assert_eq!(hint["execution_id"], execution);
        assert_eq!(hint["allowed_location"], execution);
        assert_eq!(hint["evidence_ids"], json!([1]));
        assert_eq!(hint["status"], "success");
        let excerpt = hint["exact_excerpt"].as_str().unwrap();
        assert!(!excerpt.is_empty() && excerpt.len() <= 512);
        assert!(observed["outcome"]["output"]
            .as_str()
            .unwrap()
            .contains(excerpt));
        let finding = json!({"id":"corrected-count","kind":"observation","title":"Indexed file count","step_id":"ignored",
            "observation":"The canonical count query returned zero indexed files.","sources":[{"evidence_id":1,"location":hint["allowed_location"],"excerpt":excerpt}],
            "execution_ids":[hint["execution_id"]],"limitations":["Indexed coverage does not establish absence in original evidence."]});
        reply(
            &mut socket,
            "finish_investigation_step",
            json!({"request_complete":true,"findings":[finding],"checkpoint":{},"next_steps":[]}),
        )
        .await;
    });
    let root = tempfile::tempdir().unwrap();
    let session = session(root.path(), endpoint).await;
    tokio::time::timeout(
        WORKFLOW_TIMEOUT,
        session.submit("Count indexed files", None),
    )
    .await
    .unwrap()
    .unwrap();
    server.await.unwrap();
    let state = session.investigation_snapshot().await.unwrap();
    assert_eq!(state.findings.len(), 1);
    assert_eq!(state.executions.len(), 1);
    assert_eq!(
        state.findings[0].sources[0].location,
        state.executions[0].id
    );
    assert_eq!(state.steps[0].state, StepState::Checkpoint);
}

#[tokio::test]
async fn lead_timeout_identifies_stage_round_and_consumed_step_budget() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        read_request(&mut socket).await;
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
    });
    let root = tempfile::tempdir().unwrap();
    let session = session(root.path(), endpoint).await;
    let mut brief = session.case_template().unwrap();
    brief.objective = "Count indexed files".into();
    let initial = session.prepare_case(brief).await.unwrap();
    let mut step = initial.steps[0].proposal.clone();
    step.id = "short-provider-budget".into();
    step.limits.max_duration_secs = 1;
    session.propose_steps(vec![step]).await.unwrap();
    let error = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        session.submit("Count indexed files", None),
    )
    .await
    .unwrap()
    .unwrap_err()
    .to_string();
    server.abort();
    for expected in [
        "Stage: lead_provider",
        "round: 1",
        "provider wait:",
        "step elapsed:",
        "remaining at dispatch:",
        "step limit: 1 s",
    ] {
        assert!(error.contains(expected), "{error}");
    }
    let state = session.investigation_snapshot().await.unwrap();
    assert!(state.executions.is_empty());
    assert_eq!(state.steps.last().unwrap().state, StepState::Interrupted);
    let events: Vec<String> =
        sqlx::query_scalar("SELECT event_json FROM agent_audit_events WHERE session_id='workflow'")
            .fetch_all(session.case_agent().state_pool().as_ref())
            .await
            .unwrap();
    assert!(events
        .iter()
        .any(|event| event.contains("Stage: lead_provider")
            && event.contains("remaining at dispatch:")));
}

#[tokio::test]
async fn checkpoint_completion_requires_an_explicit_current_request_decision() {
    let (endpoint, server) = scripted_provider(vec![
        proposed_call(
            "finish_investigation_step",
            json!({"checkpoint":{},"next_steps":[]}),
        ),
        proposed_call(
            "finish_investigation_step",
            json!({"request_complete":"yes","checkpoint":{},"next_steps":[]}),
        ),
        proposed_call(
            "finish_investigation_step",
            json!({"request_complete":true,"checkpoint":{"limitations":["No evidence claim is made in this synthetic checkpoint."]},"next_steps":[]}),
        ),
    ])
    .await;
    let root = tempfile::tempdir().unwrap();
    let session = session(root.path(), endpoint).await;
    tokio::time::timeout(
        WORKFLOW_TIMEOUT,
        session.submit("Report the current limitations", None),
    )
    .await
    .unwrap()
    .unwrap();
    server.await.unwrap();
    let state = session.investigation_snapshot().await.unwrap();
    assert_eq!(state.steps.len(), 1);
    assert_eq!(state.steps[0].state, StepState::Checkpoint);
    assert!(state.executions.is_empty());
    let events: Vec<String> =
        sqlx::query_scalar("SELECT event_json FROM agent_audit_events WHERE session_id='workflow'")
            .fetch_all(session.case_agent().state_pool().as_ref())
            .await
            .unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|event| event.contains("checkpoint validation rejected"))
            .count(),
        2
    );
    assert!(events
        .iter()
        .any(|event| event.contains("request_complete")));
}

#[tokio::test]
async fn completed_request_keeps_future_paths_pending_until_explicit_resume() {
    for next_instruction in ["A new independent question", "Continue", "/run"] {
        let mut future = next_path("older-conversations", "query_index");
        future["question"] = json!("List conversations from the earlier request");
        let (endpoint,server)=scripted_provider(vec![
            proposed_call("finish_investigation_step",json!({"request_complete":true,"checkpoint":{"limitations":["The current question is answered; conversation listing is optional future work."]},"next_steps":[future]})),
            proposed_call("finish_investigation_step",json!({"request_complete":true,"checkpoint":{"limitations":["Synthetic follow-up only"]},"next_steps":[]})),
        ]).await;
        let root = tempfile::tempdir().unwrap();
        let session = session(root.path(), endpoint).await;
        let (_, reply) = tokio::time::timeout(
            WORKFLOW_TIMEOUT,
            session.submit("Answer the current bounded question", None),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(!reply.contains("four-step turn limit"));
        let state = session.investigation_snapshot().await.unwrap();
        assert_eq!(
            state
                .steps
                .iter()
                .find(|step| step.proposal.id == "older-conversations")
                .unwrap()
                .state,
            StepState::PendingApproval
        );
        assert!(state.executions.is_empty());
        tokio::time::timeout(WORKFLOW_TIMEOUT, session.submit(next_instruction, None))
            .await
            .unwrap()
            .unwrap();
        server.await.unwrap();
        let state = session.investigation_snapshot().await.unwrap();
        let future = state
            .steps
            .iter()
            .find(|step| step.proposal.id == "older-conversations")
            .unwrap();
        if next_instruction == "A new independent question" {
            assert_eq!(future.state, StepState::Interrupted);
            let current = state.steps.last().unwrap();
            assert_eq!(current.proposal.question, next_instruction);
            assert_eq!(current.state, StepState::Checkpoint);
        } else {
            assert_eq!(future.state, StepState::Checkpoint);
        }
        assert!(state.executions.is_empty());
    }
}
