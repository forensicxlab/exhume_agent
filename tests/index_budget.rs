//! A model may propose more exploration than the approved nested budget permits.
//! Successful observations must survive native closure without more model calls.
use exhume_agent::{
    agent::ExhumeAgent,
    config::AgentConfig,
    execution,
    investigation::{HumanDecision, StepLimits, StepProposal},
    policy::{AgentOptions, AgentPolicy},
    providers::{self, ProviderRequest},
    tasks::TaskTool,
    team::TeamConfig,
};
use rig::tool::ToolDyn;
use serde_json::{json, Value};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn request(socket: &mut tokio::net::TcpStream) -> Value {
    let mut bytes = vec![];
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
async fn calls(socket: &mut tokio::net::TcpStream, sqls: &[&str]) {
    let calls=sqls.iter().enumerate().map(|(i,sql)|json!({"id":format!("query-{i}"),"type":"function","function":{"name":"query_index","arguments":json!({"sql":sql}).to_string()}})).collect::<Vec<_>>();
    let body=json!({"model":"index-model","choices":[{"finish_reason":"tool_calls","message":{"content":null,"tool_calls":calls}}]}).to_string();
    socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
}
async fn agent(
    root: &std::path::Path,
    endpoint: String,
    max_calls: usize,
    seconds: u64,
) -> ExhumeAgent {
    let source = root.join("source");
    std::fs::create_dir(&source).unwrap();
    let db = root.join("index.sqlite");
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
    for _ in 0..5 {
        sqlx::query("INSERT INTO artifact_objects(evidence_id,partition_id,artifact_id,parser,kind,text,json) VALUES(1,2,1,'mobile_ios_signal','message','Synthetic message','{}')").execute(&pool).await.unwrap();
    }
    let config:AgentConfig=serde_json::from_value(json!({"provider":"openai","model":"index-model","endpoint":endpoint,"api_key":"synthetic-key"})).unwrap();
    let mut team = TeamConfig::from_legacy(&config);
    team.specialists[0].max_duration_secs = seconds;
    let agent = ExhumeAgent::new_with_options(
        config,
        source.display().to_string(),
        db,
        Arc::new(pool),
        false,
        true,
        None,
        AgentOptions {
            session_id: "index-budget".into(),
            evidence_id: 1,
            policy: AgentPolicy::default(),
        },
    )
    .with_team(
        team,
        BTreeMap::from([("legacy".into(), "synthetic-key".into())]),
    )
    .unwrap();
    let mut brief = agent.case_template().unwrap();
    brief.objective = "Count indexed Signal records".into();
    brief.processing_policy.allowed_destinations =
        TaskTool::destinations(agent.configured_team().unwrap(), None).unwrap();
    let store = agent.investigation().await.unwrap();
    store.set_case_brief(brief).await.unwrap();
    store
        .propose_steps(vec![StepProposal {
            id: "budget-step".into(),
            question: "Count indexed Signal records".into(),
            rationale: "Synthetic bounded count".into(),
            evidence_ids: vec![1],
            permitted_tools: vec!["delegate_index_task".into()],
            limits: StepLimits {
                max_tool_calls: max_calls,
                max_retries_per_tool: 2,
                max_duration_secs: 120,
                max_output_bytes: 262144,
            },
            stop_conditions: vec![],
            recommended: true,
            estimated_effort: "bounded".into(),
            limitations: vec![],
            tool_dependencies: BTreeMap::new(),
            source_selectors: BTreeMap::from([(
                "delegate_index_task".into(),
                BTreeMap::from([
                    ("specialist_id".into(), vec![json!("index_sqlite")]),
                    ("evidence_id".into(), vec![json!(1)]),
                    ("partition_ids".into(), vec![json!([2])]),
                ]),
            )]),
            capability_gap: None,
        }])
        .await
        .unwrap();
    store
        .decide_step(
            "budget-step",
            HumanDecision::Approve,
            "test",
            "Synthetic fixture",
        )
        .await
        .unwrap();
    store.begin_step("budget-step", "turn").await.unwrap();
    agent
}
async fn invoke(agent: &ExhumeAgent, explicit_sql: bool) -> Value {
    let mut args = json!({"specialist_id":"index_sqlite","evidence_id":1,"partition_ids":[2],"objective":"Count the indexed Signal records"});
    if explicit_sql {
        args["strategy"] = json!("sql");
        args["sql_justification"]=json!("Exercise the multi-statement SQL planner fallback and its closure; a native retrieval request cannot execute the model's proposed sequence of SQL calls.");
    }
    let store = agent.investigation().await.unwrap();
    let destinations =
        TaskTool::destinations(agent.configured_team().unwrap(), Some("index_sqlite")).unwrap();
    let permit = store
        .authorize_tool(
            "turn",
            "delegate_index_task",
            args.clone(),
            &[1],
            destinations.first(),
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
    let value = serde_json::from_str(&raw).unwrap();
    store
        .complete_tool(permit, execution::classify("delegate_index_task", Ok(raw)))
        .await
        .unwrap();
    value
}
fn assert_retained_count(value: &Value) {
    assert_eq!(value["status"], "partial", "{value}");
    assert_eq!(
        value["truncated"], true,
        "Budget-limited exploration remains partial and bounded"
    );
    assert_eq!(value["task"]["sampled"], true);
    assert!(value["task"]["error"].is_null());
    let findings = value["task"]["result"]["findings"].as_array().unwrap();
    assert!(!findings.is_empty());
    assert!(findings[0]["citations"][0]["quote"]
        .as_str()
        .unwrap()
        .contains("\"signal_count\":5"));
    assert!(findings[0]["citations"][0]["locator"]
        .as_str()
        .unwrap()
        .starts_with("query:"));
    assert!(value["task"]["result"]["limitations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v.as_str().unwrap().contains("Host-generated partial")));
}
const COUNT: &str =
    "SELECT COUNT(*) AS signal_count FROM artifact_objects WHERE parser='mobile_ios_signal'";

#[tokio::test]
async fn too_many_proposed_queries_close_partial_and_reserve_parent_call_slot() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        request(&mut socket).await;
        calls(&mut socket, &[COUNT; 10]).await;
    });
    let root = tempfile::tempdir().unwrap();
    let agent = agent(root.path(), endpoint, 4, 30).await;
    let value = invoke(&agent, true).await;
    assert_retained_count(&value);
    assert_eq!(value["task"]["timings"]["provider_calls"], 1);
    let state = agent
        .investigation()
        .await
        .unwrap()
        .snapshot()
        .await
        .unwrap();
    assert_eq!(state.executions.len(), 3);
    assert_eq!(
        state
            .executions
            .iter()
            .filter(|e| e.tool_name == "index_query")
            .count(),
        2
    );
    assert!(state.executions.iter().all(|e| e.outcome.is_some()));
    server.await.unwrap();
}

#[tokio::test]
async fn failed_later_query_preserves_first_observation_without_more_inference() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        request(&mut socket).await;
        calls(
            &mut socket,
            &[COUNT, "SELECT absent_column FROM artifact_objects", COUNT],
        )
        .await;
    });
    let root = tempfile::tempdir().unwrap();
    let agent = agent(root.path(), endpoint, 8, 30).await;
    let value = invoke(&agent, false).await;
    assert_retained_count(&value);
    assert_eq!(value["task"]["timings"]["provider_calls"], 1);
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
            .filter(|e| e.tool_name == "index_query")
            .count(),
        2
    );
    assert_eq!(
        value["task"]["result"]["findings"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    server.await.unwrap();
}

#[tokio::test]
async fn slow_refinement_closes_partial_before_task_timeout() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
    let warmup: AgentConfig = serde_json::from_value(json!({
        "provider":"openai", "model":"index-model", "endpoint":endpoint,
        "api_key":"synthetic-key"
    }))
    .unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        request(&mut socket).await;
        calls(&mut socket, &[]).await;
        let (mut socket, _) = listener.accept().await.unwrap();
        request(&mut socket).await;
        calls(&mut socket, &[COUNT]).await;
        let (mut socket, _) = listener.accept().await.unwrap();
        request(&mut socket).await;
        tokio::time::sleep(Duration::from_secs(20)).await;
    });
    let root = tempfile::tempdir().unwrap();
    let agent = agent(root.path(), endpoint, 8, 10).await;
    // Cold native certificate/HTTP initialization is not refinement. Complete it
    // before starting the ten-second task whose partial-closure behavior we test.
    tokio::time::timeout(
        Duration::from_secs(30),
        providers::complete(&warmup, &ProviderRequest::default()),
    )
    .await
    .unwrap()
    .unwrap();
    let value = invoke(&agent, false).await;
    assert_retained_count(&value);
    assert_eq!(value["task"]["timings"]["provider_calls"], 2);
    assert!(value["task"]["result"]["limitations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v.as_str().unwrap().contains("duration budget")));
    server.abort();
}

#[tokio::test]
async fn exact_native_count_on_partial_source_is_not_a_truncated_sample() {
    let root = tempfile::tempdir().unwrap();
    // No provider can respond here. This exact count must remain a native read.
    let agent = agent(root.path(), "http://127.0.0.1:1/v1".into(), 8, 30).await;
    let run=sqlx::query("INSERT INTO index_runs(evidence_id,partition_id,status) VALUES(1,2,'completed_with_issues')").execute(agent.pool().as_ref()).await.unwrap().last_insert_rowid();
    sqlx::query("INSERT INTO index_inventory(evidence_id,partition_id,run_id) VALUES(1,2,?)")
        .bind(run)
        .execute(agent.pool().as_ref())
        .await
        .unwrap();
    let args = json!({"specialist_id":"index_sqlite","evidence_id":1,"partition_ids":[2],"objective":"Count the indexed Signal records","strategy":"native","retrieval":{"operation":"aggregate","filters":{"parser":"mobile_ios_signal"}}});
    let store = agent.investigation().await.unwrap();
    let permit = store
        .authorize_tool("turn", "delegate_index_task", args.clone(), &[1], None)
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
    assert_eq!(value["status"], "partial");
    assert_eq!(value["truncated"], false);
    assert_eq!(value["task"]["sampled"], false);
    let packet = &value["task"]["retrieval_packet"]["packet"];
    assert_eq!(packet["aggregates"][0]["count"], "5");
    assert_eq!(packet["coverage"]["partial"], true);
    assert_eq!(packet["truncated"], false);
    assert_eq!(value["task"]["timings"]["provider_calls"], 0);
    let outcome = execution::classify("delegate_index_task", Ok(raw));
    assert_eq!(
        outcome.status,
        exhume_agent::investigation::ToolStatus::Partial
    );
    assert!(!outcome.coverage.truncated);
    assert!(outcome
        .coverage
        .limitations
        .iter()
        .any(|text| text.contains("completed_with_issues")));
    assert!(!outcome
        .coverage
        .limitations
        .iter()
        .any(|text| text.contains("bounded sample")));
    store.complete_tool(permit, outcome).await.unwrap();
    let snapshot = store.snapshot().await.unwrap();
    let inner = snapshot
        .executions
        .iter()
        .find(|e| e.tool_name == "index_query")
        .unwrap()
        .outcome
        .as_ref()
        .unwrap();
    assert_eq!(
        inner.status,
        exhume_agent::investigation::ToolStatus::Partial
    );
    assert!(!inner.coverage.truncated);
    assert!(snapshot.providers.is_empty());
}
