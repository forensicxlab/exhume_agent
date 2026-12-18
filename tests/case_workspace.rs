use exhume_agent::{
    case::{CaseSourceInput, CaseWorkspace},
    config::AgentConfig,
    policy::AgentOptions,
    session::AgentSession,
    tasks::TaskTool,
    team::{destination, TeamConfig},
};
use rig::tool::ToolDyn;
use serde_json::json;
use std::{collections::BTreeMap, sync::Arc};
async fn source(root: &std::path::Path, name: &str, global: i64) -> CaseSourceInput {
    let folder = root.join(name);
    std::fs::create_dir(&folder).unwrap();
    std::fs::write(folder.join("chat.json"), b"Synthetic original chat source").unwrap();
    let db = root.join(format!("{name}.db"));
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(&db)
                .create_if_missing(true),
        )
        .await
        .unwrap();
    exhume_indexer::ensure_tables(&pool).await.unwrap();
    exhume_indexer::ensure_evidence_row(&pool, 1, &folder.display().to_string(), true)
        .await
        .unwrap();
    sqlx::query("INSERT INTO partitions(id,evidence_id,kind) VALUES(1,1,'folder')")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO system_files(id,evidence_id,partition_id,identifier,absolute_path,name,ftype,size,path_key,metadata) VALUES(41,1,1,10,'/chat.json','chat.json','File',30,'/chat.json','{}')").execute(&pool).await.unwrap();
    let raw = json!({"schema":"chat.v1","app":{"bundle_id":"test-chat"},"sender":{"id":"sender@example.test"},"body":"Delivery at Dock C","timestamps":{"message":{"unix_ms":1700000000000_i64+global}},"conversation":{"participants":[]},"large_record_id":9_007_199_254_740_993_u64});
    sqlx::query("INSERT INTO artifact_objects(id,evidence_id,partition_id,artifact_id,file_id,parser,kind,text,json) VALUES(42,1,1,1,41,'test','mobile.communication.message','Synthetic message',?)").bind(raw.to_string()).execute(&pool).await.unwrap();
    pool.close().await;
    CaseSourceInput {
        source_id: name.into(),
        evidence_id: global,
        index_evidence_id: 1,
        name: name.into(),
        source_path: folder,
        index_path: db,
        logical: false,
        origin_group: Some("same-backup".into()),
        allowed_destinations: vec![destination(&config()).unwrap()],
        unavailable_reason: None,
    }
}
fn config() -> AgentConfig {
    serde_json::from_value(
        json!({"provider":"ollama","endpoint":"http://127.0.0.1:1","model":"test"}),
    )
    .unwrap()
}
async fn fixture() -> (tempfile::TempDir, Arc<CaseWorkspace>, AgentSession) {
    let root = tempfile::tempdir().unwrap();
    let a = source(root.path(), "phone", 101).await;
    let b = source(root.path(), "laptop", 202).await;
    let case = CaseWorkspace::open(
        "case-one".into(),
        root.path().join("case"),
        vec![a, b],
        Default::default(),
    )
    .await
    .unwrap();
    let config = config();
    let agent = case
        .agent(
            config.clone(),
            AgentOptions {
                session_id: "case-test".into(),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap()
        .with_team(TeamConfig::from_legacy(&config), Default::default())
        .unwrap();
    let session = AgentSession::open(agent).await.unwrap();
    let mut brief = session.case_template().unwrap();
    brief.objective = "Compare selected chat records".into();
    session.prepare_case(brief).await.unwrap();
    (root, case, session)
}
#[tokio::test]
async fn colliding_local_ids_remain_distinct_and_case_writes_never_touch_indexes() {
    let (_root, case, session) = fixture().await;
    assert_eq!(session.evidence_id(), 101);
    let result = session
        .run_case_comparison(case.source_ids(), 100, 300000)
        .await
        .unwrap();
    assert_eq!(result.correlations.len(), 2);
    assert!(result
        .observations
        .iter()
        .all(|o| o.raw_json.contains("9007199254740993")));
    assert!(result
        .correlations
        .iter()
        .all(|c| c.correlation.independent_sources == Some(false)));
    assert!(result
        .observations
        .iter()
        .any(|o| o.reference.evidence_id == 101 && o.reference.row_id == "42"));
    assert!(result
        .observations
        .iter()
        .any(|o| o.reference.evidence_id == 202 && o.reference.row_id == "42"));
    for input in case.source_inputs() {
        let pool = sqlx::SqlitePool::connect(&format!("sqlite:{}", input.index_path.display()))
            .await
            .unwrap();
        let n: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM sqlite_master WHERE name='agent_sessions'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(n, 0);
    }
    let id = &result.correlations[0].correlation.id;
    session
        .review_case_correlation(id, "accepted", "Compared both original records")
        .await
        .unwrap();
    let context = case
        .investigation_context(session.case_agent())
        .await
        .unwrap();
    assert!(context["correlations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|m| m["review"] == "accepted"));
    assert_eq!(context["record_citations"].as_array().unwrap().len(), 4);
    assert_eq!(context["last_collection"]["status"], "partial");
    assert!(serde_json::to_vec(&context).unwrap().len() <= 65536);
    assert!(std::fs::read_to_string(&result.report_path)
        .unwrap()
        .contains("accepted"));
    let state = session.investigation_snapshot().await.unwrap();
    let correlated = state
        .executions
        .iter()
        .find(|e| e.tool_name == "correlate_case")
        .unwrap();
    let output: serde_json::Value =
        serde_json::from_str(&correlated.outcome.as_ref().unwrap().output).unwrap();
    let citations = output["record_citations"].as_array().unwrap();
    assert_eq!(citations.len(), 4);
    assert!(citations.iter().any(|c| c["source_id"] == "phone"
        && c["evidence_id"] == 101
        && c["file_id"] == "10"
        && c["row_id"] == "42"
        && c["excerpt"] == "Delivery at Dock C"));
    assert!(state.executions.iter().all(|e| e
        .evidence_ids
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>()
        == [101, 202].into_iter().collect()
        && e.outcome.is_some()));
}
#[tokio::test]
async fn reindexing_marks_reviewed_links_stale_without_erasing_decisions() {
    let (_root, case, session) = fixture().await;
    let result = session
        .run_case_comparison(case.source_ids(), 100, 300000)
        .await
        .unwrap();
    let id = &result.correlations[0].correlation.id;
    session
        .review_case_correlation(id, "accepted", "Original review")
        .await
        .unwrap();
    let input = case
        .source_inputs()
        .into_iter()
        .find(|s| s.source_id == "phone")
        .unwrap();
    let pool = sqlx::SqlitePool::connect(&format!("sqlite:{}", input.index_path.display()))
        .await
        .unwrap();
    sqlx::query("INSERT INTO index_runs(evidence_id,partition_id,status) VALUES(1,1,'complete')")
        .execute(&pool)
        .await
        .unwrap();
    let current = case.snapshot(session.case_agent()).await.unwrap();
    let c = current
        .correlations
        .iter()
        .find(|c| &c.correlation.id == id)
        .unwrap();
    assert_eq!(c.validity, "stale");
    assert_eq!(c.review, "accepted");
    assert_eq!(c.decisions.len(), 1);
    assert!(session
        .review_case_correlation(id, "accepted", "Cannot accept stale data")
        .await
        .is_err());
}
#[tokio::test]
async fn foreign_source_references_and_restricted_model_destinations_are_rejected() {
    let (_root, case, session) = fixture().await;
    assert!(case
        .collect(session.case_agent(), &["other-case".into()], 10, None, None)
        .await
        .is_err());
    let other = serde_json::from_value(
        json!({"provider":"openai","endpoint":"https://api.example.test/v1","model":"remote"}),
    )
    .unwrap();
    assert!(case
        .check_destination(&case.source_ids(), &destination(&other).unwrap())
        .is_err());
    let raw=TaskTool{agent:session.case_agent().clone(),operation:"delegate_index_task"}.call(json!({"specialist_id":"index_sqlite","source_id":"other-case","evidence_id":101,"partition_ids":[1],"objective":"Read records"}).to_string()).await;
    assert!(raw.is_err());
}
#[tokio::test]
async fn missing_sources_are_coverage_gaps_and_workspace_scope_cannot_switch_cases() {
    let (root, case, session) = fixture().await;
    std::fs::remove_file(case.source_inputs()[0].index_path.clone()).unwrap();
    let snapshot = case.snapshot(session.case_agent()).await.unwrap();
    assert!(snapshot.sources.iter().any(|s| !s.available));
    assert!(CaseWorkspace::open(
        "another-case".into(),
        root.path().join("case"),
        case.source_inputs(),
        BTreeMap::new()
    )
    .await
    .is_err());
}

#[tokio::test]
async fn attachment_names_require_approved_hashing_and_source_bound_file_targets() {
    let (_root, case, session) = fixture().await;
    for input in case.source_inputs() {
        let pool = sqlx::SqlitePool::connect(&format!("sqlite:{}", input.index_path.display()))
            .await
            .unwrap();
        sqlx::query("INSERT INTO artifact_attachment_refs(id,evidence_id,partition_id,artifact_object_id,parser,app,file_name,resolved_file_id,json) VALUES(7,1,1,42,'test','test-chat','chat.json',41,'{}')").execute(&pool).await.unwrap();
        pool.close().await;
    }
    let first = session
        .run_case_comparison(case.source_ids(), 100, 300000)
        .await
        .unwrap();
    let candidate = first
        .correlations
        .iter()
        .find(|c| c.correlation.rule == "same-attachment-name")
        .unwrap();
    assert!(candidate.correlation.explanation.contains("weak metadata"));
    assert!(!first
        .correlations
        .iter()
        .any(|c| c.correlation.rule == "identical-file-content"));
    let ids = vec![
        candidate.correlation.left.clone(),
        candidate.correlation.right.clone(),
    ];
    assert!(session
        .run_case_hashes(vec!["phone".into()], ids.clone(), 300000)
        .await
        .is_err());
    // The failed operation remains auditable and the next explicit request gets a fresh step.
    let hashed = session
        .run_case_hashes(case.source_ids(), ids.clone(), 300000)
        .await
        .unwrap();
    assert!(hashed
        .correlations
        .iter()
        .any(|c| c.correlation.rule == "identical-file-content"));
    let hashes: Vec<_> = hashed
        .observations
        .iter()
        .filter(|o| o.kind == "file_hash")
        .collect();
    assert_eq!(hashes.len(), 2);
    assert_eq!(hashes[0].value, hashes[1].value);
    let state = session.investigation_snapshot().await.unwrap();
    assert!(state.steps.iter().any(|step| step
        .proposal
        .source_selectors
        .get("hash_case_attachments")
        .is_some_and(|s| s.get("observation_ids") == Some(&vec![json!(ids)]))));
    let files = case
        .search_files(session.case_agent(), "chat")
        .await
        .unwrap();
    assert_eq!(files.len(), 2);
    assert_eq!(files[0].identifier, "10");
    assert_ne!(files[0].source_id, files[1].source_id);
    // The existing app viewer cannot substitute global ID 101 for index-local ID 1.
    assert!(case
        .record_file(session.case_agent(), &ids[0])
        .await
        .unwrap_err()
        .to_string()
        .contains("different evidence ID"));
}

#[tokio::test]
async fn replacing_an_index_invalidates_cached_handles_and_survives_reopen() {
    let (root, case, session) = fixture().await;
    let result = session
        .run_case_comparison(case.source_ids(), 100, 300000)
        .await
        .unwrap();
    let input = case
        .source_inputs()
        .into_iter()
        .find(|s| s.source_id == "phone")
        .unwrap();
    let replacement = source(root.path(), "replacement", 303).await;
    std::fs::rename(&input.index_path, root.path().join("old-phone.db")).unwrap();
    std::fs::copy(&replacement.index_path, &input.index_path).unwrap();
    let snapshot = case.snapshot(session.case_agent()).await.unwrap();
    assert!(snapshot
        .sources
        .iter()
        .any(|s| s.source_id == "phone" && !s.available));
    assert!(snapshot.correlations.iter().all(|c| c.validity == "stale"));
    assert!(case
        .record_file(session.case_agent(), &result.observations[0].id)
        .await
        .is_err());
    let reopened = CaseWorkspace::open(
        "case-one".into(),
        case.directory.clone(),
        case.source_inputs(),
        Default::default(),
    )
    .await
    .unwrap();
    assert_eq!(case.id, reopened.id);
    let pool = sqlx::SqlitePool::connect(&format!(
        "sqlite:{}",
        case.directory.join("agent.sqlite").display()
    ))
    .await
    .unwrap();
    let catalogs: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM case_source_catalog")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(catalogs, 2);
}

#[tokio::test]
async fn case_sql_delegation_uses_one_source_and_returns_global_references() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        for query in [true, false] {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            let mut chunk = [0; 4096];
            let request = loop {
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
                        break serde_json::from_slice::<serde_json::Value>(
                            &bytes[end + 4..end + 4 + len],
                        )
                        .unwrap();
                    }
                }
            };
            assert!(!request.to_string().contains("laptop-secret"));
            let mut response = if query {
                json!({"choices":[{"finish_reason":"tool_calls","message":{"content":null,"tool_calls":[{"id":"sql","type":"function","function":{"name":"query_index","arguments":json!({"sql":"SELECT id AS index_row_id,name FROM system_files","params":[]}).to_string()}}]}}]})
            } else {
                let result: serde_json::Value = serde_json::from_str(
                    request["messages"].as_array().unwrap().last().unwrap()["content"]
                        .as_str()
                        .unwrap(),
                )
                .unwrap();
                let candidate = &result["candidate_files"][0];
                assert_eq!(candidate["source_id"], "phone");
                assert_eq!(candidate["evidence_id"], 101);
                assert_eq!(candidate["index_row_id"], "41");
                assert_eq!(candidate["file_id"], "10");
                json!({"choices":[{"finish_reason":"stop","message":{"content":json!({"summary":"An indexed file was found","findings":[],"candidate_reference_ids":[candidate["reference_id"]],"limitations":[]}).to_string()}}]})
            };
            response["model"] = json!("test");
            let body = response.to_string();
            socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
        }
    });
    let root = tempfile::tempdir().unwrap();
    let mut a = source(root.path(), "phone", 101).await;
    let mut b = source(root.path(), "laptop", 202).await;
    let config: AgentConfig =
        serde_json::from_value(json!({"provider":"openai","endpoint":endpoint,"model":"test"}))
            .unwrap();
    a.allowed_destinations = vec![destination(&config).unwrap()];
    b.allowed_destinations = a.allowed_destinations.clone();
    let pool = sqlx::SqlitePool::connect(&format!("sqlite:{}", b.index_path.display()))
        .await
        .unwrap();
    sqlx::query("UPDATE system_files SET name='laptop-secret.txt'")
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
    let case = CaseWorkspace::open(
        "mock-case".into(),
        root.path().join("case"),
        vec![a, b],
        Default::default(),
    )
    .await
    .unwrap();
    let agent = case
        .agent(
            config.clone(),
            AgentOptions {
                session_id: "case-mock".into(),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap()
        .with_team(TeamConfig::from_legacy(&config), Default::default())
        .unwrap();
    let session = AgentSession::open(agent).await.unwrap();
    let mut brief = session.case_template().unwrap();
    brief.objective = "Locate the selected source's chat file".into();
    let initial = session.prepare_case(brief).await.unwrap();
    let mut proposal = initial.steps[0].proposal.clone();
    proposal.id = "sql-step".into();
    proposal.evidence_ids = vec![101];
    proposal.permitted_tools = vec!["delegate_index_task".into()];
    proposal.tool_dependencies.clear();
    proposal.limits.max_tool_calls = 4;
    proposal.source_selectors = BTreeMap::from([(
        "delegate_index_task".into(),
        BTreeMap::from([
            ("source_id".into(), vec![json!("phone")]),
            ("specialist_id".into(), vec![json!("index_sqlite")]),
            ("evidence_id".into(), vec![json!(101)]),
            ("partition_ids".into(), vec![json!([1])]),
        ]),
    )]);
    let agent = session.case_agent();
    let store = agent.investigation().await.unwrap();
    store.propose_steps(vec![proposal]).await.unwrap();
    store
        .decide_step(
            "sql-step",
            exhume_agent::investigation::HumanDecision::Approve,
            "investigator",
            "Read one source",
        )
        .await
        .unwrap();
    store.begin_step("sql-step", "sql-turn").await.unwrap();
    let args = json!({"source_id":"phone","specialist_id":"index_sqlite","evidence_id":101,"partition_ids":[1],"objective":"Find indexed files","context":"Selected case question"});
    let dest = destination(&config).unwrap();
    let permit = store
        .authorize_tool(
            "sql-turn",
            "delegate_index_task",
            args.clone(),
            &[101],
            Some(&dest),
        )
        .await
        .unwrap();
    let raw = TaskTool {
        agent: agent.clone(),
        operation: "delegate_index_task",
    }
    .call(args.to_string())
    .await
    .map_err(|e| e.to_string());
    let outcome = exhume_agent::execution::classify("delegate_index_task", raw);
    let value: serde_json::Value = serde_json::from_str(&outcome.output).unwrap();
    store.complete_tool(permit, outcome).await.unwrap();
    assert_eq!(value["task"]["source_id"], "phone");
    assert_eq!(
        value["task"]["candidate_files"][0]["evidence_id"], 101,
        "{value:#}"
    );
    tokio::time::timeout(std::time::Duration::from_secs(10), server)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn case_first_lead_turn_persists_native_rag_audit_only_in_case_store() {
    first_native_case_turn(false, false).await;
}

#[tokio::test]
async fn simple_signal_count_uses_two_lead_responses_and_native_aggregate_without_sidecar() {
    first_native_case_turn(true, false).await;
}

#[tokio::test]
async fn live_missing_strategy_is_corrected_before_a_native_count_task_starts() {
    first_native_case_turn(true, true).await;
}

async fn first_native_case_turn(count_signal: bool, repair_strategy: bool) {
    use exhume_agent::investigation::{StepState, ToolStatus};
    use serde_json::Value;
    use std::{sync::atomic::AtomicBool, time::Duration};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
    };

    async fn read_request(socket: &mut TcpStream) -> Value {
        let mut bytes = Vec::new();
        let mut chunk = [0; 4096];
        loop {
            let n = socket.read(&mut chunk).await.unwrap();
            assert!(n > 0);
            bytes.extend_from_slice(&chunk[..n]);
            assert!(bytes.len() < 2 * 1024 * 1024);
            if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                let header = String::from_utf8_lossy(&bytes[..end]);
                let len = header
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .and_then(|value| value.trim().parse::<usize>().ok())
                    })
                    .unwrap();
                if bytes.len() >= end + 4 + len {
                    return serde_json::from_slice(&bytes[end + 4..end + 4 + len]).unwrap();
                }
            }
        }
    }
    async fn reply(socket: &mut TcpStream, name: &str, arguments: Value) {
        let body =
            json!({"model":"lead-rag-test","choices":[{"finish_reason":"tool_calls","message":{
            "content":null,"tool_calls":[{"id":format!("mock-{name}"),"type":"function","function":{
                "name":name,"arguments":arguments.to_string()}}]}}]})
            .to_string();
        socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
    }

    // Native certificate setup initializes the shared transport lazily. Prepare
    // it with synthetic loopback traffic before timing the case protocol; the
    // real turn still has its unchanged deadline and exact provider-call checks.
    let warmup_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let warmup_endpoint = format!("http://{}/v1", warmup_listener.local_addr().unwrap());
    let warmup_server = tokio::spawn(async move {
        let (mut socket, _) = warmup_listener.accept().await.unwrap();
        let request = read_request(&mut socket).await;
        assert_eq!(request["model"], "transport-setup");
        let body = json!({"model":"transport-setup","choices":[{"finish_reason":"stop","message":{"content":"ready"}}]}).to_string();
        socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
    });
    let warmup_config = serde_json::from_value(json!({
        "provider":"openai", "endpoint":warmup_endpoint, "model":"transport-setup"
    }))
    .unwrap();
    tokio::time::timeout(
        Duration::from_secs(60),
        exhume_agent::providers::complete(&warmup_config, &Default::default()),
    )
    .await
    .unwrap()
    .unwrap();
    warmup_server.await.unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = read_request(&mut socket).await;
        assert_eq!(request["model"], "lead-rag-test");
        let instructions = request["messages"][0]["content"].as_str().unwrap();
        assert_eq!(instructions.matches("Configured specialists:").count(), 1);
        let delegate = request["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|tool| tool["function"]["name"] == "delegate_index_task")
            .unwrap();
        let operations: Vec<&str> = delegate["function"]["parameters"]["properties"]["retrieval"]
            ["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .map(|shape| {
                shape["properties"]["operation"]["enum"][0]
                    .as_str()
                    .unwrap()
            })
            .collect();
        assert_eq!(
            operations,
            vec!["search", "records", "traverse", "aggregate"]
        );
        if repair_strategy {
            reply(&mut socket,"delegate_index_task",json!({"source_id":"phone","specialist_id":"index_sqlite","evidence_id":101,"partition_ids":[1],"objective":"Count Signal messages"})).await;
            drop(socket);
            let (mut corrected_socket, _) = listener.accept().await.unwrap();
            request = read_request(&mut corrected_socket).await;
            let tool = request["messages"]
                .as_array()
                .unwrap()
                .iter()
                .rev()
                .find(|message| message["role"] == "tool")
                .unwrap();
            let correction: Value =
                serde_json::from_str(tool["content"].as_str().unwrap()).unwrap();
            assert_eq!(correction["executed"], false);
            assert!(correction["error"].as_str().unwrap().contains("strategy"));
            assert!(correction.get("task").is_none());
            socket = corrected_socket;
        }
        let retrieval = if count_signal {
            json!({"operation":"aggregate","filters":{"parser":"desktop_signal","kind":"mobile.communication.message"},"group_by":"partition"})
        } else {
            json!({"operation":"search","query":"Dock","top_k":3,"mode":"keyword"})
        };
        reply(&mut socket,"delegate_index_task",json!({"source_id":"phone","specialist_id":"index_sqlite",
            "evidence_id":101,"partition_ids":[1],"strategy":"native","objective":if count_signal {"Count indexed Signal messages"} else {"Find indexed messages mentioning Dock C"},
            "retrieval":retrieval})).await;
        drop(socket);

        let (mut socket, _) = listener.accept().await.unwrap();
        let request = read_request(&mut socket).await;
        assert_eq!(request["model"], "lead-rag-test");
        let tool = request["messages"]
            .as_array()
            .unwrap()
            .iter()
            .rev()
            .find(|message| message["role"] == "tool")
            .unwrap();
        let envelope: Value = serde_json::from_str(tool["content"].as_str().unwrap()).unwrap();
        assert!(matches!(
            envelope["outcome"]["status"].as_str(),
            Some("success" | "partial")
        ));
        let result: Value =
            serde_json::from_str(envelope["outcome"]["output"].as_str().unwrap()).unwrap();
        let task = &result["task"];
        assert_eq!(task["status"], "completed", "{result:#}");
        assert_eq!(task["execution_engine"], "native");
        assert_eq!(task["timings"]["provider_calls"], 0);
        let packet = &task["retrieval_packet"];
        assert_eq!(packet["source_id"], "phone");
        assert_eq!(packet["evidence_id"], 101);
        let excerpt = if count_signal {
            let aggregate = packet["packet"]["aggregates"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["label"] == "1")
                .unwrap();
            assert_eq!(aggregate["count"], "5");
            assert!(packet["packet"]["passages"].as_array().unwrap().is_empty());
            "\"count\":\"5\""
        } else {
            let passage = packet["packet"]["passages"]
                .as_array()
                .unwrap()
                .iter()
                .find(|passage| passage["text"] == "Delivery at Dock C")
                .unwrap();
            assert_eq!(passage["reference"]["row_id"], "42");
            assert_eq!(passage["reference"]["partition_id"], 1);
            assert_eq!(task["candidate_files"][0]["source_id"], "phone");
            assert_eq!(task["candidate_files"][0]["evidence_id"], 101);
            assert_eq!(task["candidate_files"][0]["file_id"], "10");
            "Delivery at Dock C"
        };
        assert!(!packet["packet"]["source_revision"]
            .as_str()
            .unwrap()
            .is_empty());
        let native_execution = envelope["citation_hint"]["allowed_location"]
            .as_str()
            .unwrap();
        assert_eq!(native_execution, envelope["execution_id"].as_str().unwrap());
        assert_eq!(envelope["citation_hint"]["evidence_ids"], json!([101]));
        assert_eq!(envelope["source_ids"], json!(["phone"]));
        if count_signal {
            assert_eq!(
                envelope["citation_hint"]["exact_excerpt"],
                "\"count\":\"5\""
            );
        }
        reply(&mut socket,"finish_investigation_step",json!({"findings":[{
            "id":"first-rag-message","step_id":"native-rag-step","kind":"observation",
            "title":if count_signal {"Indexed Signal message count"} else {"Indexed message mentions Dock C"},"observation":if count_signal {"The scoped canonical index contains five Signal message records."} else {"The indexed chat message contains the quoted text."},
            "sources":[{"evidence_id":101,"location":native_execution,"excerpt":excerpt}],
            "execution_ids":[native_execution],"limitations":["Bounded keyword retrieval does not establish complete evidence coverage."]}],
            "request_complete":true,"checkpoint":{"limitations":["Synthetic source records only; no source file content was extracted."]},"next_steps":if count_signal {vec![json!({"id":"optional-conversations","question":"List conversations from the earlier request","rationale":"Optional future work only","evidence_ids":[101],"permitted_tools":["delegate_index_task"],"limits":{"max_tool_calls":4,"max_retries_per_tool":0,"max_duration_secs":120,"max_output_bytes":65536},"recommended":true,"source_selectors":{"delegate_index_task":{"source_id":["phone"],"specialist_id":["index_sqlite"],"evidence_id":[101],"partition_ids":[[1]]}}})]} else {vec![]}})).await;
    });

    let root = tempfile::tempdir().unwrap();
    let mut inputs = vec![
        source(root.path(), "phone", 101).await,
        source(root.path(), "tablet", 202).await,
    ];
    if count_signal {
        let pool = sqlx::SqlitePool::connect(&format!("sqlite:{}", inputs[0].index_path.display()))
            .await
            .unwrap();
        sqlx::query("UPDATE artifact_objects SET parser='desktop_signal' WHERE id=42")
            .execute(&pool)
            .await
            .unwrap();
        for id in 43..47 {
            sqlx::query("INSERT INTO artifact_objects(id,evidence_id,partition_id,artifact_id,file_id,parser,kind,text,json) SELECT ?,evidence_id,partition_id,artifact_id,file_id,parser,kind,text,json FROM artifact_objects WHERE id=42")
                .bind(id).execute(&pool).await.unwrap();
        }
        pool.close().await;
    }
    let config: AgentConfig = serde_json::from_value(
        json!({"provider":"openai","endpoint":endpoint,"model":"lead-rag-test"}),
    )
    .unwrap();
    let mut before = Vec::new();
    for input in &mut inputs {
        input.allowed_destinations = vec![destination(&config).unwrap()];
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                sqlx::sqlite::SqliteConnectOptions::new()
                    .filename(&input.index_path)
                    .read_only(true)
                    .create_if_missing(false),
            )
            .await
            .unwrap();
        let schema: Vec<(String, String, Option<String>)> =
            sqlx::query_as("SELECT type,name,sql FROM sqlite_master ORDER BY type,name")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert!(!schema
            .iter()
            .any(|(_, name, _)| name == "agent_audit_events"));
        let revision = exhume_indexer::publication::revision(&pool, input.index_evidence_id)
            .await
            .unwrap();
        before.push((pool, schema, revision));
    }
    let case = CaseWorkspace::open(
        "first-native-turn".into(),
        root.path().join("case"),
        inputs,
        Default::default(),
    )
    .await
    .unwrap();
    let mut team = TeamConfig::from_legacy(&config);
    // Any specialist inference would either reach the mock as the wrong model,
    // or fail the case destination policy. Native search must not invoke it.
    team.specialists[0].model.model = "must-not-run-sqlite-model".into();
    let agent = case
        .agent(
            config,
            AgentOptions {
                session_id: "first-native-turn".into(),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap()
        .with_team(team, Default::default())
        .unwrap();
    if count_signal {
        assert!(
            !agent
                .retrieval_status(Some("phone"))
                .await
                .unwrap()
                .available
        );
    } else {
        let built = agent
            .build_retrieval_index(Some("phone"), Arc::new(AtomicBool::new(false)), None)
            .await
            .unwrap();
        assert!(built.available);
    }
    if count_signal {
        agent
            .save_message(&rig::message::Message::user(
                "Earlier background request: list the conversations after examining the evidence.",
            ))
            .await
            .unwrap();
    }
    let session = AgentSession::open(agent).await.unwrap();
    let mut brief = session.case_template().unwrap();
    brief.objective = if count_signal {
        "This is a test: count the Signal messages"
    } else {
        "Find indexed chat messages mentioning Dock C"
    }
    .into();
    let initial = session.prepare_case(brief).await.unwrap();
    if count_signal {
        assert_eq!(
            initial.steps[0].proposal.permitted_tools,
            vec!["delegate_index_task"]
        );
        assert_eq!(
            initial.steps[0].proposal.source_selectors["delegate_index_task"]["source_id"],
            vec![json!("phone"), json!("tablet")]
        );
    }
    let mut step = initial.steps[0].proposal.clone();
    step.id = "native-rag-step".into();
    step.evidence_ids = vec![101];
    step.permitted_tools = vec!["delegate_index_task".into()];
    step.tool_dependencies.clear();
    step.limits.max_tool_calls = 4;
    step.source_selectors = BTreeMap::from([(
        "delegate_index_task".into(),
        BTreeMap::from([
            ("source_id".into(), vec![json!("phone")]),
            ("specialist_id".into(), vec![json!("index_sqlite")]),
            ("evidence_id".into(), vec![json!(101)]),
            ("partition_ids".into(), vec![json!([1])]),
        ]),
    )]);
    session.propose_steps(vec![step]).await.unwrap();
    let (turn, _) = tokio::time::timeout(
        Duration::from_secs(20),
        session.submit(
            if count_signal {
                "This is a test: count the Signal messages"
            } else {
                "Run the scoped native search"
            },
            None,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap();
    let state = session.investigation_snapshot().await.unwrap();
    let step = state
        .steps
        .iter()
        .find(|step| step.proposal.id == "native-rag-step")
        .unwrap();
    assert_eq!(step.state, StepState::Checkpoint);
    assert_eq!(step.turn_id.as_deref(), Some(turn.as_str()));
    assert_eq!(state.findings.len(), 1);
    assert_eq!(state.findings[0].sources[0].evidence_id, 101);
    assert_eq!(
        state.findings[0].sources[0].excerpt,
        if count_signal {
            "\"count\":\"5\""
        } else {
            "Delivery at Dock C"
        }
    );
    assert!(!state.findings[0].reproduction_steps.is_empty());
    assert!(state
        .providers
        .iter()
        .all(|provider| provider.model == "lead-rag-test"));
    assert_eq!(session.specialist_tasks().await.unwrap().len(), 1);
    if count_signal {
        assert_eq!(
            state
                .steps
                .iter()
                .find(|step| step.proposal.id == "optional-conversations")
                .unwrap()
                .state,
            StepState::PendingApproval
        );
    }
    assert_eq!(state.executions.len(), 2);
    assert!(state
        .executions
        .iter()
        .all(|execution| execution.evidence_ids == vec![101]
            && matches!(
                execution.outcome.as_ref().unwrap().status,
                ToolStatus::Success | ToolStatus::Partial
            )));
    let logs: Vec<(i64,String)> = sqlx::query_as("SELECT evidence_id,event_json FROM agent_audit_events WHERE session_id=? AND event_type='log' ORDER BY id")
        .bind("first-native-turn").fetch_all(session.case_agent().state_pool().as_ref()).await.unwrap();
    let diagnostics: Vec<_> = logs
        .iter()
        .filter(|(_, event)| event.contains("Provider round"))
        .collect();
    assert_eq!(diagnostics.len(), if repair_strategy { 3 } else { 2 });
    for (evidence_id, event) in diagnostics {
        assert_eq!(*evidence_id, 101);
        assert_eq!(
            serde_json::from_str::<Value>(event).unwrap()["evidence_id"],
            101
        );
    }
    for (pool, schema, revision) in before {
        let after: Vec<(String, String, Option<String>)> =
            sqlx::query_as("SELECT type,name,sql FROM sqlite_master ORDER BY type,name")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(after, schema);
        assert!(!after
            .iter()
            .any(|(_, name, _)| name == "agent_audit_events"));
        assert_eq!(
            exhume_indexer::publication::revision(&pool, 1)
                .await
                .unwrap(),
            revision
        );
        pool.close().await;
    }
}

#[tokio::test]
async fn case_derived_instructions_inherit_permissions_for_sql_and_file_delegation() {
    let (root, original, _) = fixture().await;
    let mut inputs = original.source_inputs();
    inputs
        .iter_mut()
        .find(|s| s.source_id == "laptop")
        .unwrap()
        .allowed_destinations
        .clear();
    let case = CaseWorkspace::open(
        "restricted".into(),
        root.path().join("restricted"),
        inputs,
        Default::default(),
    )
    .await
    .unwrap();
    let cfg = config();
    let mut team = TeamConfig::from_legacy(&cfg);
    let mut documents = team.specialists[0].clone();
    documents.id = "documents".into();
    documents.category = exhume_agent::team::SpecialistCategory::Document;
    team.specialists.push(documents);
    let agent = case
        .agent(
            cfg.clone(),
            AgentOptions {
                session_id: "restricted".into(),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap()
        .with_team(team, Default::default())
        .unwrap();
    let session = AgentSession::open(agent).await.unwrap();
    let mut brief = session.case_template().unwrap();
    brief.objective = "A question containing case-wide context".into();
    let initial = session.prepare_case(brief).await.unwrap();
    let mut step = initial.steps[0].proposal.clone();
    step.id = "restricted-sql".into();
    step.evidence_ids = vec![101];
    step.permitted_tools = vec!["delegate_index_task".into(), "delegate_task".into()];
    step.tool_dependencies.clear();
    step.source_selectors = BTreeMap::from([(
        "delegate_index_task".into(),
        BTreeMap::from([
            ("source_id".into(), vec![json!("phone")]),
            ("specialist_id".into(), vec![json!("index_sqlite")]),
            ("evidence_id".into(), vec![json!(101)]),
            ("partition_ids".into(), vec![json!([1])]),
        ]),
    )]);
    step.source_selectors.insert(
        "delegate_task".into(),
        BTreeMap::from([
            ("specialist_id".into(), vec![json!("documents")]),
            ("file_id".into(), vec![json!(10)]),
            ("partition_id".into(), vec![json!(1)]),
            ("source_id".into(), vec![json!("phone")]),
            (
                "source_target".into(),
                vec![json!({"source_id":"phone","file_id":10,"partition_id":1})],
            ),
        ]),
    );
    let store = session.case_agent().investigation().await.unwrap();
    store.propose_steps(vec![step]).await.unwrap();
    store
        .decide_step(
            "restricted-sql",
            exhume_agent::investigation::HumanDecision::Approve,
            "investigator",
            "Query only phone",
        )
        .await
        .unwrap();
    store
        .begin_step("restricted-sql", "restricted-turn")
        .await
        .unwrap();
    let args = json!({"source_id":"phone","specialist_id":"index_sqlite","evidence_id":101,"partition_ids":[1],"objective":"Find indexed files"});
    store
        .authorize_tool(
            "restricted-turn",
            "delegate_index_task",
            args.clone(),
            &[101],
            Some(&destination(&cfg).unwrap()),
        )
        .await
        .unwrap();
    let error = TaskTool {
        agent: session.case_agent().clone(),
        operation: "delegate_index_task",
    }
    .call(args.to_string())
    .await
    .unwrap_err();
    assert!(
        error.to_string().contains("Source laptop does not permit"),
        "{error}"
    );
    let args = json!({"specialist_id":"documents","source_id":"phone","file_id":10,"partition_id":1,"source_target":{"source_id":"phone","file_id":10,"partition_id":1},"objective":"Read the file selected by the case lead"});
    store
        .authorize_tool(
            "restricted-turn",
            "delegate_task",
            args.clone(),
            &[101],
            Some(&destination(&cfg).unwrap()),
        )
        .await
        .unwrap();
    let error = TaskTool {
        agent: session.case_agent().clone(),
        operation: "delegate_task",
    }
    .call(args.to_string())
    .await
    .unwrap_err();
    assert!(
        error.to_string().contains("Source laptop does not permit"),
        "{error}"
    );
}

#[tokio::test]
async fn file_target_selectors_cannot_form_cross_source_combinations() {
    let (_, _, session) = fixture().await;
    let store = session.case_agent().investigation().await.unwrap();
    let mut step = store.snapshot().await.unwrap().steps[0].proposal.clone();
    step.id = "file-tuples".into();
    step.permitted_tools = vec!["delegate_task".into()];
    step.tool_dependencies.clear();
    step.source_selectors = BTreeMap::from([(
        "delegate_task".into(),
        BTreeMap::from([
            ("specialist_id".into(), vec![json!("documents")]),
            ("source_id".into(), vec![json!("phone"), json!("laptop")]),
            ("file_id".into(), vec![json!(10), json!(11)]),
            ("partition_id".into(), vec![json!(1)]),
            (
                "source_target".into(),
                vec![
                    json!({"source_id":"phone","file_id":10,"partition_id":1}),
                    json!({"source_id":"laptop","file_id":11,"partition_id":1}),
                ],
            ),
        ]),
    )]);
    store.propose_steps(vec![step]).await.unwrap();
    store
        .decide_step(
            "file-tuples",
            exhume_agent::investigation::HumanDecision::Approve,
            "investigator",
            "Examine these exact tuples",
        )
        .await
        .unwrap();
    store.begin_step("file-tuples", "tuple-turn").await.unwrap();
    let args = json!({"specialist_id":"documents","source_id":"phone","file_id":11,"partition_id":1,"source_target":{"source_id":"phone","file_id":11,"partition_id":1},"objective":"Read this file"});
    assert!(store
        .authorize_tool(
            "tuple-turn",
            "delegate_task",
            args,
            &[101],
            Some(&destination(&config()).unwrap())
        )
        .await
        .unwrap_err()
        .to_string()
        .contains("source_target"));
}

#[tokio::test]
async fn case_store_paths_cannot_modify_original_directories_or_reuse_source_indexes() {
    let root = tempfile::tempdir().unwrap();
    let mut input = source(root.path(), "phone", 101).await;
    let forbidden = input.source_path.join("derived");
    assert!(CaseWorkspace::open(
        "case-one".into(),
        forbidden.clone(),
        vec![input.clone()],
        Default::default()
    )
    .await
    .is_err());
    assert!(!forbidden.exists());
    let state = root.path().join("state");
    std::fs::create_dir(&state).unwrap();
    let index = state.join("agent.sqlite");
    std::fs::rename(&input.index_path, &index).unwrap();
    input.index_path = index.clone();
    assert!(
        CaseWorkspace::open("case-one".into(), state, vec![input], Default::default())
            .await
            .is_err()
    );
    let pool = sqlx::SqlitePool::connect(&format!("sqlite:{}", index.display()))
        .await
        .unwrap();
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM sqlite_master WHERE name='agent_sessions'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, 0);
}

#[cfg(unix)]
#[tokio::test]
async fn case_source_directory_links_cannot_redirect_derived_writes_into_originals() {
    for link_source_directory in [true, false] {
        let root = tempfile::tempdir().unwrap();
        let input = source(root.path(), "phone", 101).await;
        let original = input.source_path.clone();
        let bytes = std::fs::read(original.join("chat.json")).unwrap();
        let mut entries: Vec<_> = std::fs::read_dir(&original)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        entries.sort();
        let directory = root.path().join("case");
        std::fs::create_dir(&directory).unwrap();
        let link = if link_source_directory {
            directory.join("sources")
        } else {
            std::fs::create_dir(directory.join("sources")).unwrap();
            directory.join("sources/phone")
        };
        std::os::unix::fs::symlink(&original, &link).unwrap();
        assert!(CaseWorkspace::open(
            "linked-source-directory".into(),
            directory,
            vec![input],
            Default::default()
        )
        .await
        .is_err());
        assert_eq!(std::fs::read(original.join("chat.json")).unwrap(), bytes);
        let mut after: Vec<_> = std::fs::read_dir(original)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        after.sort();
        assert_eq!(after, entries);
    }
}

#[tokio::test]
async fn source_file_navigation_keeps_row_and_filesystem_ids_distinct_and_exact() {
    for identifier in [10_i64, 9_007_199_254_740_993_i64] {
        let root = tempfile::tempdir().unwrap();
        let input = source(root.path(), "phone", 1).await;
        let pool = sqlx::SqlitePool::connect(&format!("sqlite:{}", input.index_path.display()))
            .await
            .unwrap();
        sqlx::query("UPDATE system_files SET identifier=?")
            .bind(identifier)
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;
        let case = CaseWorkspace::open(
            "navigation".into(),
            root.path().join("case"),
            vec![input],
            Default::default(),
        )
        .await
        .unwrap();
        let agent = case
            .agent(config(), AgentOptions::default(), None)
            .await
            .unwrap();
        case.collect(&agent, &case.source_ids(), 1, None, None)
            .await
            .unwrap();
        let snapshot = case.snapshot(&agent).await.unwrap();
        let record = &snapshot.observations[0];
        assert_eq!(record.reference.file_id, Some(identifier.to_string()));
        let target = case.record_file(&agent, &record.id).await;
        if identifier == 10 {
            let target = target.unwrap();
            assert_eq!(target.evidence_id, 1);
            assert_eq!(target.file_id, 41);
            assert_eq!(target.identifier, 10);
            assert_eq!(target.source_path.as_deref(), Some("/chat.json"));
            assert!(std::path::Path::new(&target.path).starts_with(&case.directory));
            assert_eq!(
                std::fs::read(&target.path).unwrap(),
                b"Synthetic original chat source"
            );
            assert_eq!(serde_json::to_value(target).unwrap()["Identifier"], 10);
        } else {
            assert!(target
                .unwrap_err()
                .to_string()
                .contains("cannot safely represent"));
        }
    }
}
