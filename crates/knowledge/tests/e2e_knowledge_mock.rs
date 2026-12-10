use rj_knowledge::{
    GraphQueryRequest, KnowledgeAuthContext, KnowledgeClient, KnowledgeError,
    KnowledgeSearchRequest, KnowledgeSnippetRequest, LocalKnowledgeStore, SnippetAccessChannel,
};
use std::collections::BTreeSet;
use tempfile::tempdir;

#[tokio::test]
#[ignore = "requires live cloud-mock server via RJ_E2E_CLOUD_URL"]
async fn e2e_knowledge_against_live_cloud_mock() {
    let Ok(base_url) = std::env::var("RJ_E2E_CLOUD_URL") else {
        eprintln!("skipping e2e_knowledge_against_live_cloud_mock (RJ_E2E_CLOUD_URL not set)");
        return;
    };

    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    // Reset cloud-mock knowledge state.
    assert!(http
        .post(format!("{base_url}/admin/v1/knowledge/mock/reset"))
        .send()
        .await
        .unwrap()
        .status()
        .is_success());

    // Obtain a real OIDC PKCE token for acc-demo-1 and acc-readonly-3 via cloud-mock.
    async fn login(http: &reqwest::Client, base_url: &str, hint: &str) -> String {
        use sha2::{Digest, Sha256};
        let verifier = format!("verifier-{hint}-0123456789abcdef");
        let digest = Sha256::digest(verifier.as_bytes());
        use base64_url_helper as b64;
        let challenge = b64::encode(&digest);
        let auth_resp: serde_json::Value = http
            .get(format!("{base_url}/oauth/authorize"))
            .query(&[
                ("client_id", "rjdesktop"),
                ("redirect_uri", "http://127.0.0.1:43199/callback"),
                ("response_type", "code"),
                ("code_challenge", challenge.as_str()),
                ("code_challenge_method", "S256"),
                ("state", "st1"),
                ("nonce", "nn1"),
                ("login_hint", hint),
            ])
            .header("Accept", "application/json")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let code = auth_resp["code"].as_str().unwrap();
        let tok_resp: serde_json::Value = http
            .post(format!("{base_url}/oauth/token"))
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", "http://127.0.0.1:43199/callback"),
                ("client_id", "rjdesktop"),
                ("code_verifier", verifier.as_str()),
            ])
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        tok_resp["access_token"].as_str().unwrap().to_string()
    }

    let tok_demo = login(&http, &base_url, "acc-demo-1").await;
    let tok_ro = login(&http, &base_url, "acc-readonly-3").await;

    let tmp = tempdir().unwrap();
    let store = LocalKnowledgeStore::open(tmp.path()).unwrap();
    let client = KnowledgeClient::new();

    let ctx_demo = KnowledgeAuthContext {
        cloud_base_url: base_url.clone(),
        bearer_token: tok_demo.clone(),
        account_id: "acc-demo-1".into(),
        project_id: "proj-demo-1".into(),
        effective_capabilities: BTreeSet::from([
            "knowledge.read".into(),
            "knowledge.source_snippet.read".into(),
        ]),
    };
    let ctx_ro = KnowledgeAuthContext {
        cloud_base_url: base_url.clone(),
        bearer_token: tok_ro,
        account_id: "acc-readonly-3".into(),
        project_id: "proj-demo-1".into(),
        effective_capabilities: BTreeSet::from(["knowledge.read".into()]),
    };

    // 1. Unified search + graph query + snippet 403 for read-only account.
    let sr = client
        .search(
            &ctx_ro,
            Some(&store),
            KnowledgeSearchRequest {
                project_id: "proj-demo-1".into(),
                knowledge_snapshot_id: None,
                evidence_types: vec![],
                query: "DiffController".into(),
                limit: 10,
                cursor: None,
                run_id: None,
            },
            Some("task-e2e-1"),
        )
        .await
        .unwrap();
    assert!(!sr.hits.is_empty());

    let gr = client
        .graph_query(
            &ctx_ro,
            Some(&store),
            GraphQueryRequest {
                project_id: "proj-demo-1".into(),
                template_id: "table_relations".into(),
                knowledge_snapshot_id: None,
                params: Default::default(),
                max_depth: 2,
                max_rows: 50,
            },
            Some("task-e2e-1"),
        )
        .await
        .unwrap();
    assert!(gr.edges.iter().any(|e| e.is_verified_constraint));
    assert!(gr.edges.iter().any(|e| !e.is_verified_constraint));

    // Read-only account denied by client AND server (403)
    let ro_snip_err = client
        .fetch_snippet(
            &ctx_ro,
            Some(&store),
            KnowledgeSnippetRequest {
                project_id: "proj-demo-1".into(),
                knowledge_snapshot_id: sr.snapshot.knowledge_snapshot_id.clone(),
                evidence_id: "ev-code-1".into(),
                purpose: "should fail".into(),
                run_id: Some("run-ro".into()),
                accessed_via: None,
            },
            SnippetAccessChannel::EvidenceViewer,
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(ro_snip_err, KnowledgeError::CapabilityDenied(_)));

    // 2. Authorized account fetches ev-code-1, then sequential adjacent ev-code-1b is blocked by cloud-mock.
    let ok_snip = client
        .fetch_snippet(
            &ctx_demo,
            Some(&store),
            KnowledgeSnippetRequest {
                project_id: "proj-demo-1".into(),
                knowledge_snapshot_id: sr.snapshot.knowledge_snapshot_id.clone(),
                evidence_id: "ev-code-1".into(),
                purpose: "e2e verify".into(),
                run_id: Some("run-e2e-1".into()),
                accessed_via: None,
            },
            SnippetAccessChannel::EvidenceViewer,
            None,
        )
        .await
        .unwrap();
    assert_eq!(ok_snip.line_count, 8);

    let seq_err = client
        .fetch_snippet(
            &ctx_demo,
            Some(&store),
            KnowledgeSnippetRequest {
                project_id: "proj-demo-1".into(),
                knowledge_snapshot_id: sr.snapshot.knowledge_snapshot_id,
                evidence_id: "ev-code-1b".into(),
                purpose: "adjacent stitching".into(),
                run_id: Some("run-e2e-2".into()),
                accessed_via: None,
            },
            SnippetAccessChannel::SnippetTool,
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        seq_err,
        KnowledgeError::SequentialOrOverlappingBlocked(_)
    ));

    let _ = http
        .post(format!("{base_url}/admin/v1/knowledge/mock/reset"))
        .send()
        .await;
}

mod base64_url_helper {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    pub fn encode(input: &[u8]) -> String {
        let mut out = String::new();
        for chunk in input.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
            let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
            }
            if chunk.len() > 2 {
                out.push(TABLE[(n & 0x3f) as usize] as char);
            }
        }
        out
    }
}
