use rj_auth::{AuthClient, AuthManager, InMemoryTokenStore, OidcConfig};
use std::sync::Arc;
use std::time::Duration;

#[tokio::test]
#[ignore = "requires live cloud-mock server via RJ_E2E_CLOUD_URL"]
async fn e2e_oidc_pkce_against_live_cloud_mock() {
    let Ok(base_url) = std::env::var("RJ_E2E_CLOUD_URL") else {
        eprintln!("skipping e2e_oidc_pkce_against_live_cloud_mock (RJ_E2E_CLOUD_URL not set)");
        return;
    };

    let store = Arc::new(InMemoryTokenStore::default());
    let mgr = Arc::new(
        AuthManager::new(
            OidcConfig {
                cloud_base_url: base_url,
                client_id: "rjdesktop".into(),
                scopes: "openid profile email".into(),
                ca_cert_path: None,
            },
            store,
        )
        .unwrap(),
    );

    let diag = mgr.check_network_diagnostics().await.unwrap();
    assert!(diag.authorization_endpoint.ends_with("/oauth/authorize"));

    let pending = mgr.begin_login().await.unwrap();
    let auto_url = format!("{}&auto_redirect=true", pending.authorize_url);

    let mgr_clone = mgr.clone();
    let login_handle = tokio::spawn(async move {
        mgr_clone
            .complete_login(pending, Duration::from_secs(10))
            .await
    });

    // Simulate browser following OIDC authorize redirect back to 127.0.0.1:<port>/callback
    let http = reqwest::Client::new();
    let callback_resp = http.get(&auto_url).send().await.unwrap();
    assert_eq!(callback_resp.status(), 200);

    let identity = login_handle.await.unwrap().unwrap();
    assert_eq!(identity.account_id, "acc-demo-1");
    assert!(mgr.is_logged_in());

    let projects = mgr.fetch_authorized_projects().await.unwrap();
    assert!(projects.iter().any(|p| p.project_id == "proj-demo-1"));
    assert!(!projects.iter().any(|p| p.project_id == "proj-other-9"));

    mgr.logout().unwrap();
    assert!(!mgr.is_logged_in());
}
