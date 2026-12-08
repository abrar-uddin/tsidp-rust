//! SCRATCH, not for commit: replays on the real TokenStore the order of store
//! calls that the TLA+ model in .claude/skills/formal-verify-token-store flags.
use std::sync::Arc;
use tsidp::identity::Identity;
use tsidp::tokens::{AuthRequest, RefreshError, TokenStore};
use tsidp::util::now_unix;

fn ar(family: &str) -> AuthRequest {
    AuthRequest {
        family: family.into(),
        client_id: "c".into(),
        client: None,
        nonce: String::new(),
        redirect_uri: String::new(),
        scopes: vec![],
        resources: vec![],
        code_challenge: None,
        code_challenge_method: None,
        identity: Arc::new(Identity::dev("a@b")),
        valid_till: now_unix() + 300,
        issued_at: 0,
        not_before: 0,
        jti: String::new(),
        issuer: String::new(),
        is_exchanged: false,
        original_client_id: String::new(),
        exchanged_by: String::new(),
        audiences: vec![],
        actor: None,
    }
}

#[test]
fn tokens_stored_after_replay_detection_stay_live() {
    let s = TokenStore::default();
    // After one login: refresh r0 and access a0 in family "fam".
    s.put_refresh("r0".into(), Arc::new(ar("fam")));
    s.put_access("a0".into(), Arc::new(ar("fam")));

    // Request A: refresh_token_grant calls take_refresh (token.rs:214) and gets the grant.
    let a_grant = s.take_refresh("r0").expect("request A redeems r0");

    // Request B presents r0 again before A reaches issue_tokens: replay detected, family revoked.
    assert_eq!(s.take_refresh("r0").err(), Some(RefreshError::Reused));
    assert!(s.get_access("a0").is_none(), "family revoked at detection");

    // Request A goes on: issue_tokens stores the new pair (token.rs:362-369).
    s.put_access("a1".into(), a_grant.clone());
    s.put_refresh("r1".into(), a_grant.clone());

    // The promise says nothing of this family is usable now.
    let access_live = s.get_access("a1").is_some();
    let refresh_live = s.take_refresh("r1").is_ok();
    println!("after replay detection: access a1 live = {access_live}, refresh r1 live = {refresh_live}");
    assert!(
        !access_live && !refresh_live,
        "tokens of a revoked family are live: access={access_live} refresh={refresh_live}"
    );
}
