use parking_lot::Mutex;
use serde::Serialize;
use std::collections::HashMap;
use std::sync::Arc;

use crate::clients::Client;
use crate::identity::Identity;
use crate::util::now_unix;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ActorClaim {
    pub sub: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub act: Option<Box<ActorClaim>>,
}

#[derive(Debug, Clone)]
pub struct AuthRequest {
    pub family: String,
    pub client_id: String,
    pub client: Option<Arc<Client>>,
    pub nonce: String,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
    pub resources: Vec<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub identity: Arc<Identity>,
    pub valid_till: i64,
    pub issued_at: i64,
    pub not_before: i64,
    pub jti: String,
    pub issuer: String,
    pub is_exchanged: bool,
    pub original_client_id: String,
    pub exchanged_by: String,
    pub audiences: Vec<String>,
    pub actor: Option<ActorClaim>,
}

impl AuthRequest {
    pub fn is_expired(&self, now: i64) -> bool {
        now >= self.valid_till
    }
}

struct Family {
    client_id: String,
    valid_till: i64,
}

#[derive(Default)]
struct Inner {
    codes: HashMap<String, AuthRequest>,
    access: HashMap<String, Arc<AuthRequest>>,
    refresh: HashMap<String, Arc<AuthRequest>>,
    used_refresh: HashMap<String, (String, i64)>,
    used_codes: HashMap<String, (String, i64)>,
    codes_by_subject: HashMap<String, usize>,
    access_by_subject: HashMap<String, usize>,
    families: HashMap<String, Family>,
    revocations: u64,
}

#[derive(Default)]
pub struct TokenStore {
    inner: Mutex<Inner>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshError {
    Invalid,
    Reused,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    Revoked,
    Full,
}
use Refused::{Full, Revoked};

pub const MAX_CODES: usize = 10_000;
pub const MAX_CODES_PER_SUBJECT: usize = 100;
pub const MAX_ACCESS_TOKENS: usize = 100_000;
pub const MAX_ACCESS_TOKENS_PER_SUBJECT: usize = 1_000;

fn recount(g: &mut Inner) {
    g.codes_by_subject.clear();
    for ar in g.codes.values() {
        *g.codes_by_subject.entry(ar.identity.subject()).or_default() += 1;
    }
    g.access_by_subject.clear();
    for ar in g.access.values() {
        *g.access_by_subject
            .entry(ar.identity.subject())
            .or_default() += 1;
    }
}

fn forget(counts: &mut HashMap<String, usize>, subject: &str) {
    if let Some(n) = counts.get_mut(subject) {
        *n -= 1;
        if *n == 0 {
            counts.remove(subject);
        }
    }
}

fn revoke_family_locked(g: &mut Inner, family: &str) -> usize {
    let before = g.codes.len() + g.access.len() + g.refresh.len();
    g.families.remove(family);
    g.codes.retain(|_, ar| ar.family != family);
    g.access.retain(|_, ar| ar.family != family);
    g.refresh.retain(|_, ar| ar.family != family);
    recount(g);
    before - (g.codes.len() + g.access.len() + g.refresh.len())
}

impl TokenStore {
    pub fn revocations(&self) -> u64 {
        self.inner.lock().revocations
    }

    pub fn put_code(
        &self,
        code: String,
        ar: AuthRequest,
        seen_revocations: u64,
    ) -> Result<(), Refused> {
        let mut g = self.inner.lock();
        if g.revocations != seen_revocations {
            return Err(Revoked);
        }
        let subject = ar.identity.subject();
        let full = |g: &Inner| {
            g.codes.len() >= MAX_CODES
                || g.codes_by_subject.get(&subject).copied().unwrap_or(0) >= MAX_CODES_PER_SUBJECT
        };
        if full(&g) {
            let now = now_unix();
            g.codes.retain(|_, c| !c.is_expired(now));
            recount(&mut g);
            if full(&g) {
                return Err(Full);
            }
        }
        *g.codes_by_subject.entry(subject).or_default() += 1;
        g.families.insert(
            ar.family.clone(),
            Family {
                client_id: ar.client_id.clone(),
                valid_till: ar.valid_till,
            },
        );
        g.codes.insert(code, ar);
        Ok(())
    }

    pub fn take_code(&self, code: &str) -> Option<AuthRequest> {
        let mut g = self.inner.lock();
        let now = now_unix();
        match g.codes.remove(code) {
            Some(ar) => {
                forget(&mut g.codes_by_subject, &ar.identity.subject());
                g.used_codes
                    .insert(code.to_string(), (ar.family.clone(), ar.valid_till));
                (!ar.is_expired(now)).then_some(ar)
            }
            None => {
                if let Some((family, exp)) = g.used_codes.remove(code) {
                    if exp > now {
                        let n = revoke_family_locked(&mut g, &family);
                        tracing::warn!(
                            family,
                            revoked = n,
                            "authorization code replayed; revoked every token derived from the same authorization"
                        );
                    }
                }
                None
            }
        }
    }

    pub fn issue(
        &self,
        access: (String, Arc<AuthRequest>),
        refresh: Option<(String, Arc<AuthRequest>)>,
    ) -> Result<(), Refused> {
        let mut g = self.inner.lock();
        let last = refresh
            .as_ref()
            .map_or(access.1.valid_till, |r| r.1.valid_till);
        let subject = access.1.identity.subject();
        let full = |g: &Inner| {
            g.access.len() >= MAX_ACCESS_TOKENS
                || g.access_by_subject.get(&subject).copied().unwrap_or(0)
                    >= MAX_ACCESS_TOKENS_PER_SUBJECT
        };
        if full(&g) {
            let now = now_unix();
            g.access.retain(|_, a| !a.is_expired(now));
            recount(&mut g);
            if full(&g) {
                return Err(Full);
            }
        }
        let family = g.families.get_mut(&access.1.family).ok_or(Revoked)?;
        family.valid_till = family.valid_till.max(last);
        *g.access_by_subject.entry(subject).or_default() += 1;
        g.access.insert(access.0, access.1);
        if let Some((token, ar)) = refresh {
            g.refresh.insert(token, ar);
        }
        Ok(())
    }

    pub fn get_access(&self, token: &str) -> Option<Arc<AuthRequest>> {
        let mut g = self.inner.lock();
        let ar = g.access.get(token)?.clone();
        if ar.is_expired(now_unix()) {
            g.access.remove(token);
            forget(&mut g.access_by_subject, &ar.identity.subject());
            return None;
        }
        Some(ar)
    }

    pub fn take_refresh(&self, token: &str) -> Result<Arc<AuthRequest>, RefreshError> {
        let mut g = self.inner.lock();
        let now = now_unix();
        match g.refresh.remove(token) {
            Some(ar) => {
                g.used_refresh
                    .insert(token.to_string(), (ar.family.clone(), ar.valid_till));
                if ar.is_expired(now) {
                    Err(RefreshError::Invalid)
                } else {
                    Ok(ar)
                }
            }
            None => match g.used_refresh.remove(token) {
                Some((family, exp)) if exp > now => {
                    let n = revoke_family_locked(&mut g, &family);
                    tracing::warn!(
                        family,
                        revoked = n,
                        "refresh token replayed; revoked every token derived from the same authorization"
                    );
                    Err(RefreshError::Reused)
                }
                _ => Err(RefreshError::Invalid),
            },
        }
    }

    pub fn revoke_client(&self, client_id: &str) {
        let mut g = self.inner.lock();
        let g = &mut *g;
        g.revocations += 1;
        g.families.retain(|_, f| f.client_id != client_id);
        let families = &g.families;
        let keep =
            |ar: &AuthRequest| ar.client_id != client_id && families.contains_key(&ar.family);
        g.codes.retain(|_, ar| keep(ar));
        g.access.retain(|_, ar| keep(ar));
        g.refresh.retain(|_, ar| keep(ar));
        recount(g);
    }

    pub fn cleanup(&self) -> usize {
        let now = now_unix();
        let mut g = self.inner.lock();
        let before = g.codes.len() + g.access.len() + g.refresh.len() + g.used_refresh.len();
        g.codes.retain(|_, ar| !ar.is_expired(now));
        g.access.retain(|_, ar| !ar.is_expired(now));
        g.refresh.retain(|_, ar| !ar.is_expired(now));
        g.used_refresh.retain(|_, (_, exp)| *exp > now);
        g.used_codes.retain(|_, (_, exp)| *exp > now);
        g.families.retain(|_, f| f.valid_till > now);
        recount(&mut g);
        before - (g.codes.len() + g.access.len() + g.refresh.len() + g.used_refresh.len())
    }

    pub fn counts(&self) -> (usize, usize, usize) {
        let g = self.inner.lock();
        (g.codes.len(), g.access.len(), g.refresh.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ar(family: &str, client: &str, valid_till: i64) -> AuthRequest {
        AuthRequest {
            family: family.into(),
            client_id: client.into(),
            client: None,
            nonce: String::new(),
            redirect_uri: String::new(),
            scopes: vec![],
            resources: vec![],
            code_challenge: None,
            code_challenge_method: None,
            identity: Arc::new(Identity::dev("a@b")),
            valid_till,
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

    fn login(s: &TokenStore, family: &str, client: &str) -> Arc<AuthRequest> {
        let code = format!("code-{family}");
        s.put_code(
            code.clone(),
            ar(family, client, now_unix() + 300),
            s.revocations(),
        )
        .unwrap();
        let grant = Arc::new(s.take_code(&code).unwrap());
        s.issue(
            (format!("a-{family}"), grant.clone()),
            Some((format!("r-{family}"), grant.clone())),
        )
        .unwrap();
        grant
    }

    #[test]
    fn codes_are_single_use_and_expire() {
        let s = TokenStore::default();
        s.put_code("live".into(), ar("f1", "c", now_unix() + 300), 0)
            .unwrap();
        s.put_code("dead".into(), ar("f2", "c", now_unix() - 1), 0)
            .unwrap();
        assert!(s.take_code("dead").is_none());
        assert!(s.take_code("live").is_some());
        assert!(s.take_code("live").is_none());
    }

    #[test]
    fn cleanup_keeps_fresh_codes_and_drops_expired_tokens() {
        let s = TokenStore::default();
        s.put_code("fresh".into(), ar("f1", "c", now_unix() + 300), 0)
            .unwrap();
        s.put_code("old".into(), ar("f2", "c", now_unix() + 300), 0)
            .unwrap();
        s.issue(
            ("old-access".into(), Arc::new(ar("f2", "c", now_unix() - 5))),
            None,
        )
        .unwrap();
        assert!(
            s.get_access("old-access").is_none(),
            "expired token removed on lookup"
        );
        s.issue(
            ("old-access".into(), Arc::new(ar("f2", "c", now_unix() - 5))),
            None,
        )
        .unwrap();
        assert_eq!(s.cleanup(), 1);
        assert_eq!(s.counts(), (2, 0, 0));
    }

    #[test]
    fn refresh_is_single_use_and_reuse_revokes_only_its_family() {
        let s = TokenStore::default();
        login(&s, "fam", "c");
        login(&s, "other", "c");
        assert!(s.take_refresh("r-fam").is_ok());
        assert_eq!(s.take_refresh("r-fam").err(), Some(RefreshError::Reused));
        assert!(s.get_access("a-fam").is_none(), "same family revoked");
        assert!(s.get_access("a-other").is_some(), "other family untouched");
        assert_eq!(s.take_refresh("r-fam").err(), Some(RefreshError::Invalid));
        assert_eq!(s.take_refresh("never").err(), Some(RefreshError::Invalid));
    }

    #[test]
    fn expired_refresh_token_is_invalid_and_its_tombstone_is_pruned() {
        let s = TokenStore::default();
        s.put_code("c".into(), ar("fam", "c", now_unix() + 300), 0)
            .unwrap();
        s.issue(
            ("a".into(), Arc::new(ar("fam", "c", now_unix() + 300))),
            Some(("dead".into(), Arc::new(ar("fam", "c", now_unix() - 1)))),
        )
        .unwrap();
        assert_eq!(s.take_refresh("dead").err(), Some(RefreshError::Invalid));
        assert_eq!(s.cleanup(), 1);
    }

    #[test]
    fn tokens_can_not_be_stored_after_a_replay_revoked_the_family() {
        let s = TokenStore::default();
        login(&s, "fam", "c");
        let in_flight = s.take_refresh("r-fam").expect("first use");
        assert_eq!(s.take_refresh("r-fam").err(), Some(RefreshError::Reused));
        assert_eq!(
            s.issue(
                ("a1".into(), in_flight.clone()),
                Some(("r1".into(), in_flight))
            ),
            Err(Revoked)
        );
        assert!(s.get_access("a1").is_none());
        assert_eq!(s.take_refresh("r1").err(), Some(RefreshError::Invalid));
    }

    #[test]
    fn tokens_can_not_be_stored_after_the_client_was_revoked() {
        let s = TokenStore::default();
        s.put_code(
            "code".into(),
            ar("fam", "gone", now_unix() + 300),
            s.revocations(),
        )
        .unwrap();
        let in_flight = Arc::new(s.take_code("code").unwrap());
        s.revoke_client("gone");
        assert_eq!(
            s.issue(
                ("a".into(), in_flight.clone()),
                Some(("r".into(), in_flight))
            ),
            Err(Revoked)
        );
        assert_eq!(s.counts(), (0, 0, 0));
    }

    #[test]
    fn a_code_can_not_be_stored_when_a_client_was_revoked_after_the_lookup() {
        let s = TokenStore::default();
        let seen = s.revocations();
        s.revoke_client("gone");
        assert_eq!(
            s.put_code("code".into(), ar("fam", "gone", now_unix() + 300), seen),
            Err(Revoked)
        );
        assert!(s.take_code("code").is_none());
    }

    #[test]
    fn revoke_client_drops_its_families_and_the_tokens_exchanged_from_them() {
        let s = TokenStore::default();
        let grant = login(&s, "fa", "a");
        login(&s, "fb", "b");
        let mut exchanged = (*grant).clone();
        exchanged.client_id = "b".into();
        s.issue(("x-fa".into(), Arc::new(exchanged)), None).unwrap();
        s.revoke_client("a");
        assert!(s.get_access("a-fa").is_none());
        assert!(
            s.get_access("x-fa").is_none(),
            "token exchanged from a revoked family"
        );
        assert_eq!(s.take_refresh("r-fa").err(), Some(RefreshError::Invalid));
        assert!(s.get_access("a-fb").is_some());
        assert_eq!(s.counts(), (0, 1, 1));
    }

    #[test]
    fn a_replayed_code_revokes_the_tokens_that_the_first_use_issued() {
        let s = TokenStore::default();
        login(&s, "fam", "c");
        login(&s, "other", "c");
        assert!(s.take_code("code-fam").is_none());
        assert!(s.get_access("a-fam").is_none());
        assert_eq!(s.take_refresh("r-fam").err(), Some(RefreshError::Invalid));
        assert!(s.get_access("a-other").is_some());
    }

    #[test]
    fn one_subject_can_not_hold_more_than_the_code_limit() {
        let s = TokenStore::default();
        for i in 0..MAX_CODES_PER_SUBJECT {
            s.put_code(
                format!("c{i}"),
                ar(&format!("f{i}"), "c", now_unix() + 300),
                0,
            )
            .unwrap();
        }
        assert_eq!(
            s.put_code("more".into(), ar("fx", "c", now_unix() + 300), 0),
            Err(Full)
        );
        let mut other = ar("fy", "c", now_unix() + 300);
        let mut who = Identity::dev("other@b");
        who.user_id += 1;
        other.identity = Arc::new(who);
        assert_eq!(s.put_code("other".into(), other, 0), Ok(()));
    }

    #[test]
    fn one_subject_can_not_hold_more_than_the_access_token_limit() {
        let s = TokenStore::default();
        s.put_code("c".into(), ar("f", "c", now_unix() + 300), 0)
            .unwrap();
        for i in 0..MAX_ACCESS_TOKENS_PER_SUBJECT {
            s.issue(
                (format!("a{i}"), Arc::new(ar("f", "c", now_unix() + 300))),
                None,
            )
            .unwrap();
        }
        let more = s.issue(
            ("more".into(), Arc::new(ar("f", "c", now_unix() + 300))),
            None,
        );
        assert_eq!(more, Err(Full));
        let mut who = Identity::dev("other@b");
        who.user_id += 1;
        let mut other = ar("g", "c", now_unix() + 300);
        other.identity = Arc::new(who);
        s.put_code("d".into(), other.clone(), 0).unwrap();
        assert_eq!(s.issue(("o".into(), Arc::new(other)), None), Ok(()));
    }

    #[test]
    fn expired_codes_do_not_count_toward_the_limit() {
        let s = TokenStore::default();
        for i in 0..MAX_CODES_PER_SUBJECT {
            s.put_code(
                format!("c{i}"),
                ar(&format!("f{i}"), "c", now_unix() - 1),
                0,
            )
            .unwrap();
        }
        assert_eq!(
            s.put_code("live".into(), ar("fx", "c", now_unix() + 300), 0),
            Ok(())
        );
        assert!(s.take_code("live").is_some());
        assert_eq!(
            s.put_code("next".into(), ar("fy", "c", now_unix() + 300), 0),
            Ok(())
        );
    }

    #[test]
    fn actor_claim_omits_empty_fields() {
        let act = ActorClaim {
            sub: "s".into(),
            client_id: String::new(),
            act: None,
        };
        assert_eq!(
            serde_json::to_value(&act).unwrap(),
            serde_json::json!({"sub": "s"})
        );
    }
}
