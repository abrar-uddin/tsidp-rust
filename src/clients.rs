use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;

use crate::store::StateStore;
use crate::util::{now_unix, random_hex, rfc3339};

pub const CLIENTS_KEY: &str = "oidc-funnel-clients.json";

pub const AUTH_METHOD_NONE: &str = "none";
pub const AUTH_METHOD_BASIC: &str = "client_secret_basic";
pub const AUTH_METHOD_POST: &str = "client_secret_post";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Client {
    #[serde(rename = "client_id")]
    pub id: String,
    #[serde(
        rename = "client_secret",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub secret: String,
    #[serde(
        rename = "client_name",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub name: String,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub token_endpoint_auth_method: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grant_types: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub response_types: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub scope: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub client_uri: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub logo_uri: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contacts: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub application_type: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dynamically_registered: bool,
    #[serde(default = "zero_time")]
    pub created_at: String,
    #[serde(rename = "redirect_uri", default)]
    pub legacy_redirect_uri: String,
}

fn zero_time() -> String {
    "0001-01-01T00:00:00Z".to_string()
}

impl Client {
    pub fn new(name: &str, redirect_uris: Vec<String>, public: bool) -> Client {
        let first = redirect_uris.first().cloned().unwrap_or_default();
        Client {
            id: generate_client_id(),
            secret: if public {
                String::new()
            } else {
                generate_client_secret()
            },
            name: name.to_string(),
            redirect_uris,
            token_endpoint_auth_method: if public {
                AUTH_METHOD_NONE
            } else {
                AUTH_METHOD_BASIC
            }
            .to_string(),
            grant_types: vec!["authorization_code".into(), "refresh_token".into()],
            response_types: vec!["code".into()],
            scope: String::new(),
            client_uri: String::new(),
            logo_uri: String::new(),
            contacts: Vec::new(),
            application_type: "web".into(),
            dynamically_registered: false,
            created_at: rfc3339(now_unix()),
            legacy_redirect_uri: first,
        }
    }

    pub fn is_public(&self) -> bool {
        self.token_endpoint_auth_method == AUTH_METHOD_NONE || self.secret.is_empty()
    }

    pub fn has_secret(&self) -> bool {
        !self.secret.is_empty()
    }

    pub fn redacted(&self) -> Client {
        let mut c = self.clone();
        c.secret.clear();
        c
    }

    fn normalise(&mut self) -> bool {
        let mut changed = false;
        if self.redirect_uris.is_empty() && !self.legacy_redirect_uri.is_empty() {
            self.redirect_uris.push(self.legacy_redirect_uri.clone());
            changed = true;
        }
        if self.legacy_redirect_uri.is_empty() {
            if let Some(first) = self.redirect_uris.first() {
                self.legacy_redirect_uri = first.clone();
            }
        }
        changed
    }
}

pub fn generate_client_id() -> String {
    random_hex(16)
}

pub fn generate_client_secret() -> String {
    random_hex(32)
}

pub fn split_redirect_uris(text: &str) -> Vec<String> {
    text.lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

const DANGEROUS_SCHEMES: &[&str] = &[
    "ftp",
    "file",
    "mailto",
    "javascript",
    "data",
    "blob",
    "filesystem",
    "vbscript",
    "about",
    "chrome",
    "chrome-extension",
];

pub const MAX_NAME_LEN: usize = 200;
pub const MAX_URI_LEN: usize = 2048;
pub const MAX_REDIRECT_URIS: usize = 20;
pub const MAX_DCR_CLIENTS: usize = 1000;

pub fn validate_client_name(name: &str) -> Result<(), String> {
    if name.chars().count() > MAX_NAME_LEN {
        return Err(format!("the name is longer than {MAX_NAME_LEN} characters"));
    }
    if name.chars().any(char::is_control) {
        return Err("the name contains a control character".into());
    }
    Ok(())
}

pub fn validate_redirect_uris(uris: &[String], allow_http: bool) -> Result<(), String> {
    if uris.len() > MAX_REDIRECT_URIS {
        return Err(format!("more than {MAX_REDIRECT_URIS} redirect URIs"));
    }
    for u in uris {
        validate_redirect_uri(u, allow_http).map_err(|reason| format!("{u}: {reason}"))?;
    }
    Ok(())
}

pub fn validate_redirect_uri(uri: &str, allow_http: bool) -> Result<(), String> {
    if uri.len() > MAX_URI_LEN {
        return Err(format!("longer than {MAX_URI_LEN} bytes"));
    }
    let parsed =
        url::Url::parse(uri).map_err(|_| "must be a valid URI with a scheme".to_string())?;
    let scheme = parsed.scheme();
    if DANGEROUS_SCHEMES.contains(&scheme) {
        return Err(format!("scheme {scheme:?} is not allowed"));
    }
    if (scheme == "http" || scheme == "https") && parsed.host_str().unwrap_or("").is_empty() {
        return Err("HTTP and HTTPS URLs must have a host".into());
    }
    if scheme == "http" && !allow_http && !is_loopback_host(&parsed) {
        return Err(
            "http:// redirect URIs are only allowed for localhost (start tsidp with --allow-http-redirect-uris to override)"
                .into(),
        );
    }
    if parsed.fragment().is_some() {
        return Err("redirect URIs must not contain a fragment".into());
    }
    Ok(())
}

fn is_loopback_host(u: &url::Url) -> bool {
    match u.host() {
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

pub struct ClientRegistry {
    clients: RwLock<HashMap<String, Client>>,
    writes: tokio::sync::Mutex<()>,
    store: Arc<dyn StateStore>,
}

impl ClientRegistry {
    pub fn new(store: Arc<dyn StateStore>) -> Self {
        ClientRegistry {
            clients: RwLock::new(HashMap::new()),
            writes: tokio::sync::Mutex::new(()),
            store,
        }
    }

    pub async fn load(&self) -> anyhow::Result<usize> {
        let Some(bytes) = self.store.get(CLIENTS_KEY).await? else {
            return Ok(0);
        };
        let map: HashMap<String, Client> = serde_json::from_slice(&bytes)
            .map_err(|e| anyhow::anyhow!("{} is not a valid clients file: {e}", CLIENTS_KEY))?;
        let n = map.len();
        let migrate = map.values().any(|c| c.clone().normalise());
        *self.clients.write() = map;
        if migrate {
            tracing::info!("migrated clients with a single redirect_uri to redirect_uris");
            self.commit(|_| true).await?;
        }
        Ok(n)
    }

    async fn commit(
        &self,
        change: impl FnOnce(&mut HashMap<String, Client>) -> bool,
    ) -> anyhow::Result<bool> {
        let _turn = self.writes.lock().await;
        let mut next = self.clients.read().clone();
        if !change(&mut next) {
            return Ok(false);
        }
        for c in next.values_mut() {
            c.normalise();
        }
        if let Err(e) = self
            .store
            .put(CLIENTS_KEY, &serde_json::to_vec_pretty(&next)?)
            .await
        {
            self.resync().await;
            return Err(e);
        }
        *self.clients.write() = next;
        Ok(true)
    }

    async fn resync(&self) {
        let stored = match self.store.get(CLIENTS_KEY).await {
            Ok(Some(bytes)) => serde_json::from_slice::<HashMap<String, Client>>(&bytes).ok(),
            Ok(None) => Some(HashMap::new()),
            Err(_) => None,
        };
        match stored {
            Some(map) => *self.clients.write() = map,
            None => tracing::warn!(
                "a client write failed and the store is not readable; memory can be behind the store until the next write"
            ),
        }
    }

    pub fn get(&self, id: &str) -> Option<Client> {
        self.clients.read().get(id).cloned()
    }

    pub fn list(&self) -> Vec<Client> {
        let mut v: Vec<Client> = self.clients.read().values().cloned().collect();
        v.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
        v
    }

    pub fn len(&self) -> usize {
        self.clients.read().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub async fn insert(&self, client: Client) -> anyhow::Result<()> {
        self.commit(|map| {
            map.insert(client.id.clone(), client);
            true
        })
        .await
        .map(|_| ())
    }

    pub async fn insert_dynamic(&self, client: Client) -> anyhow::Result<bool> {
        self.commit(|map| {
            let registered = map.values().filter(|c| c.dynamically_registered).count();
            if registered >= MAX_DCR_CLIENTS {
                return false;
            }
            map.insert(client.id.clone(), client);
            true
        })
        .await
    }

    pub async fn update(&self, id: &str, f: impl FnOnce(&mut Client)) -> anyhow::Result<bool> {
        self.commit(|map| map.get_mut(id).map(f).is_some()).await
    }

    pub async fn delete(&self, id: &str) -> anyhow::Result<bool> {
        self.commit(|map| map.remove(id).is_some()).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::MemoryStore;

    #[test]
    fn go_compatible_serialisation() {
        let j = r#"{"abc":{"client_id":"abc","client_secret":"s3","client_name":"Grafana","redirect_uris":["https://g/cb"],"created_at":"2025-11-02T13:09:42.123Z","redirect_uri":"https://g/cb"}}"#;
        let map: HashMap<String, Client> = serde_json::from_str(j).unwrap();
        let c = &map["abc"];
        assert_eq!(c.secret, "s3");
        assert!(!c.is_public());
        let out = serde_json::to_value(c).unwrap();
        assert_eq!(out["client_id"], "abc");
        assert_eq!(out["redirect_uri"], "https://g/cb");
        assert!(out.get("dynamically_registered").is_none());
    }

    #[test]
    fn legacy_single_redirect_uri_is_migrated() {
        let mut c: Client = serde_json::from_str(r#"{"client_id":"x","redirect_uri":"https://old/cb","created_at":"0001-01-01T00:00:00Z"}"#).unwrap();
        assert!(c.normalise());
        assert_eq!(c.redirect_uris, vec!["https://old/cb".to_string()]);
    }

    #[test]
    fn redirect_validation() {
        assert!(validate_redirect_uri("https://app.example.com/cb", false).is_ok());
        assert!(validate_redirect_uri("myapp://callback", false).is_ok());
        assert!(validate_redirect_uri("javascript:alert(1)", false).is_err());
        assert!(validate_redirect_uri("not a uri", false).is_err());
        assert!(validate_redirect_uri("https://x/cb#frag", false).is_err());
        assert!(validate_redirect_uri("http://localhost:6274/cb", false).is_ok());
        assert!(validate_redirect_uri("http://127.0.0.1/cb", false).is_ok());
        assert!(validate_redirect_uri("http://[::1]:8080/cb", false).is_ok());
        assert!(validate_redirect_uri("http://grafana.internal/login", false).is_err());
        assert!(validate_redirect_uri("http://grafana.internal/login", true).is_ok());
    }

    #[tokio::test]
    async fn registry_roundtrip() {
        let store = Arc::new(MemoryStore::default());
        let reg = ClientRegistry::new(store.clone());
        assert_eq!(reg.load().await.unwrap(), 0);
        let c = Client::new("App", vec!["https://a/cb".into()], false);
        reg.insert(c.clone()).await.unwrap();
        let reg2 = ClientRegistry::new(store);
        assert_eq!(reg2.load().await.unwrap(), 1);
        assert_eq!(reg2.get(&c.id).unwrap().secret, c.secret);
        assert!(reg2.delete(&c.id).await.unwrap());
        assert!(reg2.is_empty());
    }
}

#[cfg(test)]
mod more_tests {
    use super::*;
    use crate::store::MemoryStore;

    #[tokio::test]
    async fn update_and_delete_missing_and_corrupt_file() {
        let store = Arc::new(MemoryStore::default());
        let reg = ClientRegistry::new(store.clone());
        assert!(!reg.update("nope", |_| {}).await.unwrap());
        assert!(!reg.delete("nope").await.unwrap());
        let c = Client::new("n", vec!["https://a/cb".into()], false);
        reg.insert(c.clone()).await.unwrap();
        assert!(reg.update(&c.id, |c| c.name = "m".into()).await.unwrap());
        assert_eq!(reg.list()[0].name, "m");
        assert_eq!(reg.get(&c.id).unwrap().redacted().secret, "");
        store.put(CLIENTS_KEY, b"not json").await.unwrap();
        let err = ClientRegistry::new(store)
            .load()
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("not a valid clients file"), "{err}");
    }

    #[test]
    fn helpers() {
        assert_eq!(
            split_redirect_uris(" https://a \n\n https://b\r\n"),
            vec!["https://a", "https://b"]
        );
        assert_eq!(generate_client_id().len(), 32);
        assert_eq!(generate_client_secret().len(), 64);
        let public = Client::new("p", vec![], true);
        assert!(
            public.is_public() && !public.has_secret() && public.legacy_redirect_uri.is_empty()
        );
        assert_eq!(public.token_endpoint_auth_method, AUTH_METHOD_NONE);
        assert!(validate_redirect_uri("http://", false).is_err());
        assert!(validate_redirect_uri("https://host.example/cb?x=1", false).is_ok());
    }
}

#[cfg(test)]
mod write_order_tests {
    use super::*;
    use crate::store::MemoryStore;
    use async_trait::async_trait;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[derive(Default)]
    struct SlowFirstPut {
        inner: MemoryStore,
        first_started: tokio::sync::Notify,
        release_first: tokio::sync::Notify,
        seen_first: AtomicBool,
        fail: AtomicBool,
    }

    #[async_trait]
    impl StateStore for SlowFirstPut {
        async fn get(&self, key: &str) -> anyhow::Result<Option<Vec<u8>>> {
            self.inner.get(key).await
        }
        async fn put(&self, key: &str, data: &[u8]) -> anyhow::Result<()> {
            if self.fail.load(Ordering::SeqCst) {
                anyhow::bail!("backend is read-only");
            }
            if !self.seen_first.swap(true, Ordering::SeqCst) {
                self.first_started.notify_one();
                self.release_first.notified().await;
            }
            self.inner.put(key, data).await
        }
        async fn put_new(&self, key: &str, data: &[u8]) -> anyhow::Result<bool> {
            self.inner.put_new(key, data).await
        }
        async fn check_writable(&self) -> anyhow::Result<()> {
            Ok(())
        }
        fn describe(&self) -> String {
            "slow".into()
        }
    }

    async fn persisted_ids(store: &SlowFirstPut) -> Vec<String> {
        let bytes = store
            .get(CLIENTS_KEY)
            .await
            .unwrap()
            .unwrap_or_else(|| b"{}".to_vec());
        let map: HashMap<String, Client> = serde_json::from_slice(&bytes).unwrap();
        let mut ids: Vec<String> = map.into_keys().collect();
        ids.sort();
        ids
    }

    fn memory_ids(reg: &ClientRegistry) -> Vec<String> {
        let mut ids: Vec<String> = reg.list().into_iter().map(|c| c.id).collect();
        ids.sort();
        ids
    }

    fn client(id: &str) -> Client {
        let mut c = Client::new(id, vec!["https://app/cb".into()], false);
        c.id = id.into();
        c
    }

    #[tokio::test]
    async fn dynamic_registration_stops_at_the_limit() {
        let reg = ClientRegistry::new(Arc::new(crate::store::MemoryStore::default()));
        for i in 0..MAX_DCR_CLIENTS {
            let mut c = Client::new(&format!("c{i}"), vec!["https://a/cb".into()], true);
            c.dynamically_registered = true;
            reg.clients.write().insert(c.id.clone(), c);
        }
        let mut extra = Client::new("extra", vec!["https://a/cb".into()], true);
        extra.dynamically_registered = true;
        assert!(!reg.insert_dynamic(extra).await.unwrap());
        let manual = Client::new("manual", vec!["https://a/cb".into()], true);
        reg.insert(manual).await.unwrap();
        assert_eq!(reg.list().len(), MAX_DCR_CLIENTS + 1);
    }

    #[tokio::test]
    async fn two_writes_at_the_same_time_are_both_persisted() {
        let store = Arc::new(SlowFirstPut::default());
        let reg = Arc::new(ClientRegistry::new(store.clone()));
        let first = tokio::spawn({
            let reg = reg.clone();
            async move { reg.insert(client("x")).await }
        });
        store.first_started.notified().await;
        let second = tokio::spawn({
            let reg = reg.clone();
            async move { reg.insert(client("y")).await }
        });
        tokio::task::yield_now().await;
        store.release_first.notify_one();
        first.await.unwrap().unwrap();
        second.await.unwrap().unwrap();
        assert_eq!(memory_ids(&reg), ["x", "y"]);
        assert_eq!(persisted_ids(&store).await, ["x", "y"]);
    }

    #[tokio::test]
    async fn a_delete_is_not_undone_by_a_slower_earlier_write() {
        let store = Arc::new(SlowFirstPut::default());
        store.seen_first.store(true, Ordering::SeqCst);
        let reg = Arc::new(ClientRegistry::new(store.clone()));
        reg.insert(client("a")).await.unwrap();
        reg.insert(client("b")).await.unwrap();
        store.seen_first.store(false, Ordering::SeqCst);
        let rotate = tokio::spawn({
            let reg = reg.clone();
            async move { reg.update("b", |c| c.secret = "new".into()).await }
        });
        store.first_started.notified().await;
        let delete = tokio::spawn({
            let reg = reg.clone();
            async move { reg.delete("a").await }
        });
        tokio::task::yield_now().await;
        store.release_first.notify_one();
        assert!(rotate.await.unwrap().unwrap());
        assert!(delete.await.unwrap().unwrap());
        assert_eq!(memory_ids(&reg), ["b"]);
        assert_eq!(persisted_ids(&store).await, ["b"]);
    }

    #[tokio::test]
    async fn a_failed_write_changes_neither_memory_nor_the_store() {
        let store = Arc::new(SlowFirstPut::default());
        store.seen_first.store(true, Ordering::SeqCst);
        let reg = ClientRegistry::new(store.clone());
        reg.insert(client("a")).await.unwrap();
        store.fail.store(true, Ordering::SeqCst);
        assert!(reg.insert(client("x")).await.is_err());
        assert!(reg.delete("a").await.is_err());
        assert!(
            reg.update("a", |c| c.name = "renamed".into())
                .await
                .is_err()
        );
        assert_eq!(memory_ids(&reg), ["a"]);
        assert_eq!(reg.get("a").unwrap().name, "a");
        assert_eq!(persisted_ids(&store).await, ["a"]);
    }
}
