use super::{JobId, Locator, LocatorKind, Scope, config::Bytes};
use hellas_rpc::{ContentId, ContentRef};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    sync::Mutex,
};
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};

#[derive(Clone, Copy, Debug, Default)]
pub struct StoreStats {
    pub used: u64,
    pub outstanding: u64,
    pub free: u64,
}
pub struct Miss {
    pub scope: Scope,
    pub object: ContentRef,
}
pub trait OnMiss: Send + Sync {
    /// Sources the provider always follows for this miss, in order.
    fn sources(&self, miss: &Miss) -> &[Locator];

    fn hints(&self) -> Option<&HintPolicy> {
        None
    }
}
/// `content.policy.on_miss`: administrator-fixed sources, then any unsigned
/// job hints the provider follows. Empty, the default, fetches nothing.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MissPolicy {
    #[serde(default)]
    pub allow_list: BTreeMap<ContentId, Allowed>,
    pub hints: Option<HintPolicy>,
}
/// An allow-listed object: only a miss of exactly this length is fetched.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Allowed {
    pub bytes: u64,
    pub locator: Locator,
}
impl MissPolicy {
    pub(crate) fn validate(&self) -> super::Result<()> {
        self.hints.as_ref().map_or(Ok(()), HintPolicy::validate)
    }
}
impl OnMiss for MissPolicy {
    fn sources(&self, miss: &Miss) -> &[Locator] {
        self.allow_list
            .get(&miss.object.id())
            .filter(|allowed| allowed.bytes == miss.object.bytes())
            .map_or(&[], |allowed| std::slice::from_ref(&allowed.locator))
    }

    fn hints(&self) -> Option<&HintPolicy> {
        self.hints.as_ref()
    }
}
/// The funding host supplies the caller class after checking the signed opening.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HintCaller {
    Paid,
    Grant,
}

/// Which callers' hints a provider follows, by locator kind, and the bytes
/// those attempts may cost each job and the provider as a whole. HTTPS hints
/// and the addresses named in peer hints reach only public addresses unless
/// `allow_private_addresses` is set.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HintPolicy {
    callers: BTreeSet<HintCaller>,
    kinds: BTreeSet<LocatorKind>,
    per_job_bytes: Bytes,
    total_bytes: Bytes,
    #[serde(default)]
    allow_private_addresses: bool,
    #[serde(skip)]
    spent: Mutex<(u64, BTreeMap<JobId, u64>)>,
}

/// Budgets reset whenever the provider installs the policy again.
impl Clone for HintPolicy {
    fn clone(&self) -> Self {
        Self {
            callers: self.callers.clone(),
            kinds: self.kinds.clone(),
            spent: Mutex::default(),
            ..*self
        }
    }
}

impl HintPolicy {
    fn validate(&self) -> super::Result<()> {
        if self.callers.is_empty()
            || self.kinds.is_empty()
            || self.per_job_bytes.0 > self.total_bytes.0
        {
            return Err(super::Error::Invalid(
                "source hint callers, kinds and budgets",
            ));
        }
        if self.kinds.contains(&LocatorKind::Https) {
            tracing::warn!(
                "https source hints enabled: this provider will fetch URLs supplied by eligible callers"
            );
        }
        let dials = |kind| self.kinds.contains(&kind);
        if self.allow_private_addresses && (dials(LocatorKind::Https) || dials(LocatorKind::Hellas))
        {
            tracing::warn!(
                "source hints may reach loopback, private and link-local networks \
                 (including cloud metadata services): allow_private_addresses is set"
            );
        }
        Ok(())
    }

    /// The agent for an HTTPS hint. Unless private destinations are allowed,
    /// every connection, including each redirect hop, goes only to addresses
    /// vetted as public at the moment they were resolved.
    pub(crate) fn agent(&self, base: &ureq::Agent) -> ureq::Agent {
        if self.allow_private_addresses {
            return base.clone();
        }
        ureq::Agent::with_parts(
            base.config().clone(),
            ureq::unversioned::transport::DefaultConnector::new(),
            PublicOnly,
        )
    }

    /// A Hub hint must name one file: its cost is bounded by the expected object.
    pub(crate) fn follows(&self, caller: HintCaller, locator: &Locator) -> bool {
        self.callers.contains(&caller)
            && self.kinds.contains(&locator.kind())
            && !matches!(locator, Locator::Hub(reference) if reference.selector.is_none())
    }

    /// The part of a followed hint this provider may contact. Unless private
    /// destinations are allowed, a peer seed naming a non-public address is
    /// dropped, and a peer hint left without seeds is not followed. A seed
    /// naming only a node leaves its address to peer discovery.
    pub(crate) fn permitted(&self, locator: &Locator) -> Option<Locator> {
        let Locator::Hellas { id, seeds } = locator else {
            return Some(locator.clone());
        };
        let seeds: Vec<_> = seeds
            .iter()
            .filter(|seed| {
                self.allow_private_addresses || seed.ip_addrs().all(|address| public(address.ip()))
            })
            .cloned()
            .collect();
        (!seeds.is_empty()).then_some(Locator::Hellas { id: *id, seeds })
    }

    /// Charge an attempt to the job and the provider before any egress. A failed
    /// attempt keeps its charge. No attempt is free, so the budget also bounds
    /// the number of attempts and of jobs remembered here. Jobs are never
    /// forgotten: one that returned would start with a fresh budget.
    pub(crate) fn charge(&self, job: JobId, bytes: u64) -> bool {
        let bytes = bytes.max(1);
        let Ok(mut spent) = self.spent.lock() else {
            return false;
        };
        let (total, jobs) = &mut *spent;
        let used = jobs.get(&job).copied().unwrap_or(0);
        if bytes > self.total_bytes.0 - *total || bytes > self.per_job_bytes.0 - used {
            return false;
        }
        *total += bytes;
        jobs.insert(job, used + bytes);
        true
    }
}

/// Resolves like ureq, but refuses a name with any non-public address.
#[derive(Debug)]
struct PublicOnly;
impl Resolver for PublicOnly {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: ureq::unversioned::transport::NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let addresses = DefaultResolver::default().resolve(uri, config, timeout)?;
        if addresses.iter().all(|address| public(address.ip())) {
            Ok(addresses)
        } else {
            Err(ureq::Error::BadUri(
                "non-public source hint destination".into(),
            ))
        }
    }
}

/// Globally routable unicast, as the HTTP provider's egress policy defines
/// it; `IpAddr::is_global` is not yet stable.
fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !(ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_private()
                || ip.is_link_local()
                || ip.is_broadcast()
                || ip.is_documentation()
                || ip.is_multicast()
                || a == 0
                || a >= 240
                || (a == 100 && (64..=127).contains(&b)) // shared address space
                || (a == 198 && (b == 18 || b == 19)) // benchmarking
                || (a == 192 && b == 0 && c == 0)) // IETF protocol assignments
        }
        IpAddr::V6(ip) => {
            // Global unicast only: this excludes loopback, unspecified, ULA
            // (fc00::/7), link-local (fe80::/10), multicast and IPv4-mapped
            // addresses, then documentation and transition ranges.
            let [a, b, ..] = ip.segments();
            a & 0xe000 == 0x2000
                && a != 0x2002
                && !(a == 0x2001 && (b < 0x0200 || b == 0x0db8))
                && !(a == 0x3fff && b < 0x1000)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::content::*;
    use std::{io::Read, sync::Arc};
    fn job() -> JobId {
        JobId {
            channel: hellas_auth::Digest::from_bytes([41; 32]),
            id: hellas_auth::Digest::from_bytes([42; 32]),
        }
    }
    async fn node(root: &std::path::Path, lower: Vec<std::path::PathBuf>) -> DiskStore {
        let node = DiskStore::open(
            hellas_private::StoreLocation::for_test(std::path::Path::new(&root)),
            lower,
            IndexMode::Resume,
            None,
            Reservations::ram(8 << 20),
            false,
        )
        .await
        .unwrap();
        node.finish_recovery().await.unwrap();
        node
    }
    fn allow(node: &DiskStore, object: ContentRef, url: url::Url) {
        node.set_on_miss(Arc::new(MissPolicy {
            allow_list: BTreeMap::from([(
                object.id(),
                Allowed {
                    bytes: object.bytes(),
                    locator: Locator::Https(url),
                },
            )]),
            hints: None,
        }))
        .unwrap();
    }
    #[tokio::test]
    async fn authenticated_hints_fetch_only_an_allowed_missing_object() {
        let root = tempfile::tempdir().unwrap();
        let mut node = node(root.path(), vec![]).await;
        let object = ContentRef::for_bytes(b"hinted weights");
        let reference = ContentRef::for_bytes(b"root");
        let outside = ContentRef::for_bytes(b"not in the work closure");
        let (url, http, serving) = super::super::acquire::tests::https(b"hinted weights");
        node.core.http = http;
        let hints = SourceHints::new(BTreeMap::from([
            (object.id(), vec![Locator::Https(url.clone())]),
            (outside.id(), vec![Locator::Https(url.clone())]),
        ]))
        .unwrap();
        let work = JobContent::new(&node, job(), vec![reference], reference.bytes())
            .await
            .unwrap();
        let scope = work.scope().clone();
        let local = LocalStore::Job(work);
        let closure = vec![reference, object];
        assert!(
            local
                .acquire_hinted_misses(&scope, closure.clone(), HintCaller::Grant, &hints)
                .await
                .unwrap()
                .is_empty()
        );

        node.set_on_miss(Arc::new(MissPolicy {
            allow_list: BTreeMap::new(),
            hints: Some(
                serde_json::from_value(serde_json::json!({
                    "callers": ["grant"], "kinds": ["https"], "allow_private_addresses": true,
                    "per_job_bytes": object.bytes(), "total_bytes": object.bytes(),
                }))
                .unwrap(),
            ),
        }))
        .unwrap();
        assert!(
            local
                .acquire_hinted_misses(&scope, closure.clone(), HintCaller::Paid, &hints)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            local
                .acquire_hinted_misses(&scope, closure, HintCaller::Grant, &hints)
                .await
                .unwrap(),
            BTreeSet::from([object.id()]),
        );
        serving.join().unwrap();
        let LocalStore::Job(work) = local else {
            unreachable!()
        };
        let widened = work
            .widen(vec![reference, object], reference.bytes())
            .await
            .unwrap();
        let mut reader = LocalStore::Job(widened.clone())
            .open_verified(widened.scope(), object, None)
            .await
            .unwrap()
            .unwrap();
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"hinted weights");
        widened.end().await.unwrap();
    }

    #[tokio::test]
    async fn activating_a_lower_object_roots_it_for_jobs() {
        let root = tempfile::tempdir().unwrap();
        let lower = tempfile::tempdir().unwrap();
        std::fs::write(lower.path().join("weights"), b"lower weights").unwrap();
        let node = node(root.path(), vec![lower.path().to_owned()]).await;
        let object = ContentRef::for_bytes(b"lower weights");
        node.activate_model_object(object).await.unwrap();
        node.activate_model_object(object).await.unwrap();
        let jobs = owner_pin(&node, &PinTarget::model_object(object).unwrap().name)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(jobs.target, Target::Object(object));
        assert_eq!(jobs.policy, PinPolicy::Jobs);
        let canonical = owner_pin(&node, &PinName::object(object.id()))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(canonical.policy, PinPolicy::Owner);
        let work = JobContent::new(&node, job(), vec![object], 0)
            .await
            .unwrap();
        let mut bytes = Vec::new();
        LocalStore::Job(work.clone())
            .open_verified(work.scope(), object, None)
            .await
            .unwrap()
            .unwrap()
            .read_to_end(&mut bytes)
            .unwrap();
        assert_eq!(bytes, b"lower weights");
        work.end().await.unwrap();
    }

    #[test]
    fn every_attempt_is_charged_to_its_job_and_provider() {
        let policy: HintPolicy = serde_json::from_value(serde_json::json!({
            "callers": ["paid"], "kinds": ["https"], "per_job_bytes": 5, "total_bytes": 8,
        }))
        .unwrap();
        let other = JobId {
            id: hellas_auth::Digest::from_bytes([43; 32]),
            ..job()
        };
        assert!(!policy.charge(job(), 6));
        assert!(policy.charge(job(), 5));
        assert!(!policy.charge(job(), 1));
        assert!(policy.charge(other, 3));
        assert!(!policy.charge(other, 1) && !policy.charge(job(), 0));
    }

    #[test]
    fn https_hints_are_off_unless_named_and_refuse_loopback_unless_allowed() {
        let hints = |kinds: &str, extra: &str| -> HintPolicy {
            serde_json::from_str(&format!(
                r#"{{"callers":["paid"],"kinds":[{kinds}],"per_job_bytes":1,"total_bytes":1{extra}}}"#
            ))
            .unwrap()
        };
        let peer = iroh::SecretKey::from_bytes(&[2; 32]).public();
        let id = ContentId::from_bytes([7; 32]);
        let strict = hints(r#""hellas""#, "");
        let open = hints(r#""hellas""#, r#","allow_private_addresses":true"#);
        for a in "@127.0.0.1:1 @10.0.0.1:1 @[::1]:1 @[::ffff:127.0.0.1]:1 @[fd00::1]:1".split(' ') {
            let h: Locator = format!("hellas://{id}?seed={peer}{a}").parse().unwrap();
            assert!(strict.permitted(&h).is_none() && open.permitted(&h) == Some(h));
        }
        let mix = format!("hellas://{id}?seed={peer}@10.0.0.1:1&seed={peer}@1.1.1.1:1");
        let pub_h = format!("hellas://{id}?seed={peer}@1.1.1.1:1")
            .parse()
            .unwrap();
        assert_eq!(strict.permitted(&mix.parse().unwrap()), Some(pub_h));
        let (url, http, serving) = super::super::acquire::tests::https(b"weights");
        let https = Locator::Https(url.clone());
        assert!(!hints(r#""hellas","hf""#, "").follows(HintCaller::Paid, &https));

        let fetch = |policy: HintPolicy| policy.agent(&http).get(url.as_str()).call();
        assert!(matches!(
            fetch(hints(r#""https""#, "")),
            Err(ureq::Error::BadUri(_))
        ));
        let allowed = hints(r#""https""#, r#","allow_private_addresses":true"#);
        assert_eq!(fetch(allowed).unwrap().status(), 200);
        serving.join().unwrap();
    }

    #[tokio::test]
    async fn the_same_policy_fetches_before_ram_widening_and_releases_work_pins_for_both_uppers() {
        for ephemeral in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let mut node = node(root.path(), vec![]).await;
            let object = ContentRef::for_bytes(b"provider weights");
            let reference = ContentRef::for_bytes(b"root");
            let (url, http, serving) = super::super::acquire::tests::https(b"provider weights");
            node.core.http = http;
            let (local, scope) = if ephemeral {
                let work = JobContent::new(&node, job(), vec![reference], reference.bytes())
                    .await
                    .unwrap();
                let scope = work.scope().clone();
                (LocalStore::Job(work), scope)
            } else {
                let scope = node
                    .open_work(job(), vec![reference], reference.bytes())
                    .await
                    .unwrap();
                (LocalStore::Disk(node.clone()), scope)
            };
            let requested = vec![reference, object];
            assert!(
                local
                    .acquire_missing(&scope, requested.clone())
                    .await
                    .unwrap()
                    .is_empty()
            );
            allow(&node, object, url);
            let wrong = ContentRef::new(object.id(), object.bytes() + 1);
            assert!(
                local
                    .acquire_missing(&scope, vec![reference, wrong])
                    .await
                    .unwrap()
                    .is_empty()
            );
            match &local {
                LocalStore::Job(work) => assert!(matches!(
                    work.widen(requested.clone(), reference.bytes()).await,
                    Err(Error::Capacity)
                )),
                LocalStore::Disk(node) => assert!(matches!(
                    node.widen_work(&scope, requested.clone(), reference.bytes())
                        .await,
                    Err(Error::Capacity)
                )),
                _ => unreachable!(),
            }
            assert_eq!(
                local
                    .acquire_missing(&scope, requested.clone())
                    .await
                    .unwrap(),
                std::collections::BTreeSet::from([object.id()])
            );
            let (local, scope) = match local {
                LocalStore::Job(work) => {
                    let work = work.widen(requested, reference.bytes()).await.unwrap();
                    let scope = work.scope().clone();
                    (LocalStore::Job(work), scope)
                }
                LocalStore::Disk(node) => {
                    let scope = node
                        .widen_work(&scope, requested, reference.bytes())
                        .await
                        .unwrap();
                    (LocalStore::Disk(node), scope)
                }
                _ => unreachable!(),
            };
            let mut reader = local.preflight(&scope, object).await.unwrap().unwrap();
            let mut bytes = Vec::new();
            reader.read_to_end(&mut bytes).unwrap();
            assert_eq!(bytes, b"provider weights");
            drop(reader);
            let pins = node
                .pins(&Scope::Owner, "work/", Cursor::default())
                .await
                .unwrap()
                .pins;
            assert_eq!(pins.len(), 1);
            assert_eq!(pins[0].1.policy, PinPolicy::Jobs);
            let private_channel = hellas_auth::Digest::from_bytes([43; 32]);
            node.core
                .effect(&Scope::Owner, move |core| {
                    core.publish_acquired(
                        vec![(
                            reference,
                            super::super::storage::Data::Ram(bytes::Bytes::from_static(b"root")),
                            hellas_xet::chunk(b"root"),
                        )],
                        Target::Object(reference),
                        Publication::Named(PinTarget {
                            name: PinName::new("channel-private".into())?,
                            policy: PinPolicy::Channel(private_channel),
                        }),
                        None,
                        None,
                    )
                })
                .await
                .unwrap();
            // Same work id on a different channel must independently retain shared content.
            // Admission of a cache hit must retain it without acquire_missing.
            let other = JobContent::new(
                &node,
                JobId {
                    channel: private_channel,
                    ..job()
                },
                vec![reference, object],
                reference.bytes(),
            )
            .await
            .unwrap();
            assert_eq!(
                node.pins(&Scope::Owner, "work/", Cursor::default())
                    .await
                    .unwrap()
                    .pins
                    .len(),
                1
            );
            match local {
                LocalStore::Job(work) => work.end().await.unwrap(),
                LocalStore::Disk(node) => node.end_work(&scope).await.unwrap(),
                _ => unreachable!(),
            };
            assert_eq!(node.collect(&Scope::Owner).await.unwrap().bytes, 0);
            assert!(
                LocalStore::Job(other.clone())
                    .open_verified(other.scope(), object, None)
                    .await
                    .unwrap()
                    .is_some()
            );
            other.end().await.unwrap();
            let private_name = PinName::new("channel-private".into()).unwrap();
            let private = node
                .pins(&Scope::Owner, "channel-private", Cursor::default())
                .await
                .unwrap()
                .pins[0]
                .1
                .clone();
            node.set_pin(&Scope::Owner, &private_name, Some(&private), None)
                .await
                .unwrap();
            assert!(
                node.pins(&Scope::Owner, "work/", Cursor::default())
                    .await
                    .unwrap()
                    .pins
                    .is_empty()
            );
            assert_eq!(node.ram_pool().held(), 0);
            assert_eq!(
                node.collect(&Scope::Owner).await.unwrap().bytes,
                object.bytes() + reference.bytes()
            );
            serving.join().unwrap();
        }
    }
    #[tokio::test]
    async fn preflight_reacquires_an_invalid_lower_through_the_same_policy_without_writing_the_lower()
     {
        let root = tempfile::tempdir().unwrap();
        let lower = tempfile::tempdir().unwrap();
        let file = lower.path().join("weights");
        std::fs::write(&file, b"weights").unwrap();
        let mut node = node(root.path(), vec![lower.path().to_owned()]).await;
        let object = ContentRef::for_bytes(b"weights");
        node.set_pin(
            &Scope::Owner,
            &PinName::new("weights".into()).unwrap(),
            None,
            Some(PinValue {
                target: Target::Object(object),
                policy: PinPolicy::Jobs,
                expires: None,
            }),
        )
        .await
        .unwrap();
        let (url, http, serving) = super::super::acquire::tests::https(b"weights");
        node.core.http = http;
        let work = JobContent::new(&node, job(), vec![object], 0)
            .await
            .unwrap();
        allow(&node, object, url);
        std::fs::write(&file, b"changed").unwrap();
        let local = LocalStore::Job(work.clone());
        let mut reader = local
            .preflight(work.scope(), object)
            .await
            .unwrap()
            .unwrap();
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"weights");
        drop(reader);
        assert_eq!(std::fs::read(&file).unwrap(), b"changed");
        work.end().await.unwrap();
        assert!(
            node.pins(&Scope::Owner, "work/", Cursor::default())
                .await
                .unwrap()
                .pins
                .is_empty()
        );
        serving.join().unwrap();
    }
    #[tokio::test]
    async fn a_stopped_requester_cannot_publish_after_network_staging_and_the_writer_remains_available()
     {
        let root = tempfile::tempdir().unwrap();
        let mut node = node(root.path(), vec![]).await;
        let object = ContentRef::for_bytes(b"weights");
        let reference = ContentRef::for_bytes(b"root");
        let writer = Arc::new(tokio::sync::Mutex::new(()));
        let (entered, received) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let network_writer = writer.clone();
        let (url, http, serving) =
            super::super::acquire::tests::https_with(b"weights", move || {
                assert!(network_writer.try_lock().is_ok());
                entered.send(()).unwrap();
                wait.recv().unwrap();
            });
        node.core.http = http;
        let work = JobContent::new(&node, job(), vec![reference], reference.bytes())
            .await
            .unwrap();
        allow(&node, object, url);
        let scope = work.scope().clone().bind(
            move || {
                let writer = writer.clone();
                async move {
                    let held = writer.lock_owned().await;
                    Ok(move || {
                        let _ = &held;
                        Ok(())
                    })
                }
            },
            std::future::pending,
        );
        let local = LocalStore::Job(work.clone());
        let fetching =
            tokio::spawn(
                async move { local.acquire_missing(&scope, vec![reference, object]).await },
            );
        received.await.unwrap();
        work.end().await.unwrap();
        release.send(()).unwrap();
        assert!(matches!(fetching.await.unwrap(), Err(Error::Denied)));
        serving.join().unwrap();
        assert!(
            node.pins(&Scope::Owner, "work/", Cursor::default())
                .await
                .unwrap()
                .pins
                .is_empty()
        );
        assert_eq!(node.stats().unwrap().used, 0);
        assert_eq!(node.stats().unwrap().outstanding, 0);
        assert_eq!(node.ram_pool().held(), 0);
    }
    #[tokio::test]
    async fn boot_removes_orphan_acquired_pins_and_keeps_only_restored_work_lifetimes() {
        for restore in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let mut node = node(root.path(), vec![]).await;
            let object = ContentRef::for_bytes(b"weights");
            let reference = ContentRef::for_bytes(b"root");
            let (url, http, serving) = super::super::acquire::tests::https(b"weights");
            node.core.http = http;
            allow(&node, object, url);
            let scope = node
                .open_work(job(), vec![reference], reference.bytes())
                .await
                .unwrap();
            let local = LocalStore::Disk(node.clone());
            local
                .acquire_missing(&scope, vec![reference, object])
                .await
                .unwrap();
            serving.join().unwrap();
            drop(local);
            node.close().await;
            drop(node);
            let node = DiskStore::open(
                hellas_private::StoreLocation::for_test(root.path()),
                vec![],
                IndexMode::Resume,
                None,
                Reservations::ram(8 << 20),
                false,
            )
            .await
            .unwrap();
            assert_eq!(
                node.pins(&Scope::Owner, "work/", Cursor::default())
                    .await
                    .unwrap()
                    .pins
                    .len(),
                1
            );
            let restored = if restore {
                Some(
                    node.open_work(
                        JobId {
                            channel: hellas_auth::Digest::from_bytes([43; 32]),
                            ..job()
                        },
                        vec![reference, object],
                        reference.bytes(),
                    )
                    .await
                    .unwrap(),
                )
            } else {
                None
            };
            assert!(matches!(
                node.collect(&Scope::Owner).await,
                Err(Error::Denied)
            ));
            node.finish_recovery().await.unwrap();
            assert_eq!(
                node.pins(&Scope::Owner, "work/", Cursor::default())
                    .await
                    .unwrap()
                    .pins
                    .len(),
                usize::from(restore)
            );
            if let Some(scope) = restored {
                node.end_work(&scope).await.unwrap();
            }
            assert_eq!(
                node.collect(&Scope::Owner).await.unwrap().bytes,
                object.bytes()
            );
            assert_eq!(node.stats().unwrap().outstanding, 0);
        }
    }
    #[tokio::test]
    async fn ending_an_old_ram_scope_cannot_remove_its_replacements_acquired_pin() {
        let root = tempfile::tempdir().unwrap();
        let mut node = node(root.path(), vec![]).await;
        let object = ContentRef::for_bytes(b"weights");
        let reference = ContentRef::for_bytes(b"root");
        let (url, http, serving) = super::super::acquire::tests::https(b"weights");
        node.core.http = http;
        allow(&node, object, url);
        let a = JobContent::new(&node, job(), vec![reference], reference.bytes())
            .await
            .unwrap();
        LocalStore::Job(a.clone())
            .acquire_missing(a.scope(), vec![reference, object])
            .await
            .unwrap();
        serving.join().unwrap();
        a.end().await.unwrap();
        let (url, http, serving) = super::super::acquire::tests::https(b"weights");
        node.core.http = http;
        allow(&node, object, url);
        let b = JobContent::new(&node, job(), vec![reference], reference.bytes())
            .await
            .unwrap();
        LocalStore::Job(b.clone())
            .acquire_missing(b.scope(), vec![reference, object])
            .await
            .unwrap();
        serving.join().unwrap();
        a.end().await.unwrap();
        assert_eq!(
            node.pins(&Scope::Owner, "work/", Cursor::default())
                .await
                .unwrap()
                .pins
                .len(),
            1
        );
        let b = b
            .widen(vec![reference, object], reference.bytes())
            .await
            .unwrap();
        assert!(
            LocalStore::Job(b.clone())
                .open_verified(b.scope(), object, None)
                .await
                .unwrap()
                .is_some()
        );
        b.end().await.unwrap();
        assert!(
            node.pins(&Scope::Owner, "work/", Cursor::default())
                .await
                .unwrap()
                .pins
                .is_empty()
        );
    }
    #[tokio::test]
    async fn a_late_recovery_effect_and_repeated_completion_preserve_live_ram_acquisitions() {
        let root = tempfile::tempdir().unwrap();
        let mut node = node(root.path(), vec![]).await;
        let object = ContentRef::for_bytes(b"weights");
        let (url, http, serving) = super::super::acquire::tests::https(b"weights");
        node.core.http = http;
        allow(&node, object, url);
        let work = JobContent::new(&node, job(), vec![], 0).await.unwrap();
        LocalStore::Job(work.clone())
            .acquire_missing(work.scope(), vec![object])
            .await
            .unwrap();
        serving.join().unwrap();
        // Execute the actual cleanup effect after admission opens, as a delayed
        // concurrent finish can. RAM job scopes live outside the node Core.
        let gate = node.core.gate.clone().lock_owned().await;
        let delayed = node.core.clone();
        let cleanup = tokio::spawn(async move {
            delayed
                .effect(&Scope::Owner, |core| core.clear_orphan_acquired())
                .await
        });
        drop(gate);
        cleanup.await.unwrap().unwrap();
        let (a, b) = tokio::join!(node.finish_recovery(), node.finish_recovery());
        a.unwrap();
        b.unwrap();
        assert_eq!(
            node.pins(&Scope::Owner, "work/", Cursor::default())
                .await
                .unwrap()
                .pins
                .len(),
            1
        );
        work.end().await.unwrap();
        assert!(
            node.pins(&Scope::Owner, "work/", Cursor::default())
                .await
                .unwrap()
                .pins
                .is_empty()
        );
    }

    #[tokio::test]
    async fn an_owner_policy_override_during_network_staging_is_checked_again_before_publication() {
        let root = tempfile::tempdir().unwrap();
        let mut node = node(root.path(), vec![]).await;
        let data = b"weights";
        let object = ContentRef::for_bytes(data);
        let mut upload = node
            .upload(
                &Scope::Owner,
                object,
                Some(PinTarget {
                    name: PinName::new("private".into()).unwrap(),
                    policy: PinPolicy::Owner,
                }),
            )
            .await
            .unwrap();
        upload
            .declare(&hellas_xet::chunk(data), true)
            .await
            .unwrap();
        upload.accept_chunk(data).await.unwrap();
        drop(upload);
        let before = node.stats().unwrap().used;
        let (entered, received) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let (url, http, serving) = super::super::acquire::tests::https_with(data, move || {
            entered.send(()).unwrap();
            wait.recv().unwrap();
        });
        node.core.http = http;
        allow(&node, object, url);
        let work = JobContent::new(&node, job(), vec![], 0).await.unwrap();
        let local = LocalStore::Job(work.clone());
        let scope = work.scope().clone();
        let acquiring =
            tokio::spawn(async move { local.acquire_missing(&scope, vec![object]).await });
        received.await.unwrap();
        let name = PinName::new(format!(
            "work/{}/{}/acquired/{}",
            job().channel,
            job().id,
            object.id()
        ))
        .unwrap();
        node.set_pin(
            &Scope::Owner,
            &name,
            None,
            Some(PinValue {
                target: Target::Object(object),
                policy: PinPolicy::Owner,
                expires: None,
            }),
        )
        .await
        .unwrap();
        release.send(()).unwrap();
        assert!(matches!(acquiring.await.unwrap(), Err(Error::Denied)));
        serving.join().unwrap();
        assert_eq!(node.stats().unwrap().used, before);
        assert_eq!(node.stats().unwrap().outstanding, 0);
        assert_eq!(
            node.pins(&Scope::Owner, "work/", Cursor::default())
                .await
                .unwrap()
                .pins[0]
                .1
                .policy,
            PinPolicy::Owner
        );
        work.end().await.unwrap();
    }
}
