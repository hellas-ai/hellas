use crate::{
    BackendInfo, Route, WorkExecutionBackend, WorkGatewayBusy,
    affinity::{Hints, family},
};
#[cfg(test)]
use axum::http::HeaderMap;
use axum::http::StatusCode;
use futures::{FutureExt as _, future::select_all};
use hellas_auth::authority::PrincipalId;
use hellas_rpc::ContentId;
use hellas_wire::admission::elapsed_since;
use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime},
};
use tokio::sync::{OwnedSemaphorePermit, watch};

const MAX_BINDINGS: usize = 16_384;
/// One caller's share of the bindings. A caller at its share gives up its
/// least recently used binding, so it can never refuse itself or crowd out
/// others; filling the whole table takes 64 credentials the operator issued.
const MAX_BINDINGS_PER_CALLER: usize = 256;
type BindingKey = (Option<PrincipalId>, ContentId);
const SESSION_IDLE: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct RoutingError(pub String);

struct Binding {
    backend: Option<(String, u64)>,
    /// The turn still choosing this binding's backend: whether its proposal
    /// has left, and a channel that closes once it has settled.
    pending: Option<(Arc<AtomicBool>, watch::Receiver<()>)>,
    touched: SystemTime,
    connection: Option<Weak<()>>,
}
type CooldownScope = (String, u64, Option<String>);

#[derive(Default)]
struct State {
    bindings: BTreeMap<BindingKey, Binding>,
    /// A backend instance's last throttling answer: when it came, how long it
    /// asked for, and its status.
    cooldown: HashMap<CooldownScope, (SystemTime, Duration, u16)>,
    next: usize,
}

impl State {
    /// The pause the upstream asked of this backend, for all or for `model`:
    /// the status it gave, and what is left.
    fn paused(
        &mut self,
        backend: &str,
        instance: u64,
        model: &Option<String>,
        now: SystemTime,
    ) -> Option<(u16, Duration)> {
        [None, model.clone()]
            .into_iter()
            .filter_map(|model| {
                let scope = (backend.to_owned(), instance, model);
                let (since, delay, status) = self.cooldown.get_mut(&scope)?;
                Some((*status, delay.saturating_sub(elapsed_since(since, now))))
            })
            .filter(|(_, left)| !left.is_zero())
            .max_by_key(|(_, left)| *left)
    }
    /// Makes room for one more binding of `caller`.
    fn make_room(&mut self, caller: Option<PrincipalId>) -> Result<(), Unavailable> {
        let own = (caller, ContentId::from_bytes([0; 32]))
            ..=(caller, ContentId::from_bytes([u8::MAX; 32]));
        if self
            .bindings
            .range(own.clone())
            .nth(MAX_BINDINGS_PER_CALLER - 1)
            .is_some()
        {
            let oldest = self
                .bindings
                .range(own)
                .filter(|(_, binding)| binding.pending.is_none())
                .min_by_key(|(_, binding)| binding.touched)
                .map(|(key, _)| *key)
                .ok_or_else(|| {
                    Unavailable::new(
                        StatusCode::TOO_MANY_REQUESTS,
                        "every session binding of this caller is in flight",
                    )
                })?;
            self.bindings.remove(&oldest);
        }
        if self.bindings.len() >= MAX_BINDINGS {
            return Err(Unavailable::busy(503, Duration::ZERO));
        }
        Ok(())
    }
}

/// Session and continuation bindings shared by successive daemon snapshots.
pub struct RoutingState {
    salt: [u8; 32],
    state: Mutex<State>,
}
impl Default for RoutingState {
    fn default() -> Self {
        Self {
            salt: rand::random(),
            state: Mutex::new(State::default()),
        }
    }
}

pub(crate) struct Routing {
    pub routes: Vec<Route>,
    keys: BTreeMap<(String, String, Option<String>), usize>,
    work: Arc<dyn WorkExecutionBackend>,
    memory: Arc<RoutingState>,
    instances: BTreeMap<String, u64>,
}

#[derive(Clone)]
pub(crate) struct Selection {
    pub job: Arc<crate::jobs::Job>,
    routing: Arc<Routing>,
    /// The backend whose slot the job already holds, until it is tried.
    first: Option<String>,
    candidates: Vec<String>,
    caller: Option<PrincipalId>,
    session: Option<BindingKey>,
    pub backend: Option<String>,
    pub affinity: &'static str,
    pub model: Option<String>,
}
#[derive(Clone)]
struct HttpObservation {
    routing: std::sync::Weak<Routing>,
    backend: String,
    instance: u64,
    model: Option<String>,
}

impl crate::jobs::Job {
    pub fn verified_http_result(
        &self,
        policy: &hellas_rpc::protocol::invocation::InvocationPolicy,
        facts: hellas_rpc::protocol::invocation::AdmissionFacts,
        output: &hellas_rpc::protocol::invocation::output::InvocationOutput,
    ) {
        use hellas_rpc::protocol::invocation::fetch::{ending, http_events};
        let Some(observation) = self
            .backend_data
            .lock()
            .unwrap()
            .remove::<HttpObservation>()
        else {
            return;
        };
        let Some((_, Some(operation))) = facts.fetch().and_then(|s| s.resolve(policy).ok()) else {
            return;
        };
        if operation.replace.is_empty() {
            return;
        }
        let Some(exchange) = http_events(output).ok().and_then(|events| {
            hellas_fetch::usage::ExchangeReader::verified(
                operation.profile.as_ref(),
                true,
                events,
                ending(output),
            )
        }) else {
            return;
        };
        observation.apply(&exchange, self.now());
    }
}

impl HttpObservation {
    fn apply(self, exchange: &hellas_fetch::usage::ClassifiedExchange, now: SystemTime) {
        use hellas_fetch::outcome::Health;
        let model = match exchange.outcome.health {
            Some(Health::AccountModel { .. }) => self.model,
            Some(Health::Upstream) => None,
            _ => return,
        };
        let Some(routing) = self.routing.upgrade() else {
            return;
        };
        let status = exchange.status.filter(|s| *s == 429).unwrap_or(503);
        let delay = exchange
            .retry_after
            .as_deref()
            .and_then(|v| retry_delay(v, now))
            .unwrap_or(Duration::from_secs(1))
            .min(Duration::from_secs(3600));
        let mut state = routing.memory.state.lock().unwrap();
        let previous = state
            .cooldown
            .entry((self.backend, self.instance, model))
            .or_insert((now, delay, status));
        if delay
            > previous
                .1
                .saturating_sub(elapsed_since(&mut previous.0, now))
        {
            *previous = (now, delay, status);
        }
    }
}

pub(crate) struct Pending {
    routing: Arc<Routing>,
    key: BindingKey,
    proposed: Arc<AtomicBool>,
    /// Dropped once the binding has settled, which wakes the turns that wait.
    _settled: watch::Sender<()>,
}
impl Drop for Pending {
    fn drop(&mut self) {
        let mut state = self.routing.memory.state.lock().unwrap();
        if let Some(binding) = state.bindings.get_mut(&self.key)
            && binding
                .pending
                .as_ref()
                .is_some_and(|(p, _)| Arc::ptr_eq(p, &self.proposed))
        {
            if self.proposed.load(Ordering::Acquire) {
                binding.pending = None;
            } else {
                state.bindings.remove(&self.key);
            }
        }
    }
}
impl Selection {
    /// The next backend to try, once the job holds a slot of it. One with
    /// room goes first; full ones are waited for.
    pub async fn next(&mut self) -> Result<Option<String>, WorkGatewayBusy> {
        let mut slot: Option<Slot> = None;
        let id = loop {
            if let Some(id) = self.first.take() {
                break id;
            }
            // Before the wait and after it: a pause can begin meanwhile.
            self.drop_paused();
            if let Some((id, slot)) = slot.take()
                && self.candidates.contains(&id)
            {
                self.candidates.retain(|other| *other != id);
                self.job.hold(Some(slot));
                break id;
            }
            self.job.hold(None);
            if self.candidates.is_empty() {
                return Ok(None);
            }
            slot = Some(self.routing.slot(&self.candidates, &self.job).await?);
        };
        self.backend = Some(id.clone());
        self.job
            .backend_data
            .lock()
            .unwrap()
            .insert(HttpObservation {
                routing: Arc::downgrade(&self.routing),
                backend: id.clone(),
                instance: self.routing.instances[&id],
                model: self.model.clone(),
            });
        if let Some(key) = self.session
            && let Some(binding) = self
                .routing
                .memory
                .state
                .lock()
                .unwrap()
                .bindings
                .get_mut(&key)
            && binding.pending.is_some()
        {
            binding.backend = Some((id.clone(), self.routing.instances[&id]));
        }
        Ok(Some(id))
    }
    fn drop_paused(&mut self) {
        let mut state = self.routing.memory.state.lock().unwrap();
        self.candidates.retain(|id| {
            let instance = self.routing.instances[id];
            let paused = state.paused(id, instance, &self.model, self.job.now());
            paused.is_none()
        });
    }
    pub fn accept(&mut self, backend: &str) {
        {
            let mut state = self.routing.memory.state.lock().unwrap();
            if let Some(key) = self.session
                && let Some(binding) = state.bindings.get_mut(&key)
            {
                binding.backend = Some((backend.into(), self.routing.instances[backend]));
                binding.pending = None;
            }
            state.next = state.next.wrapping_add(1);
        }
        // Wakes the session's other turns, which join this backend.
        *self.job.binding.lock().unwrap() = None;
    }
    pub fn response_binding(&self, path: &str) -> Option<ResponseBinding> {
        if !family(path).ends_with("/responses") {
            return None;
        }
        Some(ResponseBinding {
            caller: self.caller,
            routing: self.routing.clone(),
            backend: (
                self.backend.clone()?,
                self.routing.instances[self.backend.as_ref()?],
            ),
            family: family(path).into(),
            jobs: self.job.jobs(),
        })
    }
}

#[derive(Debug)]
pub(crate) struct Unavailable {
    pub status: StatusCode,
    pub message: &'static str,
    pub retry: Option<u64>,
}
impl Unavailable {
    fn new(status: StatusCode, message: &'static str) -> Self {
        Self {
            status,
            message,
            retry: None,
        }
    }
    fn conflict(message: &'static str) -> Self {
        Self::new(StatusCode::CONFLICT, message)
    }
    fn busy(status: u16, delay: Duration) -> Self {
        Self {
            status: StatusCode::from_u16(status).unwrap(),
            message: "selected backend is temporarily unavailable",
            retry: Some(delay.as_secs().saturating_add(1)),
        }
    }
}
/// The wait ended without a slot.
impl From<WorkGatewayBusy> for Unavailable {
    fn from(_: WorkGatewayBusy) -> Self {
        Self::busy(503, Duration::ZERO)
    }
}

type Slot = (String, OwnedSemaphorePermit);

enum Choice {
    Selected(Box<Selection>),
    /// It needs a slot of one of these backends, in order of preference.
    Slot(Vec<String>),
    /// Another turn of the session is still choosing its backend.
    Turn(watch::Receiver<()>),
}

/// One request as the routing state sees it.
struct Ask<'a> {
    route: &'a Route,
    model: Option<String>,
    session: Option<BindingKey>,
    continuations: Vec<BindingKey>,
    caller: Option<PrincipalId>,
    connection: Option<&'a crate::ConnectionId>,
    job: Arc<crate::jobs::Job>,
}

impl Routing {
    pub fn new(
        routes: Vec<Route>,
        work: Arc<dyn WorkExecutionBackend>,
        memory: Arc<RoutingState>,
    ) -> Result<Arc<Self>, RoutingError> {
        let backends = work.backends();
        let mut keys = BTreeMap::new();
        for (row, route) in routes.iter().enumerate() {
            if matches!(
                route.presentation,
                crate::Presentation::Model {
                    modality: hellas_client::model::ModelKind::Speech,
                    ..
                }
            ) {
                return Err(RoutingError(
                    "speech packages require a speech target".into(),
                ));
            }
            let mut unique = std::collections::BTreeSet::new();
            if route.backends.is_empty()
                || route
                    .backends
                    .iter()
                    .any(|id| !unique.insert(id) || !backends.iter().any(|b| b.id == *id))
            {
                return Err(RoutingError(
                    "a route needs distinct configured backends".into(),
                ));
            }
            if let crate::Presentation::Http { targets } = &route.presentation
                && (targets.len() != route.backends.len()
                    || route.backends.iter().any(|id| !targets.contains_key(id)))
            {
                return Err(RoutingError(
                    "HTTP targets must name exactly the route's backends".into(),
                ));
            }
            for key in route.keys() {
                if !key.0.starts_with('/')
                    || key.0.contains(['?', '#', '{', '}'])
                    || key.2.as_ref().is_some_and(|model| model.is_empty())
                {
                    return Err(RoutingError("invalid route key".into()));
                }
                if keys.insert(key, row).is_some() {
                    return Err(RoutingError("duplicate route key".into()));
                }
            }
        }
        for (path, method, model) in keys.keys() {
            if model.is_some() && keys.contains_key(&(path.clone(), method.clone(), None)) {
                return Err(RoutingError(
                    "a path cannot mix named models and an unrestricted route".into(),
                ));
            }
        }
        Ok(Arc::new(Self {
            instances: backends.into_iter().map(|b| (b.id, b.instance)).collect(),
            routes,
            keys,
            work,
            memory,
        }))
    }
    fn key(&self, domain: &str, parts: &[&str]) -> ContentId {
        let mut fields: Vec<&[u8]> = vec![&self.memory.salt];
        fields.extend(parts.iter().map(|s| s.as_bytes()));
        ContentId::from_bytes(*hellas_auth::hash_tuple(domain, &fields).as_bytes())
    }
    pub(super) fn has_named_route(&self, path: &str, method: &str) -> bool {
        self.keys
            .keys()
            .any(|(p, m, model)| p == path && m == method && model.is_some())
    }

    /// A slot of the first of `backends` with room or, when all are full, the
    /// first slot one of them frees. Each backend serves those waiting for it
    /// in arrival order.
    async fn slot(
        &self,
        backends: &[String],
        job: &crate::jobs::Job,
    ) -> Result<Slot, WorkGatewayBusy> {
        let slots = backends
            .iter()
            .map(|id| self.work.slots(id).acquire_owned().boxed());
        let (slot, index, _) = waited(job, select_all(slots)).await?;
        slot.map(|slot| (backends[index].clone(), slot))
            .map_err(|_| WorkGatewayBusy)
    }

    /// Routes one request to a backend it then holds a slot of. When every
    /// eligible backend is only full, or another turn of its session is still
    /// choosing one, the request waits here: unrendered, bound to nothing and
    /// with nothing proposed.
    pub async fn select(
        self: &Arc<Self>,
        path: &str,
        method: &str,
        hints: Hints,
        caller: Option<PrincipalId>,
        connection: Option<&crate::ConnectionId>,
        job: Arc<crate::jobs::Job>,
    ) -> Result<(usize, Selection), Unavailable> {
        let named = self.has_named_route(path, method);
        if named && hints.model.is_none() {
            return Err(Unavailable::new(
                StatusCode::BAD_REQUEST,
                "model is required",
            ));
        }
        let row = *self
            .keys
            .get(&(
                path.into(),
                method.into(),
                if named { hints.model.clone() } else { None },
            ))
            .ok_or_else(|| {
                Unavailable::new(
                    StatusCode::NOT_FOUND,
                    "no backend serves this route and model",
                )
            })?;
        let route = &self.routes[row];
        let connection = connection.filter(|_| route.backends.len() > 1 && hints.session.is_none());
        let family = family(path);
        let model = hints.model.as_deref().unwrap_or("");
        let key = |domain: &str, parts: &[&str]| (caller, self.key(domain, parts));
        let session = hints
            .session
            .as_ref()
            .map(|(kind, id)| key("session", &[family, model, kind, id]))
            .or_else(|| connection.map(|c| key("connection", &[family, model, &c.id.to_string()])));
        let continuations = [
            ("response", &hints.previous),
            ("conversation", &hints.conversation),
        ]
        .into_iter()
        .filter_map(|(kind, id)| id.as_ref().map(|id| key(kind, &[family, id])))
        .collect();
        let ask = Ask {
            route,
            model: hints.model,
            session,
            continuations,
            caller,
            connection,
            job,
        };
        let mut slot = None;
        loop {
            // A wait can outlast a cooldown, a binding or this session's pin,
            // so the choice is made again with the slot in hand.
            match self.choose(&ask, slot.take())? {
                Choice::Selected(selection) => return Ok((row, *selection)),
                Choice::Slot(backends) => slot = Some(self.slot(&backends, &ask.job).await?),
                Choice::Turn(mut settled) => {
                    // An error is the channel closing.
                    let _ = waited(&ask.job, settled.changed()).await?;
                }
            }
        }
    }

    /// Chooses the backend whose `slot` is given, if `ask` may go there.
    fn choose(self: &Arc<Self>, ask: &Ask<'_>, slot: Option<Slot>) -> Result<Choice, Unavailable> {
        let route = ask.route;
        let mut state = self.memory.state.lock().unwrap();
        let now = ask.job.now();
        state
            .cooldown
            .retain(|_, (since, delay, _)| elapsed_since(since, now) < *delay);
        state.bindings.retain(|_, b| {
            elapsed_since(&mut b.touched, now) < SESSION_IDLE
                && b.connection.as_ref().is_none_or(|c| c.strong_count() > 0)
        });
        let mut pinned = None;
        for (key, required) in ask
            .continuations
            .iter()
            .map(|key| (*key, true))
            .chain(ask.session.map(|key| (key, false)))
        {
            let Some(binding) = state.bindings.get_mut(&key) else {
                if required {
                    return Err(Unavailable::conflict(
                        "unknown or expired server-side continuation; resend full context",
                    ));
                }
                continue;
            };
            if let Some((proposed, settled)) = &binding.pending {
                if !proposed.load(Ordering::Acquire) {
                    return Ok(Choice::Turn(settled.clone()));
                }
                binding.pending = None;
            }
            let backend = binding
                .backend
                .clone()
                .ok_or_else(|| Unavailable::conflict("ambiguous server-side continuation"))?;
            if self.instances.get(&backend.0) != Some(&backend.1) {
                state.bindings.remove(&key);
                if required {
                    return Err(Unavailable::conflict(
                        "continuation backend was replaced or removed; resend full context",
                    ));
                }
                continue;
            }
            if !route.backends.contains(&backend.0) {
                if required {
                    return Err(Unavailable::conflict(
                        "continuation backend is not on this route",
                    ));
                }
                state.bindings.remove(&key);
                continue;
            }
            if pinned.as_ref().is_some_and(|p| *p != backend) {
                return Err(Unavailable::conflict(
                    "conflicting session or continuation backends",
                ));
            }
            binding.touched = now;
            pinned = Some(backend);
        }
        let backends = self.work.backends();
        let count = route.backends.len();
        let mut candidates: Vec<_> = route
            .backends
            .iter()
            .enumerate()
            .filter(|(_, id)| pinned.as_ref().is_none_or(|p| p.0 == **id))
            .filter_map(|(position, id)| {
                backends.iter().find(|b| b.id == *id).map(|b| (position, b))
            })
            .collect();
        candidates.sort_by_cached_key(|(position, b)| order(b, *position, count, state.next));
        let mut unavailable = (503, Duration::ZERO);
        candidates.retain(|(_, backend)| {
            let paused = state.paused(&backend.id, backend.instance, &ask.model, now);
            unavailable = paused.unwrap_or(unavailable);
            paused.is_none()
        });
        if candidates.is_empty() {
            return Err(Unavailable::busy(unavailable.0, unavailable.1));
        }
        let mut candidates: Vec<_> = candidates.into_iter().map(|(_, b)| b.id.clone()).collect();
        let Some((first, slot)) = slot.filter(|(id, _)| candidates.contains(id)) else {
            return Ok(Choice::Slot(candidates));
        };
        candidates.retain(|id| *id != first);
        let pending = if let Some(key) = ask.session.filter(|key| !state.bindings.contains_key(key))
        {
            state.make_room(ask.caller)?;
            let (settled, watching) = watch::channel(());
            state.bindings.insert(
                key,
                Binding {
                    backend: None,
                    pending: Some((ask.job.proposal(), watching)),
                    touched: now,
                    connection: ask.connection.map(|c| Arc::downgrade(&c.alive)),
                },
            );
            Some(Pending {
                routing: self.clone(),
                key,
                proposed: ask.job.proposal(),
                _settled: settled,
            })
        } else {
            None
        };
        *ask.job.binding.lock().unwrap() = pending;
        ask.job.hold(Some(slot));
        Ok(Choice::Selected(Box::new(Selection {
            job: ask.job.clone(),
            caller: ask.caller,
            routing: self.clone(),
            first: Some(first),
            candidates,
            session: ask.session,
            backend: None,
            affinity: if !ask.continuations.is_empty() {
                "continuation"
            } else if pinned.is_none() {
                "new"
            } else if ask.connection.is_some() {
                "connection"
            } else {
                "session"
            },
            model: ask.model.clone(),
        })))
    }
}

/// `wait`, unless the request is cancelled or the gateway drains first.
async fn waited<T>(
    job: &crate::jobs::Job,
    wait: impl Future<Output = T>,
) -> Result<T, WorkGatewayBusy> {
    let value = tokio::select! {
        biased;
        () = job.cancelled() => return Err(WorkGatewayBusy),
        value = wait => value,
    };
    if job.jobs().is_closed() {
        return Err(WorkGatewayBusy);
    }
    Ok(value)
}
fn order(
    backend: &BackendInfo,
    position: usize,
    count: usize,
    next: usize,
) -> (bool, usize, usize) {
    if backend.down {
        (true, 0, position)
    } else {
        (
            false,
            backend.in_flight.saturating_mul(1024) / backend.max_in_flight.max(1),
            (position + count - next % count) % count,
        )
    }
}

#[derive(Clone)]
pub(crate) struct ResponseBinding {
    caller: Option<PrincipalId>,
    routing: Arc<Routing>,
    backend: (String, u64),
    family: String,
    /// The gateway's job table: response ids arrive after the job may be gone.
    jobs: Arc<crate::jobs::Jobs>,
}
impl ResponseBinding {
    pub fn observe(&self, value: &serde_json::Value) {
        let response = value.get("response").unwrap_or(value);
        for (kind, id) in [
            (
                "response",
                response
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|_| {
                        response.get("object").and_then(serde_json::Value::as_str)
                            == Some("response")
                    }),
            ),
            (
                "conversation",
                response.get("conversation").and_then(|v| {
                    v.as_str()
                        .or_else(|| v.get("id").and_then(serde_json::Value::as_str))
                }),
            ),
        ] {
            let Some(id) = id.filter(|id| !id.is_empty() && id.len() <= 1024) else {
                continue;
            };
            let key = (self.caller, self.routing.key(kind, &[&self.family, id]));
            let now = self.jobs.now();
            let mut state = self.routing.memory.state.lock().unwrap();
            if let Some(binding) = state.bindings.get_mut(&key) {
                if binding.backend.as_ref() != Some(&self.backend) {
                    binding.backend = None;
                }
                binding.touched = now;
            } else if state.make_room(self.caller).is_ok() {
                state.bindings.insert(
                    key,
                    Binding {
                        backend: Some(self.backend.clone()),
                        pending: None,
                        touched: now,
                        connection: None,
                    },
                );
            }
        }
    }
}
fn retry_delay(value: &str, now: SystemTime) -> Option<Duration> {
    value
        .parse::<u64>()
        .ok()
        .map(Duration::from_secs)
        .or_else(|| {
            let date = httpdate::parse_http_date(value).ok()?;
            Some(date.duration_since(now).unwrap_or_default())
        })
}

#[cfg(test)]
mod tests;
