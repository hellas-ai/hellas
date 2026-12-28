use crate::{
    BackendInfo, Route, WorkExecutionBackend,
    affinity::{Hints, family},
};
#[cfg(test)]
use axum::http::HeaderMap;
use axum::http::StatusCode;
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
    pending: Option<Arc<AtomicBool>>,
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
    memory: Arc<RoutingState>,
    instances: BTreeMap<String, u64>,
}

#[derive(Clone)]
pub(crate) struct Selection {
    pub job: Arc<crate::jobs::Job>,
    pub(crate) work: Arc<dyn WorkExecutionBackend>,
    routing: Arc<Routing>,
    candidates: Vec<String>,
    cursor: usize,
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
}
impl Drop for Pending {
    fn drop(&mut self) {
        let mut state = self.routing.memory.state.lock().unwrap();
        if let Some(binding) = state.bindings.get_mut(&self.key)
            && binding
                .pending
                .as_ref()
                .is_some_and(|p| Arc::ptr_eq(p, &self.proposed))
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
    pub fn next(&mut self) -> Option<String> {
        let id = self.candidates.get(self.cursor)?.clone();
        self.cursor += 1;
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
        Some(id)
    }
    pub fn accept(&mut self, backend: &str) {
        let mut state = self.routing.memory.state.lock().unwrap();
        if let Some(key) = self.session
            && let Some(binding) = state.bindings.get_mut(&key)
        {
            binding.backend = Some((backend.into(), self.routing.instances[backend]));
            binding.pending = None;
        }
        state.next = state.next.wrapping_add(1);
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

impl Routing {
    pub fn new(
        routes: Vec<Route>,
        backends: &[BackendInfo],
        memory: Arc<RoutingState>,
    ) -> Result<Arc<Self>, RoutingError> {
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
            instances: backends
                .iter()
                .map(|b| (b.id.clone(), b.instance))
                .collect(),
            routes,
            keys,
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

    #[expect(
        clippy::too_many_arguments,
        reason = "route selection binds the request's hints, caller, connection, job and live snapshot backend"
    )]
    pub fn select(
        self: &Arc<Self>,
        path: &str,
        method: &str,
        hints: Hints,
        caller: Option<PrincipalId>,
        connection: Option<&crate::ConnectionId>,
        job: Arc<crate::jobs::Job>,
        work: Arc<dyn WorkExecutionBackend>,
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
        let continuations: Vec<_> = [
            ("response", &hints.previous),
            ("conversation", &hints.conversation),
        ]
        .into_iter()
        .filter_map(|(kind, id)| id.as_ref().map(|id| key(kind, &[family, id])))
        .collect();
        let mut state = self.memory.state.lock().unwrap();
        let now = job.now();
        state
            .cooldown
            .retain(|_, (since, delay, _)| elapsed_since(since, now) < *delay);
        state.bindings.retain(|_, b| {
            elapsed_since(&mut b.touched, now) < SESSION_IDLE
                && b.connection.as_ref().is_none_or(|c| c.strong_count() > 0)
        });
        let mut pinned = None;
        for (key, required) in continuations
            .iter()
            .map(|key| (*key, true))
            .chain(session.map(|key| (key, false)))
        {
            let Some(binding) = state.bindings.get_mut(&key) else {
                if required {
                    return Err(Unavailable::conflict(
                        "unknown or expired server-side continuation; resend full context",
                    ));
                }
                continue;
            };
            if let Some(proposed) = &binding.pending {
                if !proposed.load(Ordering::Acquire) {
                    return Err(Unavailable::busy(503, Duration::ZERO));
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
        let backends = work.backends();
        let count = route.backends.len();
        let mut candidates: Vec<_> = route
            .backends
            .iter()
            .enumerate()
            .filter(|(_, id)| pinned.as_ref().is_none_or(|p| p.0 == **id))
            .filter_map(|(position, id)| {
                backends
                    .iter()
                    .find(|b| b.id == *id && self.instances.get(id) == Some(&b.instance))
                    .map(|b| (position, b))
            })
            .collect();
        candidates.sort_by_cached_key(|(position, b)| order(b, *position, count, state.next));
        let mut unavailable = (503, Duration::ZERO);
        candidates.retain(|(_, backend)| {
            let remaining = [None, hints.model.clone()]
                .into_iter()
                .filter_map(|model| {
                    state
                        .cooldown
                        .get_mut(&(backend.id.clone(), backend.instance, model))
                        .map(|(since, delay, status)| {
                            (*status, delay.saturating_sub(elapsed_since(since, now)))
                        })
                })
                .max_by_key(|(_, delay)| *delay);
            if let Some((status, remaining)) = remaining
                && !remaining.is_zero()
            {
                unavailable = (status, remaining);
                false
            } else {
                backend.in_flight < backend.max_in_flight
            }
        });
        if candidates.is_empty() {
            return Err(Unavailable::busy(unavailable.0, unavailable.1));
        }
        let pending = if let Some(key) = session.filter(|key| !state.bindings.contains_key(key)) {
            state.make_room(caller)?;
            state.bindings.insert(
                key,
                Binding {
                    backend: None,
                    pending: Some(job.proposal()),
                    touched: now,
                    connection: connection.map(|c| Arc::downgrade(&c.alive)),
                },
            );
            Some(Pending {
                routing: self.clone(),
                key,
                proposed: job.proposal(),
            })
        } else {
            None
        };
        *job.binding.lock().unwrap() = pending;
        Ok((
            row,
            Selection {
                job,
                work,
                caller,
                routing: self.clone(),
                candidates: candidates.into_iter().map(|(_, b)| b.id.clone()).collect(),
                cursor: 0,
                session,
                backend: None,
                affinity: if !continuations.is_empty() {
                    "continuation"
                } else if pinned.is_none() {
                    "new"
                } else if connection.is_some() {
                    "connection"
                } else {
                    "session"
                },
                model: hints.model,
            },
        ))
    }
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
