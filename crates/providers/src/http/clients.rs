//! Bounded connection reuse after per-request credential and DNS validation.
use super::{fault, tls};
use bytes::Bytes;
use hellas_executor::FetchProviderError;
use hellas_fetch::HttpTls;
use hellas_fetch::http::HttpFetchRequest;
use http_body_util::Full;
use hyper_rustls::{HttpsConnectorBuilder, MaybeHttpsStream};
use hyper_util::client::legacy::{
    Client as HyperClient,
    connect::{HttpConnector, dns::Name},
};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use std::{
    future::{Ready, ready},
    task::{Context, Poll},
};
use url::Url;

type Connection = MaybeHttpsStream<TokioIo<tokio::net::TcpStream>>;
type Connector = tower::util::BoxCloneSyncService<hyper::Uri, Connection, tower::BoxError>;
pub(super) type Client = HyperClient<Connector, Full<Bytes>>;

#[derive(Clone, Debug)]
struct PinnedAddresses(Vec<SocketAddr>);

impl tower::Service<Name> for PinnedAddresses {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = std::convert::Infallible;
    type Future = Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
    fn call(&mut self, _: Name) -> Self::Future {
        ready(Ok(self.0.clone().into_iter()))
    }
}
use std::{
    collections::VecDeque,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

const MAX_CLIENTS: usize = 32;

#[derive(Debug, PartialEq, Eq)]
struct Key {
    origin: String,
    addresses: Vec<SocketAddr>,
    tls: Option<HttpTls>,
}

#[derive(Debug, Default)]
pub(super) struct Clients(Mutex<VecDeque<(Key, Client)>>);

impl Clients {
    /// `addresses` must have passed the provider's current egress policy.
    /// No request bodies, authorization headers or credential values are cached.
    pub(super) fn get(
        &self,
        request: &HttpFetchRequest,
        url: &Url,
        mut addresses: Vec<SocketAddr>,
    ) -> Result<Client, FetchProviderError> {
        // DNS answer order may rotate without changing the permitted set.
        addresses.sort_unstable();
        addresses.dedup();
        let key = Key {
            origin: url.origin().ascii_serialization(),
            addresses,
            tls: request.tls.clone(),
        };
        if let Some(client) = Self::cached(&mut self.0.lock().unwrap(), &key) {
            return Ok(client);
        }
        // Build outside the lock. A concurrent miss may build a second client,
        // but the insertion check below shares one pool before either sends.
        let mut http = HttpConnector::new_with_resolver(PinnedAddresses(key.addresses.clone()));
        http.enforce_http(false);
        http.set_connect_timeout(Some(Duration::from_secs(10)));
        let tls = match &key.tls {
            Some(settings) => tls::config(settings).map_err(fault)?,
            None => rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .map_err(|_| fault("TLS versions unavailable"))?
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
        };
        let connector = HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_or_http()
            .enable_http1()
            .wrap_connector(http);
        // Hyper's default retries only an unsent request returned by a stale pooled connection.
        // Once any bytes have been written, the request cannot be replayed.
        let client = HyperClient::builder(TokioExecutor::new())
            .http1_max_headers(hellas_fetch::http::MAX_HTTP_RESPONSE_HEADERS)
            .pool_timer(TokioTimer::new())
            .pool_idle_timeout(Duration::from_secs(90))
            .pool_max_idle_per_host(4)
            .build(Connector::new(tower::timeout::Timeout::new(
                connector,
                Duration::from_secs(10),
            )));
        let mut entries = self.0.lock().unwrap();
        if let Some(client) = Self::cached(&mut entries, &key) {
            return Ok(client);
        }
        if entries.len() == MAX_CLIENTS {
            entries.pop_front();
        }
        entries.push_back((key, client.clone()));
        Ok(client)
    }

    fn cached(entries: &mut VecDeque<(Key, Client)>, key: &Key) -> Option<Client> {
        let index = entries.iter().position(|(existing, _)| existing == key)?;
        let entry = entries.remove(index).unwrap();
        let client = entry.1.clone();
        entries.push_back(entry);
        Some(client)
    }
}
