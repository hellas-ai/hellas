use super::*;
use hellas_authority::authenticator::{Authenticator, PublicKey};
use std::sync::atomic::AtomicBool;

struct Prompt {
    key: hellas_kernel::SoftPasskey,
    entered: tokio::sync::Semaphore,
    approved: tokio::sync::Semaphore,
    dropped: Arc<AtomicBool>,
}
impl Prompt {
    fn new() -> Self {
        Self {
            key: ROOT.passkey(),
            entered: tokio::sync::Semaphore::new(0),
            approved: tokio::sync::Semaphore::new(0),
            dropped: Arc::new(AtomicBool::new(false)),
        }
    }
}
struct Pending(Arc<AtomicBool>);
impl Drop for Pending {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}
#[async_trait::async_trait]
impl Authenticator for Prompt {
    fn public_key(&self) -> Result<PublicKey, AuthorityError> {
        self.key.public_key()
    }
    async fn assert(&self, challenge: Digest) -> Result<PasskeyAssertion, AuthorityError> {
        let _pending = Pending(self.dropped.clone());
        self.entered.add_permits(1);
        self.approved
            .acquire()
            .await
            .map_err(|_| AuthorityError::Credential)?
            .forget();
        self.key.assert(challenge).await
    }
}

#[cfg(unix)]
#[tokio::test]
async fn local_and_iroh_sessions_await_the_same_external_authenticator() {
    let f = fixture().await;
    let prompt = Prompt::new();
    let (server_config, client_config) = tls_configs();
    let socket = f.directory.path().join("prompt.sock");
    let listener = f.service.bind_local(&socket, server_config).unwrap();
    let context = context();
    let local = connect_local(
        &context,
        &socket,
        client_config,
        "localhost".try_into().unwrap(),
        authority(),
        &f.secret,
        SessionKey::Passkey(&prompt),
    );
    tokio::pin!(local);
    tokio::select! {
        result = &mut local => panic!("returned before owner approval: {:?}", result.err()),
        entered = prompt.entered.acquire() => entered.unwrap().forget(),
    }
    assert!(!prompt.dropped.load(Ordering::SeqCst));
    prompt.approved.add_permits(1);
    let (local, _) = local.await.unwrap();
    let local_status = local
        .get_host_status(read_request(ROOT_GRANT))
        .await
        .unwrap();

    let (_client_endpoint, _server_endpoint, outgoing, incoming) = pair().await;
    let closer = outgoing.clone();
    let task = serve(&f.service, incoming);
    let remote = connect_iroh(
        &context,
        outgoing,
        authority(),
        &f.secret,
        SessionKey::Passkey(&prompt),
    );
    tokio::pin!(remote);
    tokio::select! {
        result = &mut remote => panic!("returned before owner approval: {:?}", result.err()),
        entered = prompt.entered.acquire() => entered.unwrap().forget(),
    }
    prompt.approved.add_permits(1);
    let (remote, _) = remote.await.unwrap();
    assert_eq!(
        local_status,
        remote
            .get_host_status(read_request(ROOT_GRANT))
            .await
            .unwrap()
    );
    closer.close(0u32.into(), b"test done");
    task.await.unwrap().unwrap_err();
    drop(local);
    listener.shutdown().await.unwrap();
}

/// The transport deadline bounds the host, not the owner: an approval slower
/// than it still opens a session, and a host that never answers is a timeout.
#[cfg(unix)]
#[tokio::test]
async fn handshake_deadline_bounds_the_host_not_the_owner_approval() {
    let f = fixture().await;
    let prompt = Prompt::new();
    let key = ROOT.passkey();
    let (server_config, client_config) = tls_configs();
    let socket = f.directory.path().join("approval.sock");
    let listener = f.service.bind_local(&socket, server_config).unwrap();
    let silent_socket = f.directory.path().join("silent.sock");
    let _silent = tokio::net::UnixListener::bind(&silent_socket).unwrap();

    let context = hellas_channel::test_support::context();
    let approved = connect_local(
        &context,
        &socket,
        client_config.clone(),
        "localhost".try_into().unwrap(),
        authority(),
        &f.secret,
        SessionKey::Passkey(&prompt),
    );
    tokio::pin!(approved);
    tokio::select! {
        result = &mut approved => panic!("returned before owner approval: {:?}", result.err()),
        entered = prompt.entered.acquire() => entered.unwrap().forget(),
    }
    // Started after the prompt appeared, so its timeout means the owner has
    // taken longer than a whole transport deadline.
    let unanswered = connect_local(
        &context,
        &silent_socket,
        client_config,
        "localhost".try_into().unwrap(),
        authority(),
        &f.secret,
        SessionKey::Passkey(&key),
    );
    let unanswered = tokio::select! {
        result = &mut approved => panic!("returned before owner approval: {:?}", result.err()),
        unanswered = unanswered => unanswered,
    };
    assert_eq!(unanswered.err().unwrap().code(), WireCode::DeadlineExceeded);
    assert!(!prompt.dropped.load(Ordering::SeqCst));
    prompt.approved.add_permits(1);

    let (client, _) = approved.await.unwrap();
    client
        .get_host_status(read_request(ROOT_GRANT))
        .await
        .unwrap();
    drop(client);
    listener.shutdown().await.unwrap();
}
