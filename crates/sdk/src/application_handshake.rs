//! One bounded exchange before ordinary RPC framing. Lengths are checked before
//! reading any body byte. Owned authentication buffers clear themselves on drop.
use hellas_auth::{Digest, authority::*};
use hellas_authority::{
    node::{NodeCoordinator, SessionKey},
    work_store::grant::NodeStoreError,
};
use hellas_rpc::authentication::{
    MAX_AUTHENTICATION_MESSAGE_BYTES, decode_challenge, decode_response, encode_challenge,
    encode_response,
};
use hellas_wire::{WireCode, WireStatus};
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

const VERSION: u8 = 1;

/// Race the exchange against the deadline its caller already owns.
pub(super) async fn bounded<T>(
    exchange: impl Future<Output = Result<T, WireStatus>>,
    expired: impl Future<Output = ()>,
    message: &'static str,
) -> Result<T, WireStatus> {
    tokio::select! {
        result = exchange => result,
        () = expired => Err(WireStatus::deadline_exceeded(message)),
    }
}

/// A peer can reach its deadline first. Keep that reason across the QUIC close.
pub(super) fn iroh_failure(
    connection: &iroh::endpoint::Connection,
    status: WireStatus,
    message: &'static str,
) -> WireStatus {
    use iroh::endpoint::ConnectionError;
    let code = u32::from(WireCode::DeadlineExceeded.as_u8()).into();
    if status.code() == WireCode::DeadlineExceeded {
        connection.close(code, status.message().as_bytes());
    } else {
        match connection.close_reason() {
            Some(ConnectionError::ApplicationClosed(close)) if close.error_code == code => {
                return WireStatus::deadline_exceeded(message);
            }
            Some(ConnectionError::TimedOut) => return WireStatus::deadline_exceeded(message),
            _ => {}
        }
    }
    status
}

#[derive(Clone, Copy)]
pub(super) enum Framing {
    /// A dedicated QUIC stream must finish before ordinary RPC streams begin.
    Substream,
    /// Mux frames follow the authentication acknowledgement on this byte stream.
    ByteStream,
}

/// A challenge this host issued, waiting for its one response.
pub(super) struct Issued {
    pending: PendingAuthentication,
}

impl Issued {
    /// The challenge's own expiry on the node's clock, which issued it. The
    /// response may wait on a person approving a passkey, so it is bounded by
    /// the lifetime the challenge states, not by the transport deadline.
    pub(super) fn deadline(&self) -> SystemTime {
        SystemTime::from(self.pending.challenge().deadline)
    }
}

/// Read the client's opening byte and send it a fresh challenge.
pub(super) async fn issue<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    node: &NodeCoordinator,
    binding: Digest,
    recv: &mut R,
    send: &mut W,
) -> Result<Issued, WireStatus> {
    if recv.read_u8().await.map_err(|_| denied())? != VERSION {
        return Err(denied());
    }
    let pending = node
        .begin_authentication(binding)
        .await
        .map_err(node_error)?;
    send_message(
        send,
        &encode_challenge(pending.challenge()).map_err(|_| unavailable())?,
    )
    .await?;
    Ok(Issued { pending })
}

/// Issue a challenge and complete authentication with its response, as one
/// step for a caller whose client proves with its node key.
pub(super) async fn accept<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    node: &NodeCoordinator,
    binding: Digest,
    recv: &mut R,
    send: &mut W,
    framing: Framing,
) -> Result<AuthenticatedSession, WireStatus> {
    let issued = issue(node, binding, recv, send).await?;
    complete(node, issued, binding, recv, framing).await
}

/// Read the one response to `issued` and complete authentication.
pub(super) async fn complete<R: AsyncRead + Unpin>(
    node: &NodeCoordinator,
    issued: Issued,
    binding: Digest,
    recv: &mut R,
    framing: Framing,
) -> Result<AuthenticatedSession, WireStatus> {
    let Issued { pending } = issued;
    let bytes = read_message(recv).await?;
    // Exactly one response. Returning or cancellation consumes the challenge;
    // a byte stream transitions directly to mux framing after the acknowledgement.
    if matches!(framing, Framing::Substream) {
        eof(recv).await?;
    }
    let (secret, proof) = decode_response(&bytes).map_err(|_| denied())?;
    node.complete_authentication(pending, binding, &secret, &proof)
        .await
        .map_err(node_error)
}

/// Confirm only after the host has reserved the authenticated session's capacity.
pub(super) async fn acknowledge<W: AsyncWrite + Unpin>(
    send: &mut W,
    framing: Framing,
) -> Result<(), WireStatus> {
    send.write_all(&[VERSION]).await.map_err(|_| denied())?;
    if matches!(framing, Framing::Substream) {
        send.shutdown().await.map_err(|_| denied())?;
    } else {
        send.flush().await.map_err(|_| denied())?;
    }
    Ok(())
}

/// The host's challenge on an open exchange. Proving it may wait on a person
/// approving a passkey, so it is a step of its own between the two network
/// exchanges, which the caller bounds.
pub(super) struct Challenged<R, W> {
    recv: R,
    send: W,
    binding: Digest,
    framing: Framing,
    challenge: SessionChallenge,
}

/// Open the exchange and read the host's challenge.
pub(super) async fn challenge<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    binding: Digest,
    mut recv: R,
    mut send: W,
    framing: Framing,
) -> Result<Challenged<R, W>, WireStatus> {
    // QUIC does not expose an opened stream until its first byte is sent.
    send.write_all(&[VERSION]).await.map_err(|_| denied())?;
    send.flush().await.map_err(|_| denied())?;
    let bytes = read_message(&mut recv).await?;
    let challenge = decode_challenge(&bytes).map_err(|_| denied())?;
    Ok(Challenged {
        recv,
        send,
        binding,
        framing,
        challenge,
    })
}

/// Authenticate in one step with a key that answers at once, such as a node key.
pub(super) async fn connect<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    authority: AuthorityId,
    binding: Digest,
    credential: &CredentialSecret,
    key: SessionKey<'_>,
    recv: &mut R,
    send: &mut W,
    framing: Framing,
) -> Result<(Duration, SessionChallenge), WireStatus> {
    let mut challenged = challenge(binding, recv, send, framing).await?;
    let proof = challenged.prove(authority, credential.id(), key).await?;
    let lifetime = challenged.respond(credential, &proof).await?;
    Ok((lifetime, challenged.challenge))
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> Challenged<R, W> {
    pub(super) async fn prove(
        &self,
        authority: AuthorityId,
        credential: CredentialId,
        key: SessionKey<'_>,
    ) -> Result<SessionProof, WireStatus> {
        key.prove(&self.challenge, authority, self.binding, credential)
            .await
            .map_err(|_| denied())
    }

    /// The host refuses a response after the challenge's deadline. Judged on
    /// this client's clock from `started`, read before the exchange opened: it
    /// starts before the host's, so a live challenge never reads as expired.
    pub(super) fn live(&self, started: SystemTime, now: SystemTime) -> Result<(), WireStatus> {
        let lifetime = self
            .challenge
            .deadline
            .0
            .checked_sub(self.challenge.issued_at.0)
            .ok_or_else(denied)?;
        let deadline = started
            .checked_add(Duration::from_millis(lifetime))
            .ok_or_else(denied)?;
        if now >= deadline {
            return Err(WireStatus::deadline_exceeded(
                "The authentication challenge expired.",
            ));
        }
        Ok(())
    }

    /// Send the proof and read the host's acknowledgement. Returns the
    /// session's length on the host's clock; the caller places it on its own.
    pub(super) async fn respond(
        &mut self,
        credential: &CredentialSecret,
        proof: &SessionProof,
    ) -> Result<Duration, WireStatus> {
        let lifetime = self
            .challenge
            .session_expires
            .0
            .checked_sub(self.challenge.issued_at.0)
            .map(Duration::from_millis)
            .ok_or_else(denied)?;
        let response = encode_response(credential, proof).map_err(|_| denied())?;
        send_message(&mut self.send, &response).await?;
        if matches!(self.framing, Framing::Substream) {
            self.send.shutdown().await.map_err(|_| denied())?;
        } else {
            self.send.flush().await.map_err(|_| denied())?;
        }
        if self.recv.read_u8().await.map_err(|_| denied())? != VERSION {
            return Err(denied());
        }
        if matches!(self.framing, Framing::Substream) {
            eof(&mut self.recv).await?;
        }
        Ok(lifetime)
    }

    pub(super) fn into_parts(self) -> (R, W, SessionChallenge) {
        (self.recv, self.send, self.challenge)
    }
}

async fn send_message<W: AsyncWrite + Unpin>(send: &mut W, bytes: &[u8]) -> Result<(), WireStatus> {
    if bytes.len() > MAX_AUTHENTICATION_MESSAGE_BYTES {
        return Err(denied());
    }
    let length = u16::try_from(bytes.len()).map_err(|_| denied())?;
    send.write_u16(length).await.map_err(|_| denied())?;
    send.write_all(bytes).await.map_err(|_| denied())?;
    send.flush().await.map_err(|_| denied())
}

async fn read_message<R: AsyncRead + Unpin>(
    recv: &mut R,
) -> Result<Zeroizing<Vec<u8>>, WireStatus> {
    let length = usize::from(recv.read_u16().await.map_err(|_| denied())?);
    if length == 0 || length > MAX_AUTHENTICATION_MESSAGE_BYTES {
        return Err(denied());
    }
    let mut bytes = Zeroizing::new(vec![0; length]);
    recv.read_exact(bytes.as_mut_slice())
        .await
        .map_err(|_| denied())?;
    Ok(bytes)
}

async fn eof<R: AsyncRead + Unpin>(recv: &mut R) -> Result<(), WireStatus> {
    let mut byte = Zeroizing::new([0]);
    if recv.read(&mut *byte).await.map_err(|_| denied())? != 0 {
        return Err(denied());
    }
    Ok(())
}

fn denied() -> WireStatus {
    WireStatus::new(
        WireCode::PermissionDenied,
        "application authentication failed",
    )
}
fn unavailable() -> WireStatus {
    WireStatus::new(WireCode::Unavailable, "node authority is unavailable")
}
fn node_error(error: NodeStoreError) -> WireStatus {
    match error {
        NodeStoreError::Authority(_) => denied(),
        _ => unavailable(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::{FutureExt as _, future};

    #[tokio::test]
    async fn a_handshake_reports_what_ended_it() {
        let message = "The handshake timed out.";
        for (answer, expected) in [
            (None, Err((WireCode::DeadlineExceeded, message))),
            (
                Some(Err(denied())),
                Err((
                    WireCode::PermissionDenied,
                    "application authentication failed",
                )),
            ),
            (Some(Ok(())), Ok(())),
        ] {
            let (exchange, expiry) = match answer {
                Some(answer) => (
                    future::ready(answer).left_future(),
                    future::pending().left_future(),
                ),
                None => (
                    future::pending().right_future(),
                    future::ready(()).right_future(),
                ),
            };
            let result = bounded(exchange, expiry, message).await;
            assert_eq!(
                result
                    .as_ref()
                    .map(|_| ())
                    .map_err(|s| (s.code(), s.message())),
                expected
            );
        }
    }
}
