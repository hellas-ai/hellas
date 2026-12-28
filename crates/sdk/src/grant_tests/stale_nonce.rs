//! A client that lost its home proposes nonces the provider already took.
use super::*;
use hellas_client::grant::test_hook::{ACCEPT_HOOK, AcceptHook};
use std::sync::Mutex;

/// Another home of the same client has the provider accept `nonce`.
async fn take_nonce(
    service: GrantService,
    application: Arc<ClientProfile>,
    input: PreparedInvocation,
    channel: ChannelId,
    nonce: u64,
) {
    let now = hellas_channel::test_support::now();
    let a = authorize(channel, 0, nonce, now, &input);
    let signature = principal(1)
        .1
        .sign_digest(grant_work_id(network(), &a))
        .unwrap();
    accept(&service, &application, &a, signature.bytes(), &input).await;
}

impl Fixture {
    async fn take_nonce(&self, channel: ChannelId, nonce: u64) {
        take_nonce(
            self.service.clone(),
            self.application.clone(),
            self.input(),
            channel,
            nonce,
        )
        .await;
    }
}

/// The live failure: the provider took nonces 1..=7 from a previous home,
/// and an empty home starts again at 1.
#[tokio::test]
async fn an_empty_home_resumes_above_the_provider_high_water_through_one_resync() {
    let f = Fixture::new().await;
    let mut session = f.session().await;
    let channel = session.store().channel().id;
    f.take_nonce(channel, 7).await;
    assert_eq!(session.store().next_nonce().unwrap(), 1);
    let sent = Arc::new(Mutex::new(Vec::new()));
    let seen = sent.clone();
    let hook: AcceptHook = Arc::new(move |a: GrantJobAuthorizationV1| {
        seen.lock().unwrap().push(a.proposal_nonce);
        Box::pin(async { None })
    });

    let result = ACCEPT_HOOK.scope(hook, f.run(&mut session)).await.unwrap();

    // Exactly two proposals reached the provider: the stale one and its resend.
    assert_eq!(*sent.lock().unwrap(), [1, 8]);
    let book = session.store().book();
    let nonces = |phase| {
        book.jobs()
            .filter(|job| job.phase() == phase)
            .map(|job| job.authorization().proposal_nonce)
            .collect::<Vec<_>>()
    };
    // The refused proposal stays durably refused; the journal fast-forwarded
    // to the provider's mark and proposed just above it.
    assert_eq!(
        nonces(hellas_channel::work_store::JobPhase::HalfSigned),
        [1]
    );
    let accepted = book.job_by_id(result.work_id).unwrap();
    assert_eq!(accepted.authorization().proposal_nonce, 8);
    assert_eq!(book.pending_proposal(), None);
    session.shutdown().await.unwrap();
    drop(session);

    let mut reopened = f.session().await;
    assert_eq!(reopened.store().next_nonce().unwrap(), 9);
    reopened.shutdown().await.unwrap();
}

/// Two homes proposing at once: the provider's mark moves past the resend.
#[tokio::test]
async fn a_second_stale_nonce_is_an_error_naming_both_high_water_marks() {
    let f = Fixture::new().await;
    let mut session = f.session().await;
    let channel = session.store().channel().id;
    f.take_nonce(channel, 7).await;
    let (service, application, input) = (f.service.clone(), f.application.clone(), f.input());
    let sent = Arc::new(Mutex::new(Vec::new()));
    let seen = sent.clone();
    let hook: AcceptHook = Arc::new(move |a: GrantJobAuthorizationV1| {
        seen.lock().unwrap().push(a.proposal_nonce);
        let (service, application, input) = (service.clone(), application.clone(), input.clone());
        Box::pin(async move {
            if a.proposal_nonce == 8 {
                take_nonce(service, application, input, a.channel_id, 8).await;
            }
            None
        })
    });

    let error = ACCEPT_HOOK
        .scope(hook, f.run(&mut session))
        .await
        .err()
        .unwrap();

    assert!(
        matches!(
            error,
            GrantClientError::StaleNonce {
                first: 7,
                second: 8
            }
        ),
        "{error:?}"
    );
    let message = error.to_string();
    assert!(
        message.contains("from 7 to 8") && message.contains("nonce 8"),
        "{message}"
    );
    assert_eq!(*sent.lock().unwrap(), [1, 8]);
    assert_eq!(session.store().book().pending_proposal(), None);
    assert_eq!(session.store().next_nonce().unwrap(), 9);
    session.shutdown().await.unwrap();
}

/// A refusal is acted on only when it is the provider's own, coherent
/// answer to the proposal just sent; anything else leaves the nonce alone.
#[tokio::test]
async fn a_forged_stale_nonce_refusal_never_fast_forwards() {
    #[derive(Clone, Copy, Debug)]
    enum Forgery {
        /// Every stale nonce is permanent for its bytes.
        NotInvalid,
        /// A stale nonce always names a mark.
        NoMark,
        /// Only a stale nonce names a mark.
        OtherCode,
        /// The mark is below the nonce it calls stale.
        BelowRefused,
        /// No nonce is left above the mark.
        NoHeadroom,
    }
    for forgery in [
        Forgery::NotInvalid,
        Forgery::NoMark,
        Forgery::OtherCode,
        Forgery::BelowRefused,
        Forgery::NoHeadroom,
    ] {
        let f = Fixture::new().await;
        let mut session = f.session().await;
        if matches!(forgery, Forgery::BelowRefused) {
            let now = session.now();
            session.store_mut().advance_nonce(4, now).await.unwrap();
        }
        let sent = session.store().next_nonce().unwrap();
        let (outer, code, mark) = match forgery {
            Forgery::NotInvalid => (WorkRefusalCode::Declined, GrantRefusalCode::StaleNonce, 7),
            Forgery::NoMark => (WorkRefusalCode::Invalid, GrantRefusalCode::StaleNonce, 0),
            Forgery::OtherCode => (WorkRefusalCode::Declined, GrantRefusalCode::Budget, 7),
            Forgery::BelowRefused => (WorkRefusalCode::Invalid, GrantRefusalCode::StaleNonce, 2),
            Forgery::NoHeadroom => (
                WorkRefusalCode::Invalid,
                GrantRefusalCode::StaleNonce,
                u64::MAX,
            ),
        };
        let calls = Arc::new(AtomicUsize::new(0));
        let counted = calls.clone();
        let hook: AcceptHook = Arc::new(move |_| {
            counted.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                Some(AcceptWorkResponse {
                    outcome: Some(accept_work_response::Outcome::Refused(WorkRefused {
                        code: outer as i32,
                        reason: String::new(),
                        grant: Some(GrantRefusal {
                            code: code as i32,
                            current_revision: 0,
                            terminal: None,
                            limit: None,
                            proposal_nonce_high_water: mark,
                        }),
                    })),
                })
            })
        });

        let error = ACCEPT_HOOK
            .scope(hook, f.run(&mut session))
            .await
            .err()
            .unwrap();

        match forgery {
            Forgery::NoHeadroom => assert!(
                matches!(
                    error,
                    GrantClientError::Protocol(GrantProtocolError::NonceHeadroom)
                ),
                "{forgery:?}: {error:?}"
            ),
            _ => assert!(
                matches!(
                    error,
                    GrantClientError::Protocol(GrantProtocolError::StaleNonce)
                ),
                "{forgery:?}: {error:?}"
            ),
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1, "{forgery:?}: no resend");
        // The proposal it sent is the only nonce this journal spent.
        assert_eq!(
            session.store().book().proposal_nonce_high_water(()),
            sent,
            "{forgery:?}"
        );
        session.shutdown().await.unwrap();
    }
}

pub(crate) async fn expired_resend(
    arm: impl FnOnce(&std::path::Path) -> hellas_authority::work_store::grant::CommitHook,
) {
    let f = Fixture::new().await;
    let mut session = f.session().await;
    f.take_nonce(session.store().channel().id, 7).await;
    let hook = arm(&f.options().journal_root);
    assert_err!(
        f.run(&mut session).await,
        GrantClientError::AdmissionExpired
    );
    drop(hook);
    session.shutdown().await.unwrap();
    drop(session);

    let mut reopened = f.session().await;
    assert_eq!(reopened.store().next_nonce().unwrap(), 8);
    assert!(reopened.store().book().pending_proposal().is_none());
    reopened.shutdown().await.unwrap();
}
