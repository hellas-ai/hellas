//! The outcome classifier decides what a buyer pays for a completed Fetch,
//! on normal completion and after a restart.
use super::*;
use super::{
    concurrency::{client_content, fetch_job, serve_channel},
    recovery::{accept, credited, deliver, http_reply, recover_client, session, shutdown},
};
use crate::test_support::{PRICE, PaidFixture};
use hellas_channel::work::{Admitted, BackendFault, WorkBackend, admission::WorkPermit};
use hellas_rpc::output::HttpResponseEvent;

/// What the buyer pays for each signed answer: nothing for a credential
/// refusal, a rate limit, a server error or an exhausted account; the price
/// for a success and for the buyer's own 400.
const ANSWERS: [(u16, Option<u64>); 6] = [
    (401, None),
    (429, None),
    (500, None),
    (402, None),
    (200, Some(PRICE)),
    (400, Some(PRICE)),
];

/// A vendor that answers every request with `status` and a JSON error.
struct Answer(u16);
impl WorkBackend for Answer {
    fn try_admit(
        &self,
        backend: &hellas_channel::work::admission::BackendKey,
        _caller: hellas_auth::PublicKey,
    ) -> std::result::Result<WorkPermit, BackendFault> {
        Ok(WorkPermit::new(
            backend.domain(),
            Arc::new(tokio::sync::Semaphore::new(1))
                .try_acquire_owned()
                .unwrap(),
        ))
    }
    async fn execute(
        &self,
        input: Admitted,
    ) -> std::result::Result<Vec<hellas_rpc::OutputEventEnvelope>, BackendFault> {
        http_reply(
            self,
            input,
            self.0,
            vec![("content-type".into(), "application/json".into())],
            r#"{"error":{"message":"vendor answer"}}"#,
        )
        .await
    }
}

/// A completed job pays the price only when its outcome row pays. An unpaid
/// result still gives the caller the vendor's signed answer, and its job
/// ends without holding the price.
#[tokio::test]
async fn a_completed_fetch_pays_only_when_its_outcome_row_pays() {
    for (status, paid) in ANSWERS {
        let fixture = PaidFixture::new();
        let (mut client, provider) = fixture.services().await;
        let endpoint = bind_paid_endpoint(SecretKey::from_bytes(&[1; 32]))
            .await
            .unwrap();
        let mount = crate::paid_provider::MountedWork::with_backend(Answer(status));
        let (server, dialer, serving) = serve_channel(&fixture, &endpoint, mount, &provider).await;
        let content = client_content(&mut client).await;
        let mut session = session(&fixture, &server, dialer, client, content);
        let job = fetch_job();
        let key = ProducerSigningKey::from_secret_bytes([1; 32]).unwrap();
        let delivery = session
            .propose_job(&job, &key, &Arc::new(AtomicBool::new(false)), None)
            .await
            .unwrap();
        let result = delivery.collect(None, None, None, None).await.unwrap();
        assert_eq!(result.payable, paid.is_some(), "{status}");
        let head = hellas_rpc::protocol::invocation::fetch::http_events(&result.output)
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        assert!(
            matches!(head, HttpResponseEvent::Head { status: s, .. } if s == status),
            "{status}"
        );
        let result = session.pay(result).await.unwrap();
        assert_eq!(result.credited_cumulative, paid.unwrap_or(0), "{status}");
        assert_eq!(credited(&provider).await, paid.unwrap_or(0), "{status}");
        session
            .with_state(|state| {
                assert_eq!(state.jobs().count(), 0, "{status}");
                assert_eq!(state.terminals().count(), 1, "{status}");
            })
            .await
            .unwrap();
        shutdown(session, endpoint).await;
        server.close().await;
        assert!(serving.await.unwrap());
    }
}

/// A buyer that restarts after a delivery committed, before accepting it,
/// settles from the journal's classified result: an unpayable result can
/// never be verified for payment and is retired unpaid; a payable one is
/// paid once.
#[tokio::test]
async fn a_restarted_buyer_settles_a_delivered_fetch_by_its_outcome_row() {
    for (status, paid) in ANSWERS {
        let fixture = PaidFixture::new();
        let (mut client, provider) = fixture.services().await;
        let (work, proposal) = accept(&fixture, &provider, &mut client).await;
        deliver(&provider, &mut client, &Answer(status), work).await;
        // The journal refuses to verify an unpayable result for payment.
        let verified = client
            .client()
            .await
            .unwrap()
            .verified(work, &proposal.prepared_input)
            .await;
        assert_eq!(verified.is_ok(), paid.is_some(), "{status}");
        client_content(&mut client).await.close().await;
        drop(client);

        let store = fixture.store(Role::Client).await;
        let outcome = store
            .state()
            .job_by_id(work)
            .unwrap()
            .result()
            .unwrap()
            .0
            .outcome;
        assert_eq!(
            outcome == hellas_channel::model::work::WorkResultOutcome::Finished,
            paid.is_some(),
            "{status}"
        );
        let (client, content) = recover_client(&fixture, &provider, store, 2).await;
        let endpoint = bind_paid_endpoint(SecretKey::from_bytes(&[5; 32]))
            .await
            .unwrap();
        let mount = crate::paid_provider::MountedWork::with_backend(Answer(status));
        let (server, dialer, serving) = serve_channel(&fixture, &endpoint, mount, &provider).await;
        let mut session = session(&fixture, &server, dialer, client, content);
        session.needs_recovery = true;
        session.recover_retained().await.unwrap();
        assert!(!session.needs_recovery, "{status}");
        assert_eq!(credited(&provider).await, paid.unwrap_or(0), "{status}");
        session
            .with_state(|state| assert_eq!(state.jobs().count(), 0, "{status}"))
            .await
            .unwrap();
        shutdown(session, endpoint).await;
        server.close().await;
        // Retiring an unpaid result needs no provider exchange.
        assert_eq!(serving.await.unwrap(), paid.is_some(), "{status}");
    }
}
