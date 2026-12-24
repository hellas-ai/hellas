use super::*;
use hellas_private::StoreLocation;

#[tokio::test]
async fn recovered_delivery_returns_durable_status_and_signed_metadata_without_reexecution() {
    use hellas_channel::job::WorkContext;

    for (step, expected_state, expected_code) in [
        (0, GrantTerminalState::Released, GrantRefusalCode::Released),
        (
            1,
            GrantTerminalState::Indeterminate,
            GrantRefusalCode::Indeterminate,
        ),
        (
            2,
            GrantTerminalState::Failed,
            GrantRefusalCode::Indeterminate,
        ),
        (
            3,
            GrantTerminalState::Finished,
            GrantRefusalCode::OutputUnavailable,
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, secret) = setup_with_credential(dir.path()).await;
        let content = crate::test_support::content_store(dir.path()).await;
        // The recovered service reads the real clock, so record the job on it.
        let now = hellas_channel::test_support::now();
        store.tick(now).await.unwrap();
        let application = execution_caller(&mut store, &secret, GrantId([0; 16])).await;
        let (mut a, _, input) = proposal(&store, 1);
        let sig = live(&mut a, &principal(1).1);
        let work = grant_work_id(network(), &a);
        store
            .accept(
                (&application, JOURNAL_AUTHORIZATION),
                a,
                sig,
                &input,
                &principal(2).1,
                now,
            )
            .await
            .unwrap();
        if step != 0 {
            store
                .dispatch(
                    (&application, JOURNAL_AUTHORIZATION),
                    a.channel_id,
                    work,
                    UnixMillis(now.0 + 1),
                )
                .await
                .unwrap();
        }
        let mut signed = None;
        if step == 3 {
            let key = principal(2).1;
            let terminal =
                hellas_rpc::fetch::encode_http_terminal(hellas_rpc::output::HttpFraming::Length)
                    .unwrap();
            let head = hellas_rpc::fetch::encode_fetch_event_payload(
                &hellas_rpc::output::OutputEvent::Adaptor(hellas_rpc::output::AdaptorEvent::Http(
                    hellas_rpc::output::HttpResponseEvent::Head {
                        dropped_non_ascii: false,
                        status: 200,
                        headers: vec![],
                    },
                )),
            )
            .unwrap();
            let output = hellas_rpc::protocol::invocation::fetch::output(&[head], &terminal)
                .unwrap()
                .sign(&input.request, &key, 1024)
                .unwrap();
            let result = hellas_channel::job::grant_terminal_result(
                &WorkContext {
                    network: network(),
                    channel: a.channel_id.0,
                    client: hellas_kernel::Key::from_bytes(
                        *hellas_channel::test_support::node_key(1).as_bytes(),
                    ),
                    provider: hellas_kernel::Key::from_bytes(
                        *hellas_channel::test_support::node_key(2).as_bytes(),
                    ),
                },
                work,
                &(&a).into(),
                &store.state().policy_for(&a).unwrap().invocation_policy,
                &input,
                &output,
            )
            .unwrap();
            signed = Some(SignedResult {
                signature: key
                    .sign_digest(result.digest(network(), a.channel_id.0))
                    .unwrap(),
                result,
            });
        }
        if step >= 2 {
            store
                .finish(
                    a.channel_id,
                    work,
                    if step == 3 {
                        GrantOutcome::Finished
                    } else {
                        GrantOutcome::Failed
                    },
                    signed.clone(),
                    crate::model::grant::budget::UsageObservation::BackendFault,
                    UnixMillis(now.0 + 2),
                )
                .await
                .unwrap();
        }
        drop(store);
        let location = StoreLocation::for_test(dir.path());
        let store = NodeStore::open(
            &location,
            network(),
            Some(hellas_channel::test_support::software_enrollment(
                2, [2; 32],
            )),
            UnixMillis(now.0 + 3),
        )
        .await
        .unwrap();
        let backend = Backend::default();
        let service = grant_service(store, backend.clone(), content);
        let (work_service, _credential) =
            common_node::execution(&service, &secret, &principal(1).1, GrantId([1; 16])).await;
        let delivery = delivery::delivery_request(&a, work);
        let mut forged = delivery.clone();
        forged.route = Some(WorkRoute::grant(
            ChannelId(Digest::hash(b"another channel")).0,
        ));
        let mut stream = work_service.stream(forged);
        let Some(work_stream_event::Outcome::Refused(refused)) =
            stream.next().await.unwrap().unwrap().outcome
        else {
            panic!("foreign channel admitted")
        };
        assert_eq!(
            GrantRefusalCode::try_from(refused.grant.as_ref().unwrap().code).unwrap(),
            GrantRefusalCode::Unauthorized
        );
        assert!(refused.grant.unwrap().terminal.is_none());
        let mut stream = work_service.stream(delivery);
        let Some(work_stream_event::Outcome::Refused(refused)) =
            stream.next().await.unwrap().unwrap().outcome
        else {
            panic!("recovered payload delivered")
        };
        let detail = refused.grant.unwrap();
        assert_eq!(
            GrantRefusalCode::try_from(detail.code).unwrap(),
            expected_code
        );
        let metadata = detail.terminal.unwrap();
        assert_eq!(metadata.work_id, work.as_bytes());
        assert_eq!(
            GrantTerminalState::try_from(metadata.state).unwrap(),
            expected_state
        );
        assert_eq!(
            metadata.result,
            signed.as_ref().map_or_else(Vec::new, |s| s.result.encode())
        );
        assert_eq!(
            metadata.provider_signature,
            signed
                .as_ref()
                .map_or_else(Vec::new, |s| s.signature.bytes().to_vec())
        );
        assert!(stream.next().await.is_none());
        assert_eq!(backend.calls.load(Ordering::SeqCst), 0);
        service.drain().await.unwrap();
    }
}
