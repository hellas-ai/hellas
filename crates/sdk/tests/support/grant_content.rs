//! Shared real authority provisioning for native and process-loss SDK controls.
use hellas_auth::authority::{GrantId, UnixMillis};
use hellas_authority::{
    grant_service::GrantService,
    model::grant::records::{GrantDef, Offer, SignedOffer},
    test_support as common,
};
use hellas_channel::test_support::{
    backend::{Backend, Completion, Reply},
    network, principal,
};
use hellas_rpc::{Assurance, Retention, protocol::invocation::PreparedInvocation};
use hellas_sdk::{
    grant_client::{GrantSessionOptions, UnpinnedOffer},
    node_control::profile::ClientProfile,
};

use std::{
    sync::{Arc, atomic::AtomicUsize},
    time::Duration,
};

pub(super) struct Fixture {
    pub(super) root: tempfile::TempDir,
    /// The buyer's home.
    pub(super) database: hellas_storage::home::HomeDatabase,
    pub(super) service: GrantService,
    pub(super) node_content: hellas_store::content::DiskStore,
    pub(super) grant: GrantDef,
    pub(super) enrollment: hellas_rpc::ProviderEnrollmentBundle,
    pub(super) application: Arc<ClientProfile>,
    pub(super) calls: Arc<AtomicUsize>,
    pub(super) now: UnixMillis,
}
impl Fixture {
    pub(super) async fn with_reply(compute: bool, reply: Option<Reply>) -> Self {
        Self::build(compute, reply, None).await
    }

    pub(super) async fn build(
        compute: bool,
        reply: Option<Reply>,
        read_root: Option<hellas_rpc::ContentId>,
    ) -> Self {
        let root = tempfile::tempdir().unwrap();
        let provider_root = root.path().join("provider");
        let enrollment = hellas_channel::test_support::software_enrollment(
            2,
            *iroh::SecretKey::from_bytes(&[2; 32]).public().as_bytes(),
        );
        let (store, secret) = common::common_node::bootstrap_node_with_credential(
            &provider_root,
            network(),
            Some(enrollment.clone()),
            UnixMillis(1000),
        )
        .await
        .unwrap();
        let mut grant = common::definition(GrantId([1; 16]), principal(1).0);
        if compute {
            grant.policies = vec![common::compute::Compute.policy()];
        }
        if reply.is_some() {
            let hellas_rpc::protocol::invocation::Admission::Fetch { admission } =
                &mut grant.policies[0].invocation_policy.admissions[0]
            else {
                unreachable!()
            };
            admission.limits.max_request_body_bytes = 1 << 20;
            admission.limits.max_spool_bytes = 1 << 20;
            admission.limits.max_output_events =
                (admission.limits.max_spool_bytes / 1024 + 1) as u32;
            let operation = &mut admission.resource.as_mut().unwrap().terms.operations[0];
            operation.max_request_body_bytes = 1 << 20;
            operation.max_response_bytes = 1 << 20;
            grant.policies[0].invocation_policy.limits.max_output_bytes = 2 << 20;
        }
        let mut store = store;
        common::common_node::provision(
            &mut store,
            &secret,
            (4, vec![]),
            vec![(grant.clone(), vec![], 2)],
        )
        .await;
        let now = hellas_channel::test_support::now();
        let calls = Arc::new(AtomicUsize::new(0));
        let backend = Backend {
            calls: calls.clone(),
            finish: Completion::Immediate,
            reply: reply.unwrap_or_else(|| Reply::text("sdk-private-output", 1)),
            ..Backend::default()
        };
        let node_content = common::content_store(&provider_root).await;
        let service = GrantService::new(
            store,
            Arc::new(principal(2).1),
            backend,
            vec![],
            hellas_channel::test_support::context(),
            node_content.clone(),
        )
        .unwrap();
        let node = service.node();
        let caller = common::session(&node, &secret).await;
        let authorization = common::common_node::EXECUTION_AUTHORIZATION;
        let credential = if let Some(root) = read_root {
            use hellas_auth::authority::{GrantSpec, OperationId, Permission};
            use hellas_authority::{
                content,
                grant_service::{WORK_EXECUTE, allowance_resource},
            };
            let authority = caller.authority();
            let scope = GrantSpec {
                authority,
                subject: principal(1).0,
                permissions: [
                    Permission {
                        operation: OperationId::new(content::READ).unwrap(),
                        resource: content::content_resource(root),
                    },
                    Permission {
                        operation: OperationId::new(WORK_EXECUTE).unwrap(),
                        resource: allowance_resource(authority, grant.id),
                    },
                ]
                .into(),
                not_before: UnixMillis(1000),
                expires: UnixMillis(u64::MAX),
                delegation_depth: 0,
                issuance: None,
            };
            let [secret] = common::credentials::issue(
                common::credentials::Issuer::Node(&node),
                &caller,
                GrantId([0; 16]),
                Some(authorization),
                scope,
            )
            .await;
            secret
        } else {
            common::common_node::execution_credential(&node, &secret, principal(1).0, grant.id)
                .await
        };
        let application = Arc::new(ClientProfile {
            authority: caller.authority(),
            authorization,
            credential,
            local: None,
        });
        let home = hellas_private::StoreLocation::for_test(&root.path().join("client"));
        Self {
            root,
            database: hellas_storage::home::HomeDatabase::at(&home),
            service,
            node_content,
            grant,
            enrollment,
            application,
            calls,
            now,
        }
    }
    pub(super) fn options(&self, addresses: Vec<std::net::SocketAddr>) -> GrantSessionOptions {
        let signed = SignedOffer::sign(
            Offer {
                network: network(),
                provider: self.enrollment.clone(),
                grant: self.grant.clone(),
                generation: 0,
                sequence: 1,
                valid_until: UnixMillis(self.now.0 + 1_000_000),
                addresses,
            },
            &principal(2).1,
        )
        .unwrap();
        let target = UnpinnedOffer::decode(&signed.encode().unwrap(), self.now)
            .unwrap()
            .pin(&hellas_client::ProviderTrustAnchor::new(
                self.enrollment.content_id(),
                Assurance::ProducerSigned,
                Default::default(),
                hellas_sdk::identity::assertion_counters(self.root.path()),
            ))
            .unwrap();
        GrantSessionOptions {
            target,
            principal: principal(1).0,
            signer: Arc::new(principal(1).1),
            application: self.application.clone(),
            database: self.database.clone(),
            control_timeout: Duration::from_secs(10),
            context: std::sync::Arc::new(hellas_channel::test_support::context()),
        }
    }

    /// The signed request carrying `body` to the grant's resource.
    pub(super) fn input_from(&self, body: &[u8]) -> PreparedInvocation {
        let contract = hellas_rpc::FetchContract::http().unwrap();
        let request = common::http_body(self.grant.policies[0].http().unwrap(), body);
        let events = hellas_rpc::fetch::build_input_events_with_retention(
            hellas_rpc::fetch::FetchTarget::Resource {
                resource: self.grant.policies[0].resource,
                operation: 0,
            },
            "http",
            "fetch",
            &serde_json::to_vec(&request).unwrap(),
            contract.manifest_id(),
            Assurance::ProducerSigned,
            &principal(1).1,
            Retention::Ephemeral,
        )
        .unwrap();
        hellas_rpc::protocol::invocation::fetch::prepare(
            &events,
            &contract,
            principal(2).1.public_key(),
            self.grant.policies[0]
                .invocation_policy
                .canonical_bytes()
                .unwrap(),
            [1; 32],
        )
        .unwrap()
    }
}
