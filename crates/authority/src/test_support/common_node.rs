//! Fresh test stores use explicit offline initialization. Reopens must use `open`.
use crate::model::grant::budget::{BudgetDef, BudgetNode, Limit, PoolId};
use crate::work_store::grant::{NodeStore, NodeStoreError, OwnerApproval};
use hellas_auth::Digest;
use hellas_auth::authority as auth;
use hellas_auth::test_support::actors::ROOT;
use hellas_kernel::NetworkId;
use hellas_private::StoreLocation;
use hellas_rpc::ProviderEnrollmentBundle;

/// Administrative rights with fixture-specific validity, delegation and extra operations.
pub use hellas_auth::test_support::admin_spec;

pub const POOL: PoolId = PoolId([1; 16]);
pub fn budgets(
    pool: PoolId,
    subject: auth::PrincipalId,
    limits: Vec<Limit>,
    concurrent: u16,
) -> [BudgetDef; 3] {
    let account = BudgetNode::Account(auth::ResourceId(Digest::hash(b"test account")));
    let definition = |node, parent, limits, concurrent| BudgetDef {
        node,
        parent: Some(parent),
        revision: hellas_admission::Revision(1),
        limits,
        max_in_flight: std::num::NonZeroU16::new(concurrent).unwrap(),
    };
    [
        definition(account, BudgetNode::Machine, vec![], 256),
        definition(BudgetNode::Pool(pool), account, vec![], 256),
        definition(
            BudgetNode::Subject { pool, subject },
            BudgetNode::Pool(pool),
            limits,
            concurrent,
        ),
    ]
}

pub async fn bootstrap_node(
    path: &std::path::Path,
    network: NetworkId,
    provider: Option<ProviderEnrollmentBundle>,
    now: auth::UnixMillis,
) -> Result<NodeStore, NodeStoreError> {
    bootstrap_node_with_credential(path, network, provider, now)
        .await
        .map(|(store, _)| store)
}

pub async fn bootstrap_node_with_credential(
    path: &std::path::Path,
    network: NetworkId,
    provider: Option<ProviderEnrollmentBundle>,
    now: auth::UnixMillis,
) -> Result<(NodeStore, auth::CredentialSecret), NodeStoreError> {
    let authority = auth::AuthorityId(Digest::hash(b"test node authority"));
    let extra: Vec<_> = crate::operations::OPERATIONS
        .iter()
        .filter(|op| !matches!(op.scope, crate::operations::Scope::Allowance))
        .map(|op| (op.name, op.permission(authority, None).unwrap().resource))
        .collect();
    let administrator = admin_spec(
        authority,
        ROOT.principal(),
        &extra,
        (now, auth::UnixMillis(u64::MAX)),
        (u64::MAX, auth::MAX_DELEGATION_DEPTH),
        &[crate::grant_service::WORK_EXECUTE, crate::content::READ],
    );
    let root = auth::GrantId([0; 16]);
    let location = StoreLocation::for_test(path);
    NodeStore::bootstrap(
        &location,
        network,
        root,
        approval(
            auth::Ownership::Bootstrap { root, target: None },
            administrator,
        ),
        provider,
        now,
    )
    .await
}

/// The administrator's own approval, holding the initial credential (of the
/// same scope) on the administrator's device.
pub fn approval(ownership: auth::Ownership, administrator: auth::GrantSpec) -> OwnerApproval {
    approval_for(ownership, administrator.clone(), administrator)
}
pub fn approval_for(
    ownership: auth::Ownership,
    administrator: auth::GrantSpec,
    credential: auth::GrantSpec,
) -> OwnerApproval {
    let holder =
        auth::NodeKey::from_public_key(super::device(administrator.subject).public_key()).unwrap();
    let digest = auth::ownership_digest(ownership, &administrator, &credential, holder);
    OwnerApproval {
        assertion: hellas_auth::test_support::assertion(
            &super::passkey_of(administrator.subject),
            digest,
        ),
        administrator,
        credential,
        holder,
    }
}

pub const EXECUTION_AUTHORIZATION: auth::GrantId = auth::GrantId([238; 16]);

/// Issue an explicit Work grant and app credential through the checked node service.
pub async fn execution(
    service: &crate::grant_service::GrantService,
    administrator: &auth::CredentialSecret,
    identity: &hellas_auth::ProducerSigningKey,
    allowance: auth::GrantId,
) -> (crate::grant_service::GrantWork, auth::CredentialSecret) {
    let node = service.node();
    let subject = super::subject_of(identity);
    let credential = execution_credential(&node, administrator, subject, allowance).await;
    let caller = node
        .authenticate_session(&credential, crate::node::SessionKey::Node(identity))
        .await
        .unwrap();
    (
        service.for_caller(caller, EXECUTION_AUTHORIZATION),
        credential,
    )
}

pub async fn execution_credential(
    node: &crate::node::NodeCoordinator,
    administrator: &auth::CredentialSecret,
    subject: auth::PrincipalId,
    allowance: auth::GrantId,
) -> auth::CredentialSecret {
    let admin = super::session(node, administrator).await;
    let root = auth::GrantId([0; 16]);
    let authority = node.status(&admin, root).await.unwrap().authority;
    let scope = auth::GrantSpec {
        authority,
        subject,
        permissions: [auth::Permission {
            operation: auth::OperationId::new(crate::grant_service::WORK_EXECUTE).unwrap(),
            resource: crate::grant_service::allowance_resource(authority, allowance),
        }]
        .into(),
        not_before: auth::UnixMillis(1000),
        expires: auth::UnixMillis(u64::MAX),
        delegation_depth: 0,
        issuance: None,
    };
    let [credential] = super::credentials::issue(
        super::credentials::Issuer::Node(node),
        &admin,
        root,
        Some(EXECUTION_AUTHORIZATION),
        scope,
    )
    .await;
    credential
}

/// A test host's configuration: an unlimited 256-job machine, each policy's
/// account unlimited at 256 jobs, and the policies themselves.
pub fn configuration(
    policies: Vec<crate::model::grant::records::GrantPolicy>,
) -> crate::model::grant::configuration::NodeConfiguration {
    configuration_with(unlimited(), policies)
}
fn unlimited() -> crate::model::grant::configuration::ConfiguredBudget {
    crate::model::grant::configuration::ConfiguredBudget {
        max_in_flight: std::num::NonZeroU16::new(256).unwrap(),
        limits: vec![],
    }
}
pub fn configuration_with(
    machine: crate::model::grant::configuration::ConfiguredBudget,
    policies: Vec<crate::model::grant::records::GrantPolicy>,
) -> crate::model::grant::configuration::NodeConfiguration {
    let accounts = policies
        .iter()
        .map(|policy| (policy.account, unlimited()))
        .collect();
    crate::model::grant::configuration::NodeConfiguration::new(Some(machine), accounts, policies)
        .unwrap()
}

/// Test hosts keep the provisioned app credential and use the public checked API.
/// The host configuration owns the machine, accounts and resources; changing it
/// reconciles again, as a restart with an edited configuration does.
pub struct WorkAdmin {
    root: auth::GrantId,
    pub service: crate::grant_service::WorkAdministration,
    pub caller: auth::AuthenticatedCaller,
    grants: crate::grant_service::GrantService,
    machine: crate::model::grant::configuration::ConfiguredBudget,
    policies: Vec<crate::model::grant::records::GrantPolicy>,
}
impl WorkAdmin {
    pub async fn budgets(
        &self,
        pool: PoolId,
        subject: auth::PrincipalId,
        limits: Vec<Limit>,
        concurrent: u16,
    ) {
        use crate::model::grant::admin::WorkControlCommand;
        // The account belongs to the host configuration.
        for definition in budgets(pool, subject, limits, concurrent)
            .into_iter()
            .filter(|definition| !matches!(definition.node, BudgetNode::Account(_)))
        {
            match self
                .command(WorkControlCommand::InspectBudget {
                    node: definition.node,
                })
                .await
            {
                Ok(_) => {}
                Err(NodeStoreError::Grant(
                    crate::model::grant::records::GrantError::OutOfScope,
                )) => {
                    self.command(WorkControlCommand::ConfigureBudget { definition })
                        .await
                        .unwrap();
                }
                Err(error) => panic!("budget inspection failed: {error}"),
            }
        }
    }
    pub async fn capacity(
        &mut self,
        concurrent: u16,
        limits: Vec<crate::model::grant::budget::Limit>,
    ) {
        self.machine = crate::model::grant::configuration::ConfiguredBudget {
            max_in_flight: std::num::NonZeroU16::new(concurrent).unwrap(),
            limits,
        };
        apply_configuration(
            &self.grants.node(),
            &configuration_with(self.machine.clone(), self.policies.clone()),
        )
        .await;
    }

    pub async fn create(&self, definition: crate::model::grant::records::GrantDef) {
        use crate::model::grant::admin::*;
        assert_eq!(definition.revision, hellas_admission::Revision(1));
        self.command(WorkControlCommand::Create {
            id: definition.id,
            terms: AllowanceTerms {
                policies: definition.policies.iter().map(|p| p.name.clone()).collect(),
                budget: definition.budget,
                max_job_millis: definition.max_job_millis,
                enabled: definition.enabled,
                allow_account_backed: definition.allow_account_backed,
            },
        })
        .await
        .unwrap();
    }

    pub async fn new(
        service: crate::grant_service::GrantService,
        secret: &auth::CredentialSecret,
        policies: Vec<crate::model::grant::records::GrantPolicy>,
    ) -> Self {
        let node = service.node();
        let root = node
            .writer()
            .await
            .unwrap()
            .state()
            .authority()
            .root_grant();
        let caller = super::session(&node, secret).await;
        let machine = unlimited();
        apply_configuration(
            &node,
            &configuration_with(machine.clone(), policies.clone()),
        )
        .await;
        let configured = crate::grant_service::WorkAdministration::new(
            service.clone(),
            std::num::NonZeroU64::new(20 * 60_000).unwrap(),
        );
        Self {
            root,
            service: configured,
            caller,
            grants: service,
            machine,
            policies,
        }
    }
    pub async fn command(
        &self,
        command: crate::model::grant::admin::WorkControlCommand,
    ) -> Result<crate::model::grant::admin::WorkControlReply, NodeStoreError> {
        self.service.execute(&self.caller, self.root, command).await
    }
    pub async fn used(
        &self,
        id: auth::GrantId,
        node: crate::model::grant::budget::BudgetNode,
        meter: crate::model::grant::budget::Meter,
    ) -> u64 {
        use crate::model::grant::{admin::*, budget::Window};
        let WorkControlReply::Status { nodes, .. } = self
            .command(WorkControlCommand::Inspect { id })
            .await
            .unwrap()
        else {
            panic!("status reply")
        };
        nodes
            .iter()
            .find(|n| n.node == node)
            .unwrap()
            .counters
            .iter()
            .find(|c| c.meter == meter && c.window == Window::Total)
            .unwrap()
            .used
    }
}

#[derive(Clone, Copy)]
pub struct NoBackend;
pub fn allowance(
    id: auth::GrantId,
    principal: auth::PrincipalId,
    policies: Vec<crate::model::grant::records::GrantPolicy>,
) -> crate::model::grant::records::GrantDef {
    use crate::model::grant::records::*;
    GrantDef {
        id,
        revision: hellas_admission::Revision(1),
        policies,
        budget: BudgetNode::Subject {
            pool: POOL,
            subject: principal,
        },
        max_job_millis: std::num::NonZeroU64::new(90_000).unwrap(),
        enabled: true,
        allow_account_backed: true,
    }
}

impl hellas_channel::work::WorkBackend for NoBackend {
    fn try_admit(
        &self,
        backend: &hellas_channel::work::admission::BackendKey,
        _caller: hellas_auth::PublicKey,
    ) -> Result<hellas_channel::work::admission::WorkPermit, hellas_channel::work::BackendFault>
    {
        let domain = backend.domain();
        Err(hellas_channel::work::admission::AdmissionError::Unsupported(domain).into())
    }
    async fn execute(
        &self,
        input: hellas_channel::work::Admitted,
    ) -> Result<Vec<hellas_rpc::OutputEventEnvelope>, hellas_channel::work::BackendFault> {
        let domain = input.capacity_domain();
        Err(hellas_channel::work::admission::AdmissionError::Unsupported(domain).into())
    }
}

/// Provision as the owner straight on the writer at the store's own time: the
/// host configuration with this machine capacity, then each allowance with its
/// budgets, as Work administration would commit them.
pub async fn provision(
    store: &mut NodeStore,
    secret: &auth::CredentialSecret,
    capacity: (u16, Vec<Limit>),
    allowances: Vec<(crate::model::grant::records::GrantDef, Vec<Limit>, u16)>,
) {
    use crate::work_store::grant::WorkMutation;
    let now = store.state().now();
    let policies = allowances
        .iter()
        .flat_map(|(definition, ..)| definition.policies.iter().cloned())
        .fold(Vec::new(), |mut policies, policy| {
            if !policies.contains(&policy) {
                policies.push(policy);
            }
            policies
        });
    let machine = crate::model::grant::configuration::ConfiguredBudget {
        max_in_flight: std::num::NonZeroU16::new(capacity.0).unwrap(),
        limits: capacity.1,
    };
    configure(store, &configuration_with(machine, policies), now).await;
    let caller = super::passkey_caller(store.state().authority(), secret, now);
    let root = store.state().authority().root_grant();
    for (mut definition, limits, concurrent) in allowances {
        let BudgetNode::Subject { pool, subject } = definition.budget else {
            panic!("subject budget")
        };
        // The account belongs to the host configuration; pools may be shared.
        for budget in budgets(pool, subject, limits, concurrent) {
            let configured =
                crate::work_store::grant::ledger::definition(store.state().ledger(), budget.node)
                    .is_some_and(|d| d.parent.is_some());
            if matches!(budget.node, BudgetNode::Account(_)) || configured {
                continue;
            }
            store
                .commit_work(&caller, root, WorkMutation::Budget(budget), now)
                .await
                .unwrap();
        }
        // Allowances name the catalogue's policies, as Work administration resolves them.
        for policy in &mut definition.policies {
            *policy = store
                .state()
                .catalogue()
                .find(|configured| configured.name == policy.name)
                .unwrap()
                .clone();
        }
        store
            .commit_work(
                &caller,
                root,
                WorkMutation::Define(Box::new(definition)),
                now,
            )
            .await
            .unwrap();
    }
}

/// Exercise the single configuration journal frame without a transport fixture.
pub async fn apply_configuration(
    node: &crate::node::NodeCoordinator,
    configuration: &crate::model::grant::configuration::NodeConfiguration,
) {
    configure(&mut node.writer().await.unwrap(), configuration, node.now()).await;
}
async fn configure(
    store: &mut NodeStore,
    configuration: &crate::model::grant::configuration::NodeConfiguration,
    now: auth::UnixMillis,
) {
    let revision = store
        .state()
        .configuration()
        .map_or(hellas_admission::Revision(0), |stored| stored.revision);
    store
        .configure(
            revision,
            "{}".into(),
            Default::default(),
            configuration,
            now,
        )
        .await
        .unwrap();
}

pub fn fixed_price_offer(
    invocation_policy: hellas_rpc::protocol::invocation::InvocationPolicy,
) -> hellas_channel::model::paid_policy::PaidPolicy {
    use hellas_channel::model::paid_policy::{OneWayTerms, Stake};
    use hellas_channel::model::{
        paid_policy::{OfferPolicy, PaidPolicy},
        work::PaidChannelPolicy,
    };
    use hellas_kernel::ChannelTiming;
    let [a, b] = OneWayTerms {
        price: 10,
        jobs: 10,
        buyer: Stake {
            deposit: 101,
            understate: 101,
            miss: 0,
        },
        provider: Stake::default(),
        violation: 0,
    }
    .sides()
    .unwrap();
    PaidPolicy {
        timing: ChannelTiming {
            admission: 1,
            dispatch: 4,
            delivery: 2,
            grace: 6,
            response: 8,
            filing: 0,
            evidence: 0,
        }
        .into(),
        channel_policy: PaidChannelPolicy::one_way(40, 40),
        invocation_policy,
        fixed_price: 10,
        offers: OfferPolicy {
            fee_payer: OneWayTerms::FEE_PAYER,
            a,
            b,
            channel_lifetime_blocks: 200,
            max_open_offers: 2,
            min_response_wait_ms: 7_500,
            redelegate_payout: true,
        },
    }
}

pub async fn publish_fixed_price_offer(
    path: &std::path::Path,
    resource: crate::model::grant::records::GrantPolicy,
    invocation_policy: hellas_rpc::protocol::invocation::InvocationPolicy,
) -> Result<(), NodeStoreError> {
    let (store, secret) = super::setup_with_credential(path).await;
    let service = crate::grant_service::GrantService::new(
        store,
        std::sync::Arc::new(hellas_channel::test_support::principal(2).1),
        NoBackend,
        vec![],
        hellas_channel::test_support::context(),
        crate::test_support::content_store(path).await,
    )
    .unwrap();
    let admin = WorkAdmin::new(service.clone(), &secret, vec![resource]).await;
    let offer = fixed_price_offer(invocation_policy);
    service
        .node()
        .reconcile_paid_policy(&admin.caller, auth::GrantId([0; 16]), Some(offer))
        .await
        .map(|_| ())
}
