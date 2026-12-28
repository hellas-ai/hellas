//! Budget, allowance and grant reconciliation for a device-bound friend credential.
use anyhow::{Context, Result, ensure};
use hellas_admission::Revision;
use hellas_auth::authority::{
    AuthorityId, AuthorityInspection, Credential, CredentialHolder, Grant, GrantCommand, GrantId,
    GrantSpec, InspectionQuery, InspectionRecords, OperationId, Permission, PrincipalId,
    ResourceId, UnixMillis,
};
use hellas_authority::model::grant::{
    admin::{AllowanceTerms, WorkControlCommand, WorkControlReply},
    budget::{BudgetDef, BudgetNode, Limit, Meter, PoolId, Window},
    records::{GrantPolicy, SignedOffer},
};
use hellas_client::grant::access_bundle::{AccessBundle, MAX_BUNDLE_OFFERS, MAX_LABEL_BYTES};
use hellas_rpc::services::host_control::HostControlClientImpl;
use hellas_sdk::{
    contact::Contact,
    node_control::admin::{grant, inspect, work},
};
use hellas_wire::StreamTransport;
use std::{
    collections::BTreeSet,
    num::{NonZeroU16, NonZeroU64},
    time::Duration,
};

pub struct ResourceGrant {
    /// An omitted name selects the only configured resource.
    pub name: Option<String>,
    pub limits: Vec<Limit>,
    /// Required for a metered resource (one with a generation profile),
    /// refused for any other.
    pub quota: Option<MeteredQuota>,
    /// Maximum number of jobs the contact may run at once.
    pub max_in_flight: NonZeroU16,
    /// An omitted duration uses the resource's execution timeout.
    pub max_job: Option<Duration>,
}

/// The daily bounds a metered share always carries: input tokens bound what
/// the owner's account processes, requests bound refused and failed calls,
/// which charge no tokens. Input the vendor serves from its prompt cache has
/// its own quota, since the vendor discounts it, and so does input written to
/// that cache, which the vendor bills at a premium: Hellas counts both
/// separately and leaves the ratios to the owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MeteredQuota {
    pub requests_per_day: NonZeroU64,
    /// Uncached input tokens.
    pub input_tokens_per_day: NonZeroU64,
    pub cached_input_tokens_per_day: NonZeroU64,
    /// Input written to the vendor's prompt cache, billed above plain input.
    pub cache_write_tokens_per_day: NonZeroU64,
}

/// Why a share's resource selection was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuotaError {
    Missing,
    Unmetered,
}
impl std::fmt::Display for QuotaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Missing => {
                "a metered resource is shared with requests, input tokens, cached input tokens and cache write tokens per day"
            }
            Self::Unmetered => "a daily quota applies only to a metered resource",
        })
    }
}
impl std::error::Error for QuotaError {}

/// The recipient and the selected resources identify the share, so preparing
/// the same selection again updates it in place.
pub struct FriendGrant {
    pub contact: Contact,
    pub resources: Vec<ResourceGrant>,
    pub allow_any_program: bool,
    pub lifetime: Duration,
    pub label: Option<String>,
}

/// Persist the bundle before issuing the credential with `node_control::admin::issue`.
pub struct PreparedGrant {
    pub bundle: AccessBundle,
    pub credential: Credential,
}

fn share_id(
    kind: &str,
    authority: AuthorityId,
    subject: PrincipalId,
    resources: &[ResourceId],
) -> [u8; 16] {
    let mut fields = vec![
        authority.0.as_bytes().as_slice(),
        subject.as_bytes().as_slice(),
    ];
    fields.extend(
        resources
            .iter()
            .map(|resource| resource.0.as_bytes().as_slice()),
    );
    let digest = hellas_auth::hash_tuple(&format!("hellas.share.{kind}.v1"), &fields);
    let mut id = [0; 16];
    id.copy_from_slice(&digest.as_bytes()[..16]);
    id
}

fn permissions(authority: AuthorityId, allowances: &[GrantId]) -> Result<BTreeSet<Permission>> {
    allowances
        .iter()
        .map(|allowance| {
            Ok(Permission {
                operation: OperationId::new(hellas_authority::grant_service::WORK_EXECUTE)?,
                resource: hellas_authority::grant_service::allowance_resource(
                    authority, *allowance,
                ),
            })
        })
        .collect()
}

/// Whether `grant` can still let `subject` use one of `permissions`. One that
/// has not started yet counts: it would overlap once it does.
fn overlaps(
    grant: &Grant,
    subject: PrincipalId,
    permissions: &BTreeSet<Permission>,
    now: UnixMillis,
) -> bool {
    let spec = grant.spec();
    !grant.revoked()
        && spec.expires > now
        && spec.subject == subject
        && !spec.permissions.is_disjoint(permissions)
}

fn is_derived_share_grant(
    grant: &Grant,
    authority: AuthorityId,
    subject: PrincipalId,
    catalogue: &[GrantPolicy],
) -> Result<bool> {
    let spec = grant.spec();
    if spec.authority != authority
        || spec.subject != subject
        || spec.issuance.is_some()
        || spec.delegation_depth != 0
        || spec.permissions.is_empty()
    {
        return Ok(false);
    }
    let op = OperationId::new(hellas_authority::grant_service::WORK_EXECUTE)?;
    let mut resources = Vec::new();
    let mut matched = BTreeSet::new();
    for policy in catalogue {
        let allowance = GrantId(share_id(
            "allowance",
            authority,
            subject,
            &[policy.resource],
        ));
        let perm = Permission {
            operation: op.clone(),
            resource: hellas_authority::grant_service::allowance_resource(authority, allowance),
        };
        if spec.permissions.contains(&perm) {
            resources.push(policy.resource);
            matched.insert(perm);
        }
    }
    if matched != spec.permissions {
        return Ok(false);
    }
    resources.sort();
    resources.dedup();
    Ok(grant.id() == GrantId(share_id("grant", authority, subject, &resources)))
}

/// The share's own grant `id`, if it exists. Scans every page first so an
/// overlapping grant never advises revoking a working legacy grant when the
/// derived destination `id` is already permanently revoked. Distinguishes an
/// exact or partial match against a legacy custom grant ID from a partial
/// overlap with another derived-ID share.
#[expect(
    clippy::too_many_arguments,
    reason = "grant lookup checks authority, catalogue and overlap against the derived ID"
)]
async fn find_grant<T>(
    client: &HostControlClientImpl<T>,
    authorization: GrantId,
    authority: AuthorityId,
    id: GrantId,
    subject: PrincipalId,
    permissions: &BTreeSet<Permission>,
    catalogue: &[GrantPolicy],
    now: UnixMillis,
    mut page: AuthorityInspection,
) -> Result<Option<Grant>>
where
    T: StreamTransport + Send + Sync,
    T::Stream: Send + 'static,
{
    // Individual missing and hidden targets are both denied. A successful page
    // lets the normal Issue command enforce absence and the issuance ceiling.
    let mut found = None;
    let mut overlap: Option<Grant> = None;
    let mut after = None;
    loop {
        let InspectionRecords::Grants { records, next } = page.records else {
            anyhow::bail!("grant inspection required")
        };
        for grant in records {
            if grant.id() == id {
                found = Some(grant);
            } else if overlaps(&grant, subject, permissions, now) {
                // Prefer reporting an exact-permission legacy match if one is
                // present alongside other overlaps.
                let replace = overlap.as_ref().is_none_or(|prev| {
                    prev.spec().permissions != *permissions
                        && grant.spec().permissions == *permissions
                });
                if replace {
                    overlap = Some(grant);
                }
            }
        }
        let Some(next) = next else { break };
        ensure!(
            after.is_none_or(|old| next > old),
            "grant inspection did not advance"
        );
        after = Some(next);
        page = inspect(client, authorization, InspectionQuery::Grants { after }).await?;
    }
    if let Some(conflict) = overlap {
        let cid = conflict.id();
        let exact = conflict.spec().permissions == *permissions;
        match (
            found.as_ref().is_some_and(Grant::revoked),
            exact,
            !exact && is_derived_share_grant(&conflict, authority, subject, catalogue)?,
        ) {
            (true, true, _) => anyhow::bail!(
                "grant {cid} already shares these exact resources with this recipient under a \
                 legacy custom grant ID, and derived grant {id} is permanently revoked; do not \
                 revoke grant {cid} to keep this selection active, or revoke it and share a different set"
            ),
            (true, false, _) => anyhow::bail!(
                "grant {cid} already shares one of these resources with this recipient, and \
                 derived grant {id} is permanently revoked even after revoking grant {cid}"
            ),
            (false, true, _) => anyhow::bail!(
                "grant {cid} already shares these exact resources with this recipient under a \
                 legacy custom grant ID; revoke grant {cid} first, re-run this share to migrate to \
                 derived grant {id}, and replace the recipient's credential bundle"
            ),
            (false, false, true) => anyhow::bail!(
                "grant {cid} already shares one of these resources with this recipient; \
                 share exactly its resources to change it, or revoke it first"
            ),
            (false, false, false) => anyhow::bail!(
                "grant {cid} already shares one of these resources with this recipient under a \
                 legacy custom grant ID; revoke grant {cid} first, re-run this share, and replace \
                 the recipient's credential bundle"
            ),
        }
    }
    Ok(found)
}

fn grant_spec(
    authority: AuthorityId,
    subject: PrincipalId,
    allowances: &[GrantId],
    now: UnixMillis,
    validity: Duration,
    old: Option<&Grant>,
) -> Result<GrantSpec> {
    let duration = u64::try_from(validity.as_millis()).context("share lifetime is too long")?;
    ensure!(duration > 0, "share lifetime must be positive");
    let mut spec = GrantSpec {
        authority,
        subject,
        permissions: permissions(authority, allowances)?,
        not_before: now,
        expires: UnixMillis(
            now.0
                .checked_add(duration)
                .context("share lifetime is too long")?,
        ),
        delegation_depth: 0,
        issuance: None,
    };
    if let Some(old) = old {
        ensure!(
            !old.revoked(),
            "this share's grant is revoked; revocation is permanent"
        );
        let previous = old.spec();
        // Keep other devices' credentials valid on a rerun. A changed duration
        // or an expired grant starts a new validity period on this same ID.
        ensure!(
            previous.authority == authority
                && previous.subject == subject
                && previous.permissions == spec.permissions
                && previous.issuance.is_none()
                && previous.delegation_depth == 0,
            "grant ID belongs to another sharing intent"
        );
        if previous.not_before <= now
            && previous.expires > now
            && previous.expires.0.checked_sub(previous.not_before.0) == Some(duration)
        {
            spec = previous.clone();
        }
    }
    Ok(spec)
}

/// Reconcile the selected allowances and authorization. Caller storage determines
/// when it is safe to issue the prepared credential.
///
/// Sharing the same resources again updates their limits and job duration in
/// place. Sharing a different selection that overlaps a grant still in force is
/// refused before anything changes. The check covers the grants `authorization`
/// can inspect and is not atomic with issuing, so callers must not prepare
/// overlapping selections for one recipient concurrently.
pub async fn prepare_grant<T>(
    client: &HostControlClientImpl<T>,
    authorization: GrantId,
    generation: u64,
    now: UnixMillis,
    request: FriendGrant,
) -> Result<PreparedGrant>
where
    T: StreamTransport + Send + Sync,
    T::Stream: Send + 'static,
{
    ensure!(
        (1..=MAX_BUNDLE_OFFERS).contains(&request.resources.len()),
        "select 1 to {MAX_BUNDLE_OFFERS} resources"
    );
    ensure!(
        request
            .label
            .as_ref()
            .is_none_or(|label| label.len() <= MAX_LABEL_BYTES),
        "label exceeds {MAX_LABEL_BYTES} bytes"
    );
    let WorkControlReply::Catalogue(catalogue) =
        work(client, authorization, &WorkControlCommand::Catalogue).await?
    else {
        anyhow::bail!("catalogue reply required")
    };
    let grants = inspect(
        client,
        authorization,
        InspectionQuery::Grants { after: None },
    )
    .await?;
    let authority = grants.authority;
    let subject = request.contact.card.principal();
    let mut accounts = BTreeSet::new();
    let mut selected = Vec::new();
    for mut resource in request.resources {
        let policy = match &resource.name {
            Some(name) => catalogue
                .iter()
                .find(|p| &p.name == name)
                .with_context(|| format!("the node serves no resource named {name:?}"))?,
            None => match catalogue.as_slice() {
                [policy] => policy,
                _ => anyhow::bail!("select one of the node's resources by name"),
            },
        };
        ensure!(
            accounts.insert(policy.account),
            "select one resource per upstream account"
        );
        ensure!(
            request.allow_any_program || !policy.invocation_policy.admits_any_program(),
            "this resource admits arbitrary Compute programs; explicit acknowledgement is required"
        );
        let metered = policy.supports(Meter::InputTokens);
        match (metered, resource.quota) {
            (true, Some(quota)) => resource.limits.extend([
                Limit::new(Meter::Requests, Window::Day, quota.requests_per_day.get()),
                Limit::new(
                    Meter::InputTokens,
                    Window::Day,
                    quota.input_tokens_per_day.get(),
                ),
                Limit::new(
                    Meter::CachedInputTokens,
                    Window::Day,
                    quota.cached_input_tokens_per_day.get(),
                ),
                Limit::new(
                    Meter::CacheWriteTokens,
                    Window::Day,
                    quota.cache_write_tokens_per_day.get(),
                ),
            ]),
            (true, None) => return Err(QuotaError::Missing.into()),
            (false, Some(_)) => return Err(QuotaError::Unmetered.into()),
            (false, None) => {}
        }
        resource
            .limits
            .sort_by_key(|limit| (limit.meter, limit.window));
        ensure!(
            !resource
                .limits
                .windows(2)
                .any(|pair| (pair[0].meter, pair[0].window) == (pair[1].meter, pair[1].window)),
            "a meter/window limit may be specified only once"
        );
        let millis = match resource.max_job {
            Some(duration) => {
                u64::try_from(duration.as_millis()).context("job duration is too long")?
            }
            None => policy.invocation_policy.limits.execution_timeout_ms,
        };
        let max_job = NonZeroU64::new(millis).context("job duration must be positive")?;
        let id = GrantId(share_id(
            "allowance",
            authority,
            subject,
            &[policy.resource],
        ));
        selected.push((policy, resource, max_job, id));
    }
    selected.sort_by_key(|(policy, ..)| policy.resource);
    let resources: Vec<_> = selected
        .iter()
        .map(|(policy, ..)| policy.resource)
        .collect();
    let grant_id = GrantId(share_id("grant", authority, subject, &resources));
    let allowances = selected.iter().map(|(_, _, _, id)| *id).collect::<Vec<_>>();
    let old_grant = find_grant(
        client,
        authorization,
        authority,
        grant_id,
        subject,
        &permissions(authority, &allowances)?,
        &catalogue,
        now,
        grants,
    )
    .await?;
    let spec = grant_spec(
        authority,
        subject,
        &allowances,
        now,
        request.lifetime,
        old_grant.as_ref(),
    )?;
    let mut offers = Vec::new();
    for (policy, resource, duration, id) in selected {
        let pool = PoolId(share_id("pool", authority, subject, &[policy.account]));
        offers.push(
            allowance(
                client,
                authorization,
                subject,
                policy,
                resource,
                duration,
                (pool, id),
            )
            .await?,
        );
    }
    let command = match old_grant {
        Some(old) if old.spec() == &spec => None,
        Some(old) => Some(GrantCommand::Revise {
            authorization,
            id: grant_id,
            expected: old.revision(),
            spec: spec.clone(),
        }),
        None => Some(GrantCommand::Issue {
            authorization,
            id: grant_id,
            spec: spec.clone(),
        }),
    };
    if let Some(command) = command {
        grant(client, command).await?;
    }
    let holder = request.contact.holder;
    let (credential, secret) =
        Credential::prepare(spec.clone(), CredentialHolder::Node(holder), generation)?;
    Ok(PreparedGrant {
        bundle: AccessBundle {
            offers,
            authority,
            authorization: grant_id,
            subject,
            holder,
            credential: secret,
            expires: spec.expires,
            label: request.label,
        },
        credential,
    })
}

async fn allowance<T>(
    client: &HostControlClientImpl<T>,
    authorization: GrantId,
    subject: PrincipalId,
    policy: &GrantPolicy,
    request: ResourceGrant,
    max_job_millis: NonZeroU64,
    ids: (PoolId, GrantId),
) -> Result<SignedOffer>
where
    T: StreamTransport + Send + Sync,
    T::Stream: Send + 'static,
{
    let (pool, allowance) = ids;
    // A revision-1 create cannot overwrite a hidden/existing budget. Work maps
    // missing budget reads and other store failures to Unavailable; only this
    // checked create probes absence, and all other read errors stop the share.
    for (node, parent, limits) in [
        (
            BudgetNode::Pool(pool),
            BudgetNode::Account(policy.account),
            vec![],
        ),
        (
            BudgetNode::Subject { pool, subject },
            BudgetNode::Pool(pool),
            request.limits,
        ),
    ] {
        let current = work(
            client,
            authorization,
            &WorkControlCommand::InspectBudget { node },
        )
        .await;
        let revision = match current {
            Ok(WorkControlReply::Budget { definition, .. }) => {
                ensure!(
                    definition.parent == Some(parent),
                    "share budget has a different parent"
                );
                if definition.limits == limits && definition.max_in_flight == request.max_in_flight
                {
                    continue;
                }
                definition
                    .revision
                    .next()
                    .context("budget revision overflow")?
            }
            Ok(_) => anyhow::bail!("budget reply required"),
            Err(error)
                if error
                    .downcast_ref::<hellas_wire::WireStatus>()
                    .is_some_and(|status| status.code() == hellas_wire::WireCode::Unavailable) =>
            {
                Revision(1)
            }
            Err(error) => return Err(error),
        };
        let definition = BudgetDef {
            node,
            parent: Some(parent),
            revision,
            limits,
            max_in_flight: request.max_in_flight,
        };
        work(
            client,
            authorization,
            &WorkControlCommand::ConfigureBudget { definition },
        )
        .await
        .with_context(|| {
            format!("could not configure share budget {node:?}; rerun after inspecting the node")
        })?;
    }
    let terms = AllowanceTerms {
        policies: vec![policy.name.clone()],
        budget: BudgetNode::Subject { pool, subject },
        max_job_millis,
        enabled: true,
        allow_account_backed: true,
    };
    let WorkControlReply::Allowances(allowances) =
        work(client, authorization, &WorkControlCommand::List).await?
    else {
        anyhow::bail!("allowance list required")
    };
    let command = match allowances.into_iter().find(|item| item.id == allowance) {
        Some(old) => {
            if old.enabled {
                let offer = active_offer(client, authorization, allowance).await?;
                let current = &offer.offer().grant;
                if current.policies.as_slice() == std::slice::from_ref(policy)
                    && current.budget == terms.budget
                    && current.max_job_millis == terms.max_job_millis
                    && current.allow_account_backed
                {
                    return Ok(offer);
                }
            }
            WorkControlCommand::Revise {
                id: allowance,
                expected_revision: old.revision,
                terms,
            }
        }
        None => WorkControlCommand::Create {
            id: allowance,
            terms,
        },
    };
    work(client, authorization, &command).await?;
    active_offer(client, authorization, allowance).await
}

async fn active_offer<T>(
    client: &HostControlClientImpl<T>,
    authorization: GrantId,
    allowance: GrantId,
) -> Result<SignedOffer>
where
    T: StreamTransport + Send + Sync,
    T::Stream: Send + 'static,
{
    let WorkControlReply::Offers(offers) = work(
        client,
        authorization,
        &WorkControlCommand::Offers {
            id: Some(allowance),
        },
    )
    .await?
    else {
        anyhow::bail!("offer reply required")
    };
    let [offer] = offers
        .try_into()
        .map_err(|_| anyhow::anyhow!("allowance {allowance} needs one active offer"))?;
    Ok(offer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hellas_channel::test_support::principal;

    fn ids() -> (AuthorityId, PrincipalId, ResourceId) {
        (
            AuthorityId(hellas_auth::Digest::hash(b"authority")),
            principal(7).0,
            ResourceId(hellas_auth::Digest::hash(b"resource")),
        )
    }

    fn grant(spec: GrantSpec, revoked: bool) -> Grant {
        serde_json::from_value(serde_json::json!({
            "id": GrantId([3; 16]), "revision": Revision(1), "spec": spec,
            "origin": {"Node": {"issuer": principal(2).0}}, "revoked": revoked,
        }))
        .unwrap()
    }

    #[test]
    fn share_ids_bind_authority_principal_resource_and_kind() {
        let (authority, subject, resource) = ids();
        let id = share_id("pool", authority, subject, &[resource]);
        assert_eq!(id, share_id("pool", authority, subject, &[resource]));
        assert_ne!(id, share_id("grant", authority, subject, &[resource]));
        assert_ne!(id, share_id("allowance", authority, subject, &[resource]));
        assert_ne!(
            id,
            share_id(
                "pool",
                AuthorityId(hellas_auth::Digest::hash(b"other")),
                subject,
                &[resource]
            )
        );
        assert_ne!(id, share_id("pool", authority, principal(8).0, &[resource]));
        assert_ne!(
            id,
            share_id(
                "pool",
                authority,
                subject,
                &[ResourceId(hellas_auth::Digest::hash(b"other"))]
            )
        );
    }

    #[test]
    fn reruns_keep_live_validity_and_renew_expired_grants_without_restoring_revocation() {
        let (authority, subject, _) = ids();
        let allowance = GrantId([2; 16]);
        let duration = Duration::from_secs(300);
        let original = grant_spec(
            authority,
            subject,
            &[allowance],
            UnixMillis(1000),
            duration,
            None,
        )
        .unwrap();
        let old = grant(original.clone(), false);
        assert_eq!(
            grant_spec(
                authority,
                subject,
                &[allowance],
                UnixMillis(2000),
                duration,
                Some(&old)
            )
            .unwrap(),
            original
        );
        let renewed = grant_spec(
            authority,
            subject,
            &[allowance],
            UnixMillis(302_000),
            duration,
            Some(&old),
        )
        .unwrap();
        assert_eq!(renewed.not_before, UnixMillis(302_000));
        assert_eq!(renewed.expires, UnixMillis(602_000));
        let changed = grant_spec(
            authority,
            subject,
            &[allowance],
            UnixMillis(2000),
            Duration::from_secs(600),
            Some(&old),
        )
        .unwrap();
        assert_eq!(changed.expires, UnixMillis(602_000));
        let revoked = grant(original, true);
        assert!(
            grant_spec(
                authority,
                subject,
                &[allowance],
                UnixMillis(2000),
                duration,
                Some(&revoked)
            )
            .is_err()
        );
        assert!(
            grant_spec(
                authority,
                subject,
                &[allowance],
                UnixMillis(u64::MAX),
                duration,
                None
            )
            .is_err()
        );
        assert!(
            grant_spec(
                authority,
                subject,
                &[allowance],
                UnixMillis(0),
                Duration::ZERO,
                None
            )
            .is_err()
        );
    }
}
