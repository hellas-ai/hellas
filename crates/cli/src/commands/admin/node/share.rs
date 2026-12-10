use super::*;
use hellas_auth::authority::UnixMillis;
use hellas_authority::model::grant::budget::BudgetNode;
use hellas_share::{FriendGrant, ResourceGrant};

pub(super) async fn share<T>(
    client: &HostControlClientImpl<T>,
    authorization: GrantId,
    generation: u64,
    request: super::super::ShareArgs,
    now: UnixMillis,
) -> Result<()>
where
    T: StreamTransport + Send + Sync,
    T::Stream: Send + 'static,
{
    ensure!(!request.out.try_exists()?, "bundle output already exists");
    let prepared = hellas_share::prepare_grant(
        client,
        authorization,
        generation,
        now,
        FriendGrant {
            id: None,
            contact: hellas_sdk::contact::Contact::decode(&request.to)?,
            resources: vec![ResourceGrant {
                name: request.resource,
                limits: request.limits,
                quota: match (
                    request.requests_per_day,
                    request.input_tokens_per_day,
                    request.cached_input_tokens_per_day,
                    request.cache_write_tokens_per_day,
                ) {
                    (
                        Some(requests_per_day),
                        Some(input_tokens_per_day),
                        Some(cached_input_tokens_per_day),
                        Some(cache_write_tokens_per_day),
                    ) => Some(hellas_share::MeteredQuota {
                        requests_per_day,
                        input_tokens_per_day,
                        cached_input_tokens_per_day,
                        cache_write_tokens_per_day,
                    }),
                    (None, None, None, None) => None,
                    _ => anyhow::bail!(
                        "--requests-per-day, --input-tokens-per-day, --cached-input-tokens-per-day and --cache-write-tokens-per-day are given together"
                    ),
                },
                max_in_flight: request.max_in_flight,
                max_job: request.max_job,
            }],
            allow_any_program: request.knowingly_unsafe,
            lifetime: request.expires,
            label: request.label,
        },
    )
    .await?;
    let bundle = prepared.bundle;
    let offer = &bundle.offers[0];
    let provider = hellas_sdk::client::ProviderAddress::of(&offer.offer().provider)?;
    let grant = &offer.offer().grant;
    let BudgetNode::Subject { pool, .. } = grant.budget else {
        anyhow::bail!("share budget must name the recipient");
    };
    let id = bundle.credential.id();
    bundle.save(&request.out)?;
    issue(client, authorization, &prepared.credential).await.with_context(|| format!(
        "bundle credential {id} is retained at {} pending confirmation; inspect Credential {{ id }} before sharing it or retrying issuance", request.out.display(),
    ))?;
    offer_fingerprints(offer)?;
    println!(
        "{}",
        serde_json::json!({
            "bundle_file": request.out, "credential_id": id.to_string(),
            "subject": bundle.subject.to_string(), "subject_fingerprint": bundle.subject.fingerprint(),
            "authority": bundle.authority.to_string(), "resource": grant.policies[0].name,
            "provider": provider.to_string(), "allowance": grant.id.to_string(), "grant": bundle.authorization.to_string(),
            "pool": pool.to_string(), "expires": bundle.expires.0,
        })
    );
    Ok(())
}
