//! The one Fetch admission a request fits, and the job built under it.
//!
//! A provider's invocation policy can offer several Fetch admissions: generic
//! egress and named resources. A caller names the product it wants, and the
//! request must fit exactly one admission of that product; two are refused,
//! never chosen between.
use crate::job::{Job, JobError, JobInput};
use hellas_auth::authority::ResourceId;
use hellas_fetch::http::HttpFetchRequest;
use hellas_rpc::{
    Assurance, FetchContract,
    fetch::FetchTarget,
    protocol::invocation::{
        Admission, InvocationPolicy,
        fetch::{FetchAdmission, FetchRoutePolicy},
    },
};

/// Which Fetch product the caller buys.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum FetchProduct {
    /// Whatever single product admits the request.
    #[default]
    Any,
    /// The named resource's operations.
    Resource(ResourceId),
    /// Generic HTTP egress, without a seller credential.
    Generic,
}

#[derive(Debug, thiserror::Error)]
pub enum FetchSelectError {
    #[error("no matching Fetch product for this request")]
    NoMatch,
    #[error("several admissions match the same Fetch product")]
    Duplicate,
    /// More than one product fits; the caller must name one of these.
    #[error("several Fetch products match this request")]
    Ambiguous(Vec<FetchProduct>),
    #[error(transparent)]
    Terms(#[from] hellas_fetch::resource::TemplateError),
    #[error(transparent)]
    Encode(#[from] serde_json::Error),
    #[error(transparent)]
    Job(#[from] JobError),
}

/// How the response cap is set when the request leaves it to the product.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResponseCap {
    /// Keep the request's own `max_response_bytes`.
    Given,
    /// Use the selected operation's or admission's cap.
    Product,
}

/// The single admission of `policy` under `contract` that `request` fits as
/// `product`.
pub fn select_admission<'a>(
    policy: &'a InvocationPolicy,
    contract: &FetchContract,
    request: &HttpFetchRequest,
    product: FetchProduct,
) -> Result<&'a FetchAdmission, FetchSelectError> {
    select(policy, contract, product, None, |admission| {
        if admission.route.check_destination(request).is_err()
            || admission
                .resource
                .as_ref()
                .is_some_and(|r| r.terms.route(request).is_err())
        {
            return Err(FetchSelectError::NoMatch);
        }
        Ok(admission)
    })
}

fn sealed_route(admission: &FetchAdmission) -> Option<(&str, &str)> {
    match &admission.route {
        FetchRoutePolicy::SealedRoute { service, method } => Some((service, method)),
        FetchRoutePolicy::OpenFetch { .. } => None,
    }
}

fn contract_mismatch(other: &FetchContract, local: &FetchContract) -> JobError {
    JobError::Invalid(format!(
        "Fetch contract {} ({}) differs from this node's {} ({}). Nothing was paid.",
        other.adaptor(),
        other.driver(),
        local.adaptor(),
        local.driver(),
    ))
}

/// Quotes report all matching products before preparing one. A routed
/// request counts only candidates that can prepare and admit the full input.
fn select<'a, T>(
    policy: &'a InvocationPolicy,
    contract: &FetchContract,
    product: FetchProduct,
    route: Option<(&str, &str)>,
    accept: impl Fn(&'a FetchAdmission) -> Result<T, FetchSelectError>,
) -> Result<T, FetchSelectError> {
    let offers = policy.admissions.iter().filter_map(|entry| match entry {
        Admission::Fetch { admission } => Some(admission),
        _ => None,
    });
    // A bound route must never fall back to open egress, even if its
    // contract or terms turn out to be unusable.
    let routed_resource = product == FetchProduct::Any
        && route.is_some()
        && offers
            .clone()
            .any(|a| a.resource.is_some() && sealed_route(a) == route);
    let mut choices = Vec::new();
    let mut selected = None;
    let mut refusal = FetchSelectError::NoMatch;
    for admission in offers {
        if let (Some(route), Some(sealed)) = (route, sealed_route(admission))
            && route != sealed
        {
            continue;
        }
        let candidate = match &admission.resource {
            Some(r) => FetchProduct::Resource(r.resource),
            None => FetchProduct::Generic,
        };
        if (product != FetchProduct::Any && product != candidate)
            || (routed_resource && admission.resource.is_none())
        {
            continue;
        }
        if &admission.contract != contract {
            if route.is_some() && matches!(refusal, FetchSelectError::NoMatch) {
                refusal = contract_mismatch(&admission.contract, contract).into();
            }
            continue;
        }
        match accept(admission) {
            Ok(_) if route.is_some() && selected.is_some() => {
                return Err(JobError::Invalid(
                    "several Fetch admissions can prepare this request".into(),
                )
                .into());
            }
            Ok(value) => {
                choices.push(candidate);
                selected = Some(value);
            }
            Err(FetchSelectError::NoMatch) => {}
            Err(error) => refusal = error,
        }
    }
    if choices.len() <= 1 {
        return selected.ok_or(refusal);
    }
    choices.sort_unstable();
    choices.dedup();
    if choices.len() == 1 {
        return Err(FetchSelectError::Duplicate);
    }
    Err(FetchSelectError::Ambiguous(choices))
}

/// Build a job under the explicitly requested contract and product.
pub fn fetch_job(
    policy: &InvocationPolicy,
    contract: &FetchContract,
    request: HttpFetchRequest,
    product: FetchProduct,
    cap: ResponseCap,
    price: u64,
    assurance: Assurance,
) -> Result<Job, FetchSelectError> {
    let admission = select_admission(policy, contract, &request, product)?;
    let input = prepare(policy, admission, request, cap, None, assurance, false)?;
    Ok(Job::from_input(price, input)?)
}

struct Route<'a> {
    name: (&'a str, &'a str),
    body: &'a [u8],
    target: Option<FetchTarget>,
}

/// A deferred route buys its bound resource. A complete job pins its exact
/// contract and target, including the operation. Both use the local HTTP
/// contract to classify the response.
pub fn admit_routed_fetch(
    policy: &InvocationPolicy,
    service: &str,
    method: &str,
    body: &[u8],
    given: Option<(&FetchContract, FetchTarget)>,
    assurance: Assurance,
    retain: bool,
) -> Result<JobInput, JobError> {
    let local = FetchContract::http()?;
    if let Some((contract, _)) = given
        && contract != &local
    {
        return Err(contract_mismatch(contract, &local));
    }
    let target = given.map(|(_, target)| target);
    let product = match target {
        None => FetchProduct::Any,
        Some(FetchTarget::Generic) => FetchProduct::Generic,
        Some(FetchTarget::Resource { resource, .. }) => FetchProduct::Resource(resource),
    };
    let route = Route {
        name: (service, method),
        body,
        target,
    };
    let request = HttpFetchRequest::decode(body).map_err(|e| JobError::Invalid(e.to_string()))?;
    let admit = |admission: &FetchAdmission| {
        prepare(
            policy,
            admission,
            request.clone(),
            ResponseCap::Given,
            Some(&route),
            assurance,
            retain,
        )
    };
    select(policy, &local, product, Some(route.name), admit).map_err(|e| match e {
        FetchSelectError::Job(error) => error,
        FetchSelectError::NoMatch => JobError::Invalid("the policy admits no Fetch".into()),
        error => JobError::Invalid(error.to_string()),
    })
}

fn prepare(
    policy: &InvocationPolicy,
    admission: &FetchAdmission,
    mut request: HttpFetchRequest,
    cap: ResponseCap,
    route: Option<&Route<'_>>,
    assurance: Assurance,
    retain: bool,
) -> Result<JobInput, FetchSelectError> {
    let (service, method) = route
        .map(|r| r.name)
        .or_else(|| sealed_route(admission))
        .unwrap_or(("http", "request"));
    let target = if let Some(binding) = &admission.resource {
        if cap == ResponseCap::Product {
            let (_, operation) = binding.terms.route(&request)?;
            request.max_response_bytes = operation.max_response_bytes;
        }
        let selected = binding.terms.prepare(&mut request)?;
        FetchTarget::Resource {
            resource: binding.resource,
            operation: selected.operation,
        }
    } else {
        if cap == ResponseCap::Product {
            request.max_response_bytes = admission
                .limits
                .http_response_cap(policy.limits.max_output_bytes);
        }
        FetchTarget::Generic
    };
    if let Some(expected) = route.and_then(|r| r.target)
        && expected != target
    {
        return Err(
            JobError::Invalid("requested Fetch product is outside the offer".into()).into(),
        );
    }
    let input = JobInput::Fetch {
        target,
        contract: admission.contract.clone(),
        service: service.to_owned(),
        method: method.to_owned(),
        request: match (route, target) {
            (Some(route), FetchTarget::Generic) => route.body.to_vec(),
            _ => serde_json::to_vec(&request)?,
        },
        assurance,
    };
    // Check this candidate's own terms and uniqueness under the full policy.
    if policy.admissions.len() > 1 {
        input.admits(
            &InvocationPolicy {
                admissions: vec![Admission::Fetch {
                    admission: admission.clone(),
                }],
                limits: policy.limits,
            },
            retain,
        )?;
    }
    input.admits(policy, retain)?;
    Ok(input)
}

#[cfg(test)]
mod tests;
