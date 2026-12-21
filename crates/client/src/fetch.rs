//! The one Fetch admission a request fits, and the job built under it.
//!
//! A provider's invocation policy can offer several Fetch admissions: generic
//! egress and named resources. A caller names the product it wants, and the
//! request must fit exactly one admission of that product; two are refused,
//! never chosen between.
use crate::job::{Job, JobError};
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
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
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
    let matching: Vec<_> = policy
        .admissions
        .iter()
        .filter_map(|admission| match admission {
            Admission::Fetch { admission } if &admission.contract == contract => Some(admission),
            _ => None,
        })
        .filter(|admission| {
            admission.route.check_destination(request).is_ok()
                && match &admission.resource {
                    Some(binding) => {
                        product != FetchProduct::Generic
                            && match product {
                                FetchProduct::Resource(id) => id == binding.resource,
                                _ => true,
                            }
                            && binding.terms.route(request).is_ok()
                    }
                    None => !matches!(product, FetchProduct::Resource(_)),
                }
        })
        .collect();
    match matching.as_slice() {
        [only] => Ok(only),
        [] => Err(FetchSelectError::NoMatch),
        many => {
            let mut choices = std::collections::BTreeSet::new();
            for candidate in many {
                choices.insert(match &candidate.resource {
                    Some(binding) => (0, Some(binding.resource)),
                    None => (1, None),
                });
            }
            if choices.len() == 1 {
                return Err(FetchSelectError::Duplicate);
            }
            Err(FetchSelectError::Ambiguous(
                choices
                    .into_iter()
                    .map(|(_, resource)| {
                        resource.map_or(FetchProduct::Generic, FetchProduct::Resource)
                    })
                    .collect(),
            ))
        }
    }
}

/// Build the Fetch job `policy` admits for `request` as `product`: the
/// request is completed under the selected resource's terms, and its response
/// cap is the product's when `cap` asks for it.
pub fn fetch_job(
    policy: &InvocationPolicy,
    contract: &FetchContract,
    mut request: HttpFetchRequest,
    product: FetchProduct,
    cap: ResponseCap,
    price: u64,
    assurance: Assurance,
) -> Result<Job, FetchSelectError> {
    let admission = select_admission(policy, contract, &request, product)?;
    let (service, method) = match &admission.route {
        FetchRoutePolicy::OpenFetch { .. } => ("http".into(), "request".into()),
        FetchRoutePolicy::SealedRoute { service, method } => (service.clone(), method.clone()),
    };
    let target = if let Some(binding) = &admission.resource {
        let (operation, terms) = binding.terms.route(&request)?;
        if cap == ResponseCap::Product {
            request.max_response_bytes = terms.max_response_bytes;
        }
        binding.terms.prepare(&mut request)?;
        FetchTarget::Resource {
            resource: binding.resource,
            operation,
        }
    } else {
        if cap == ResponseCap::Product {
            request.max_response_bytes = admission
                .limits
                .http_response_cap(policy.limits.max_output_bytes);
        }
        FetchTarget::Generic
    };
    Ok(Job::fetch(
        target,
        price,
        contract.clone(),
        service,
        method,
        serde_json::to_vec(&request)?,
        assurance,
    )?)
}
