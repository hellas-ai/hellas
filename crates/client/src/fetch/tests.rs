use super::*;
use hellas_authority::test_support::{http_body, policy};

#[test]
fn shared_fetch_matcher_preserves_product_cap_contract_and_routed_resource_rules() {
    use FetchProduct::{Any, Generic, Resource};
    use ResponseCap::{Given, Product};

    let grant = policy();
    let resource = Resource(grant.resource);
    let target = |operation| FetchTarget::Resource {
        resource: grant.resource,
        operation,
    };
    let mut http = http_body(grant.http().unwrap(), br#"{"model":"fixture"}"#);
    let resource_cap = http.max_response_bytes;
    let body = serde_json::to_vec_pretty(&http).unwrap();
    http.max_response_bytes = 128;
    let mut offer = grant.invocation_policy;
    let Admission::Fetch {
        admission: mut bound,
    } = offer.admissions[0].clone()
    else {
        unreachable!()
    };
    let mut open = bound.clone();
    open.resource = None;
    open.route = FetchRoutePolicy::open_fetch(false, vec![]);
    let generic_cap = open.limits.http_response_cap(offer.limits.max_output_bytes);
    let entry = |admission| Admission::Fetch { admission };
    offer.admissions.insert(0, entry(open.clone()));

    let local = FetchContract::http().unwrap();
    let assurance = Assurance::AppleAppAttest;
    let quote = |policy: &InvocationPolicy, contract: &FetchContract, product, cap| {
        fetch_job(policy, contract, http.clone(), product, cap, 20, assurance)
    };
    let routed = |policy: &InvocationPolicy, service, method, given| {
        admit_routed_fetch(policy, service, method, &body, given, assurance, false)
    };

    assert!(matches!(quote(&offer, &local, Any, Given),
        Err(FetchSelectError::Ambiguous(choices)) if choices == [resource, Generic]));
    // A metered operation requires its exact cap. A smaller explicit cap is refused.
    assert!(matches!(
        quote(&offer, &local, resource, Given),
        Err(FetchSelectError::Terms(_))
    ));
    let deferred = routed(&offer, "http", "fetch", None).unwrap();
    for (product, expected, source, cap) in [
        (resource, target(0), Product, resource_cap),
        (Generic, FetchTarget::Generic, Product, generic_cap),
        (Generic, FetchTarget::Generic, Given, 128),
    ] {
        let job = quote(&offer, &local, product, source).unwrap();
        let JobInput::Fetch {
            target, request, ..
        } = job.input()
        else {
            unreachable!()
        };
        assert_eq!(*target, expected);
        let prepared = HttpFetchRequest::decode(request).unwrap();
        assert_eq!(prepared.max_response_bytes, cap);
        if product == resource {
            assert_eq!(deferred.tracking_digest(), job.input().tracking_digest());
        }
    }
    for (service, method, given) in [
        ("http", "fetch", Some((&local, FetchTarget::Generic))),
        ("other", "fetch", None),
        ("http", "other", None),
    ] {
        let input = routed(&offer, service, method, given).unwrap();
        assert!(
            matches!(input, JobInput::Fetch { target: FetchTarget::Generic, request, .. } if request == body)
        );
    }
    assert!(routed(&offer, "http", "fetch", Some((&local, target(1)))).is_err());

    // Each candidate must admit the input itself, and the full policy must admit it once.
    let mut overlap = offer.clone();
    open.limits.max_request_body_bytes = 1;
    overlap.admissions.push(entry(open.clone()));
    routed(&overlap, "http", "other", None).unwrap();
    open.limits.max_request_body_bytes = body.len() as u32;
    overlap.admissions[2] = entry(open);
    assert!(matches!(
        quote(&overlap, &local, Generic, Given),
        Err(FetchSelectError::Duplicate)
    ));
    let duplicate = routed(&overlap, "http", "other", None).err().unwrap();
    assert!(
        duplicate
            .to_string()
            .contains("more than one Fetch admission")
    );
    let mut other = bound.clone();
    other.resource.as_mut().unwrap().resource = grant.account;
    overlap.admissions[2] = entry(other);
    assert!(routed(&overlap, "http", "fetch", None).is_err());
    let pinned = routed(&overlap, "http", "fetch", Some((&local, target(0)))).unwrap();
    assert_eq!(pinned.tracking_digest(), deferred.tracking_digest());
    overlap.admissions.pop();
    overlap.limits.max_upload_bytes = 1;
    assert!(routed(&overlap, "http", "fetch", None).is_err());

    let legacy = FetchContract::http_for(hellas_fetch::HttpAdaptorVersion::V0_0_3).unwrap();
    // A legacy admission for a different route or product says nothing about
    // the requested operation, regardless of its position in the policy.
    let mut wrong_product = bound.clone();
    wrong_product.contract = legacy.clone();
    let mut wrong_route = wrong_product.clone();
    wrong_route.route = FetchRoutePolicy::sealed_route("other", "fetch").unwrap();
    wrong_product.resource.as_mut().unwrap().resource = grant.account;
    let refusal = |policy: &InvocationPolicy| {
        routed(policy, "http", "fetch", Some((&local, target(1))))
            .err()
            .unwrap()
    };
    for unrelated in [wrong_route, wrong_product] {
        let mut mixed = offer.clone();
        mixed.admissions = vec![entry(unrelated)];
        assert!(
            matches!(refusal(&mixed), JobError::Invalid(m) if m == "the policy admits no Fetch")
        );
        mixed.admissions.push(entry(bound.clone()));
        for _ in 0..2 {
            assert!(
                matches!(refusal(&mixed), JobError::Invalid(m) if m == "requested Fetch product is outside the offer")
            );
            mixed.admissions.reverse();
        }
    }

    // A custom quote binds the exact contract. A deferred route cannot fall
    // back to generic egress when its bound resource has a different contract.
    let custom = FetchContract::new(local.adaptor(), "custom-driver").unwrap();
    for contract in [&custom, &legacy] {
        bound.contract = contract.clone();
        offer.admissions[1] = entry(bound.clone());
        assert!(matches!(
            quote(&offer, &local, resource, Product),
            Err(FetchSelectError::NoMatch)
        ));
        let error = routed(&offer, "http", "fetch", None)
            .err()
            .unwrap()
            .to_string();
        assert!(
            error.contains(contract.adaptor()) && error.contains(local.adaptor()),
            "{error}"
        );
        assert!(routed(&offer, "http", "fetch", Some((contract, target(0)))).is_err());
        if contract == &custom {
            assert!(error.contains(custom.driver()));
            let job = quote(&offer, contract, resource, Product).unwrap();
            assert!(matches!(job.input(), JobInput::Fetch { contract, .. } if contract == &custom));
        }
    }
}

#[test]
fn no_match_does_not_mask_a_specific_job_refusal() {
    let mut offer = policy().invocation_policy;
    let Admission::Fetch { mut admission } = offer.admissions[0].clone() else {
        unreachable!()
    };
    let local = admission.contract.clone();
    admission.resource = None;
    offer.admissions.push(Admission::Fetch { admission });
    for _ in 0..2 {
        let result = select::<()>(&offer, &local, FetchProduct::Any, None, |a| {
            if a.resource.is_some() {
                Err(JobError::Invalid("operation".into()).into())
            } else {
                Err(FetchSelectError::NoMatch)
            }
        });
        assert!(
            matches!(result, Err(FetchSelectError::Job(JobError::Invalid(m))) if m == "operation")
        );
        offer.admissions.reverse();
    }
}
