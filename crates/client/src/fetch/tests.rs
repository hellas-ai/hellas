use super::*;
use hellas_authority::test_support::{http_body, policy};

fn entry(admission: FetchAdmission) -> Admission {
    Admission::Fetch { admission }
}

fn generic(mut admission: FetchAdmission) -> FetchAdmission {
    admission.resource = None;
    admission.route = FetchRoutePolicy::open_fetch(false, vec![]);
    admission
}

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
    let Admission::Fetch { admission: bound } = offer.admissions[0].clone() else {
        unreachable!()
    };
    let mut open = generic(bound.clone());
    let generic_cap = open.limits.http_response_cap(offer.limits.max_output_bytes);
    offer.admissions.insert(0, entry(open.clone()));

    let local = FetchContract::http().unwrap();
    let assurance = Assurance::AppleAppAttest;
    let quote = |policy: &InvocationPolicy, product, cap| {
        fetch_job(policy, &local, http.clone(), product, cap, 20, assurance)
    };
    let routed = |policy: &InvocationPolicy, service, method, given| {
        admit_routed_fetch(policy, service, method, &body, given, assurance, false)
    };

    assert!(matches!(quote(&offer, Any, Given),
        Err(FetchSelectError::Ambiguous(choices)) if choices == [resource, Generic]));
    // A metered operation requires its exact cap. A smaller explicit cap is refused.
    assert!(matches!(
        quote(&offer, resource, Given),
        Err(FetchSelectError::Terms(_))
    ));
    let deferred = Job::from_input(20, routed(&offer, "http", "fetch", None).unwrap()).unwrap();
    for (product, expected, source, cap) in [
        (resource, target(0), Product, resource_cap),
        (Generic, FetchTarget::Generic, Product, generic_cap),
        (Generic, FetchTarget::Generic, Given, 128),
    ] {
        let job = quote(&offer, product, source).unwrap();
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
            assert_eq!(deferred.digest(), job.digest());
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

    // Each candidate must admit the input itself, and the full policy must admit it once.
    open.limits.max_request_body_bytes = 1;
    offer.admissions.push(entry(open.clone()));
    routed(&offer, "http", "other", None).unwrap();
    open.limits.max_request_body_bytes = body.len() as u32;
    offer.admissions[2] = entry(open);
    assert!(matches!(
        quote(&offer, Generic, Given),
        Err(FetchSelectError::Duplicate)
    ));
    let duplicate = routed(&offer, "http", "other", None).err().unwrap();
    let message = duplicate.to_string();
    assert!(
        message.contains("more than one Fetch admission"),
        "{message}"
    );
    let mut other = bound;
    other.resource.as_mut().unwrap().resource = grant.account;
    offer.admissions[2] = entry(other);
    assert!(routed(&offer, "http", "fetch", None).is_err());
    let pinned = routed(&offer, "http", "fetch", Some((&local, target(0)))).unwrap();
    assert_eq!(
        Job::from_input(20, pinned).unwrap().digest(),
        deferred.digest()
    );
    offer.admissions.pop();
    offer.limits.max_upload_bytes = 1;
    assert!(routed(&offer, "http", "fetch", None).is_err());
}

#[test]
fn routed_contract_refusals_are_specific_to_the_requested_product_and_route() {
    let grant = policy();
    let target = |operation| FetchTarget::Resource {
        resource: grant.resource,
        operation,
    };
    let http = http_body(grant.http().unwrap(), br#"{"model":"fixture"}"#);
    let body = serde_json::to_vec(&http).unwrap();
    let assurance = Assurance::AppleAppAttest;
    let routed = |policy: &InvocationPolicy, given| {
        admit_routed_fetch(policy, "http", "fetch", &body, given, assurance, false)
    };
    let mut offer = grant.invocation_policy;
    let Admission::Fetch { mut admission } = offer.admissions.pop().unwrap() else {
        unreachable!()
    };
    let local = admission.contract.clone();
    let other_version = FetchContract::new("http-9.9.9", local.driver()).unwrap();
    let mut wrong = admission.clone();
    wrong.contract = other_version.clone();
    let mut other = wrong.clone();
    other.route = FetchRoutePolicy::sealed_route("other", "fetch").unwrap();
    wrong.resource.as_mut().unwrap().resource = grant.account;
    let refusal = |policy: &InvocationPolicy| match routed(policy, Some((&local, target(1)))) {
        Err(JobError::Invalid(message)) => message,
        _ => panic!("expected an operation refusal"),
    };
    for unrelated in [wrong, other] {
        offer.admissions = vec![entry(unrelated)];
        assert_eq!(refusal(&offer), "the policy admits no Fetch");
        offer.admissions.push(entry(admission.clone()));
        for _ in 0..2 {
            assert_eq!(
                refusal(&offer),
                "requested Fetch product is outside the offer"
            );
            offer.admissions.reverse();
        }
    }

    // A sealed resource with an incompatible contract cannot fall back to open egress.
    offer.admissions = vec![entry(generic(admission.clone()))];
    let product = FetchProduct::Resource(grant.resource);
    let custom = FetchContract::new(local.adaptor(), "custom-driver").unwrap();
    for contract in [&custom, &other_version] {
        admission.contract = contract.clone();
        offer.admissions.push(entry(admission.clone()));
        let quote = |contract: &FetchContract| {
            fetch_job(
                &offer,
                contract,
                http.clone(),
                product,
                ResponseCap::Product,
                20,
                assurance,
            )
        };
        assert!(matches!(quote(&local), Err(FetchSelectError::NoMatch)));
        let error = routed(&offer, None).err().unwrap().to_string();
        assert!(
            error.contains(contract.adaptor()) && error.contains(contract.driver()),
            "{error}"
        );
        assert!(routed(&offer, Some((contract, target(0)))).is_err());
        if contract == &custom {
            let job = quote(contract).unwrap();
            assert!(matches!(job.input(), JobInput::Fetch { contract, .. } if contract == &custom));
        }
        offer.admissions.pop();
    }
}
