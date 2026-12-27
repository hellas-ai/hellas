#![doc = include_str!("outcome.md")]
use crate::profile::VendorError;

/// Verified facts about one completed exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Exchange {
    /// The matched operation reads usage under a generation profile.
    pub metered: bool,
    /// The signed response head's status, if a head was signed.
    pub status: Option<u16>,
    /// Seconds from the head's `retry-after`, when it gives a number.
    pub retry_after: Option<u64>,
    pub ending: Ending,
    /// A profiled response in an encoding other than identity. Its vendor
    /// error and usage were never read, so it cannot show the buyer caused
    /// the error.
    pub encoded: bool,
    pub vendor_error: Option<VendorError>,
    pub usage: Reported,
}

/// How the signed Hellas result ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ending {
    Complete,
    /// The buyer's signed cap cut the response off.
    CallerLimit,
    /// DNS, TLS or connection failure, or a failure before any output.
    Unreachable,
    /// Any other signed failure: execution, timeout, output limit.
    Failed,
}

/// Usage a metered response reported, as its profile reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reported {
    /// The vendor's terminal, which the profile marks billable or not, with
    /// its complete usage.
    Terminal { billable: bool, usage: Tokens },
    /// The response ended before its terminal, with the complete usage
    /// reports read so far, if any.
    Cut(Option<Tokens>),
    /// Missing, repeated, malformed or oversized usage.
    Invalid,
}

/// Token counts. `input` excludes the `cached` input.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Tokens {
    pub input: u64,
    pub cached: u64,
    pub cache_write: u64,
    pub output: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Payment {
    /// The rated tokens, with the request component once.
    Usage(Tokens),
    RequestFee,
    Zero,
}

/// A block on whatever served the exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Health {
    /// The account's quota or credit is gone.
    Account,
    /// The account needs signing in again; it does not expire.
    SignIn,
    Upstream,
    /// The account for this model, for the vendor's retry-after if it gave
    /// one, else a bounded default.
    AccountModel {
        retry_after: Option<u64>,
    },
    /// An accounting fault, escalating within bounds.
    Fault,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Outcome {
    /// The table row that matched.
    pub row: u8,
    pub observed: Option<Tokens>,
    pub payment: Payment,
    /// Whether the request counts against the downstream quota.
    pub quota: bool,
    pub health: Option<Health>,
}

pub fn classify(exchange: &Exchange) -> Outcome {
    let usage = |reported| match reported {
        Reported::Terminal { usage, .. } | Reported::Cut(Some(usage)) => Some(usage),
        Reported::Cut(None) | Reported::Invalid => None,
    };
    let outcome = |row, payment, quota, health| Outcome {
        row,
        observed: usage(exchange.usage),
        payment,
        quota,
        health,
    };
    let model = Some(Health::AccountModel { retry_after: None });
    let status = exchange.status;
    let is = |codes: &[u16]| status.is_some_and(|s| codes.contains(&s));
    if exchange.vendor_error == Some(VendorError::Quota) || is(&[402]) {
        return outcome(1, Payment::Zero, false, Some(Health::Account));
    }
    if is(&[401]) || exchange.vendor_error == Some(VendorError::Credential) {
        return outcome(2, Payment::Zero, false, Some(Health::SignIn));
    }
    if status.is_none() && exchange.ending == Ending::Unreachable {
        return outcome(3, Payment::Zero, false, Some(Health::Upstream));
    }
    if is(&[429]) {
        let health = Health::AccountModel {
            retry_after: exchange.retry_after,
        };
        return outcome(4, Payment::Zero, false, Some(health));
    }
    if is(&[408, 529]) || status.is_some_and(|s| (500..600).contains(&s)) {
        return outcome(5, Payment::Zero, false, model);
    }
    if exchange.ending == Ending::CallerLimit && status.is_some() && !exchange.encoded {
        let payment = match exchange.usage {
            Reported::Terminal {
                billable: true,
                usage,
            }
            | Reported::Cut(Some(usage))
                if exchange.metered =>
            {
                Payment::Usage(usage)
            }
            _ => Payment::RequestFee,
        };
        return outcome(6, payment, true, None);
    }
    let Some(status) = status else {
        return outcome(7, Payment::Zero, false, model);
    };
    if is(&[400, 409, 413, 415, 422]) && !exchange.encoded {
        return outcome(8, Payment::RequestFee, true, None);
    }
    if status == 403 {
        return outcome(9, Payment::Zero, false, model);
    }
    let success = (200..300).contains(&status);
    if !success && (exchange.metered || !(300..400).contains(&status)) {
        return outcome(10, Payment::Zero, false, model);
    }
    if !exchange.metered {
        return outcome(14, Payment::RequestFee, true, None);
    }
    match exchange.usage {
        Reported::Terminal { billable, usage } => {
            let payment = if billable {
                Payment::Usage(usage)
            } else {
                Payment::Zero
            };
            outcome(
                11,
                payment,
                true,
                if exchange.vendor_error == Some(VendorError::AccountModel) {
                    model
                } else {
                    None
                },
            )
        }
        Reported::Cut(usage) => {
            let payment = usage.map_or(Payment::Zero, Payment::Usage);
            outcome(12, payment, true, model)
        }
        Reported::Invalid => outcome(13, Payment::Zero, true, Some(Health::Fault)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKENS: Tokens = Tokens {
        input: 4,
        cached: 10,
        cache_write: 2,
        output: 7,
    };

    fn exchange(status: Option<u16>, ending: Ending) -> Exchange {
        Exchange {
            metered: true,
            status,
            retry_after: None,
            ending,
            encoded: false,
            vendor_error: None,
            usage: Reported::Terminal {
                billable: true,
                usage: TOKENS,
            },
        }
    }

    /// One exchange per row; each matches its own row and no earlier one.
    fn fixtures() -> Vec<Exchange> {
        use Ending::*;
        let with = |mut e: Exchange, f: fn(&mut Exchange)| {
            f(&mut e);
            e
        };
        vec![
            with(exchange(Some(429), Complete), |e| {
                e.vendor_error = Some(VendorError::Quota)
            }),
            with(exchange(Some(403), Complete), |e| {
                e.vendor_error = Some(VendorError::Credential)
            }),
            exchange(None, Unreachable),
            with(exchange(Some(429), CallerLimit), |e| {
                e.retry_after = Some(3)
            }),
            exchange(Some(529), Complete),
            exchange(Some(200), CallerLimit),
            exchange(None, Failed),
            exchange(Some(422), Complete),
            exchange(Some(403), Complete),
            exchange(Some(302), Complete),
            exchange(Some(200), Complete),
            with(exchange(Some(200), Failed), |e| {
                e.usage = Reported::Cut(Some(TOKENS))
            }),
            with(exchange(Some(200), Complete), |e| {
                e.usage = Reported::Invalid
            }),
            with(exchange(Some(204), Complete), |e| e.metered = false),
        ]
    }

    /// The table in this module's documentation is the contract: each of its
    /// rows names the payment, quota and health its fixture classifies to.
    #[test]
    fn the_documented_table_is_the_classifier() {
        let table: Vec<Vec<String>> = include_str!("outcome.md")
            .lines()
            .filter(|line| line.starts_with("| ") && !line.starts_with("| #"))
            .map(|line| {
                line.trim_matches('|')
                    .split('|')
                    .map(|cell| cell.trim().to_owned())
                    .collect()
            })
            .collect();
        let fixtures = fixtures();
        assert_eq!(table.len(), fixtures.len());
        for (row, exchange) in table.iter().zip(&fixtures) {
            let outcome = classify(exchange);
            assert_eq!(row[0], outcome.row.to_string(), "{row:?}");
            let payment = match outcome.payment {
                Payment::Usage(_) if outcome.row == 6 => "usage or request fee",
                Payment::Usage(_) if outcome.row == 11 => "usage if billable",
                Payment::Usage(_) => "prefix usage",
                Payment::RequestFee => "request fee",
                Payment::Zero => "zero",
            };
            assert_eq!(row[2], payment, "{row:?}");
            assert_eq!(row[3], if outcome.quota { "yes" } else { "no" }, "{row:?}");
            let health = match outcome.health {
                None if outcome.row == 11 => "by vendor code",
                None => "none",
                Some(Health::Account) => "account",
                Some(Health::SignIn) => "sign-in",
                Some(Health::Upstream) => "upstream",
                Some(Health::AccountModel {
                    retry_after: Some(_),
                }) => "account-model-retry",
                Some(Health::AccountModel { retry_after: None }) => "account-model",
                Some(Health::Fault) => "fault",
            };
            assert_eq!(row[4], health, "{row:?}");
        }
    }

    /// What [`crate::HTTP_ADAPTOR`] covers: each row's input and outcome,
    /// the documented table and header value rules, the profiles' error
    /// codes, the token-set headers and the wire sets.
    fn adaptor_semantics() -> String {
        use crate::http::wire;
        use crate::profile::{ANTHROPIC_CREDIT_REFUSAL, ANTHROPIC_ERRORS, OPENAI_ERRORS};
        let mut text = String::new();
        for exchange in fixtures() {
            text += &format!("{exchange:?} => {:?}\n", classify(&exchange));
        }
        text += include_str!("outcome.md");
        text += &format!("{ANTHROPIC_ERRORS:?}\n{ANTHROPIC_CREDIT_REFUSAL}\n{OPENAI_ERRORS:?}\n");
        text += &format!("{:?}\n", crate::resource::TOKEN_SET_HEADERS);
        text += &format!(
            "{:?}\n{:?}\n{:?}\n{:?}\n",
            wire::FORBIDDEN_REQUEST.0,
            wire::HOP_BY_HOP.0,
            wire::FRAMING,
            wire::NULL_BODY
        );
        text
    }

    #[cfg(feature = "usage")]
    fn transcript_pin(v: crate::HttpAdaptorVersion) -> u64 {
        use crate::profile::Profile::*;
        let (s, j, z) = ("text/event-stream", "application/json", "{}");
        let u = r#"{"usage":{"input_tokens":2,"output_tokens":4}}"#;
        let (ok, ic, fl) = ("completed", "incomplete", "failed");
        let ev = |k, b| format!("data: {{\"type\":\"response.{k}\",\"response\":{b}}}\n\n");
        let t = |a, b, y| ev(a, u) + &ev(b, y);
        let ep = "data: {\"type\":\"error\",\"error\":{\"code\":\"";
        let er = |x| format!("{}{ep}{x}\"}}}}\n\n", ev(ok, u));
        let jr =
            |x| format!(r#"{{"status":"{x}","usage":{{"input_tokens":2,"output_tokens":4}}}}"#);
        let (e0, e1) = (Ending::Complete, Ending::CallerLimit);
        let mut out = format!("version={}\n", v.as_str());
        let mut run = |nm: &str, p, ct: &str, end, body: &str| {
            let mut rd = crate::usage::ExchangeReader::for_version(v, Some(&p));
            let (k1, k2) = ("content-type".into(), "content-encoding".into());
            rd.head(200, &[(k1, ct.into()), (k2, "identity".into())]);
            rd.body(body.as_bytes());
            let ex = rd.finish(end);
            let o = classify(&ex);
            let pay = o.payment != Payment::Zero;
            out += &format!("{nm}: exchange={ex:?} => outcome={o:?} payable={pay}\n");
        };
        let r = OpenaiResponsesV1 {
            max_output_tokens: 99,
        };
        let (ek, es) = (er("invalid_api_key"), er("server_error"));
        for (k, end, b) in [
            ("completed", e0, ev(ok, u)),
            ("incomplete", e0, ev(ic, u)),
            ("failed", e0, ev(fl, u)),
            ("failed_then_completed_no_usage", e0, t(fl, ok, z)),
            ("completed_then_failed_no_usage", e0, t(ok, fl, z)),
            ("completed_then_completed_no_usage", e0, t(ok, ok, z)),
            ("completed_then_completed_with_usage", e0, t(ok, ok, u)),
            ("incomplete_then_completed_no_usage", e0, t(ic, ok, z)),
            ("incomplete_then_incomplete_no_usage", e0, t(ic, ic, z)),
            ("missing_usage_complete", e0, ev(ok, z)),
            ("missing_usage_caller_limit", e1, ev(ok, z)),
            ("failed_then_completed_caller_limit", e1, t(fl, ok, z)),
            ("completed_then_failed_caller_limit", e1, t(ok, fl, z)),
            ("completed_then_nonterminal_credential_error", e0, ek),
            ("completed_then_nonterminal_server_error", e0, es),
        ] {
            run(&format!("responses_sse_{k}"), r.clone(), s, end, &b);
        }
        let c = OpenaiChatV1 {
            max_output_tokens: 99,
        };
        let m = AnthropicMessagesV1 {
            max_output_tokens: 99,
        };
        let ch = "data: {\"usage\":{\"prompt_tokens\":2,\"completion_tokens\":4}}\n\ndata: [DONE]\n\ndata: [DONE]\n\n";
        let ms = "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":2,\"output_tokens\":1}}}\n\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":4}}\n\ndata: {\"type\":\"message_stop\"}\n\ndata: {\"type\":\"message_stop\"}\n\n";
        let (jc, jf) = (jr("completed"), jr("failed"));
        for (k, p, ct, b) in [
            ("responses_json_completed", r.clone(), j, jc.as_str()),
            ("responses_json_failed", r, j, jf.as_str()),
            ("chat_sse_repeated_done", c, s, ch),
            ("messages_sse_repeated_stop", m, s, ms),
        ] {
            run(k, p, ct, e0, b);
        }
        let step = |h: u64, b| (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
        out.bytes().fold(0xcbf2_9ce4_8422_2325_u64, step)
    }

    /// Signed policies name the adaptor version, so a classifier change is
    /// safe only under a new one. FNV-1a keeps the pin stable across
    /// toolchains.
    #[test]
    fn the_adaptor_version_pins_its_semantics() {
        let text = adaptor_semantics();
        let digest = text.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
        });
        assert_eq!(
            digest,
            crate::HTTP_ADAPTOR_DIGEST,
            "the outcome table, header value rules, profile error codes or wire rules changed under {}: \
             bump the adaptor version (HTTP_ADAPTOR in crates/fetch/src/lib.rs), then pin \
             HTTP_ADAPTOR_DIGEST = {digest:#018x}. Covered:\n{text}",
            crate::HTTP_ADAPTOR,
        );
        #[cfg(feature = "usage")]
        {
            use crate::HttpAdaptorVersion::{V0_0_3, V0_0_4};
            assert_eq!(
                transcript_pin(V0_0_4),
                crate::HTTP_ADAPTOR_TRANSCRIPT_DIGEST
            );
            let d3 = crate::HTTP_ADAPTOR_V0_0_3_TRANSCRIPT_DIGEST;
            assert_eq!(transcript_pin(V0_0_3), d3);
        }
    }

    #[test]
    fn precedence_and_defaults_follow_the_evidence() {
        use Ending::*;
        // A capped 429 is free; a capped 200 pays its usage or the fee.
        let mut capped = exchange(Some(429), CallerLimit);
        assert_eq!(classify(&capped).payment, Payment::Zero);
        capped.status = Some(200);
        assert_eq!(classify(&capped).payment, Payment::Usage(TOKENS));
        capped.usage = Reported::Invalid;
        assert_eq!(classify(&capped).payment, Payment::RequestFee);
        // An unmetered capped response never pays usage.
        capped.metered = false;
        capped.usage = Reported::Terminal {
            billable: true,
            usage: TOKENS,
        };
        assert_eq!(classify(&capped).payment, Payment::RequestFee);
        // A vendor terminal the profile does not bill pays nothing.
        let mut failed = exchange(Some(200), Complete);
        failed.usage = Reported::Terminal {
            billable: false,
            usage: TOKENS,
        };
        assert_eq!(classify(&failed).payment, Payment::Zero);
        assert_eq!(classify(&failed).health, None);
        failed.vendor_error = Some(VendorError::AccountModel);
        assert_eq!(
            classify(&failed).health,
            Some(Health::AccountModel { retry_after: None })
        );
        failed.vendor_error = None;
        failed.ending = CallerLimit;
        let cut = classify(&failed);
        assert_eq!(
            (cut.row, cut.payment, cut.quota, cut.observed),
            (6, Payment::RequestFee, true, Some(TOKENS))
        );
        failed.ending = Complete;
        // A cut stream with no complete report pays nothing.
        failed.usage = Reported::Cut(None);
        assert_eq!(classify(&failed).row, 12);
        assert_eq!(classify(&failed).payment, Payment::Zero);
        // A metered redirect is unlisted; a request-priced one is not.
        let mut moved = exchange(Some(304), Complete);
        assert_eq!(classify(&moved).row, 10);
        moved.metered = false;
        assert_eq!(classify(&moved).row, 14);
        moved.status = Some(103);
        assert_eq!(classify(&moved).row, 10);
        // A verified credential code takes precedence at either status.
        let mut refused = exchange(Some(400), Complete);
        refused.vendor_error = Some(VendorError::Credential);
        assert_eq!(classify(&refused).row, 2);
        refused.status = Some(403);
        assert_eq!(classify(&refused).row, 2);
        // After a head, the status and usage decide, not how the result ended.
        assert_eq!(classify(&exchange(Some(200), Unreachable)).row, 11);
        // An unread error body cannot show the buyer caused it: zero.
        let mut encoded = exchange(Some(400), Complete);
        encoded.encoded = true;
        assert_eq!(classify(&encoded).row, 10);
        assert_eq!(classify(&encoded).payment, Payment::Zero);
        encoded.status = Some(200);
        encoded.ending = CallerLimit;
        encoded.usage = Reported::Invalid;
        assert_eq!(classify(&encoded).row, 13);
    }
}
