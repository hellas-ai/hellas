//! The columns a channel keeps as bytes and that have no encoding of their own.
use super::*;
use crate::model::work::{encode_kernel, put_u64};

mod outcome_code {
    pub(super) const CERTIFIED: u8 = 0;
    pub(super) const REJECTED: u8 = 1;
    pub(super) const EXPIRED: u8 = 2;
    pub(super) const FAILED: u8 = 3;
    pub(super) const INDETERMINATE: u8 = 4;
    pub(super) const RELEASED_UNPAID: u8 = 5;
}

const VERIFIED: u8 = 0;
const UNVERIFIABLE: u8 = 1;

pub(super) fn encode_outcome(outcome: &TerminalOutcome) -> Vec<u8> {
    let mut out = Vec::new();
    match outcome {
        TerminalOutcome::Certified {
            signed_result,
            certificate,
            binding,
            binding_signature,
            certificate_signature,
        } => {
            out.push(outcome_code::CERTIFIED);
            out.extend_from_slice(&signed_result.0.encode());
            out.extend_from_slice(signed_result.1.as_bytes());
            out.extend_from_slice(&encode_kernel(certificate));
            out.extend_from_slice(&binding.encode());
            out.extend_from_slice(binding_signature.as_bytes());
            out.extend_from_slice(certificate_signature.as_bytes());
        }
        TerminalOutcome::Rejected {
            result_digest,
            evidence_digest,
        } => {
            out.push(outcome_code::REJECTED);
            out.extend_from_slice(result_digest.as_bytes());
            out.extend_from_slice(evidence_digest.as_bytes());
        }
        TerminalOutcome::Expired {
            deadline,
            height,
            payload,
        } => {
            out.push(outcome_code::EXPIRED);
            put_u64(&mut out, *deadline);
            put_u64(&mut out, *height);
            out.extend_from_slice(payload);
        }
        TerminalOutcome::ReleasedUnpaid {
            payer,
            height,
            payload,
            price,
        } => {
            out.push(outcome_code::RELEASED_UNPAID);
            out.push(payer.index() as u8);
            put_u64(&mut out, *height);
            out.extend_from_slice(payload);
            put_u64(&mut out, *price);
        }
        TerminalOutcome::Failed { code } => {
            out.push(outcome_code::FAILED);
            out.extend_from_slice(&code.to_be_bytes());
        }
        TerminalOutcome::Indeterminate => out.push(outcome_code::INDETERMINATE),
    }
    out
}

pub(super) fn decode_outcome(bytes: &[u8]) -> Option<TerminalOutcome> {
    let cursor = &mut Cursor::new(bytes);
    let outcome = match cursor.byte()? {
        outcome_code::CERTIFIED => TerminalOutcome::Certified {
            signed_result: Box::new((cursor.field()?, cursor.field()?)),
            certificate: cursor.field()?,
            binding: Box::new(
                PaymentBindingV1::decode(cursor.take(PaymentBindingV1::ENCODED_SIZE)?).ok()?,
            ),
            binding_signature: cursor.field()?,
            certificate_signature: cursor.field()?,
        },
        outcome_code::REJECTED => TerminalOutcome::Rejected {
            result_digest: Digest::from_bytes(cursor.array()?),
            evidence_digest: Digest::from_bytes(cursor.array()?),
        },
        outcome_code::EXPIRED => TerminalOutcome::Expired {
            deadline: cursor.u64()?,
            height: cursor.u64()?,
            payload: cursor.array()?,
        },
        outcome_code::RELEASED_UNPAID => TerminalOutcome::ReleasedUnpaid {
            payer: cursor.field()?,
            height: cursor.u64()?,
            payload: cursor.array()?,
            price: cursor.u64()?,
        },
        outcome_code::FAILED => TerminalOutcome::Failed {
            code: u32::from_be_bytes(cursor.array()?),
        },
        outcome_code::INDETERMINATE => TerminalOutcome::Indeterminate,
        _ => return None,
    };
    cursor.is_empty().then_some(outcome)
}

pub(super) fn encode_settlement(settlement: &Settlement) -> Vec<u8> {
    let Settlement::Verified(evidence) = settlement else {
        return vec![UNVERIFIABLE];
    };
    let mut out = vec![VERIFIED];
    out.extend_from_slice(&encode_kernel(&evidence.edge));
    put_u64(&mut out, evidence.height);
    out.extend_from_slice(&evidence.payload);
    out.extend_from_slice(&encode_kernel(&evidence.lanes));
    for payout in &evidence.payouts {
        out.extend_from_slice(&encode_kernel(payout));
    }
    out
}

pub(super) fn decode_settlement(bytes: &[u8]) -> Option<Settlement> {
    let cursor = &mut Cursor::new(bytes);
    if cursor.byte()? == UNVERIFIABLE {
        return Some(Settlement::Unverifiable);
    }
    let mut evidence = SettlementEvidence {
        edge: cursor.field()?,
        height: cursor.u64()?,
        payload: cursor.array()?,
        lanes: cursor.field()?,
        payouts: Vec::new(),
    };
    while !cursor.is_empty() {
        evidence.payouts.push(cursor.field()?);
    }
    Some(Settlement::Verified(evidence))
}

pub(super) fn encode_consumed(consumed: &EdgeConsumed) -> Vec<u8> {
    let mut out = Vec::new();
    put_u64(&mut out, consumed.height);
    out.extend_from_slice(&consumed.payload);
    put_u64(&mut out, consumed.live_height);
    out.extend_from_slice(&encode_kernel(&consumed.live_lanes));
    out
}

pub(super) fn decode_consumed(bytes: &[u8]) -> Option<EdgeConsumed> {
    let cursor = &mut Cursor::new(bytes);
    let consumed = EdgeConsumed {
        height: cursor.u64()?,
        payload: cursor.array()?,
        live_height: cursor.u64()?,
        live_lanes: cursor.field()?,
    };
    cursor.is_empty().then_some(consumed)
}
