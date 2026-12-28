//! Exact domain encodings for durable paid-channel evidence.
use super::*;
use crate::model::work::encode_kernel;

pub(super) fn put_outcome(out: &mut Vec<u8>, outcome: &TerminalOutcome) {
    match outcome {
        TerminalOutcome::Certified {
            settlement,
            signed_result,
            certificate,
            binding,
            binding_signature,
            certificate_signature,
        } => {
            match settlement {
                None => out.push(outcome_code::CERTIFIED),
                Some(ReceiptSettlement::Paid { amount }) => {
                    out.push(outcome_code::SETTLED_PAID);
                    put_u64(out, *amount);
                }
                Some(ReceiptSettlement::SettledShort { paid, shortfall }) => {
                    out.push(outcome_code::SETTLED_SHORT);
                    put_u64(out, *paid);
                    put_u64(out, *shortfall);
                }
                Some(ReceiptSettlement::Unverifiable) => {
                    out.push(outcome_code::SETTLED_UNVERIFIABLE);
                }
            }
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
            put_u64(out, *deadline);
            put_u64(out, *height);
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
            put_u64(out, *height);
            out.extend_from_slice(payload);
            put_u64(out, *price);
        }
        TerminalOutcome::Failed { code } => {
            out.push(outcome_code::FAILED);
            out.extend_from_slice(&code.to_be_bytes());
        }
        TerminalOutcome::Indeterminate => out.push(outcome_code::INDETERMINATE),
    }
}

/// Reads back exactly what [`put_outcome`] wrote.
pub(super) fn take_outcome(cursor: &mut Cursor<'_>) -> Result<TerminalOutcome, ChannelStateError> {
    Ok(match cursor.byte().ok_or(ChannelStateError::Malformed)? {
        code @ (outcome_code::CERTIFIED
        | outcome_code::SETTLED_PAID
        | outcome_code::SETTLED_SHORT
        | outcome_code::SETTLED_UNVERIFIABLE) => TerminalOutcome::Certified {
            settlement: match code {
                outcome_code::SETTLED_PAID => Some(ReceiptSettlement::Paid {
                    amount: cursor.u64().ok_or(ChannelStateError::Malformed)?,
                }),
                outcome_code::SETTLED_SHORT => Some(ReceiptSettlement::SettledShort {
                    paid: cursor.u64().ok_or(ChannelStateError::Malformed)?,
                    shortfall: cursor.u64().ok_or(ChannelStateError::Malformed)?,
                }),
                outcome_code::SETTLED_UNVERIFIABLE => Some(ReceiptSettlement::Unverifiable),
                _ => None,
            },
            signed_result: Box::new((private_record(cursor)?, signature(cursor)?)),
            certificate: certificate(cursor)?,
            binding: Box::new(private_record(cursor)?),
            binding_signature: signature(cursor)?,
            certificate_signature: signature(cursor)?,
        },
        outcome_code::REJECTED => TerminalOutcome::Rejected {
            result_digest: digest(cursor)?,
            evidence_digest: digest(cursor)?,
        },
        outcome_code::EXPIRED => TerminalOutcome::Expired {
            deadline: cursor.u64().ok_or(ChannelStateError::Malformed)?,
            height: cursor.u64().ok_or(ChannelStateError::Malformed)?,
            payload: cursor.array::<32>().ok_or(ChannelStateError::Malformed)?,
        },
        outcome_code::RELEASED_UNPAID => TerminalOutcome::ReleasedUnpaid {
            payer: cursor.field().ok_or(ChannelStateError::Malformed)?,
            height: cursor.u64().ok_or(ChannelStateError::Malformed)?,
            payload: cursor.array().ok_or(ChannelStateError::Malformed)?,
            price: cursor.u64().ok_or(ChannelStateError::Malformed)?,
        },
        outcome_code::FAILED => TerminalOutcome::Failed {
            code: u32::from_be_bytes(cursor.array::<4>().ok_or(ChannelStateError::Malformed)?),
        },
        outcome_code::INDETERMINATE => TerminalOutcome::Indeterminate,
        _ => return Err(ChannelStateError::Malformed),
    })
}

pub(super) fn private_record<R: crate::model::work::PrivateRecord>(
    cursor: &mut Cursor<'_>,
) -> Result<R, ChannelStateError> {
    let bytes = cursor
        .take(R::ENCODED_SIZE)
        .ok_or(ChannelStateError::Malformed)?;
    Ok(R::decode(bytes)?)
}

pub(super) fn signature(cursor: &mut Cursor<'_>) -> Result<Sig, ChannelStateError> {
    let bytes = cursor
        .array::<{ Sig::LENGTH }>()
        .ok_or(ChannelStateError::Malformed)?;
    Ok(Sig::from_bytes(bytes))
}

pub(super) fn put_settlement(out: &mut Vec<u8>, evidence: &SettlementEvidence) {
    out.extend_from_slice(&encode_kernel(&evidence.edge));
    put_u64(out, evidence.height);
    out.extend_from_slice(&evidence.payload);
    for amount in evidence.lanes {
        put_u64(out, amount);
    }
    put_u64(out, evidence.payouts.len() as u64);
    for payout in &evidence.payouts {
        out.extend_from_slice(&encode_kernel(payout));
    }
}

pub(super) fn take_settlement(
    cursor: &mut Cursor<'_>,
) -> Result<SettlementEvidence, ChannelStateError> {
    let edge = cursor.field().ok_or(ChannelStateError::Malformed)?;
    let height = cursor.u64().ok_or(ChannelStateError::Malformed)?;
    let payload = cursor.array().ok_or(ChannelStateError::Malformed)?;
    let lanes = [
        cursor.u64().ok_or(ChannelStateError::Malformed)?,
        cursor.u64().ok_or(ChannelStateError::Malformed)?,
    ];
    let count = cursor.u64().ok_or(ChannelStateError::Malformed)?;
    if count > hellas_kernel::MAX_EDGE_OUTPUTS as u64 {
        return Err(ChannelStateError::Malformed);
    }
    let payouts = (0..count)
        .map(|_| cursor.field().ok_or(ChannelStateError::Malformed))
        .collect::<Result<_, _>>()?;
    Ok(SettlementEvidence {
        edge,
        height,
        payload,
        lanes,
        payouts,
    })
}

pub(super) fn digest(cursor: &mut Cursor<'_>) -> Result<Digest, ChannelStateError> {
    Ok(Digest::from_bytes(
        cursor.array::<32>().ok_or(ChannelStateError::Malformed)?,
    ))
}

pub(super) fn certificate(cursor: &mut Cursor<'_>) -> Result<LaneCert, ChannelStateError> {
    cursor.field().ok_or(ChannelStateError::Malformed)
}

pub(super) fn decode_kernel<D: Decode>(bytes: &[u8]) -> Result<D, ChannelStateError> {
    D::decode_exact(bytes).map_err(|_| ChannelStateError::Malformed)
}

pub(super) fn put_selection(out: &mut Vec<u8>, selection: &FetchSelection) {
    out.extend_from_slice(selection.terms.as_bytes());
    out.extend_from_slice(selection.input.as_bytes());
    put_u64(out, selection.admission as u64);
    match selection.product {
        FetchProduct::Generic => out.push(0),
        FetchProduct::Resource {
            operation,
            model,
            output_cap,
            request_bytes,
        } => {
            out.push(1);
            put_u64(out, operation as u64);
            put_option(out, model.as_ref(), |out, id| {
                out.extend_from_slice(id.as_bytes())
            });
            put_u64(out, output_cap);
            put_u64(out, request_bytes);
        }
    }
}

pub(super) fn take_selection(cursor: &mut Cursor<'_>) -> Result<FetchSelection, ChannelStateError> {
    let bad = ChannelStateError::Malformed;
    let id = |c: &mut Cursor<'_>| {
        c.array::<32>()
            .map(hellas_rpc::ContentId::from_bytes)
            .ok_or(ChannelStateError::Malformed)
    };
    let terms = id(cursor)?;
    let input = id(cursor)?;
    let admission = usize::try_from(cursor.u64().ok_or(ChannelStateError::Malformed)?)
        .map_err(|_| ChannelStateError::Malformed)?;
    let product = match cursor.byte() {
        Some(0) => FetchProduct::Generic,
        Some(1) => FetchProduct::Resource {
            operation: usize::try_from(cursor.u64().ok_or(ChannelStateError::Malformed)?)
                .map_err(|_| ChannelStateError::Malformed)?,
            model: take_option(cursor, ChannelStateError::Malformed, id)?,
            output_cap: cursor.u64().ok_or(ChannelStateError::Malformed)?,
            request_bytes: cursor.u64().ok_or(ChannelStateError::Malformed)?,
        },
        _ => return Err(bad),
    };
    Ok(FetchSelection {
        terms,
        input,
        admission,
        product,
    })
}
