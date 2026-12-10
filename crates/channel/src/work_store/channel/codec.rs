use super::*;
use crate::model::work::encode_kernel;

impl ChannelRecord {
    /// What this step must leave room for in one checkpoint, when
    /// recording it is what lets a signature leave.
    ///
    /// `None` for the records that carry no signature and no
    /// variable-width body: a cursor advance, a running marker, a
    /// plaintext release, a verification, and the two a finalized block
    /// dictates. Those cannot move the width of a checkpoint by anything
    /// this endpoint chooses.
    pub(super) const fn checkpoint_tail(&self) -> Option<usize> {
        match self {
            Self::JobProposed { .. } => Some(JOB_TAIL_BYTES),
            Self::ProposalExchange { .. }
            | Self::JobAccepted { .. }
            | Self::JobResult { .. }
            | Self::ResultWitnessed { .. }
            | Self::JobTerminated { .. }
            | Self::ReceiptRetained { .. }
            | Self::AgreedConsent { .. }
            | Self::ClosePrepared { .. }
            | Self::CloseResponded { .. } => Some(0),
            _ => None,
        }
    }

    /// Whether this step takes on an obligation rather than discharging
    /// one.
    ///
    /// The proposal, and only the proposal. Everything after it follows
    /// a signature already exported — the co-signature the client is
    /// waiting on, the result it bought, the payment, the close, the
    /// answer, and every block the cursor must cross to know about
    /// them — and a journal that refused those would be one that stopped
    /// a duty it had already taken on.
    pub(super) const fn is_new_work(&self) -> bool {
        matches!(self, Self::JobProposed { .. })
    }

    /// Returns this record's canonical bytes.
    ///
    /// Each nested body is its own canonical encoding — the private
    /// record's, or the kernel's — so the journal holds exactly the
    /// bytes whose digests the signatures beside them cover.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.encode_inner(false)
    }

    pub(super) fn encode_for_storage(&self) -> Vec<u8> {
        self.encode_inner(true)
    }

    fn encode_inner(&self, metadata_only: bool) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::ProposalExchange { work_id, pending } => {
                out.push(tag::PROPOSAL_EXCHANGE);
                out.extend_from_slice(work_id.as_bytes());
                out.push(u8::from(*pending));
            }
            Self::Anchored {
                recent,
                height,
                payload,
                pending,
            } => {
                out.push(tag::ANCHORED);
                put_u64(&mut out, *height);
                out.extend_from_slice(payload);
                out.push(u8::from(*recent));
                put_option(&mut out, pending.as_ref(), put_pending);
            }
            Self::JobProposed {
                selection,
                authorization,
                client_signature,
                prepared_input,
                retained_tree,
            } => {
                out.push(tag::PROPOSED);
                put_option(&mut out, selection.as_ref(), put_selection);
                out.extend_from_slice(&authorization.encode());
                out.extend_from_slice(client_signature.as_bytes());
                put_option(&mut out, retained_tree.as_ref(), put_content);
                // Last field, and the whole of the rest: the journal
                // frame already carries this record's length, and a
                // second length here could disagree with it.
                if !metadata_only {
                    out.extend_from_slice(prepared_input);
                }
            }
            Self::JobAccepted {
                work_id,
                provider_signature,
                retained_tree,
            } => {
                out.push(tag::ACCEPTED);
                out.extend_from_slice(work_id.as_bytes());
                out.extend_from_slice(provider_signature.as_bytes());
                put_option(&mut out, retained_tree.as_ref(), put_content);
            }
            Self::JobRunning { work_id } => {
                out.push(tag::RUNNING);
                out.extend_from_slice(work_id.as_bytes());
            }
            Self::JobResult {
                work_id,
                result,
                provider_signature,
                transcript,
                retained_tree,
            } => {
                out.push(tag::RESULT);
                out.extend_from_slice(work_id.as_bytes());
                out.extend_from_slice(&result.encode());
                out.extend_from_slice(provider_signature.as_bytes());
                put_option(&mut out, retained_tree.as_ref(), put_content);
                // Last field, and the whole of the rest, for the reason
                // `JobProposed`'s bundle is: the journal frame already
                // carries this record's length.
                if !metadata_only {
                    out.extend_from_slice(transcript);
                }
            }
            Self::PlaintextReleased { work_id } => {
                out.push(tag::PLAINTEXT);
                out.extend_from_slice(work_id.as_bytes());
            }
            Self::ResultWitnessed { signed } => {
                out.push(tag::RESULT_WITNESSED);
                out.extend_from_slice(&encode_kernel(signed));
            }
            Self::ResultVerified { work_id } => {
                out.push(tag::VERIFIED);
                out.extend_from_slice(work_id.as_bytes());
            }
            Self::JobTerminated { work_id, outcome }
            | Self::ReceiptRetained { work_id, outcome } => {
                out.push(if matches!(self, Self::ReceiptRetained { .. }) {
                    tag::RECEIPT_RETAINED
                } else {
                    tag::TERMINATED
                });
                out.extend_from_slice(work_id.as_bytes());
                put_outcome(&mut out, outcome);
            }
            Self::ClosePrepared { start } => {
                out.push(tag::CLOSE_PREPARED);
                // Last field, and the whole of the rest, for the reason
                // `JobProposed`'s bundle is: a start is variable-width,
                // and the journal frame already carries this record's
                // length.
                out.extend_from_slice(&encode_kernel(start.as_ref()));
            }
            Self::AgreedConsent { consent } => {
                out.push(tag::AGREED_CONSENT);
                out.extend(consent.encode());
            }
            Self::CloseIntent { validity } => {
                out.push(tag::CLOSE_INTENT);
                out.extend_from_slice(&encode_kernel(validity));
            }
            Self::CloseResponded { answer } => {
                out.push(tag::CLOSE_RESPONDED);
                out.extend_from_slice(&encode_kernel(answer.as_ref()));
            }
            Self::SettlementVerified(evidence) => {
                out.push(tag::SETTLEMENT_VERIFIED);
                put_settlement(&mut out, evidence);
            }
            Self::SettlementUnverifiable => out.push(tag::SETTLEMENT_UNVERIFIABLE),
            Self::EdgeConsumed { height, payload } => {
                out.push(tag::EDGE_CONSUMED);
                put_u64(&mut out, *height);
                out.extend_from_slice(payload);
            }
        }
        out
    }

    /// Reads one record from exactly its canonical bytes.
    ///
    /// # Errors
    ///
    /// [`ChannelStateError::Malformed`] for an unknown tag, a nested
    /// body that does not decode, a truncated record, or a trailing
    /// byte.
    pub fn decode(bytes: &[u8]) -> Result<Self, ChannelStateError> {
        let mut cursor = Cursor::new(bytes);
        let record = match cursor.byte().ok_or(ChannelStateError::Malformed)? {
            tag::PROPOSAL_EXCHANGE => Self::ProposalExchange {
                work_id: digest(&mut cursor)?,
                pending: crate::work_store::take_bool(&mut cursor, ChannelStateError::Malformed)?,
            },
            tag::ANCHORED => Self::Anchored {
                height: cursor.u64().ok_or(ChannelStateError::Malformed)?,
                payload: cursor.array::<32>().ok_or(ChannelStateError::Malformed)?,
                recent: crate::work_store::take_bool(&mut cursor, ChannelStateError::Malformed)?,
                pending: take_option(&mut cursor, ChannelStateError::Malformed, take_pending)?,
            },
            tag::PROPOSED => Self::JobProposed {
                selection: take_option(&mut cursor, ChannelStateError::Malformed, take_selection)?,
                authorization: private_record(&mut cursor)?,
                client_signature: signature(&mut cursor)?,
                retained_tree: take_option(
                    &mut cursor,
                    ChannelStateError::Malformed,
                    take_content,
                )?,
                prepared_input: bytes::Bytes::copy_from_slice(cursor.rest()),
            },
            tag::ACCEPTED => Self::JobAccepted {
                work_id: digest(&mut cursor)?,
                provider_signature: signature(&mut cursor)?,
                retained_tree: take_option(
                    &mut cursor,
                    ChannelStateError::Malformed,
                    take_content,
                )?,
            },
            tag::RUNNING => Self::JobRunning {
                work_id: digest(&mut cursor)?,
            },
            tag::RESULT => Self::JobResult {
                work_id: digest(&mut cursor)?,
                result: private_record(&mut cursor)?,
                provider_signature: signature(&mut cursor)?,
                retained_tree: take_option(
                    &mut cursor,
                    ChannelStateError::Malformed,
                    take_content,
                )?,
                transcript: bytes::Bytes::copy_from_slice(cursor.rest()),
            },
            tag::PLAINTEXT => Self::PlaintextReleased {
                work_id: digest(&mut cursor)?,
            },
            tag::RESULT_WITNESSED => Self::ResultWitnessed {
                signed: cursor.field().ok_or(ChannelStateError::Malformed)?,
            },
            tag::VERIFIED => Self::ResultVerified {
                work_id: digest(&mut cursor)?,
            },
            tag::RECEIPT_RETAINED => Self::ReceiptRetained {
                work_id: digest(&mut cursor)?,
                outcome: take_outcome(&mut cursor)?,
            },
            tag::TERMINATED => Self::JobTerminated {
                work_id: digest(&mut cursor)?,
                outcome: take_outcome(&mut cursor)?,
            },
            tag::CLOSE_PREPARED => Self::ClosePrepared {
                start: Box::new(decode_kernel(cursor.rest())?),
            },
            tag::AGREED_CONSENT => Self::AgreedConsent {
                consent: Box::new(
                    crate::work_close::AgreedConsent::decode(cursor.rest())
                        .ok_or(ChannelStateError::Malformed)?,
                ),
            },
            tag::CLOSE_INTENT => Self::CloseIntent {
                validity: cursor.field().ok_or(ChannelStateError::Malformed)?,
            },
            tag::CLOSE_RESPONDED => Self::CloseResponded {
                answer: Box::new(decode_kernel(cursor.rest())?),
            },
            tag::SETTLEMENT_VERIFIED => {
                Self::SettlementVerified(Box::new(take_settlement(&mut cursor)?))
            }
            tag::SETTLEMENT_UNVERIFIABLE => Self::SettlementUnverifiable,
            tag::EDGE_CONSUMED => Self::EdgeConsumed {
                height: cursor.u64().ok_or(ChannelStateError::Malformed)?,
                payload: cursor.array::<32>().ok_or(ChannelStateError::Malformed)?,
            },
            _ => return Err(ChannelStateError::Malformed),
        };
        if cursor.is_empty() {
            Ok(record)
        } else {
            Err(ChannelStateError::Malformed)
        }
    }
}

/// Writes how a job ended.
///
/// One spelling, because a terminal is written twice: once as the record
/// that ends the job and once inside the checkpoint that carries the
/// ended job across a rotation. A second encoder for the second place
/// would be a second answer to what a certified job is.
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

/// The one byte a party is written as.
pub(super) fn signature(cursor: &mut Cursor<'_>) -> Result<Sig, ChannelStateError> {
    let bytes = cursor
        .array::<{ Sig::LENGTH }>()
        .ok_or(ChannelStateError::Malformed)?;
    Ok(Sig::from_bytes(bytes))
}

fn put_settlement(out: &mut Vec<u8>, evidence: &SettlementEvidence) {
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

fn take_settlement(cursor: &mut Cursor<'_>) -> Result<SettlementEvidence, ChannelStateError> {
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

// Earlier checkpoints began with the channel ID and a side byte (0 or 1).
const CHECKPOINT_VERSION: u8 = 2;

impl Channel<PaymentFunding> {
    /// Canonical replay state, bound to the channel ID and local side.
    #[must_use]
    pub fn checkpoint(&self) -> Vec<u8> {
        self.checkpoint_inner(false)
    }

    pub(super) fn checkpoint_for_storage(&self) -> Vec<u8> {
        self.checkpoint_inner(true)
    }

    fn checkpoint_inner(&self, metadata_only: bool) -> Vec<u8> {
        let Self {
            funding:
                PaymentState {
                    channel,
                    highest_signed: _,
                    origin_height,
                    cursor,
                    pending,
                    close_prepared,
                    unpaid_through,
                    close_intent,
                    agreed_consent,
                    close_responded,
                    edge_consumed,
                    settlement,
                    retained_roots,
                    pruned_losses,
                    result_witnesses,
                    violation,
                },
            side,
            ledger,
            book:
                JobBook {
                    pending_proposal,
                    jobs,
                    terminals,
                    proposal_nonces,
                    indeterminate,
                },
        } = self;

        let mut out = Vec::new();
        out.extend_from_slice(channel.id().as_bytes());
        out.push(CHECKPOINT_VERSION);
        out.push(side.index() as u8);
        for lane in ledger {
            put_u64(&mut out, lane.credited_cumulative());
            put_u64(&mut out, lane.released_unpaid());
        }
        put_u64(&mut out, jobs.len() as u64);
        for job in jobs.values() {
            let JobState {
                selection,
                authorization,
                work_id,
                prepared_input,
                client_signature,
                provider_signature,
                phase,
                result,
                transcript,
            } = job;
            put_option(&mut out, selection.as_ref(), put_selection);
            out.extend_from_slice(&authorization.encode());
            out.extend_from_slice(work_id.as_bytes());
            out.extend_from_slice(client_signature.as_bytes());
            put_option(&mut out, provider_signature.as_ref(), |out, signature| {
                out.extend_from_slice(signature.as_bytes());
            });
            out.push(phase.code());
            put_option(&mut out, result.as_ref(), |out, (result, signature)| {
                out.extend_from_slice(&result.encode());
                out.extend_from_slice(signature.as_bytes());
            });
            put_bytes(&mut out, if metadata_only { &[] } else { prepared_input });
            put_bytes(&mut out, if metadata_only { &[] } else { transcript });
        }
        put_u64(&mut out, terminals.len() as u64);
        for terminal in terminals.values() {
            let JobTerminal {
                work_id: _,
                phase,
                outcome,
                proposal,
            } = terminal;
            out.push(phase.code());
            put_option(&mut out, proposal.selection.as_ref(), put_selection);
            out.extend_from_slice(&encode_kernel(&proposal.authorization));
            out.extend_from_slice(proposal.payer_signature.as_bytes());
            put_option(&mut out, proposal.worker_signature.as_ref(), |out, sig| {
                out.extend_from_slice(sig.as_bytes())
            });
            put_outcome(&mut out, outcome);
        }
        for payer in [Side::A, Side::B] {
            put_u64(&mut out, proposal_nonces.get(&payer).copied().unwrap_or(0));
        }
        put_u64(&mut out, *origin_height);
        put_u64(&mut out, cursor.0);
        out.extend_from_slice(&cursor.1);
        put_u64(&mut out, indeterminate.len() as u64);
        for work_id in indeterminate.iter() {
            out.extend_from_slice(work_id.as_bytes());
        }
        put_option(&mut out, close_prepared.as_deref(), |out, start| {
            put_bytes(out, &encode_kernel(start));
        });
        put_option(&mut out, agreed_consent.as_deref(), |out, c| {
            put_bytes(out, &c.encode())
        });
        put_u64(&mut out, *unpaid_through);
        put_option(&mut out, close_intent.as_ref(), |out, intent| {
            out.extend_from_slice(&encode_kernel(intent))
        });
        put_option(&mut out, close_responded.as_deref(), |out, answer| {
            put_bytes(out, &encode_kernel(answer))
        });
        put_option(&mut out, edge_consumed.as_ref(), |out, consumed| {
            put_u64(out, consumed.height);
            out.extend_from_slice(&consumed.payload);
            put_u64(out, consumed.live_height);
            put_u64(out, consumed.live_lanes[0]);
            put_u64(out, consumed.live_lanes[1]);
        });
        put_option(&mut out, pending_proposal.as_ref(), |out, id| {
            out.extend_from_slice(id.as_bytes())
        });
        put_option(&mut out, pending.as_ref(), put_pending);
        put_u64(&mut out, retained_roots.len() as u64);
        for (work, root) in retained_roots {
            out.extend_from_slice(work.as_bytes());
            put_content(&mut out, root);
        }
        for amount in pruned_losses {
            put_u64(&mut out, *amount);
        }
        put_u64(&mut out, result_witnesses.len() as u64);
        for signed in result_witnesses.values() {
            out.extend_from_slice(&encode_kernel(signed));
        }
        for evidence in violation {
            put_option(&mut out, evidence.as_deref(), |out, evidence| {
                out.extend_from_slice(&encode_kernel(evidence));
            });
        }
        // Absent from checkpoints written before the edge closed.
        match settlement.as_deref() {
            None => {}
            Some(Settlement::Verified(evidence)) => {
                out.push(tag::SETTLEMENT_VERIFIED);
                put_settlement(&mut out, evidence);
            }
            Some(Settlement::Unverifiable) => out.push(tag::SETTLEMENT_UNVERIFIABLE),
        }
        out
    }

    pub(super) fn decode_checkpoint(
        bytes: &[u8],
        channel: PaidChannel,
        side: Side,
    ) -> Result<Self, ChannelStateError> {
        let mut cursor = Cursor::new(bytes);
        if digest(&mut cursor)?.as_bytes() != channel.id().as_bytes() {
            return Err(ChannelStateError::WrongChannel {
                field: "checkpoint channel_id",
            });
        }
        if cursor.byte() != Some(CHECKPOINT_VERSION) {
            return Err(ChannelStateError::Malformed);
        }
        if cursor.field::<Side>().ok_or(ChannelStateError::Malformed)? != side {
            return Err(ChannelStateError::WrongChannel {
                field: "journal side",
            });
        }
        let mut lane = || -> Result<_, ChannelStateError> {
            Ok(CreditLedger::restore(
                cursor.u64().ok_or(ChannelStateError::Malformed)?,
                cursor.u64().ok_or(ChannelStateError::Malformed)?,
            ))
        };
        let ledger = [lane()?, lane()?];
        let jobs_len = cursor.u64().ok_or(ChannelStateError::Malformed)?;
        let mut jobs = BTreeMap::new();
        for _ in 0..jobs_len {
            let selection = take_option(&mut cursor, ChannelStateError::Malformed, take_selection)?;
            let authorization = private_record(&mut cursor)?;
            let work_id = digest(&mut cursor)?;
            let client_signature = signature(&mut cursor)?;
            let provider_signature =
                take_option(&mut cursor, ChannelStateError::Malformed, signature)?;
            let phase = JobPhase::from_code(cursor.byte().ok_or(ChannelStateError::Malformed)?)?;
            let result = take_option(&mut cursor, ChannelStateError::Malformed, |cursor| {
                Ok((private_record(cursor)?, signature(cursor)?))
            })?;
            let job = JobState {
                selection,
                authorization,
                work_id,
                client_signature,
                provider_signature,
                phase,
                result,
                prepared_input: bytes::Bytes::copy_from_slice(take_bytes(
                    &mut cursor,
                    ChannelStateError::Malformed,
                )?),
                transcript: bytes::Bytes::copy_from_slice(take_bytes(
                    &mut cursor,
                    ChannelStateError::Malformed,
                )?),
            };
            if jobs.insert(work_id, job).is_some() {
                return Err(ChannelStateError::Malformed);
            }
        }
        let terminals_len = cursor.u64().ok_or(ChannelStateError::Malformed)?;
        let mut terminals = BTreeMap::new();
        for _ in 0..terminals_len {
            let terminal = take_terminal(&mut cursor, &channel)?;
            if terminals.insert(terminal.work_id, terminal).is_some() {
                return Err(ChannelStateError::Malformed);
            }
        }
        let mut proposal_nonces = BTreeMap::new();
        for payer in [Side::A, Side::B] {
            let nonce = cursor.u64().ok_or(ChannelStateError::Malformed)?;
            if nonce != 0 {
                proposal_nonces.insert(payer, nonce);
            }
        }
        let origin_height = cursor.u64().ok_or(ChannelStateError::Malformed)?;
        let finalized_cursor = (
            cursor.u64().ok_or(ChannelStateError::Malformed)?,
            cursor.array::<32>().ok_or(ChannelStateError::Malformed)?,
        );
        if origin_height > finalized_cursor.0 {
            return Err(ChannelStateError::Malformed);
        }
        let indeterminate = {
            let count = cursor.u64().ok_or(ChannelStateError::Malformed)?;
            let mut held = BTreeSet::new();
            for _ in 0..count {
                let work_id = digest(&mut cursor)?;
                if !held.insert(work_id) {
                    return Err(ChannelStateError::Malformed);
                }
            }
            held
        };
        let close_prepared = take_option(&mut cursor, ChannelStateError::Malformed, |cursor| {
            decode_kernel(take_bytes(cursor, ChannelStateError::Malformed)?).map(Box::new)
        })?;
        let agreed_consent = take_option(&mut cursor, ChannelStateError::Malformed, |cur| {
            Ok(Box::new(
                crate::work_close::AgreedConsent::decode(take_bytes(
                    cur,
                    ChannelStateError::Malformed,
                )?)
                .ok_or(ChannelStateError::Malformed)?,
            ))
        })?;
        let unpaid_through = cursor.u64().ok_or(ChannelStateError::Malformed)?;
        let close_intent = take_option(&mut cursor, ChannelStateError::Malformed, |cursor| {
            cursor.field().ok_or(ChannelStateError::Malformed)
        })?;
        let close_responded = take_option(&mut cursor, ChannelStateError::Malformed, |cursor| {
            Ok(Box::new(decode_kernel(take_bytes(
                cursor,
                ChannelStateError::Malformed,
            )?)?))
        })?;
        let edge_consumed = take_option(&mut cursor, ChannelStateError::Malformed, |cursor| {
            Ok(EdgeConsumed {
                height: cursor.u64().ok_or(ChannelStateError::Malformed)?,
                payload: cursor.array::<32>().ok_or(ChannelStateError::Malformed)?,
                live_height: cursor.u64().ok_or(ChannelStateError::Malformed)?,
                live_lanes: [
                    cursor.u64().ok_or(ChannelStateError::Malformed)?,
                    cursor.u64().ok_or(ChannelStateError::Malformed)?,
                ],
            })
        })?;
        if edge_consumed.is_some_and(|consumed| {
            consumed.live_height < origin_height || consumed.live_height >= consumed.height
        }) {
            return Err(ChannelStateError::Malformed);
        }
        let pending_proposal = take_option(&mut cursor, ChannelStateError::Malformed, digest)?;
        let pending = take_option(&mut cursor, ChannelStateError::Malformed, take_pending)?;
        let root_count = cursor.u64().ok_or(ChannelStateError::Malformed)?;
        let mut retained_roots = BTreeMap::new();
        let mut previous = None;
        for _ in 0..root_count {
            let work = digest(&mut cursor)?;
            let root = take_content(&mut cursor)?;
            if previous.is_some_and(|previous| previous >= work) {
                return Err(ChannelStateError::Malformed);
            }
            previous = Some(work);
            if retained_roots.insert(work, root).is_some() {
                return Err(ChannelStateError::Malformed);
            }
        }
        let pruned_losses = [
            cursor.u64().ok_or(ChannelStateError::Malformed)?,
            cursor.u64().ok_or(ChannelStateError::Malformed)?,
        ];
        let witness_count = cursor.u64().ok_or(ChannelStateError::Malformed)?;
        let mut result_witnesses = BTreeMap::new();
        for _ in 0..witness_count {
            let signed: SignedWorkResult = cursor.field().ok_or(ChannelStateError::Malformed)?;
            if result_witnesses
                .insert(signed.result.work_id, signed)
                .is_some()
            {
                return Err(ChannelStateError::Malformed);
            }
        }
        let mut evidence = || {
            take_option(&mut cursor, ChannelStateError::Malformed, |cursor| {
                cursor
                    .field()
                    .map(Box::new)
                    .ok_or(ChannelStateError::Malformed)
            })
        };
        let violation = [evidence()?, evidence()?];
        let settlement = if cursor.is_empty() {
            None
        } else {
            Some(Box::new(
                match cursor.byte().ok_or(ChannelStateError::Malformed)? {
                    tag::SETTLEMENT_VERIFIED => Settlement::Verified(take_settlement(&mut cursor)?),
                    tag::SETTLEMENT_UNVERIFIABLE => Settlement::Unverifiable,
                    _ => return Err(ChannelStateError::Malformed),
                },
            ))
        };
        let mut highest_signed = [0; 2];
        for terminal in terminals.values() {
            if let TerminalOutcome::Certified { certificate, .. } = &terminal.outcome {
                let amount = &mut highest_signed[certificate.payer.index()];
                *amount = (*amount).max(certificate.cumulative);
            }
        }
        let state = Self {
            funding: PaymentState {
                channel,
                highest_signed,
                origin_height,
                cursor: finalized_cursor,
                pending,
                close_prepared,
                unpaid_through,
                close_intent,
                agreed_consent,
                close_responded,
                edge_consumed,
                settlement,
                retained_roots,
                pruned_losses,
                result_witnesses,
                violation,
            },
            side,
            ledger,
            book: JobBook {
                pending_proposal,
                jobs,
                terminals,
                proposal_nonces,
                indeterminate,
            },
        };
        if cursor.is_empty() {
            Ok(state)
        } else {
            Err(ChannelStateError::Malformed)
        }
    }
}

fn put_selection(out: &mut Vec<u8>, selection: &FetchSelection) {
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

fn take_selection(cursor: &mut Cursor<'_>) -> Result<FetchSelection, ChannelStateError> {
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

fn take_terminal(
    cursor: &mut Cursor<'_>,
    channel: &PaidChannel,
) -> Result<JobTerminal, ChannelStateError> {
    let phase = JobPhase::from_code(cursor.byte().ok_or(ChannelStateError::Malformed)?)?;
    let proposal = ArchivedProposal {
        selection: take_option(cursor, ChannelStateError::Malformed, take_selection)?,
        authorization: cursor.field().ok_or(ChannelStateError::Malformed)?,
        payer_signature: signature(cursor)?,
        worker_signature: take_option(cursor, ChannelStateError::Malformed, signature)?,
    };
    Ok(JobTerminal {
        work_id: work_id(channel, &proposal.authorization),
        phase,
        outcome: take_outcome(cursor)?,
        proposal: Box::new(proposal),
    })
}

fn put_pending(out: &mut Vec<u8>, pending: &Contest) {
    put_bytes(out, &encode_kernel(pending));
}

fn take_pending(cursor: &mut Cursor<'_>) -> Result<Contest, ChannelStateError> {
    decode_kernel(take_bytes(cursor, ChannelStateError::Malformed)?)
}

fn put_content(out: &mut Vec<u8>, object: &ContentRef) {
    out.extend_from_slice(&hellas_rpc::protocol::content::encode_reference(*object));
}
fn take_content(cursor: &mut Cursor<'_>) -> Result<ContentRef, ChannelStateError> {
    let bytes = cursor
        .array::<{ hellas_rpc::protocol::content::CONTENT_REF_BYTES }>()
        .ok_or(ChannelStateError::Malformed)?;
    hellas_rpc::protocol::content::decode_reference(&bytes).ok_or(ChannelStateError::Malformed)
}
