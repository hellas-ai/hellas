//! Paid facts. One writer owns a book, a bounded SQLite transaction changes
//! its header and the affected lanes and work. Signed evidence is canonical.
//! The prepared inputs and transcripts never cross this boundary.
use super::evidence::*;
use super::*;
use crate::model::bundle::SetupId;
use crate::model::work::encode_kernel;
use crate::work_store::facts::{Facts, uint};
use hellas_kernel::Encode;
use hellas_private::StoreLocation;
use sqlx::{Connection, SqliteConnection, query_file};

type Result<T> = std::result::Result<T, WorkStoreError>;
const BAD: ChannelStateError = ChannelStateError::Malformed;
const BINDING: ChannelStateError = ChannelStateError::WrongChannel {
    field: "setup binding",
};

/// Scan every initialized book, independent of advertised routes. Start from
/// books so that a missing parent cannot hide a retained content obligation.
pub async fn scan_initialized_channels(
    root: &StoreLocation,
    network: NetworkId,
    side: Side,
) -> Result<BTreeSet<Digest>> {
    let Some(mut connection) = Facts::inspect(root).await? else {
        return Ok(BTreeSet::new());
    };
    query_file!("queries/channel_scan.sql")
        .fetch_all(&mut connection)
        .await?
        .into_iter()
        .map(|row| {
            if row.network != network.as_str()
                || row.side != side as i64
                || row.descriptor.is_none()
                || row.setup_height.as_ref() != Some(&row.origin_height)
            {
                return Err(BINDING.into());
            }
            Ok(Digest::from_bytes(fixed(&row.book)?))
        })
        .collect()
}

fn fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N]> {
    bytes.try_into().map_err(|_| BAD.into())
}

fn encode<T>(value: &T, write: fn(&mut Vec<u8>, &T)) -> Vec<u8> {
    let mut out = Vec::new();
    write(&mut out, value);
    out
}

fn decode<T>(
    bytes: &[u8],
    read: fn(&mut Cursor<'_>) -> std::result::Result<T, ChannelStateError>,
) -> Result<T> {
    let mut cursor = Cursor::new(bytes);
    let value = read(&mut cursor)?;
    if !cursor.is_empty() {
        return Err(BAD.into());
    }
    Ok(value)
}

fn scalar(value: u64) -> Vec<u8> {
    value.to_be_bytes().into()
}

// A missing generation, lane, job or pruned terminal invalidates the whole write.
macro_rules! write_one {
    ($db:expr, $sql:literal, $($arg:expr),+ $(,)?) => {
        let result = query_file!($sql, $($arg),+).execute(&mut *$db).await?;
        if result.rows_affected() != 1 {
            return Err(ChannelStateError::Conflict { what: "stored paid facts" }.into());
        }
    };
}

// Per-book admission budget, independent of unrelated books in the same DB.
// Three 4 KiB pages per work allow one full row, its indexes and a WAL copy.
// This is accounting headroom, not a promise of available filesystem space.
const BOOK_BYTES: usize = 64 << 20;
const DISCHARGE_BYTES: usize = 16 << 20;
const DUTY_BYTES: usize = 3 * 4096;
const _: () = {
    const SELECTION: usize = 3 * 32 + 4 * 8 + 2;
    const RECEIPT: usize = 17
        + SignedWorkResult::MAX_ENCODED_SIZE
        + LaneCert::MAX_ENCODED_SIZE
        + PaymentBindingV1::ENCODED_SIZE
        + 2 * Sig::LENGTH;
    const WORK: usize = 2 * 32
        + 2 * 8
        + 4
        + WorkAuthorization::ENCODED_SIZE
        + SELECTION
        + 2 * Sig::LENGTH
        + RECEIPT
        + hellas_rpc::protocol::content::CONTENT_REF_BYTES
        + SignedWorkResult::MAX_ENCODED_SIZE;
    // Allow for SQLite record headers. A terminal replaces the active result.
    assert!(WORK + 128 <= 4096);
    const CLOSE: usize = 4096
        + Contest::MAX_ENCODED_SIZE
        + hellas_kernel::PartyAuth::MAX_ENCODED_SIZE
        + 2 * (Move::MAX_ENCODED_SIZE + WorkViolation::MAX_ENCODED_SIZE)
        + hellas_kernel::MAX_EDGE_OUTPUTS * hellas_kernel::Payout::MAX_ENCODED_SIZE;
    assert!(2 * CLOSE <= DISCHARGE_BYTES);
};

impl Channel {
    /// Each admitted job reserves space through terminal, including the
    /// certificate, both signatures, witness, content reference and indexes.
    /// A transition of an existing job consumes its own slot. Close evidence
    /// has separate fixed-size slots independent of admission.
    pub(in crate::work_store) fn check_storage_capacity(
        &self,
        new_work: bool,
    ) -> std::result::Result<(), usize> {
        let work = self.book.jobs.len() + self.book.terminals.len();
        let required = work.saturating_mul(DUTY_BYTES);
        if new_work && required > BOOK_BYTES - DISCHARGE_BYTES {
            return Err(required);
        }
        Ok(())
    }

    /// Fence the complete change on the generation we read under ownership.
    pub(super) async fn save(&self, facts: &mut Facts, prior: Option<(&Self, u64)>) -> Result<u64> {
        let generation = match prior {
            Some((_, old)) => old
                .checked_add(1)
                .ok_or(StorageError::GenerationExhausted)?,
            None => 0,
        };
        let mut tx = facts.begin().await?;
        let conn = &mut *tx;
        let f = &self.funding;
        let id = self.channel().id();
        let book = id.as_bytes().as_slice();
        let setup_id = SetupId::from(self.channel().edge());
        let network = self.channel().network();
        let edge = f.edge_consumed;
        let settlement = f.settlement.as_deref().map(|e| match e {
            Settlement::Verified(evidence) => encode(evidence, put_settlement),
            Settlement::Unverifiable => Vec::new(),
        });
        write_one!(
            conn,
            "queries/channel_save_book.sql",
            book,
            network.as_str(),
            setup_id.as_bytes().as_slice(),
            self.side as i64,
            scalar(generation),
            scalar(f.origin_height),
            scalar(f.cursor.0),
            f.cursor.1.as_slice(),
            f.pending.as_ref().map(encode_kernel),
            scalar(f.unpaid_through),
            f.close_intent.as_ref().map(encode_kernel),
            f.agreed_consent.as_deref().map(|consent| consent.encode()),
            f.close_prepared.as_deref().map(encode_kernel),
            f.close_responded.as_deref().map(encode_kernel),
            edge.map(|e| scalar(e.height)),
            edge.map(|e| e.payload.to_vec()),
            edge.map(|e| scalar(e.live_height)),
            edge.map(|e| scalar(e.live_lanes[0])),
            edge.map(|e| scalar(e.live_lanes[1])),
            settlement,
            (self.book.jobs.len() + self.book.terminals.len()) as i64,
            f.retained_roots.len() as i64,
            f.result_witnesses.len() as i64,
            prior.is_none(),
            book,
            prior.map(|(_, old)| scalar(old))
        );

        let before = prior.map(|(state, _)| state);
        for payer in Side::ALL {
            let lane = |s: &Self| {
                (
                    s.proposal_nonce_high_water(payer),
                    s.highest_signed_cumulative(payer),
                    s.banked_cumulative(payer),
                    s.ledger(payer).released_unpaid(),
                    s.funding.pruned_losses[payer.index()],
                )
            };
            let values = lane(self);
            let violation = &f.violation[payer.index()];
            if before.is_some_and(|s| {
                lane(s) == values && &s.funding.violation[payer.index()] == violation
            }) {
                continue;
            }
            write_one!(
                conn,
                "queries/channel_save_lane.sql",
                book,
                payer as i64,
                scalar(values.0),
                scalar(values.1),
                scalar(values.2),
                scalar(values.3),
                scalar(values.4),
                violation.as_deref().map(encode_kernel)
            );
        }
        if let Some(previous) = before {
            for id in previous.book.terminals.keys() {
                if !self.book.terminals.contains_key(id) {
                    write_one!(
                        conn,
                        "queries/channel_prune.sql",
                        book,
                        id.as_bytes().as_slice()
                    );
                }
            }
        }

        let jobs = self.book.jobs.iter().map(|(id, job)| (id, Some(job), None));
        let terminals = self
            .book
            .terminals
            .iter()
            .map(|(id, term)| (id, None, Some(term)));
        for (id, job, terminal) in jobs.chain(terminals) {
            let work = id.as_bytes().as_slice();
            let pending = self.book.pending_proposal == Some(*id);
            let tree = f.retained_roots.get(id);
            let witness = f.result_witnesses.get(id);
            if before.is_some_and(|s| {
                s.book.jobs.get(id) == job
                    && s.book.terminals.get(id) == terminal
                    && (s.book.pending_proposal == Some(*id)) == pending
                    && s.funding.retained_roots.get(id) == tree
                    && s.funding.result_witnesses.get(id) == witness
            }) {
                continue;
            }
            let (auth, selection, payer, worker, phase, result) = if let Some(job) = job {
                (
                    &job.authorization,
                    &job.selection,
                    &job.client_signature,
                    &job.provider_signature,
                    job.phase,
                    job.result.as_ref(),
                )
            } else {
                let term = terminal.ok_or(BAD)?;
                let p = &term.proposal;
                (
                    &p.authorization,
                    &p.selection,
                    &p.payer_signature,
                    &p.worker_signature,
                    term.phase,
                    None,
                )
            };
            let cumulative = terminal.and_then(|t| match &t.outcome {
                TerminalOutcome::Certified { certificate, .. } => {
                    Some(scalar(certificate.cumulative))
                }
                _ => None,
            });
            write_one!(
                conn,
                "queries/channel_save_work.sql",
                book,
                self.side as i64,
                work,
                auth.worker.other() as i64,
                scalar(auth.proposal_nonce),
                auth.encode(),
                selection.as_ref().map(|s| encode(s, put_selection)),
                payer.as_bytes().as_slice(),
                worker.as_ref().map(|s| s.as_bytes().as_slice()),
                phase.code() as i64,
                pending,
                result.map(|(r, _)| r.encode()),
                result.map(|(_, sig)| sig.as_bytes().as_slice()),
                terminal.map(|t| encode(&t.outcome, put_outcome)),
                cumulative,
                tree.map(|t| hellas_rpc::protocol::content::encode_reference(*t).to_vec()),
                witness.map(encode_kernel)
            );
        }
        tx.commit().await?;
        Ok(generation)
    }

    /// Restore one consistent snapshot, checking identity before trusting
    /// any balance or content reference.
    pub(super) async fn read<V: SigVerifier>(
        connection: &mut SqliteConnection,
        channel: &PaidChannel,
        side: Side,
        expected: Option<SetupOrigin>,
        verifier: &V,
    ) -> Result<Option<(Self, u64)>> {
        let mut tx = connection.begin().await?;
        let id = channel.id();
        let book = id.as_bytes().as_slice();
        let Some(row) = query_file!("queries/channel_book.sql", book)
            .fetch_optional(&mut *tx)
            .await?
        else {
            if query_file!("queries/channel_lane.sql", book)
                .fetch_optional(&mut *tx)
                .await?
                .is_some()
                || query_file!("queries/channel_work.sql", book)
                    .fetch_optional(&mut *tx)
                    .await?
                    .is_some()
            {
                return Err(StorageError::Invalid.into());
            }
            return Ok(None);
        };
        let generation = uint(&row.generation)?;
        let setup_generation = uint(&row.setup_generation.ok_or(StorageError::Invalid)?)?;
        let height = uint(&row.origin_height)?;
        if row.network != channel.network().as_str()
            || row.side != side as i64
            || row.setup_id != channel.edge().to_bytes()
        {
            return Err(BINDING.into());
        }
        let cursor = (uint(&row.height)?, fixed(&row.payload)?);
        let origin = match setup_generation {
            // Only open_fixture creates an explicit, unarmed parent identity.
            #[cfg(any(test, feature = "test-support"))]
            0 => expected.unwrap_or(SetupOrigin {
                edge: channel.edge(),
                height,
                payload: cursor.1,
            }),
            _ => crate::work_store::setup::read_binding(&mut tx, channel, side, verifier)
                .await?
                .and_then(|setup| setup.origin())
                .ok_or(BINDING)?,
        };
        if expected.is_some_and(|supplied| supplied != origin)
            || height > cursor.0
            || height != origin.height
            || (cursor.0 == height && cursor.1 != origin.payload)
        {
            return Err(BINDING.into());
        }
        let mut state = Self::new(channel.clone(), side, origin);
        let f = &mut state.funding;
        f.cursor = cursor;
        f.pending = row.contest.as_deref().map(decode_kernel).transpose()?;
        f.close_prepared = row
            .close_prepared
            .as_deref()
            .map(decode_kernel)
            .transpose()?
            .map(Box::new);
        f.close_responded = row
            .close_responded
            .as_deref()
            .map(decode_kernel)
            .transpose()?
            .map(Box::new);
        f.close_intent = row.close_intent.as_deref().map(decode_kernel).transpose()?;
        if let Some(c) = row.agreed_consent {
            f.agreed_consent = Some(Box::new(
                crate::work_close::AgreedConsent::decode(&c).ok_or(BAD)?,
            ));
        }
        f.unpaid_through = uint(&row.unpaid_through)?;
        if let Some(consumed) = row.consumed_height {
            let consumed = uint(&consumed)?;
            let live_height = uint(&row.live_height.ok_or(BAD)?)?;
            if !(height..consumed).contains(&live_height) {
                return Err(BAD.into());
            }
            f.edge_consumed = Some(EdgeConsumed {
                height: consumed,
                payload: fixed(&row.consumed_payload.ok_or(BAD)?)?,
                live_height,
                live_lanes: [
                    uint(&row.live_a.ok_or(BAD)?)?,
                    uint(&row.live_b.ok_or(BAD)?)?,
                ],
            });
        }
        if let Some(s) = row.settlement {
            f.settlement = Some(Box::new(if s.is_empty() {
                Settlement::Unverifiable
            } else {
                Settlement::Verified(decode(&s, take_settlement)?)
            }));
        }
        let lanes = query_file!("queries/channel_lane.sql", book)
            .fetch_all(&mut *tx)
            .await?;
        if lanes.len() != 2 {
            return Err(BAD.into());
        }
        for (payer, lane) in Side::ALL.into_iter().zip(lanes) {
            let i = payer.index();
            if lane.payer != payer as i64 {
                return Err(BAD.into());
            }
            let nonce = uint(&lane.nonce_floor)?;
            if nonce != 0 {
                state.book.proposal_nonces.insert(payer, nonce);
            }
            state.ledger[i] = CreditLedger::restore(uint(&lane.banked)?, uint(&lane.released)?);
            f.highest_signed[i] = uint(&lane.signed_amount)?;
            f.pruned_losses[i] = uint(&lane.pruned)?;
            f.violation[i] = lane
                .violation
                .as_deref()
                .map(decode_kernel)
                .transpose()?
                .map(Box::new);
        }

        // Rows arrive in unsigned cumulative order within each payment lane.
        let works = query_file!("queries/channel_work.sql", book)
            .fetch_all(&mut *tx)
            .await?;
        tx.commit().await?;
        if works.len() as i64 != row.works {
            return Err(BAD.into());
        }
        let mut signed = [0u64; 2];
        for w in works {
            let work = Digest::from_bytes(fixed(&w.work)?);
            let auth: WorkAuthorization = decode_kernel(&w.authorization)?;
            let payer = auth.worker.other();
            let i = payer.index();
            if w.side != side as i64
                || w.payer != payer as i64
                || uint(&w.nonce)? != auth.proposal_nonce
                || auth.proposal_nonce == 0
                || auth.proposal_nonce > state.book.proposal_nonce_high_water(payer)
            {
                return Err(BAD.into());
            }
            if w.pending != 0 && state.book.pending_proposal.replace(work).is_some() {
                return Err(BAD.into());
            }
            if let Some(tree) = w.tree {
                let tree = hellas_rpc::protocol::content::decode_reference(&tree).ok_or(BAD)?;
                if !auth.retention.should_retain() {
                    return Err(BAD.into());
                }
                f.retained_roots.insert(work, tree);
            }
            if let Some(evidence) = w.witness {
                let witness: SignedWorkResult = decode_kernel(&evidence)?;
                if witness.result.work_id != work {
                    return Err(BAD.into());
                }
                f.result_witnesses.insert(work, witness);
            }
            let phase = JobPhase::from_code(w.phase.try_into().map_err(|_| BAD)?)?;
            let selection = w
                .selection
                .as_deref()
                .map(|s| decode(s, take_selection))
                .transpose()?;
            let payer_signature = Sig::from_bytes(fixed(&w.payer_signature)?);
            let worker_signature = w
                .worker_signature
                .as_deref()
                .map(fixed)
                .transpose()?
                .map(Sig::from_bytes);
            if let Some(terminal) = w.terminal {
                let outcome = decode(&terminal, take_outcome)?;
                if let TerminalOutcome::Certified {
                    certificate,
                    binding,
                    signed_result,
                    ..
                } = &outcome
                {
                    let cumulative = uint(w.cumulative.as_deref().ok_or(BAD)?)?;
                    let previous = cumulative.checked_sub(auth.price).ok_or(BAD)?;
                    if previous < signed[i]
                        || (previous != signed[i]
                            && f.settlement.is_none()
                            && cumulative > state.ledger[i].credited_cumulative())
                        || certificate.cumulative != cumulative
                    {
                        return Err(BAD.into());
                    }
                    crate::model::work::validate_payment(
                        channel,
                        previous,
                        &auth,
                        &signed_result.0,
                        binding,
                        certificate,
                    )
                    .map_err(ChannelStateError::from)?;
                    signed[i] = cumulative;
                } else if w.cumulative.is_some() {
                    return Err(BAD.into());
                }
                state.book.terminals.insert(
                    work,
                    JobTerminal {
                        work_id: work,
                        phase,
                        outcome,
                        proposal: Box::new(ArchivedProposal {
                            selection,
                            authorization: auth,
                            payer_signature,
                            worker_signature,
                        }),
                    },
                );
            } else {
                let result = match (w.result, w.result_signature) {
                    (Some(bytes), Some(sig)) => {
                        Some((decode_kernel(&bytes)?, Sig::from_bytes(fixed(&sig)?)))
                    }
                    (None, None) => None,
                    _ => return Err(BAD.into()),
                };
                state.book.jobs.insert(
                    work,
                    JobState {
                        work_id: work,
                        phase,
                        selection,
                        authorization: auth,
                        client_signature: payer_signature,
                        provider_signature: worker_signature,
                        result,
                        prepared_input: bytes::Bytes::new(),
                        transcript: bytes::Bytes::new(),
                    },
                );
            }
        }
        if signed != f.highest_signed
            || f.retained_roots.len() as i64 != row.roots
            || f.result_witnesses.len() as i64 != row.witnesses
        {
            return Err(BAD.into());
        }
        state.revalidate(verifier)?;
        state.mark_interrupted();
        Ok(Some((state, generation)))
    }
}

#[cfg(test)]
#[tokio::test]
async fn a_damaged_sibling_blocks_discovery_but_not_settlement_of_a_sound_book() {
    use crate::test_support::{alter_paid_facts, channel as fx};
    use crate::work_store::SetupRecord;
    use hellas_kernel::Secp256k1Verifier;
    let dir = tempfile::tempdir().unwrap();
    let root = StoreLocation::for_test(dir.path());
    let verifier = Secp256k1Verifier::new();
    let edge = fx::setup_offer().edge();
    let mut setup = fx::open_setup_store(&root, fx::network(), edge, Side::B).await;
    for record in fx::provider_setup_records()
        .into_iter()
        .chain([SetupRecord::Complete {
            edge,
            origin_height: 7,
            origin_payload: [9; 32],
        }])
    {
        setup.commit(record, &verifier).await.unwrap();
    }
    let channel = setup.state().close_descriptor().unwrap().channel().clone();
    let origin = setup.state().origin().unwrap();
    setup.close().await;
    let content = fx::content_store(&root).await;
    ChannelStore::open(
        &root,
        channel.clone(),
        Side::B,
        origin,
        content.clone(),
        &verifier,
    )
    .await
    .unwrap()
    .close()
    .await
    .unwrap();
    alter_paid_facts(&root, "INSERT INTO paid_lane SELECT zeroblob(32), payer, nonce_floor, signed_amount, banked, released, pruned, violation FROM paid_lane").await;
    assert!(
        scan_initialized_channels(&root, fx::network(), Side::B)
            .await
            .is_err()
    );
    let read = || ChannelStore::retained_status(&root, &channel, Side::B, &verifier);
    assert_eq!(read().await.unwrap(), Some((None, 7)));
    for sql in [
        "PRAGMA ignore_check_constraints=ON; UPDATE paid_book SET height=zeroblob(8)",
        "PRAGMA ignore_check_constraints=ON; UPDATE paid_book SET height=origin_height, consumed_height=x'0000000000000008', consumed_payload=payload, live_height=zeroblob(8), live_a=zeroblob(8), live_b=zeroblob(8)",
        "PRAGMA ignore_check_constraints=ON; UPDATE paid_book SET live_height=consumed_height",
        "UPDATE paid_book SET live_height=origin_height; DELETE FROM setup",
    ] {
        alter_paid_facts(&root, sql).await;
        assert!(read().await.is_err(), "{sql}");
    }
    content.close().await;
}

#[cfg(test)]
#[tokio::test]
async fn full_book_reserves_room_for_discharge_in_database_and_wal() {
    use crate::test_support::{channel::checked_job, current};

    let mut job = checked_job().await;
    job.client.pay(job.id, current()).await.unwrap();
    job.client.prepare_close().await.unwrap();
    let mut full = job.client.state().clone();
    let terminal = full.book.terminals.remove(&job.id).unwrap();
    let root = ContentRef::for_bytes(b"input");
    let ceiling = (BOOK_BYTES - DISCHARGE_BYTES) / DUTY_BYTES;

    // Projection size fixture only. Populate every variable slot at once,
    // even those that would be mutually exclusive in a live book.
    full.funding.retained_roots.clear();
    full.funding.result_witnesses.clear();
    for i in 0..ceiling {
        let nonce = u64::MAX - i as u64;
        let id = Digest::hash(&nonce.to_be_bytes());
        let mut t = terminal.clone();
        t.work_id = id;
        t.proposal.authorization.proposal_nonce = nonce;
        t.proposal.selection = Some(FetchSelection {
            terms: root.id(),
            input: root.id(),
            admission: 1,
            product: FetchProduct::Resource {
                operation: 1,
                model: Some(root.id()),
                output_cap: 2,
                request_bytes: 3,
            },
        });
        let TerminalOutcome::Certified {
            certificate,
            signed_result,
            settlement,
            ..
        } = &mut t.outcome
        else {
            unreachable!()
        };
        certificate.cumulative = nonce;
        *settlement = Some(ReceiptSettlement::SettledShort {
            paid: 1,
            shortfall: 2,
        });
        full.funding.retained_roots.insert(id, root);
        full.funding.result_witnesses.insert(
            id,
            SignedWorkResult {
                result: signed_result.0,
                signature: signed_result.1,
            },
        );
        full.book.terminals.insert(id, t);
    }
    full.check_storage_capacity(true).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let location = StoreLocation::for_test(dir.path());
    let mut facts = Facts::open(&location, "capacity", true).await.unwrap();
    crate::work_store::setup::seed_binding(facts.connection().unwrap(), full.channel(), full.side)
        .await
        .unwrap();
    full.save(&mut facts, None).await.unwrap();
    let size = |name| location.join(name).metadata().unwrap().len();
    let bytes = size("paid.sqlite") + size("paid.sqlite-wal");
    assert!(bytes <= (BOOK_BYTES - DISCHARGE_BYTES) as u64, "{bytes}");
    full.book.terminals.insert(job.id, terminal);
    assert!(full.check_storage_capacity(true).is_err());
    full.check_storage_capacity(false).unwrap();
}
