//! Atomic payment channel opening and recovery.
use std::collections::BTreeSet;

use hellas_kernel::{ChannelRecord, CoinId, Edge, EdgeId, SigVerifier};

use crate::model::setup::ObservedChannel;
use crate::work_close::{BlockSourceError, TxSink, observe};
use crate::work_store::decision::{self, SetupAction};
use crate::work_store::{
    ChannelStore, ObservedSetup, SetupAbort, SetupFault, SetupOrigin, SetupState, SetupStore,
    WorkStoreError,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetupQuery {
    pub edge: EdgeId,
    pub funding: BTreeSet<CoinId>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalizedSetup {
    pub query: SetupQuery,
    pub height: u64,
    pub certified_at_ms: u64,
    pub payload: [u8; 32],
    pub payment: Option<Edge>,
    pub record: Option<ChannelRecord>,
    pub live_funding: BTreeSet<CoinId>,
}

impl FinalizedSetup {
    pub fn observed(&self) -> ObservedSetup<'_> {
        ObservedSetup {
            height: self.height,
            payment: self.payment.as_ref(),
            live_funding: &self.live_funding,
        }
    }
    pub fn observed_channel(&self) -> ObservedChannel<'_> {
        ObservedChannel {
            height: self.height,
            certified_at_ms: self.certified_at_ms,
            payload: self.payload,
            payment: self.payment.as_ref(),
            record: self.record.as_ref(),
            settlement: None,
        }
    }
}

/// How far one step of the driver got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetupProgress {
    /// The channel edge is live, the journal records
    /// where this endpoint first saw it, and the channel is mounted at
    /// that origin in [`SetupAdvance::mounted`].
    Complete(SetupOrigin),
    /// A retained Open was journaled and handed to consensus. It is not
    /// included until a read shows it.
    Submitted {
        /// What the node did with the transaction.
        outcome: hellas_rpc::SubmitTxOutcome,
    },
    /// Nothing for this endpoint to do: the other party has not
    /// produced the next revision, or the transaction being waited on
    /// is not this endpoint's to send.
    AwaitingCounterparty,
    /// The read answers a question this journal no longer asks, and
    /// nothing was decided from it.
    AwaitingFinalizedState,
    /// Setup stopped with the provider's coins unspent, and the journal
    /// records it.
    Aborted(SetupAbort),
    /// Setup stopped in a state no automatic step can leave, and the
    /// journal records it.
    Faulted(SetupFault),
}

/// One step of the driver, and the channel that step mounted.
///
/// The channel is handed over rather than described, because a
/// description is something a caller has to act on and every caller
/// would act on it the same way. [`ChannelStore`] is also exclusive —
/// its journal is held for as long as the value lives — so handing it
/// back is the only way to give a caller the mount this step made
/// rather than a second one beside it.
#[derive(Debug)]
pub struct SetupAdvance {
    /// How far this step got.
    pub progress: SetupProgress,
    /// The channel journal this step opened, on every step that opens
    /// one.
    pub mounted: Option<ChannelStore>,
}

impl SetupAdvance {
    /// A step that opened no channel.
    const fn bare(progress: SetupProgress) -> Self {
        Self {
            progress,
            mounted: None,
        }
    }
}

/// Where a setup step reaches one endpoint's journal.
///
/// A caller that owns its store lends it directly; a service asynchronously
/// acquires its endpoint lock. Release the borrow before waiting on a
/// transaction sink. Only journal I/O may await under it.
pub trait SetupChannel {
    /// Borrows this setup's journal until the returned guard is dropped.
    ///
    /// # Errors
    ///
    /// [`SetupDriveError::Busy`] when the journal cannot be reached at
    /// all, which is the only thing an implementation may decide here.
    fn store(
        &mut self,
    ) -> impl core::future::Future<
        Output = Result<impl core::ops::DerefMut<Target = SetupStore> + Send, SetupDriveError>,
    > + Send;
}

impl SetupChannel for SetupStore {
    async fn store(
        &mut self,
    ) -> Result<impl core::ops::DerefMut<Target = Self> + Send, SetupDriveError> {
        Ok(self)
    }
}

/// Why one step of the driver did not finish.
#[derive(Debug, thiserror::Error)]
pub enum SetupDriveError {
    /// This setup already has a driver, or a handler panicked while
    /// holding its journal. Nothing was decided and nothing was written.
    #[error("this setup journal is already being driven")]
    Busy,
    /// The transaction sink failed.
    #[error(transparent)]
    Source(#[from] BlockSourceError),
    /// A step could not be made durable, or the journal refused it.
    #[error(transparent)]
    Store(#[from] WorkStoreError),
    #[error("the channel open is missing")]
    NothingRetained,
    /// An executable authorization escaped without its recovery descriptor.
    #[error("the setup journal has no armed close descriptor")]
    CloseNotArmed,
}

/// Returns what to read for this setup, once it names a edge.
///
/// The coins come from [`SetupState::funding_coins`], which derives them
/// from the retained transactions. A caller cannot ask about a coin set
/// the signed bytes do not name, and the preflight cannot be run against
/// a convenient one.
#[must_use]
pub fn setup_query(state: &SetupState) -> Option<SetupQuery> {
    Some(SetupQuery {
        edge: state.edge()?,
        funding: state.funding_coins(),
    })
}

/// Takes one step of the setup this journal holds, decided from `read`.
///
/// One step, not a loop: nothing in this crate has a clock, and the
/// caller that does reads the chain again and comes back.
/// [`SetupProgress`] says whether to, the terminal values are the ways a
/// setup ends, and [`SetupAdvance::mounted`] is the channel when the step
/// opened one.
///
/// Called on either endpoint. There is no role argument, because
/// `decide` reads the role out of the journal and answers a client with
/// [`SetupDecision::AwaitingCounterparty`] for every step that is the
/// provider's to take.
///
/// # Errors
///
/// [`SetupDriveError::Source`] when the sink fails,
/// [`SetupDriveError::Store`] when a record is refused or cannot be made
/// durable, and [`SetupDriveError::Busy`] when the journal cannot be
/// reached at all.
pub fn advance_setup<'a, C, T, V>(
    read: &'a FinalizedSetup,
    sink: &'a T,
    channel: &'a mut C,
    verifier: &'a V,
    now: std::time::SystemTime,
) -> impl std::future::Future<Output = Result<SetupAdvance, SetupDriveError>> + 'a
where
    C: SetupChannel,
    T: TxSink + ?Sized,
    V: SigVerifier,
{
    // Construct the driver outside its caller's poll frame. Its bounded
    // kernel witnesses and journal futures are too large to compose inline.
    Box::pin(advance_setup_inner(read, sink, channel, verifier, now))
}

async fn advance_setup_inner<C, T, V>(
    read: &FinalizedSetup,
    sink: &T,
    channel: &mut C,
    verifier: &V,
    now: std::time::SystemTime,
) -> Result<SetupAdvance, SetupDriveError>
where
    C: SetupChannel,
    T: TxSink + ?Sized,
    V: SigVerifier,
{
    // Compare, decide and commit under one borrow. Reacquiring after
    // deciding could commit against a revision this read never observed:
    // a revision the handshake commits while the read was in flight makes
    // the signed Open executable, and its funding coins would read as
    // absent — as spent — in an answer that never asked about them.
    let mut store = channel.store().await?;
    store.check_authority()?;
    let (records, action) = decision::advance_setup(store.state(), read, verifier)?;
    #[cfg(feature = "test-support")]
    let newly_completed = !records.is_empty();
    for record in records {
        store.commit(record, verifier).await?;
    }
    match action {
        SetupAction::Submit(tx) => {
            drop(store);
            let outcome = sink.submit(*tx).await?;
            Ok(SetupAdvance::bare(SetupProgress::Submitted { outcome }))
        }
        SetupAction::Mount(origin) => {
            #[cfg(feature = "test-support")]
            if newly_completed && store.side() == hellas_kernel::Side::A {
                crate::test_support::funding_step("setup");
            }
            let channel = mount(&store, verifier, origin, read, now).await?;
            Ok(SetupAdvance {
                progress: SetupProgress::Complete(origin),
                mounted: Some(channel),
            })
        }
        SetupAction::Progress(progress) => Ok(SetupAdvance::bare(progress)),
    }
}

/// Opens the exclusive channel journal while the setup journal is
/// borrowed, and applies `read` to it as the channel's first
/// observation.
///
/// A contest started in the Open's own block, or before this endpoint
/// first looked, is in that read's pending-close slot, so it is seen
/// here rather than missed. Construct the large future behind a heap
/// boundary, so setup steps do not carry journal-opening temporaries on
/// their poll stack.
fn mount<'a, V: SigVerifier>(
    store: &'a SetupStore,
    verifier: &'a V,
    origin: SetupOrigin,
    read: &'a FinalizedSetup,
    now: std::time::SystemTime,
) -> impl std::future::Future<Output = Result<ChannelStore, SetupDriveError>> + 'a {
    Box::pin(async move {
        let descriptor = store
            .state()
            .close_descriptor()
            .ok_or(SetupDriveError::CloseNotArmed)?;
        let mut channel = ChannelStore::open(
            store.root(),
            descriptor.channel().clone(),
            store.side(),
            origin,
            store.content_store()?,
            verifier,
        )
        .await?;
        let observed = read.observed_channel();
        // A channel consumed while this endpoint was away mounts frozen; its
        // watcher then recovers the Close from the blocks it missed.
        if observed.payment.is_some() {
            observe(&mut channel, &observed, verifier, now).await?;
        } else {
            crate::work_close::observe_absence(&mut channel, origin.edge, &observed, verifier)
                .await?;
        }
        Ok(channel)
    })
}
