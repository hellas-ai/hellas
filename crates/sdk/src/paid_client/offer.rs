use super::*;
use crate::client_chain::{BlockRate, CertifiedTip};
use futures::{Stream, StreamExt as _};
use hellas_channel::model::acceptance::AcceptanceError;
use hellas_channel::model::offer::{OfferRefusal, SignedPaidOffer, request_digest};
use hellas_channel::work_store::SetupEnd;
use hellas_kernel::{ChannelTerms, Decode as _, Side};
use hellas_rpc::pb::work::{Quote, RequestOfferRequest, request_offer_response::Outcome};
use hellas_wire::{Metadata, StreamTransport};
use iroh::{EndpointAddr, TransportAddr};

#[derive(Clone, Debug)]
pub struct PaidQuote {
    pub policy: ProviderChannelPolicy,
    pub terms: ChannelTerms,
    /// The certified height at which this client last checked the quote.
    pub observed_height: u64,
    /// Mean of the certified block intervals sampled when the quote was checked.
    pub observed_block_ms: Option<u64>,
    pub funding_value: u64,
    input_count: usize,
    funding: QuoteFunding,
    /// Finalized block offsets measured from each job's certified proposal anchor.
    pub deadline_offsets: hellas_kernel::WorkJobDeadlines,
}

#[derive(Clone, Debug)]
enum QuoteFunding {
    /// New funding, under the delegation this client asked for.
    New(hellas_kernel::CoinDelegation),
    /// The terms of a setup this client already funded. Such a quote funds nothing.
    Retained(SetupId),
}

impl PaidQuote {
    /// The setup this quote describes, if this client already funded it.
    pub fn retained_setup(&self) -> Option<SetupId> {
        match self.funding {
            QuoteFunding::Retained(id) => Some(id),
            QuoteFunding::New(_) => None,
        }
    }

    /// This quote, once every check funding makes passes at a certified tip
    /// no older than the one it was checked at. A quote of a retained setup
    /// funds nothing, and one whose terms no longer fit a job before their
    /// horizon is refused, so its holder asks again.
    pub(super) async fn fundable(
        self,
        args: &PaidWorkOptions,
        signer: &Secp256k1Signer,
        owner: hellas_auth::authority::PrincipalId,
        chain: &RemoteLightClient,
        deadline: &mut Deadline,
    ) -> Result<FundableQuote> {
        let QuoteFunding::New(delegation) = self.funding else {
            return Err(PaidClientError::InputMismatch("quote of a retained setup"));
        };
        let limit = at_tip(
            tips(chain, &args.context, deadline.at),
            self.observed_height,
            deadline,
            |tip| std::future::ready(self.fundable_at(args, signer, owner, delegation, &tip)),
        )
        .await?;
        Ok(FundableQuote {
            quote: self,
            delegation,
            limit,
        })
    }

    fn fundable_at(
        &self,
        args: &PaidWorkOptions,
        signer: &Secp256k1Signer,
        owner: hellas_auth::authority::PrincipalId,
        delegation: hellas_kernel::CoinDelegation,
        tip: &CertifiedTip,
    ) -> Result<hellas_kernel::CoinDelegation> {
        check_offer(args, &self.policy, &self.terms)?;
        // An old certificate cannot show that the quote is still unexpired.
        if !tip.recent(args.context.current()) {
            return Err(ChainNotReady::StaleTip.into());
        }
        let height = hellas_kernel::BlockHeight::new(tip.height);
        self.terms
            .validate(height)
            .map_err(|_| PaidClientError::InputMismatch("quote expired before funding"))?;
        let client = self.terms.parties.get(Side::A);
        if client.owner().as_bytes() != owner.as_bytes() || client.signer() != signer.party_key() {
            return Err(PaidClientError::InputMismatch("quote client party"));
        }
        if self
            .terms
            .funding_value(
                Side::A,
                height,
                self.input_count,
                hellas_chain::domain::KERNEL_FEES,
            )
            .ok()
            != Some(self.funding_value)
        {
            return Err(PaidClientError::InputMismatch(
                "funding value changed since quote",
            ));
        }
        accept(
            args,
            &self.policy,
            &self.terms,
            height,
            tip.rate.as_ref().map_err(|e| *e),
            self.funding_value,
        )?;
        if client.payout_delegation() != expected_delegation(self.funding_value, delegation) {
            return Err(PaidClientError::InputMismatch("quote delegation"));
        }
        // Recompute the caller's ceiling even for cached quotes. The wallet
        // checks this before any first signature, independently of the amount
        // the provider actually plans to use as collateral on this channel.
        args.acceptance
            .funding_delegation(signer.party_key(), Some(height))
            .ok_or(PaidClientError::MissingState("funding authority"))
    }
}

/// A quote that funds a new channel at the certified tip it was checked at.
pub(super) struct FundableQuote {
    pub(super) quote: PaidQuote,
    delegation: hellas_kernel::CoinDelegation,
    limit: hellas_kernel::CoinDelegation,
}

struct OfferConnection {
    transport: hellas_wire::iroh::IrohTransport,
}

impl OfferConnection {
    /// Dials the addressed node and refuses any enrollment other than the
    /// addressed one before a request is signed or disclosed.
    async fn open(args: &PaidWorkOptions, endpoint: &Endpoint) -> Result<Self> {
        let trust = args.trust();
        let address = EndpointAddr::from_parts(
            args.provider.node,
            args.provider_addrs.iter().copied().map(TransportAddr::Ip),
        );
        let connection = endpoint
            .connect(
                address,
                hellas_rpc::services::work_setup::WorkSetup::ALPN.as_bytes(),
            )
            .await
            .map_err(|source| PaidClientError::Connect {
                provider: args.provider.node,
                source,
            })?;
        let transport = hellas_wire::iroh::IrohTransport::new(connection);
        hellas_client::confidential_open::<hellas_rpc::services::work_setup::Open>(
            &transport, &trust,
        )
        .await?;
        Ok(Self { transport })
    }

    /// Asks until the provider answers; the open's deadline ends the asking.
    async fn request(
        &self,
        args: &PaidWorkOptions,
        signer: &Secp256k1Signer,
        owner: hellas_auth::authority::PrincipalId,
        delegation: hellas_kernel::CoinDelegation,
        accepted: Option<(&Funding, &ChannelTerms)>,
        deadline: &mut Deadline,
    ) -> Result<Outcome> {
        let mut request = RequestOfferRequest {
            client_principal: owner.as_bytes().to_vec(),
            client_key: signer.party_key().to_bytes().to_vec(),
            client_delegation: hellas_channel::model::work::encode_kernel(&delegation),
            quoted_terms: accepted
                .map(|(_, terms)| hellas_channel::model::work::encode_kernel(terms))
                .unwrap_or_default(),
            funding_coins: accepted
                .map(|(funding, _)| funding)
                .map(|funding| {
                    funding
                        .get(hellas_kernel::Side::A)
                        .iter()
                        .map(|coin| coin.to_bytes().to_vec())
                        .collect()
                })
                .unwrap_or_default(),
            signature: vec![],
        };
        let exporter = self
            .transport
            .context()
            .open_exporter
            .ok_or(PaidClientError::MissingState("offer exporter"))?;
        let digest = request_digest(
            args.config.network(),
            args.provider.enrollment,
            &request,
            &exporter,
        );
        request.signature = signer
            .sign(hellas_kernel::PayloadHash::from_bytes(*digest.as_bytes()))
            .as_bytes()
            .to_vec();
        retry_offer(
            &args.context,
            deadline,
            hellas_channel::work::OBSERVATION_SETUP_POLL,
            || {
                hellas_rpc::call::unary::<_, hellas_rpc::services::work_setup::RequestOffer>(
                    &self.transport,
                    request.clone(),
                    Metadata::new(),
                )
            },
        )
        .await
    }
}

/// Asks again every `poll` while the provider is unavailable, keeping its
/// last cause for the deadline to report: typed when its chain is not ready.
async fn retry_offer<F, R>(
    context: &commonware_runtime::tokio::Context,
    deadline: &mut Deadline,
    poll: Duration,
    mut request: F,
) -> Result<Outcome>
where
    F: FnMut() -> R,
    R: Future<Output = Result<hellas_rpc::pb::work::RequestOfferResponse, hellas_wire::WireStatus>>,
{
    loop {
        match request().await {
            // A block may advance between the provider's coherent proof
            // reads. Retrying this signed request reuses its retained offer.
            Err(status) if status.code() == hellas_wire::WireCode::Unavailable => {
                tracing::debug!(%status, "provider offer temporarily unavailable");
                deadline.waiting = Some(match ChainNotReady::from_status(&status) {
                    Some(reason) => reason.into(),
                    None => PaidClientError::OfferUnavailable { source: status },
                });
                context.sleep(poll).await;
            }
            response => {
                deadline.waiting = None;
                return response
                    .map_err(|status| {
                        hellas_client::ClientError::wire("offer request failed", status)
                    })?
                    .outcome
                    .ok_or(PaidClientError::MissingState("offer response"));
            }
        }
    }
}

pub(super) async fn check_quote(
    args: &PaidWorkOptions,
    quote: &Quote,
    signer: &Secp256k1Signer,
    owner: hellas_auth::authority::PrincipalId,
    delegation: hellas_kernel::CoinDelegation,
    tip: Option<&CertifiedTip>,
) -> Result<PaidQuote> {
    let policy: ProviderChannelPolicy = hellas_rpc::protocol::value::decode_canonical_bounded(
        &quote.provider_channel_policy,
        hellas_authority::model::grant::records::MAX_OFFER_BYTES,
    )
    .map_err(|_| PaidClientError::InputMismatch("quote encoding"))?;
    let terms = ChannelTerms::decode_exact(&quote.channel_terms)
        .map_err(|_| PaidClientError::InputMismatch("quoted terms encoding"))?;
    let observed = hellas_kernel::BlockHeight::new(quote.observed_height);
    terms
        .validate(observed)
        .map_err(|_| PaidClientError::InputMismatch("quoted terms"))?;
    check_offer(args, &policy, &terms)?;
    if terms
        .funding_value(
            Side::A,
            observed,
            quote.input_count as usize,
            hellas_chain::domain::KERNEL_FEES,
        )
        .ok()
        != Some(quote.funding_value)
    {
        return Err(PaidClientError::InputMismatch("quoted funding"));
    }
    let client = terms.parties.get(Side::A);
    if client.owner().as_bytes() != owner.as_bytes() || client.signer() != signer.party_key() {
        return Err(PaidClientError::InputMismatch("quote client party"));
    }
    let rate = tip
        .ok_or(ChainNotReady::MissingBlocks)
        .and_then(|tip| tip.rate.as_ref().map_err(|e| *e));
    let height = tip.map_or(observed, |tip| hellas_kernel::BlockHeight::new(tip.height));
    // Funding checks the same terms again at its own certified tip.
    let fresh =
        if client.payout_delegation() == expected_delegation(quote.funding_value, delegation) {
            accept(args, &policy, &terms, height, rate, quote.funding_value)
        } else {
            Err(PaidClientError::InputMismatch("quote delegation"))
        };
    // A provider quotes a funded channel that has not opened yet under
    // that channel's signed terms: their delegation carries the deposit
    // scope expiry of the original height, and the funding they quote is
    // already spent. Recognize them from this client's own setup journal.
    // Like reopening it, they answer to offer integrity, not to the limits.
    let (funding, deadline_offsets) = match fresh {
        Ok(offsets) => (QuoteFunding::New(delegation), offsets),
        Err(error) => match retained_setup(args, &policy, &terms, owner, signer.party_key()).await?
        {
            Some(id) => (
                QuoteFunding::Retained(id),
                terms
                    .timing
                    .deadlines(
                        hellas_kernel::BlockHeight::new(0),
                        hellas_kernel::BlockHeight::new(u64::MAX),
                    )
                    .ok_or(PaidClientError::InputMismatch("quoted terms"))?,
            ),
            None => return Err(error),
        },
    };
    Ok(PaidQuote {
        policy,
        terms,
        observed_height: height.get(),
        observed_block_ms: rate.ok().map(|rate| rate.mean_ms),
        funding_value: quote.funding_value,
        input_count: quote.input_count as usize,
        funding,
        deadline_offsets,
    })
}

/// The retained setup with exactly these signed terms and policy. Session
/// open, not the quote, decides whether its channel is still live.
async fn retained_setup(
    args: &PaidWorkOptions,
    policy: &ProviderChannelPolicy,
    terms: &ChannelTerms,
    owner: hellas_auth::authority::PrincipalId,
    delegate: hellas_kernel::Key,
) -> Result<Option<SetupId>> {
    let retained = RetainedSetups::lookup(args, owner, delegate).await?;
    Ok(retained
        .setups
        .iter()
        .map(|setup| setup.offer.offer())
        .find(|offer| {
            offer.provider.content_id() == args.provider.enrollment
                && offer.proposal.terms() == terms
                && &offer.policy == policy
        })
        .map(|offer| offer.proposal.setup_id()))
}

/// Holds the complete offered terms to this client's limits, as side A.
fn accept(
    args: &PaidWorkOptions,
    policy: &ProviderChannelPolicy,
    terms: &ChannelTerms,
    now: hellas_kernel::BlockHeight,
    rate: Result<&BlockRate, ChainNotReady>,
    funding_value: u64,
) -> Result<hellas_kernel::WorkJobDeadlines> {
    if let Some(adaptor) = hellas_rpc::FetchContract::legacy_in_policy(&policy.invocation_policy)? {
        return Err(crate::job::JobError::Invalid(format!(
            "the offer's Fetch contract {adaptor} is not this node's {}; nothing was paid",
            hellas_fetch::HTTP_ADAPTOR,
        ))
        .into());
    }
    args.acceptance
        .check(hellas_channel::model::acceptance::Offered {
            terms,
            own: Side::A,
            now,
            block_ms: rate.map(|rate| rate.planning_ms),
            own_funding: funding_value,
            price: policy.fixed_price,
        })
        .map_err(|error| match error {
            AcceptanceError::Refused(refusal) => PaidClientError::TermsRefused(refusal),
            AcceptanceError::ChainNotReady(reason) => reason.into(),
        })
}

/// Offer integrity: the policy belongs to this network, prices within the
/// caller's maximum, and is exactly what the channel terms commit to.
/// A retained channel is reopened under this check alone; the limits apply
/// to fresh funding.
pub(super) fn check_offer(
    args: &PaidWorkOptions,
    policy: &ProviderChannelPolicy,
    terms: &ChannelTerms,
) -> Result<()> {
    if policy.network != args.config.network() {
        return Err(PaidClientError::InputMismatch("quoted network"));
    }
    if policy.fixed_price > args.expected_price {
        return Err(PaidClientError::PriceAbove {
            quoted: policy.fixed_price,
            maximum: args.expected_price,
        });
    }
    policy.invocation_policy.validate()?;
    if policy.fixed_price == 0 {
        return Err(hellas_channel::model::work::PaidWorkError::PolicyZero {
            field: "fixed_price",
        }
        .into());
    }
    if policy.timing != terms.timing
        || policy.payment_terms(terms.parties, terms.horizon, terms.side, terms.fee_payer) != *terms
    {
        return Err(PaidClientError::InputMismatch(
            "policy and channel commitment",
        ));
    }
    if !policy
        .channel_policy
        .admits_price(policy.fixed_price, &terms.side)
    {
        return Err(PaidClientError::InputMismatch("quoted lane limits"));
    }
    Ok(())
}

/// A provider's refusal, read as a typed value.
fn refusal(refused: &hellas_rpc::pb::work::OfferRefused) -> PaidClientError {
    OfferRefusal::from_wire(refused).map_or(
        PaidClientError::InputMismatch("offer refusal"),
        PaidClientError::OfferRefused,
    )
}

/// The payout delegation the client's party must carry: none without
/// funding, otherwise exactly the authority this client asked for.
fn expected_delegation(
    funding_value: u64,
    delegation: hellas_kernel::CoinDelegation,
) -> hellas_kernel::CoinDelegation {
    if funding_value == 0 {
        hellas_kernel::CoinDelegation::None
    } else {
        delegation
    }
}

/// Asks the provider for a quote. The earlier of the caller's deadline and
/// the session's `timeout` (or the chain's recovery bound without one) is the
/// one deadline of the quote; when it passes, the error is what the quote was
/// waiting for.
pub async fn request_paid_quote(
    args: &PaidWorkOptions,
    endpoint: &Endpoint,
    signer: &Secp256k1Signer,
    owner: hellas_auth::authority::PrincipalId,
    caller_deadline: Option<std::time::SystemTime>,
) -> Result<PaidQuote> {
    let inventory =
        funding::verify_inventory(&args.config.chain, owner, signer.party_key(), args.provider);
    request_quote(args, endpoint, signer, owner, caller_deadline, inventory).await
}

impl ClientOwner {
    /// Check once under the owner lock, shared with subsequent session opens.
    pub(crate) async fn request_quote(
        &self,
        args: &PaidWorkOptions,
        endpoint: &Endpoint,
        signer: &Secp256k1Signer,
        deadline: Option<std::time::SystemTime>,
    ) -> Result<PaidQuote> {
        args.check_owner(self, signer)?;
        let inventory = funding::check_inventory(self, args.provider);
        request_quote(
            args,
            endpoint,
            signer,
            self.principal(),
            deadline,
            inventory,
        )
        .await
    }
}

async fn request_quote(
    args: &PaidWorkOptions,
    endpoint: &Endpoint,
    signer: &Secp256k1Signer,
    owner: hellas_auth::authority::PrincipalId,
    caller_deadline: Option<std::time::SystemTime>,
    inventory: impl Future<Output = Result<()>>,
) -> Result<PaidQuote> {
    let deadline = args.deadline(caller_deadline, OBSERVATION_MAX_AGE);
    let mut open = Deadline::new(deadline);
    let result = within(&args.context, Some(deadline), "paid quote", async {
        args.validate()?;
        inventory.await?;
        let chain =
            if args.acceptance.max_deposit > 0 || !args.acceptance.min_response_wait.is_zero() {
                // Quote preparation reads a recent certified tip, as funding does.
                let (chain, _) =
                    crate::client_chain::connect_recent(&args.config, &args.context, deadline, 0)
                        .await?;
                Some(chain)
            } else {
                None
            };
        open.chain = chain.clone();
        Box::pin(quote(
            args,
            endpoint,
            signer,
            owner,
            chain.as_ref(),
            &mut open,
        ))
        .await
    })
    .await;
    open.finish(result)
}

/// One source's share of the remaining quote or funding deadline when
/// alternative routes exist. Gives a stalled or persistently lagging source
/// bounded time so failover completes inside the 15s default quote while still
/// letting brief ordinary lag recover on the current source.
fn quote_source_budget(remaining: Duration) -> Duration {
    const MIN_SHARE: Duration = Duration::from_millis(500);
    const MAX_SHARE: Duration = Duration::from_secs(5);
    (remaining / 3).clamp(MIN_SHARE.min(remaining), MAX_SHARE)
}

/// The certified tip now, then again after each finalized block. The
/// subscription is taken before the first read, so a block finalized while
/// a tip is being judged still wakes the next read.
fn tips<'a>(
    chain: &'a RemoteLightClient,
    context: &'a commonware_runtime::tokio::Context,
    deadline: std::time::SystemTime,
) -> impl Stream<Item = Result<CertifiedTip>> + 'a {
    async_stream::try_stream! {
        let mut blocks = chain.finalized_blocks().await?;
        loop {
            let remaining = deadline
                .duration_since(context.current())
                .unwrap_or(Duration::ZERO);
            let budget = chain
                .has_alternate_validators()
                .then(|| quote_source_budget(remaining));
            let scoped = match budget {
                Some(limit) => chain.with_source_budget(limit),
                None => chain.clone(),
            };
            let tip = match blocks
                .read(|| crate::client_chain::certified_tip(&scoped, context))
                .await
            {
                Ok(tip) => tip.ok_or(ChainNotReady::MissingBlocks),
                Err(error) if crate::client_chain::waiting_for_state(&error) => {
                    Err(ChainNotReady::MissingBlocks)
                }
                Err(error) => Err(error)?,
            };
            let retry_wait = tip.is_err().then_some(budget).flatten();
            yield tip;
            if let Some(wait) = retry_wait {
                let next = tokio::select! {
                    next = blocks.next() => next,
                    () = context.sleep(wait) => Ok(()),
                };
                next?;
            } else {
                blocks.next().await?;
            }
        }
    }
    .map(|read: Result<_, hellas_chain::QueryError>| Ok(read??))
}

/// Judges each tip with `check` until it answers anything but a chain that is
/// not ready yet; a tip below `required` is not ready either. The caller's
/// deadline ends the wait, and reports the last reason through `deadline`.
async fn at_tip<T, F: Future<Output = Result<T>>>(
    tips: impl Stream<Item = Result<CertifiedTip>>,
    required: u64,
    deadline: &mut Deadline,
    mut check: impl FnMut(CertifiedTip) -> F,
) -> Result<T> {
    futures::pin_mut!(tips);
    while let Some(tip) = tips.next().await {
        let result = match tip {
            Ok(tip) if tip.height >= required => check(tip).await,
            Ok(tip) => Err(ChainNotReady::BehindQuote {
                height: tip.height,
                required,
            }
            .into()),
            Err(error) => Err(error),
        };
        match result {
            Err(PaidClientError::ChainNotReady(reason)) => deadline.waiting = Some(reason.into()),
            result => {
                deadline.waiting = None;
                return result;
            }
        }
    }
    Err(hellas_chain::QueryError::ChannelClosed.into())
}

pub(super) async fn quote(
    args: &PaidWorkOptions,
    endpoint: &Endpoint,
    signer: &Secp256k1Signer,
    owner: hellas_auth::authority::PrincipalId,
    chain: Option<&RemoteLightClient>,
    deadline: &mut Deadline,
) -> Result<PaidQuote> {
    // A deposit scope is bounded by a certified height read before the quote.
    let height = match chain {
        Some(chain) if args.acceptance.max_deposit > 0 => Some(
            at_tip(
                tips(chain, &args.context, deadline.at),
                0,
                deadline,
                |tip| std::future::ready(Ok(hellas_kernel::BlockHeight::new(tip.height))),
            )
            .await?,
        ),
        _ => None,
    };
    let delegation = args
        .acceptance
        .funding_delegation(signer.party_key(), height)
        .ok_or(PaidClientError::MissingState(
            "a certified height to bound the deposit scope",
        ))?;
    // The authorized output may have a shorter remaining scope than today's
    // maximum. Ask for the original delegation and recheck all quoted limits.
    let delegation = crate::client_owner::pending_delegation(
        &args.config.chain,
        owner,
        signer.party_key(),
        args.provider.node,
        height.map(hellas_kernel::BlockHeight::get),
    )
    .await?
    .unwrap_or(delegation);
    let connection = OfferConnection::open(args, endpoint).await?;
    match connection
        .request(args, signer, owner, delegation, None, deadline)
        .await?
    {
        Outcome::Quote(quote) => {
            if let Some(chain) = chain {
                let quote = &quote;
                at_tip(
                    tips(chain, &args.context, deadline.at),
                    quote.observed_height,
                    deadline,
                    |tip| async move {
                        check_quote(args, quote, signer, owner, delegation, Some(&tip)).await
                    },
                )
                .await
            } else {
                check_quote(args, &quote, signer, owner, delegation, None).await
            }
        }
        Outcome::Refused(refused) => Err(refusal(&refused)),
        _ => Err(PaidClientError::InputMismatch("expected quote")),
    }
}

#[expect(clippy::too_many_arguments, reason = "the one funding boundary")]
pub(super) async fn fund_offer(
    args: &PaidWorkOptions,
    endpoint: &Endpoint,
    signer: &Secp256k1Signer,
    owner: &crate::client_owner::ClientOwner,
    chain: &RemoteLightClient,
    FundableQuote {
        quote,
        delegation,
        limit,
    }: FundableQuote,
    controls: crate::client_owner::FundingControls<'_, '_>,
    deadline: &mut Deadline,
) -> Result<SignedPaidOffer> {
    let principal = owner.principal();
    let funding = within(&args.context, Some(deadline.at), "owner funding", async {
        Ok(Box::pin(owner.fund_scoped(
            chain,
            args.provider.node,
            quote.funding_value,
            quote.terms.parties.get(Side::A).payout_delegation(),
            limit,
            controls,
        ))
        .await?)
    })
    .await?;
    let connection = OfferConnection::open(args, endpoint).await?;
    // A verified funding coin can be visible to this client's validators
    // before the provider's finalized view reaches it, so a funding refusal
    // asks again at each new block. The exact signed request is reused; this
    // cannot create another funding signature or a work proposal.
    let mut blocks = chain.finalized_blocks().await?;
    let offer = loop {
        match connection
            .request(
                args,
                signer,
                principal,
                delegation,
                Some((&funding, &quote.terms)),
                deadline,
            )
            .await?
        {
            Outcome::Granted(granted) => break SignedPaidOffer::decode(&granted.offer)?,
            Outcome::Refused(refused) => match refusal(&refused) {
                PaidClientError::OfferRefused(OfferRefusal::NeedsFunding { required }) => {
                    deadline.waiting = Some(PaidClientError::FundingTimeout { required });
                    blocks.next().await?;
                }
                error => return Err(error),
            },
            _ => return Err(PaidClientError::InputMismatch("expected funded offer")),
        }
    };
    if offer.offer().proposal.funding().get(hellas_kernel::Side::A)
        != funding.get(hellas_kernel::Side::A)
    {
        return Err(PaidClientError::InputMismatch("approved payment funding"));
    }
    if offer.offer().provider.content_id() != args.provider.enrollment {
        return Err(PaidClientError::InputMismatch(
            "approved provider enrollment",
        ));
    }
    if offer.offer().policy != quote.policy {
        return Err(PaidClientError::InputMismatch("quoted policy"));
    }
    if offer.offer().proposal.terms() != &quote.terms {
        return Err(PaidClientError::InputMismatch("quoted channel terms"));
    }
    Ok(offer)
}

/// One retained client setup addressed to the requested provider, opened
/// from its own journal.
struct RetainedSetup {
    store: SetupStore,
    offer: SignedPaidOffer,
    floor: u64,
}

/// Open setup journals retained through source selection, so the floor and
/// selected offer come from the same discovery and journal locks.
pub(crate) struct RetainedSetups {
    setups: Vec<RetainedSetup>,
    /// Maximum finalized height of a verified close or expired offer.
    settled_floor: u64,
    provider: hellas_client::ProviderAddress,
}

impl RetainedSetups {
    pub(super) async fn lookup(
        args: &PaidWorkOptions,
        owner: hellas_auth::authority::PrincipalId,
        delegate: hellas_kernel::Key,
    ) -> Result<Self> {
        let mut setups = Vec::new();
        let chain = &args.config.chain;
        let (active, floor) =
            crate::client_owner::active_duties(chain, owner, delegate, args.provider).await?;
        // A lost wallet cannot make a provider with existing setup books
        // eligible for fresh funding. Cold recovery checks both inventories.
        if active.is_empty()
            && floor.is_none()
            && !funding::setup_ids(&args.journal_root(), chain.network())
                .await?
                .is_empty()
        {
            return Err(PaidClientError::InputMismatch(
                "settlement client identity or wallet setup duty",
            ));
        }
        let mut settled_floor = floor.unwrap_or(0);
        for duty in active {
            let store = funding::open_duty(chain, &duty).await?;
            if matches!(store.state().end(), Some(SetupEnd::Faulted(_)))
                || (matches!(store.state().end(), Some(SetupEnd::Aborted(_)))
                    && duty.reservation.is_none())
            {
                continue;
            }
            if let Some((_, signed)) = store.state().offer() {
                check_client_party(&signed.offer().proposal, owner, delegate)?;
            }
            let mut floor = store.state().observed_height().unwrap_or(0);
            match funding::reconcile(chain, &duty, store.state()).await {
                Ok(funding::Cursor::Settled(cursor)) => {
                    settled_floor = settled_floor.max(cursor);
                    continue;
                }
                // A live writer leaves settlement unknown. Keep this setup
                // until the chain shows whether its channel is still open.
                Err(PaidClientError::JournalBusy { .. }) => {}
                Ok(funding::Cursor::Active(cursor)) => floor = floor.max(cursor),
                Err(error) => return Err(error),
            }
            let offer = store
                .state()
                .offer()
                .map(|(_, offer)| offer.clone())
                .or(duty.pending)
                .ok_or(PaidClientError::MissingState("client offer"))?;
            setups.push(RetainedSetup {
                store,
                offer,
                floor,
            });
        }
        Ok(Self {
            setups,
            settled_floor,
            provider: args.provider,
        })
    }

    /// `None` when no setup is retained.
    pub(crate) fn floor(&self) -> Option<u64> {
        self.setups.iter().map(|entry| entry.floor).max()
    }

    /// Maximum settled channel cursor or certified expiry for this provider.
    pub(crate) fn settled_floor(&self) -> u64 {
        self.settled_floor
    }

    pub(crate) async fn select(
        self,
        chain: &WorkBlocks<RemoteLightClient>,
        owner: &ClientOwner,
        reconnect_floor: &mut u64,
    ) -> Result<Option<(SetupStore, SignedPaidOffer)>> {
        let provider = self.provider;
        let mut retained = None;
        let mut blocks = chain.client().watch_finalized();
        for RetainedSetup {
            store,
            offer,
            floor,
        } in self.setups
        {
            let chain = chain.clone().with_min_height(floor);
            if store.state().end() != Some(SetupEnd::Complete) {
                // An offer staged before the first setup write has no bundle
                // in the book. The signed offer still identifies its coins.
                let proposal = &offer.offer().proposal;
                let snapshot = crate::client_chain::read_applied(&mut blocks, || {
                    chain.work_channel_snapshot(WorkChannelQuery {
                        edge: proposal.edge(),
                        funding: proposal.funding().get(Side::A).iter().copied().collect(),
                    })
                })
                .await?;
                if snapshot.block().height >= proposal.terms().horizon.get()
                    && snapshot.edge().is_none()
                {
                    owner.expire(provider, &offer, &snapshot).await?;
                    *reconnect_floor = (*reconnect_floor).max(snapshot.block().height);
                    continue;
                }
                if let Some(SetupEnd::Aborted(reason)) = store.state().end() {
                    return Err(PaidClientError::SetupEnded(SetupProgress::Aborted(reason)));
                }
            }
            if let Some(origin) = store.state().origin() {
                let snapshot = crate::client_chain::read_applied(&mut blocks, || {
                    chain.work_channel_snapshot(WorkChannelQuery {
                        edge: origin.edge,
                        funding: Default::default(),
                    })
                })
                .await?;
                if snapshot.edge().is_none() {
                    continue;
                }
            }
            if offer.offer().provider.content_id() != provider.enrollment {
                return Err(PaidClientError::RetainedEnrollment(provider));
            }
            if retained.is_some() {
                return Err(PaidClientError::AmbiguousRecovery);
            }
            retained = Some((store, offer));
        }
        Ok(retained)
    }
}

#[cfg(test)]
mod retry_tests {
    use super::*;
    use hellas_rpc::pb::work::{OfferRefusalCode, RequestOfferResponse};
    use hellas_wire::{WireCode, WireStatus};

    #[tokio::test]
    async fn a_paid_open_on_a_stalled_young_chain_reports_the_rate_at_its_deadline() {
        let at = std::time::UNIX_EPOCH;
        let mut open = Deadline::new(at);
        let reason = ChainNotReady::TooYoung { height: 2 };
        let tips = futures::stream::once(std::future::ready(Ok(CertifiedTip {
            height: 2,
            certified_at_ms: 0,
            rate: Err(reason),
        })))
        .chain(futures::stream::pending());
        let mut reads = 0;
        let result = within(
            &hellas_channel::test_support::context(),
            Some(at),
            "paid open",
            at_tip(tips, 2, &mut open, |tip| {
                reads += 1;
                std::future::ready(tip.rate.map(|_| ()).map_err(Into::into))
            }),
        )
        .await;
        assert_eq!(reads, 1);
        assert!(
            matches!(open.finish(result), Err(PaidClientError::ChainNotReady(actual)) if actual == reason)
        );
    }

    #[tokio::test]
    async fn unavailable_deadline_preserves_the_last_provider_cause() {
        let context = hellas_channel::test_support::context();
        let mut calls = 0;
        // Already past: the first refusal is followed only by the deadline.
        let at = std::time::UNIX_EPOCH;
        let mut open = Deadline::new(at);
        let result = within(
            &context,
            Some(at),
            "paid quote",
            retry_offer(&context, &mut open, Duration::from_secs(3600), || {
                calls += 1;
                std::future::ready(Err(WireStatus::new(
                    WireCode::Unavailable,
                    "chain node is catching up",
                )))
            }),
        )
        .await;
        let error = open.finish(result).unwrap_err();
        assert_eq!(calls, 1);
        let PaidClientError::OfferUnavailable { source } = error else {
            panic!("{error}")
        };
        assert_eq!(source.code(), WireCode::Unavailable);
        assert!(source.to_string().contains("chain node is catching up"));
    }

    /// `refusal` answers the second call, after one unavailable provider.
    async fn assert_ends_retry(refusal: OfferRefusal, code: OfferRefusalCode) {
        let mut calls = 0;
        let context = hellas_channel::test_support::context();
        let outcome = retry_offer(
            &context,
            &mut Deadline::new(context.current() + Duration::from_secs(3600)),
            Duration::ZERO,
            || {
                calls += 1;
                std::future::ready(if calls == 1 {
                    Err(WireStatus::new(WireCode::Unavailable, "initializing"))
                } else {
                    Ok(RequestOfferResponse {
                        outcome: Some(Outcome::Refused(refusal.to_wire().unwrap())),
                    })
                })
            },
        )
        .await
        .unwrap();
        assert_eq!(calls, 2);
        assert!(matches!(outcome, Outcome::Refused(refused) if refused.code == code as i32));
    }

    #[tokio::test]
    async fn a_funding_refusal_ends_the_unavailable_retry() {
        assert_ends_retry(
            OfferRefusal::NeedsFunding { required: 401 },
            OfferRefusalCode::NeedsFunding,
        )
        .await;
    }

    #[tokio::test]
    async fn retry_returns_a_response_when_the_provider_becomes_available() {
        assert_ends_retry(
            OfferRefusal::NoFundingAvailable { required: 0 },
            OfferRefusalCode::NoFundingAvailable,
        )
        .await;
    }

    #[test]
    fn quote_source_budget_leaves_room_for_failover_inside_quote_deadline() {
        let s = Duration::from_secs;
        let ms = Duration::from_millis;
        assert_eq!(quote_source_budget(OBSERVATION_MAX_AGE), s(5));
        assert_eq!(quote_source_budget(s(9)), s(3));
        assert_eq!(quote_source_budget(s(1)), ms(500));
        assert_eq!(quote_source_budget(ms(200)), ms(200));
    }
}
