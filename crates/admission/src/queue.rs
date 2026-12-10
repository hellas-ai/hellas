use super::{reservation::Expanded, *};

/// One FIFO entry per work id. Queue depth counts the preferred candidate
/// among assignments that can still admit before the deadline, including shared scopes.
/// Depth is enforced only where the preferred assignment fails.
/// Alternatives take no queue slots. When any candidate opens, the oldest
/// eligible waiter has priority there, including over immediate arrivals.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Queue(Vec<Ask>);
impl Queue {
    /// Refresh a queued catalog or deadline for the same work id in place.
    /// The durable owner authenticates the immutable work and its terms.
    pub fn enter(&mut self, ask: Ask) {
        if let Some(waiter) = self.0.iter_mut().find(|w| w.id == ask.id) {
            *waiter = ask;
        } else {
            self.0.push(ask);
        }
    }
    /// For a waiter that leaves; never for an admitted hold.
    pub fn withdraw(&mut self, id: HoldId) {
        self.0.retain(|w| w.id != id);
    }
    pub fn waiters(&self) -> &[Ask] {
        &self.0
    }
    pub(super) fn full_scope(
        &self,
        book: &Book,
        ask: &Ask,
        now: Millis,
        failed: &[Failure],
    ) -> Option<Key> {
        let mut depths = BTreeMap::new();
        for waiter in self.waiters().iter().filter(|w| {
            w.id != ask.id && w.deadline.is_none_or(|t| now <= t) && !book.holds.contains_key(&w.id)
        }) {
            if let Some(preferred) = waiter.preferred_scopes(book, now) {
                for key in preferred.reservation.path {
                    *depths.entry(key).or_insert(0usize) += 1;
                }
            }
        }
        failed.iter().map(|f| f.at).find(|key| {
            depths.get(key).copied().unwrap_or(0) >= usize::from(book.nodes[key].spec.queue)
        })
    }
}

#[derive(Clone, Default)]
pub(super) struct Claims {
    scopes: BTreeMap<Key, [Charge; 2]>,
}

impl Claims {
    fn add(&mut self, assignment: &Expanded, fixed: bool) {
        for (key, debit) in assignment.reservation.debits() {
            let totals = self.scopes.entry(key).or_default();
            let charge = &mut totals[usize::from(fixed || assignment.owners[&key])];
            for (sum, quantity) in charge.0.iter_mut().zip(debit.reserved.0) {
                *sum = sum.saturating_add(quantity);
            }
        }
    }

    pub(super) fn get(&self, key: Key, meter: Meter, owners_only: bool) -> u64 {
        self.scopes.get(&key).map_or(0, |[ordinary, owners]| {
            let owned = owners.get(meter);
            if owners_only {
                owned
            } else {
                ordinary.get(meter).saturating_add(owned)
            }
        })
    }
}

struct Waiting {
    id: HoldId,
    deadline: Option<Millis>,
    candidates: Vec<(usize, Expanded)>,
}

impl Waiting {
    fn new(book: &Book, ask: &Ask, now: Millis) -> Option<Self> {
        if ask.deadline.is_some_and(|t| t < now) || book.hold(ask.id).is_some() {
            return None;
        }
        let mut candidates = Vec::new();
        for (index, candidate) in ask.candidates().enumerate() {
            match candidate.expand(book) {
                Ok(assignment) => candidates.push((index, assignment)),
                Err(r) if r.why == Why::UnknownKey => {}
                // An invalid assignment ends the search, as in decide.
                Err(_) => break,
            }
        }
        Some(Self {
            id: ask.id,
            deadline: ask.deadline,
            candidates,
        })
    }
}

impl Queue {
    /// Project FIFO assignments without changing the book. When an owner
    /// displaces a claim, fix that owner's assignment and let earlier work
    /// choose again before offering its alternative capacity to newcomers.
    pub(super) fn plan(&self, book: &Book, ask: &Ask, now: Millis) -> Result<usize, Claims> {
        let mut fixed = Claims::default();
        if self.0.is_empty() {
            return Err(fixed);
        }
        let mut pending = Vec::new();
        let mut queued = false;
        for entry in &self.0 {
            let entry = if entry.id == ask.id {
                queued = true;
                ask
            } else {
                entry
            };
            pending.extend(Waiting::new(book, entry, now));
        }
        if !queued {
            pending.extend(Waiting::new(book, ask, now));
        }
        loop {
            let mut earlier = fixed.clone();
            let mut decision = Err(fixed.clone());
            let mut promotion: Option<(usize, usize)> = None;
            for (place, entry) in pending.iter().enumerate() {
                let mut preferred = None;
                let choice = entry.candidates.iter().position(|(_, candidate)| {
                    let failed =
                        failures(book, candidate, now, |k, m, owner| earlier.get(k, m, owner));
                    if preferred.is_none() && may_wait(&failed, entry.deadline) {
                        preferred = Some(candidate);
                    }
                    failed.is_empty()
                });
                let Some(choice) = choice else {
                    if entry.id == ask.id {
                        decision = Err(earlier.clone());
                    }
                    if let Some(preferred) = preferred {
                        earlier.add(preferred, false);
                    }
                    continue;
                };
                let assignment = &entry.candidates[choice].1;
                let fits_after = |claims: &Claims| {
                    failures(book, assignment, now, |k, m, _| claims.get(k, m, false)).is_empty()
                };
                // Independent promotions follow arrival order. A later owner
                // can challenge the incumbent if their two assignments conflict.
                if assignment.owners.values().any(|&owner| owner)
                    && !fits_after(&earlier)
                    && promotion.is_none_or(|(place, choice)| {
                        let mut incumbent = fixed.clone();
                        incumbent.add(&pending[place].candidates[choice].1, false);
                        !fits_after(&incumbent)
                    })
                {
                    promotion = Some((place, choice));
                }
                if entry.id == ask.id {
                    decision = Ok(entry.candidates[choice].0);
                }
                earlier.add(assignment, false);
            }
            if let Some((place, choice)) = promotion {
                let mut entry = pending.remove(place);
                let (index, assignment) = entry.candidates.swap_remove(choice);
                if entry.id == ask.id {
                    return Ok(index);
                }
                fixed.add(&assignment, true);
            } else {
                return decision;
            }
        }
    }
}
