use super::{reservation::Expanded, *};

/// One FIFO entry per work id. Queue depth counts the preferred candidate
/// (the binding or first rendezvous target) and every shared scope once.
/// Alternatives take no queue slots. When any candidate opens, the oldest
/// eligible waiter has priority there, including over immediate arrivals.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Queue(Vec<Ask>);
impl Queue {
    /// A re-ask keeps its existing place.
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
    pub(super) fn full_scope(&self, book: &Book, ask: &Ask, now: Millis) -> Option<Key> {
        let scopes = ask.preferred_scopes(book)?;
        let mut depths = BTreeMap::new();
        for waiter in self.waiters().iter().filter(|w| {
            w.id != ask.id && w.deadline.is_none_or(|t| now <= t) && !book.holds.contains_key(&w.id)
        }) {
            if let Some(preferred) = waiter.preferred_scopes(book) {
                for key in preferred.reservation.path {
                    *depths.entry(key).or_insert(0usize) += 1;
                }
            }
        }
        scopes.reservation.path.into_iter().find(|key| {
            depths.get(key).copied().unwrap_or(0) >= usize::from(book.nodes[key].spec.queue)
        })
    }
}

#[derive(Default)]
pub(super) struct Claims {
    scopes: BTreeMap<Key, [Charge; 2]>,
}

impl Claims {
    fn add(&mut self, assignment: &Expanded) {
        for (key, debit) in assignment.reservation.debits() {
            let totals = self.scopes.entry(key).or_default();
            let charge = &mut totals[usize::from(assignment.owners[&key])];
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
                Err(_) => return None,
            }
        }
        Some(Self {
            id: ask.id,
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
            let mut earlier = Claims::default();
            let mut choices = Vec::new();
            let mut promotion: Option<(usize, usize)> = None;
            for (place, entry) in pending.iter().enumerate() {
                let Some((choice, (_, assignment))) =
                    entry
                        .candidates
                        .iter()
                        .enumerate()
                        .find(|(_, (_, candidate))| {
                            failures(book, candidate, now, |k, m, owner| {
                                fixed
                                    .get(k, m, false)
                                    .saturating_add(earlier.get(k, m, owner))
                            })
                            .is_empty()
                        })
                else {
                    continue;
                };
                let fits_after = |claims: &Claims| {
                    failures(book, assignment, now, |k, m, _| {
                        fixed
                            .get(k, m, false)
                            .saturating_add(claims.get(k, m, false))
                    })
                    .is_empty()
                };
                // Independent promotions follow arrival order. A later owner
                // can challenge the incumbent if their two assignments conflict.
                if assignment.owners.values().any(|&owner| owner)
                    && !fits_after(&earlier)
                    && promotion.is_none_or(|(place, choice)| {
                        let mut incumbent = Claims::default();
                        incumbent.add(&pending[place].candidates[choice].1);
                        !fits_after(&incumbent)
                    })
                {
                    promotion = Some((place, choice));
                }
                earlier.add(assignment);
                choices.push((place, choice));
            }
            if let Some((place, choice)) = promotion {
                let mut entry = pending.remove(place);
                let (index, assignment) = entry.candidates.swap_remove(choice);
                if entry.id == ask.id {
                    return Ok(index);
                }
                fixed.add(&assignment);
            } else {
                for (place, choice) in choices {
                    let entry = &pending[place];
                    let (index, assignment) = &entry.candidates[choice];
                    if entry.id == ask.id {
                        return Ok(*index);
                    }
                    fixed.add(assignment);
                }
                return Err(fixed);
            }
        }
    }
}
