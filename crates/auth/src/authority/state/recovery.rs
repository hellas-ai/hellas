use super::*;

impl AuthorityState {
    /// Explicit offline ownership replacement. The host must hold its exclusive
    /// writer lock, include service administrative grants in `revoke`, and commit
    /// this with its other state before acknowledging recovery. Normal grant
    /// commands can never revive a revoked grant; only this operation replaces the
    /// reserved bootstrap slot, after permanently revoking its old descendants.
    pub fn recover(
        &mut self,
        command: &RecoveryCommand,
        now: UnixMillis,
    ) -> Result<(), AuthorityError> {
        self.check_spec(&command.administrator, now)?;
        if command.expected != self.revision {
            return Err(AuthorityError::Revision);
        }
        Self::validate_administrator(&command.administrator, now)?;
        let generation = self
            .generation
            .checked_add(1)
            .ok_or(AuthorityError::Capacity)?;
        Self::validate_initial_credential(
            &command.administrator,
            &command.credential,
            generation,
            now,
        )?;
        Self::check_owner(
            Ownership::Recover {
                expected: command.expected,
            },
            &command.administrator,
            &command.credential,
            &command.owner,
        )?;
        if command.revoke.len() > MAX_GRANTS {
            return Err(AuthorityError::Capacity);
        }
        let mut revoke = command.revoke.clone();
        for grant in self.grants.values() {
            if !grant.revoked
                && (grant.spec.administrative()
                    || self.lineage(grant.id)?.contains(&self.root_grant))
            {
                revoke.insert(grant.id);
            }
        }
        let revision = self.revision.next().ok_or(AuthorityError::Capacity)?;
        let root = Grant {
            id: self.root_grant,
            revision,
            origin: GrantOrigin::Node {
                issuer: command.administrator.subject,
            },
            spec: command.administrator.clone(),
            revoked: false,
        };
        // Apply to a candidate so an unknown ID leaves the original state unchanged.
        let mut candidate = self.clone();
        for id in &revoke {
            let grant = candidate
                .grants
                .get_mut(id)
                .ok_or(AuthorityError::Missing)?;
            if !grant.revoked && *id != self.root_grant {
                grant.revision = revision;
                grant.revoked = true;
            }
        }
        candidate.grants.insert(self.root_grant, root);
        candidate.generation = generation;
        candidate.credentials.clear();
        candidate
            .credentials
            .insert(command.credential.id, command.credential.clone());
        candidate.revision = revision;
        candidate.now = now;
        *self = candidate;
        Ok(())
    }
}
