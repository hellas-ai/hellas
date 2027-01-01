use super::*;

impl AuthorityState {
    /// Capture current authenticated caller metadata for the host to save.
    /// This is not a permission check; the service must also authorize its effect.
    pub fn record_caller(
        &self,
        caller: &AuthenticatedCaller,
        now: UnixMillis,
    ) -> Result<CallerRecord, AuthorityError> {
        self.check_caller(caller, now)?;
        Ok(CallerRecord {
            authority: self.authority,
            generation: self.generation,
            before: self.revision,
            actor: caller.subject,
            credential: caller.credential,
            credential_revision: caller.revision,
            holder: caller.holder,
            session: caller.session,
            at: now,
        })
    }

    /// Carry out an authenticated caller's command, within what its credential
    /// and its grants allow. Restrictions of a service are the service's to check.
    pub fn administer(
        &mut self,
        caller: &AuthenticatedCaller,
        command: AdministrationCommand,
        now: UnixMillis,
    ) -> Result<AdministrationRecord, AuthorityError> {
        let record = AdministrationRecord {
            caller: self.record_caller(caller, now)?,
            command,
        };
        if self.step_up(caller.subject, &record.command) {
            caller.session.step_up()?;
        }
        let scope = &self.credentials[&caller.credential].scope;
        match &record.command {
            AdministrationCommand::Grant(command) => {
                self.check_credential_grant(scope, command, now)?;
                self.apply(caller.subject, command, now)?;
            }
            AdministrationCommand::Credential(command) => {
                match command {
                    CredentialCommand::Issue { credential, .. } => {
                        self.admin_scope(scope, CREDENTIAL_ISSUE, &credential.scope, now, true)?;
                    }
                    CredentialCommand::Revoke { id, .. } => {
                        let target = self.credentials.get(id).ok_or(AuthorityError::Missing)?;
                        self.admin_scope(scope, CREDENTIAL_REVOKE, &target.scope, now, false)?;
                    }
                }
                self.apply_credential(caller.subject, command, now)?;
            }
        }
        Ok(record)
    }

    /// The step-up set within the authority: every credential issue or
    /// revocation, and any grant change that names another principal (a
    /// contact) or administrative rights. A principal's own execution grants
    /// remain daily operations.
    fn step_up(&self, actor: PrincipalId, command: &AdministrationCommand) -> bool {
        let sensitive = |spec: &GrantSpec| spec.subject != actor || spec.administrative();
        let existing = |id: &GrantId| self.grants.get(id).is_none_or(|g| sensitive(&g.spec));
        match command {
            AdministrationCommand::Credential(_) => true,
            AdministrationCommand::Grant(
                GrantCommand::Issue { spec, .. } | GrantCommand::Delegate { spec, .. },
            ) => sensitive(spec),
            AdministrationCommand::Grant(GrantCommand::Revise { id, spec, .. }) => {
                sensitive(spec) || existing(id)
            }
            AdministrationCommand::Grant(GrantCommand::Revoke { id, .. }) => existing(id),
        }
    }

    fn check_credential_grant(
        &self,
        scope: &GrantSpec,
        command: &GrantCommand,
        now: UnixMillis,
    ) -> Result<(), AuthorityError> {
        match command {
            GrantCommand::Issue { spec, .. } => {
                self.admin_scope(scope, GRANT_ISSUE, spec, now, true)
            }
            GrantCommand::Revise { id, spec, .. } => {
                let old = self.grants.get(id).ok_or(AuthorityError::Missing)?;
                self.admin_scope(scope, GRANT_ISSUE, &old.spec, now, false)?;
                self.admin_scope(scope, GRANT_ISSUE, spec, now, true)
            }
            GrantCommand::Delegate { spec, .. } => self.credential_delegation(scope, spec),
            GrantCommand::Revoke {
                authorization, id, ..
            } => {
                let old = self.grants.get(id).ok_or(AuthorityError::Missing)?;
                let parent = self
                    .grants
                    .get(authorization)
                    .ok_or(AuthorityError::Missing)?;
                if old.origin
                    == (GrantOrigin::Delegated {
                        parent: *authorization,
                    })
                    && parent.spec.subject == scope.subject
                    && parent.spec.delegation_depth > 0
                {
                    self.credential_delegation(scope, &old.spec)
                } else {
                    self.admin_scope(scope, GRANT_REVOKE, &old.spec, now, false)
                }
            }
        }
    }

    fn credential_delegation(
        &self,
        scope: &GrantSpec,
        target: &GrantSpec,
    ) -> Result<(), AuthorityError> {
        if !target.narrows(scope)
            || (target.administrative() && !scope.has(GRANT_ADMINISTER, self.authority.resource()))
        {
            return Err(AuthorityError::Denied);
        }
        Ok(())
    }

    pub(in crate::authority) fn admin_scope(
        &self,
        scope: &GrantSpec,
        operation: &str,
        target: &GrantSpec,
        now: UnixMillis,
        issuance: bool,
    ) -> Result<(), AuthorityError> {
        if !scope.has(operation, self.authority.resource())
            || (target.administrative() && !scope.has(GRANT_ADMINISTER, self.authority.resource()))
            || !scope.issuance.as_ref().is_some_and(|ceiling| {
                if issuance {
                    ceiling.covers(target, now)
                } else {
                    ceiling.covers_scope(target)
                }
            })
        {
            return Err(AuthorityError::Denied);
        }
        Ok(())
    }
}
