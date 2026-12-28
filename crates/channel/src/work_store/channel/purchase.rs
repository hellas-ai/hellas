//! Hand off a tracked purchase's terminal before the channel drops its evidence.
use super::*;
use hellas_private::StoreLocation;
use serde::{Deserialize, Serialize};
use std::{io, path::PathBuf};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum PurchaseDisposition {
    NotAccepted,
    Unpaid,
    Paid,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PurchaseTerminal {
    pub channel: [u8; 32],
    pub request: [u8; 32],
    pub work: [u8; 32],
    pub nonce: u64,
    pub price: u64,
    pub disposition: PurchaseDisposition,
}

impl PurchaseTerminal {
    pub fn from_terminal(terminal: &JobTerminal) -> Option<Self> {
        let auth = &terminal.proposal.authorization;
        let disposition = match (&terminal.phase, &terminal.outcome) {
            (JobPhase::HalfSigned, TerminalOutcome::Expired { .. }) => {
                PurchaseDisposition::NotAccepted
            }
            (_, TerminalOutcome::Certified { .. }) => PurchaseDisposition::Paid,
            (JobPhase::HalfSigned, _) => return None,
            _ => PurchaseDisposition::Unpaid,
        };
        Some(Self {
            channel: *auth.channel_id.as_bytes(),
            request: *auth.request_commitment.as_bytes(),
            work: *terminal.work_id.as_bytes(),
            nonce: auth.proposal_nonce,
            price: auth.price,
            disposition,
        })
    }
}

/// One unresolved request, registered by its buyer before the proposal can leave.
pub struct PurchaseTracking {
    directory: PathBuf,
    durability: hellas_private::Durability,
}

impl PurchaseTracking {
    pub fn new(root: &StoreLocation, channel: Digest, request: Digest) -> Self {
        Self {
            directory: root
                .join("tracked-purchases")
                .join(channel.to_string())
                .join(request.to_string()),
            durability: root.durability(),
        }
    }

    pub fn register(&self) -> io::Result<()> {
        self.durability.create_dir_all(&self.directory)
    }

    pub fn registered(&self) -> io::Result<bool> {
        self.directory.try_exists()
    }

    pub fn read(&self) -> io::Result<Option<PurchaseTerminal>> {
        self.read_at("terminal")
    }

    /// A verified provider reply, independent of local certification and pruning.
    pub fn acknowledged(&self) -> io::Result<Option<PurchaseTerminal>> {
        self.read_at("acknowledged")
    }

    fn read_at(&self, name: &str) -> io::Result<Option<PurchaseTerminal>> {
        let bytes =
            match hellas_private::read_bounded_regular_file(&self.directory.join(name), 1024) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                result => result?,
            };
        Ok(Some(serde_json::from_slice(&bytes)?))
    }

    /// Hand over a terminal that is already in the durable channel journal.
    pub fn publish(&self, terminal: PurchaseTerminal) -> io::Result<()> {
        self.publish_at("terminal", terminal)
    }

    pub(super) fn acknowledge(&self, terminal: PurchaseTerminal) -> io::Result<()> {
        self.publish_at("acknowledged", terminal)
    }

    fn publish_at(&self, name: &str, terminal: PurchaseTerminal) -> io::Result<()> {
        if self.directory.try_exists()? {
            match self.durability.write_atomically(
                &self.directory.join(name),
                ".writing",
                &serde_json::to_vec(&terminal)?,
            ) {
                Err(error)
                    if error.kind() == io::ErrorKind::NotFound
                        && !self.directory.try_exists()? => {}
                result => result?,
            }
        }
        Ok(())
    }

    /// The caller's own catalog has durably recorded its outcome.
    pub fn finish(&self) -> io::Result<()> {
        match std::fs::remove_dir_all(&self.directory) {
            Ok(()) => {
                let channel = self.directory.parent().ok_or(io::ErrorKind::InvalidInput)?;
                self.durability.sync_directory(channel)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }
}
