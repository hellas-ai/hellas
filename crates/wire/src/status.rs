//! Wire status code — gRPC's canonical 17 codes, plus `Refused`.
//!
//! Codes 0–16 are gRPC's. Code 17, [`WireCode::Refused`], is the mux
//! transport's own: only `MuxTransport`'s driver sends it, as a Reset on an
//! Open it never dispatched, and a client honours it only as such a Reset,
//! never from a trailer a handler wrote. A peer that predates it cannot
//! decode byte 17: it logs the frame, drops it, and its stream fails when
//! the carrier ends. docs/chain.md describes how the light client uses it.
//!
//! Translation to/from `tonic::Status` (if ever needed during a future
//! interop phase) is a single match; `Refused` has no gRPC counterpart and
//! would translate to `UNAVAILABLE`.

use smol_str::SmolStr;

use crate::metadata::Metadata;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum WireCode {
    Ok = 0,
    Cancelled = 1,
    Unknown = 2,
    InvalidArgument = 3,
    DeadlineExceeded = 4,
    NotFound = 5,
    AlreadyExists = 6,
    PermissionDenied = 7,
    ResourceExhausted = 8,
    FailedPrecondition = 9,
    Aborted = 10,
    OutOfRange = 11,
    Unimplemented = 12,
    Internal = 13,
    Unavailable = 14,
    DataLoss = 15,
    Unauthenticated = 16,
    /// The peer refused the stream before dispatching it, because the carrier
    /// is ending: nothing ran. Only a transport sends it, as a Reset on an
    /// Open it can no longer accept, like HTTP/2's `REFUSED_STREAM`.
    ///
    /// The carrier opens no further streams, so a caller treats it as a closed
    /// carrier: the request may be sent again on a fresh one. It differs from
    /// `Cancelled`, which a live handler sends after the request reached it,
    /// and from `Unavailable`, which handlers return for their own state.
    Refused = 17,
}

impl WireCode {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Ok),
            1 => Some(Self::Cancelled),
            2 => Some(Self::Unknown),
            3 => Some(Self::InvalidArgument),
            4 => Some(Self::DeadlineExceeded),
            5 => Some(Self::NotFound),
            6 => Some(Self::AlreadyExists),
            7 => Some(Self::PermissionDenied),
            8 => Some(Self::ResourceExhausted),
            9 => Some(Self::FailedPrecondition),
            10 => Some(Self::Aborted),
            11 => Some(Self::OutOfRange),
            12 => Some(Self::Unimplemented),
            13 => Some(Self::Internal),
            14 => Some(Self::Unavailable),
            15 => Some(Self::DataLoss),
            16 => Some(Self::Unauthenticated),
            17 => Some(Self::Refused),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct WireStatus {
    pub code: WireCode,
    pub message: SmolStr,
    pub details: bytes::Bytes,
    pub metadata: Metadata,
}

impl WireStatus {
    pub fn code(&self) -> WireCode {
        self.code
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    pub fn details(&self) -> &bytes::Bytes {
        &self.details
    }

    pub fn metadata(&self) -> &Metadata {
        &self.metadata
    }

    pub fn ok() -> Self {
        Self {
            code: WireCode::Ok,
            message: SmolStr::new_static(""),
            details: bytes::Bytes::new(),
            metadata: Metadata::default(),
        }
    }

    pub fn new(code: WireCode, message: impl Into<SmolStr>) -> Self {
        Self {
            code,
            message: message.into(),
            details: bytes::Bytes::new(),
            metadata: Metadata::default(),
        }
    }

    pub fn unimplemented(message: impl Into<SmolStr>) -> Self {
        Self::new(WireCode::Unimplemented, message)
    }

    pub fn internal(message: impl Into<SmolStr>) -> Self {
        Self::new(WireCode::Internal, message)
    }

    pub fn cancelled(message: impl Into<SmolStr>) -> Self {
        Self::new(WireCode::Cancelled, message)
    }

    pub fn deadline_exceeded(message: impl Into<SmolStr>) -> Self {
        Self::new(WireCode::DeadlineExceeded, message)
    }
}

impl std::fmt::Display for WireStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}: {}", self.code, self.message)
    }
}

impl std::error::Error for WireStatus {}
