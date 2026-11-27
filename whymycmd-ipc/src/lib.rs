//! `whymycmd-ipc` — restricted named-pipe transport for the watchdog service.
//!
//! Frames are newline-delimited JSON objects carrying a mandatory
//! `schemaVersion`. The server DACL only admits Administrators, SYSTEM and the
//! service's own logon identity: `InteractiveSid` is never granted access, so a
//! normal logged-in user cannot read other users' command lines. Slow clients
//! are disconnected rather than allowed to grow unbounded buffers.
//!
//! ```no_run
//! use std::sync::Arc;
//! use whymycmd_ipc::{serve, IgnoringSink};
//! let server = serve("whymycmd-watchdog", Arc::new(IgnoringSink))?;
//! server.publish(&serde_json::json!({"kind": "event"}))?;
//! # Ok::<(), whymycmd_core::Error>(())
//! ```

pub mod acl;
pub mod frame;
pub mod transport;

pub use acl::{
    evaluate_pipe_acl, is_administrator_sid, is_trusted_pipe_sid, trusted_sids, AclProblem,
    PipeAce, PIPE_ACCESS_MASK, SID_ADMINS, SID_EVERYONE, SID_INTERACTIVE, SID_SYSTEM, SID_USERS,
};
pub use frame::{
    encode_frame, read_frame, read_frame_with_policy, write_frame, write_frame_bounded, Envelope,
    VersionOutcome, VersionPolicy, DEFAULT_MAX_FRAME_BYTES, SCHEMA_VERSION,
};
pub use transport::{
    serve, serve_with, subscribe, subscribe_with, Backoff, EnqueueOutcome, FrameSink, IgnoringSink,
    Server, Subscription, DEFAULT_CLIENT_QUEUE, DEFAULT_PIPE_NAME,
};
