//! UI-independent mailbox data and the command/event boundary.

mod model;
mod protocol;
pub mod providers;

#[cfg(feature = "mail-services")]
pub mod attachments;
#[cfg(feature = "mail-protocols")]
pub mod credentials;
#[cfg(feature = "mail-protocols")]
pub mod imap_client;
#[cfg(feature = "mail-services")]
pub mod oauth;
#[cfg(feature = "mail-services")]
pub mod parser;
#[cfg(feature = "mail-services")]
pub mod scheduler;
#[cfg(feature = "mail-protocols")]
mod service_error;
#[cfg(feature = "mail-protocols")]
pub mod smtp_client;
#[cfg(feature = "mail-services")]
pub mod storage;
#[cfg(feature = "mail-services")]
pub mod sync;

pub use model::*;
pub use protocol::*;
pub use providers::SecurityMode as TlsMode;
#[cfg(feature = "mail-protocols")]
pub use service_error::ServiceError;

#[cfg(feature = "mail-protocols")]
pub mod mail_headers;
#[cfg(feature = "mail-protocols")]
pub mod security;
