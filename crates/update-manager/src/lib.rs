//! UpdateManager boundary: release manifest check, pre-upgrade SQLite snapshot, and N-1 rollback.

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum UpdateError {
    #[error("release signature verification failed")]
    SignatureInvalid,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseManifest {
    pub version: String,
    pub min_compatible_version: String,
}

pub trait UpdateManager: Send + Sync {
    fn check_for_update(&self) -> Result<Option<ReleaseManifest>, UpdateError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_tracks_min_compatible() {
        let m = ReleaseManifest {
            version: "0.2.0".into(),
            min_compatible_version: "0.1.0".into(),
        };
        assert_eq!(m.min_compatible_version, "0.1.0");
    }
}
