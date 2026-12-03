//! ArtifactStore boundary: immutable ArtifactVersion, evidence refs, and 4-format export.

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ArtifactError {
    #[error("artifact hash mismatch")]
    HashMismatch,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArtifactVersion {
    pub artifact_id: String,
    pub version: u32,
    pub content_sha256: String,
}

pub trait ArtifactStore: Send + Sync {
    fn get_version(
        &self,
        artifact_id: &str,
        version: u32,
    ) -> Result<ArtifactVersion, ArtifactError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn artifact_version_fields() {
        let art = ArtifactVersion {
            artifact_id: "art-1".into(),
            version: 1,
            content_sha256: "abc".into(),
        };
        assert_eq!(art.version, 1);
    }
}
