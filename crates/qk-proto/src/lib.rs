//! Wire protocol between the QuietKeep app and the agent. Versioned JSON messages inside
//! pinned mutual TLS frames. Long action output streams as binary frames after the request,
//! closed by a final JSON frame carrying the report.

use qk_collect::docker::{Container, UnusedImage};
use qk_collect::telemetry::Telemetry;
use qk_collect::{ActionReport, ScanResult};
use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: u32 = 1;
/// Fixed TCP port the agent listens on.
pub const DEFAULT_PORT: u16 = 9844;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Request {
    /// Always answered, even before enrollment. Lets the app discover version and state.
    Hello,
    /// Pairing: valid only while the one-time token exists on the agent.
    Enroll { token: String },
    Scan,
    Telemetry,
    ApplyUpdates { include_held: bool },
    Autoremove,
    Reboot,
    /// Container inventory with update digests and the unused-image count.
    DockerScan { check_registry: bool },
    DockerInspect { container: String },
    /// Rewrites `image: old` to `new` in the compose file, backing it up first.
    DockerEditImage { file: String, old: String, new: String },
    /// Rewrites a tag variable in the .env file beside the compose file.
    DockerEditEnvTag { file: String, repo: String, old_tag: String, new_tag: String },
    /// docker compose pull and up for the project the file belongs to.
    DockerUpdateCompose { file: String },
    /// Writes a generated compose file for a container and starts it.
    DockerMoveToCompose { container: String, restart: String, yaml: String },
    DockerUnusedImages,
    DockerRemoveImages { ids: Vec<String> },
    /// Removes a stopped rollback copy (`name-old`) left over from an update or move.
    DockerRemoveRollback { container: String },
}

/// Output of one fixed-shape command the agent ran, as text.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CmdOutput {
    pub exit_status: Option<u32>,
    pub stdout: String,
    pub stderr: String,
}

impl CmdOutput {
    pub fn success(&self) -> bool {
        self.exit_status == Some(0)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Response {
    Hello {
        agent_version: String,
        protocol: u32,
        enrolled: bool,
        os_id: String,
        os_version: String,
    },
    Enrolled,
    Scan {
        result: Box<ScanResult>,
        telemetry: Option<Telemetry>,
    },
    Telemetry(Telemetry),
    Action(ActionReport),
    DockerScan { containers: Vec<Container>, unused: Option<usize> },
    DockerInspect { json: serde_json::Value },
    Cmd(CmdOutput),
    UnusedImages(Result<Vec<UnusedImage>, String>),
    Error(String),
}
