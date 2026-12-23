//! Command execution primitives shared by the app and the agent: a quoted shell command
//! builder, captured output and the error type runners report.

/// Shell-quotes one argument so a command can be assembled safely.
pub fn quote(arg: &str) -> String {
    let safe = !arg.is_empty()
        && arg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./=:,+@%".contains(&b));
    if safe {
        arg.to_string()
    } else {
        format!("'{}'", arg.replace('\'', r#"'\''"#))
    }
}

pub struct Command(String);

impl Command {
    pub fn new(program: &str) -> Self {
        Command(quote(program))
    }

    pub fn arg(mut self, arg: impl AsRef<str>) -> Self {
        self.0.push(' ');
        self.0.push_str(&quote(arg.as_ref()));
        self
    }

    pub fn args<I, S>(self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        args.into_iter().fold(self, |c, a| c.arg(a))
    }

    /// Runs the command non-interactively through `sudo -n`.
    pub fn sudo(program: &str) -> Self {
        Command::new("sudo").arg("-n").arg("--").arg(program)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone)]
pub struct Output {
    pub exit_status: Option<u32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl Output {
    pub fn success(&self) -> bool {
        self.exit_status == Some(0)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CmdError {
    #[error("connection timed out")]
    Timeout,
    #[error("command output exceeded the size limit")]
    OutputTooLarge,
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, CmdError>;
