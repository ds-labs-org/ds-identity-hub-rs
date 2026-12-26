//! The `identity-hub` program, with settings of its own.

use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::Duration;

pub struct Place(pub tempfile::TempDir);

/// Killed when the test ends, however it ends.
pub struct Running(pub Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Place {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        write_key(&dir.path().join("key"));
        Self(dir)
    }

    pub fn command(&self, args: &[&str], variables: &[(&str, &str)]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_identity-hub"));
        command
            .args(args)
            .env_clear()
            .env("CONFIG_STORE_PATH", self.0.path().join("config"))
            .env("CONFIG_STORE_KEY_FILE", self.0.path().join("key"))
            .envs(variables.iter().copied());
        command
    }

    pub fn run(&self, args: &[&str], variables: &[(&str, &str)]) -> Output {
        self.command(args, variables).output().unwrap()
    }

    pub fn import(&self, variables: &[(&str, &str)]) {
        let output = self.run(&["config", "import"], variables);
        assert!(output.status.success(), "{}", text(&output.stderr));
    }

    /// Starts it and waits until `url` answers.
    pub async fn start(&self, url: &str) -> Running {
        let mut command = self.command(&[], &[]);
        command.stdout(Stdio::null()).stderr(Stdio::null());
        let running = Running(command.spawn().unwrap());
        for _ in 0..150 {
            if let Ok(response) = reqwest::get(url).await
                && response.status().is_success()
            {
                return running;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("{url} never answered");
    }
}

/// A key file, as the store of the settings and the vault want it.
pub fn write_key(path: &Path) {
    std::fs::write(path, [7; 32]).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

pub fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The port is part of the hub's DID, so it has to be known beforehand.
pub async fn free_port() -> u16 {
    let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    probe.local_addr().unwrap().port()
}
