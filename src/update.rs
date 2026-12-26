use crate::config::ServerConfig;
use crate::config_cli::daemon_version;
use crate::system_dns::{linux_service_exe_path, run_checked, run_systemctl, SYSTEMD_UNIT};
use std::{path::Path, process::Command, time::Duration};

const NOT_OURS: &str = "numa update only replaces /usr/local/bin/numa, when `numa install` set it up as the systemd service.

  Update numa the way you installed it (rerun install.sh, brew upgrade, cargo install numa, your package manager or a new Docker image). If it runs as a service, then run: sudo \"$(command -v numa)\" install";
const RELEASES: &str = "https://github.com/razvandimescu/numa/releases";
const MAX_DOWNLOAD: usize = 64 << 20;

pub async fn run() -> crate::Result<()> {
    let exe = linux_service_exe_path();
    let exec_start = format!("ExecStart={}", exe.display());
    if !std::fs::read_to_string(SYSTEMD_UNIT)
        .is_ok_and(|unit| unit.lines().any(|line| line == exec_start))
    {
        return Err(NOT_OURS.into());
    }
    if unsafe { libc::geteuid() } != 0 {
        return Err("numa update needs root: run `sudo numa update`".into());
    }

    let config_path = crate::data_dir().join("numa.toml");
    let server = crate::config::load_config(&config_path.to_string_lossy())?
        .config
        .server;
    let running = daemon_version(&server)
        .map_err(|e| format!("numa must be running to check that an update works: {e}"))?;

    let client = crate::forward::numa_tls_builder()
        .https_only(true)
        .connect_timeout(Duration::from_secs(10))
        .read_timeout(Duration::from_secs(30))
        .build()?;
    let latest = latest_version(&client).await?;
    if numbers(&latest) <= numbers(&running) {
        eprintln!("  numa {running} is up to date (latest release: {latest})\n");
        return Ok(());
    }

    eprintln!("  Downloading numa {latest}");
    let archive = download(&client, &latest).await?;
    let stage = exe.with_extension("update");
    let old = exe.with_extension("old");
    let swapped = unpack(&archive, &stage).and_then(|()| {
        eprintln!(
            "  Restarting the service, this can take a few minutes (the old binary is kept as {})",
            old.display()
        );
        ignore_interrupts();
        let _ = std::fs::remove_file(&old);
        std::fs::hard_link(&exe, &old)?;
        Ok(std::fs::rename(stage.join("numa"), &exe)?)
    });
    let _ = std::fs::remove_dir_all(&stage);
    swapped.map_err(|e| format!("{} was not changed: {e}", exe.display()))?;

    let Err(why) = restart_until(&server, |version| version == latest) else {
        eprintln!("  Updated: {running} → {latest}\n  What changed: {RELEASES}/tag/v{latest}\n");
        return Ok(());
    };
    let undo = std::fs::rename(&old, &exe)
        .map_err(|e| e.to_string())
        .and_then(|()| restart_until(&server, |_| true));
    Err(match undo {
        Ok(version) => format!("numa {latest} did not start ({why}), so numa {version} was restored.\n\n  See why: journalctl -u numa -e"),
        Err(e) => format!("numa {latest} did not start ({why}) and restoring the old binary failed too ({e}).\n\n  See why: journalctl -u numa -e\n  Restore the original system DNS: sudo numa uninstall"),
    }
    .into())
}

async fn latest_version(client: &reqwest::Client) -> crate::Result<String> {
    let page = client
        .head(format!("{RELEASES}/latest"))
        .send()
        .await?
        .error_for_status()?;
    let tag = page.url().path().rsplit('/').next().unwrap_or_default();
    let version = tag.strip_prefix('v').map(str::to_string);
    version.ok_or_else(|| format!("no release found at {}", page.url()).into())
}

async fn download(client: &reqwest::Client, version: &str) -> crate::Result<Vec<u8>> {
    let arch = std::env::consts::ARCH.replace("arm", "armv6");
    let url = format!("{RELEASES}/download/v{version}/numa-linux-{arch}.tar.gz");
    let published = fetch(client, &format!("{url}.sha256")).await?;
    let archive = fetch(client, &url).await?;
    if !published.starts_with(crate::health::sha256_hex(&archive).as_bytes()) {
        return Err(format!("{url} does not match its published SHA-256").into());
    }
    Ok(archive)
}

async fn fetch(client: &reqwest::Client, url: &str) -> crate::Result<Vec<u8>> {
    let response = client.get(url).send().await?.error_for_status()?;
    crate::forward::read_capped(response, MAX_DOWNLOAD).await
}

fn unpack(archive: &[u8], stage: &Path) -> crate::Result<()> {
    std::fs::create_dir_all(stage)?;
    std::fs::write(stage.join("numa.tar.gz"), archive)?;
    let mut tar = Command::new("tar");
    tar.args(["-xzof", "numa.tar.gz", "numa"])
        .current_dir(stage);
    run_checked(&mut tar, "tar")?;
    let new = stage.join("numa");
    std::fs::File::open(&new)?.sync_all()?;
    run_checked(Command::new(new).arg("--version"), "the new binary")?;
    Ok(())
}

/// A closed terminal or Ctrl-C between the swap and the rollback would leave a
/// broken numa installed.
fn ignore_interrupts() {
    for signal in [libc::SIGHUP, libc::SIGINT, libc::SIGTERM] {
        unsafe { libc::signal(signal, libc::SIG_IGN) };
    }
}

/// `reset-failed` clears the start limit that a crash loop uses up, which would
/// refuse the restart that restores the old binary.
fn restart_until(server: &ServerConfig, expected: impl Fn(&str) -> bool) -> Result<String, String> {
    let _ = run_systemctl(&["reset-failed", "numa"]);
    run_systemctl(&["restart", "numa"])?;
    let mut seen = String::new();
    for _ in 0..60 {
        seen = match daemon_version(server) {
            Ok(version) if expected(&version) => return Ok(version),
            Ok(version) => format!("numa {version} answered"),
            Err(e) => e,
        };
        std::thread::sleep(Duration::from_millis(500));
    }
    Err(seen)
}

fn numbers(version: &str) -> Vec<u32> {
    let release = version.split(['-', '+']).next().unwrap_or_default();
    release.split('.').flat_map(str::parse).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_by_number() {
        assert!(numbers("0.25.10") > numbers("0.25.9"));
        assert_eq!(numbers("0.25.4+3f1d41b"), numbers("0.25.4"));
    }
}
