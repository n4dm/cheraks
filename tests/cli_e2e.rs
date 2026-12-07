use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock before unix epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!("{prefix}_{}_{}", std::process::id(), nanos));
        fs::create_dir_all(&path).expect("create temp test directory");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn cheraks_cmd(cwd: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cheraks"));
    cmd.current_dir(cwd).args(["--network", "testnet"]);
    cmd
}

fn run_with_stdin(cwd: &Path, args: &[&str], stdin_data: &str) -> String {
    let mut child = cheraks_cmd(cwd)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn cheraks binary");

    child
        .stdin
        .as_mut()
        .expect("open stdin")
        .write_all(stdin_data.as_bytes())
        .expect("write stdin");

    let output = child.wait_with_output().expect("wait for cheraks");
    assert!(
        output.status.success(),
        "command {:?} failed with status {:?}\nstdout:\n{}\nstderr:\n{}",
        args,
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn parse_address(wallet_address_output: &str) -> String {
    wallet_address_output
        .lines()
        .find_map(|line| line.trim().strip_prefix("Address:"))
        .map(|addr| addr.trim().to_string())
        .expect("Address: line in wallet-address output")
}

#[test]
fn testnet_init_mine_send_mine_balance_flow() {
    let tmp = TempDirGuard::new("cheraks_cli_e2e");
    let wallet_a = tmp.path.join("wallet_a.json");
    let wallet_b = tmp.path.join("wallet_b.json");
    let wallet_a_str = wallet_a.to_str().expect("utf-8 wallet_a path");
    let wallet_b_str = wallet_b.to_str().expect("utf-8 wallet_b path");

    let init_out = run_with_stdin(&tmp.path, &["init"], "");
    assert!(init_out.contains("Network initialized successfully."));

    run_with_stdin(&tmp.path, &["wallet-create", wallet_a_str], "pass123\npass123\n");
    run_with_stdin(&tmp.path, &["wallet-create", wallet_b_str], "pass123\npass123\n");

    let addr_a = parse_address(&run_with_stdin(&tmp.path, &["wallet-address", wallet_a_str], "pass123\n"));
    let addr_b = parse_address(&run_with_stdin(&tmp.path, &["wallet-address", wallet_b_str], "pass123\n"));
    assert_ne!(addr_a, addr_b);

    let mine_1 = run_with_stdin(&tmp.path, &["mine", &addr_a, "coinbase block"], "");
    assert!(mine_1.contains("Mined block #1"));

    let send_out = run_with_stdin(
        &tmp.path,
        &["send", &addr_b, "100000000", "1000", wallet_a_str],
        "pass123\n",
    );
    assert!(send_out.contains("Transaction queued in mempool:"));

    let mine_2 = run_with_stdin(&tmp.path, &["mine", &addr_a, "tx block"], "");
    assert!(mine_2.contains("Mined block #2"));

    let bal_a = run_with_stdin(&tmp.path, &["balance", &addr_a], "");
    let bal_b = run_with_stdin(&tmp.path, &["balance", &addr_b], "");

    assert!(bal_b.contains("100000000 units"), "unexpected wallet B balance:\n{bal_b}");
    assert!(bal_a.contains("9900000000 units"), "unexpected wallet A balance:\n{bal_a}");
}
