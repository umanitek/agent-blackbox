//! `blackbox-inspect` — the read-only collector an organisation's investigators reach over SSH
//! (sshd's forced command for the `blackbox-inspect` account). One inspection, JSON on stdout.
//! See `blackbox_helper::inspect`.

fn main() {
    let args: Vec<String> = std::env::args_os().skip(1).map(|arg| arg.to_string_lossy().into_owned()).collect();
    std::process::exit(blackbox_helper::platform::inspect_main(args));
}
