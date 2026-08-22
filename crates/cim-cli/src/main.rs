//! Thin binary wrapper; the logic lives in the library so integration
//! tests can drive the full clap command tree.

fn main() {
    let matches = cim_cli::cli().get_matches();
    if let Err(err) = cim_cli::run(&matches) {
        eprintln!("error: {err:#}");
        std::process::exit(1);
    }
}
