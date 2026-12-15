# Contributing

Issues and pull requests are welcome.

- **A wrong or missing detection** is the most useful report. Include the
  product and version, what ContraScan said, and what it should have said. Never
  paste a report from a network you do not own without removing the addresses.
- **New detections are data.** Rules and fingerprint probes live in
  `data/intel/curated.json` (see [docs/INTEL.md](docs/INTEL.md)). A probe may
  only use GET or HEAD and must be safe to send to a production device.
- **Tests run on fixtures.** `cargo test --workspace` starts synthetic services
  on 127.0.0.1 and never touches the network. A pull request must not add a
  test that scans a real address.
- Before you push: `cargo fmt --all`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`.

Results must stay honest: say what was observed, how confident the check is,
and what it does not prove. A change that turns "potentially affected" into
"vulnerable" without evidence from the target will not be merged.

ContraScan is source available, not open source: see [LICENSE](LICENSE). Changes
are made here, in one place, so that every copy people run is one we have
checked and signed updates for. Forking on GitHub to prepare a pull request is
fine. Publishing or distributing your own version is not.

By sending a pull request you agree to section 3 of the license: you keep your
copyright and give UBX Cloud the right to use and relicense your change as part
of ContraScan.
