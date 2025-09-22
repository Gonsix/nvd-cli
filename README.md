# NVD CLI

## What is this tool?

This Rust-based command line tool looks up recent CVEs for a software package by calling the National Vulnerability Database (NVD) REST API. It prints each vulnerability with its severity, score, publication dates, short description, and a reference URL when available, helping you quickly review potential security issues.

## How to use it

1. Ensure you have the Rust toolchain installed (`cargo --version`).
2. Run the CLI with the package name and version you want to inspect:
   ```bash
   cargo run -- --package <PACKAGE_NAME> --version <PACKAGE_VERSION>
   ```
   Example:
   ```bash
   cargo run -- --package openssl --version 1.1.1w
   ```
3. Optional: install the binary for repeated use. From the project root run:
   ```bash
   git clone https://github.com/Gonsix/nvd-cli.git
   cargo install --path .
   nvd-cli --package <PACKAGE_NAME> --version <PACKAGE_VERSION>
   ```
   The command prints any matching CVEs to stdout. If no results are found you will see `No CVEs found`.
