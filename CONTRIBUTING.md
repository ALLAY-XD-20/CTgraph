# Contributing to TIME-SWAP & `.CTgraph`

Thank you for contributing to TIME-SWAP!

## Security & Cryptographic Rules
- Never invent custom ciphers, hash functions, key exchanges, or authentication mechanisms.
- Never store plaintext private keys, passwords, or user authorization codes in containers, logs, or configuration files.
- Never bypass failed authentication or signature checks during recovery.
- Never claim the software is unbreakable or vulnerability-free.

## Development Workflow
1. Fork the repository and create a feature branch from `main`.
2. Keep changes modular and covered by unit/security tests.
3. Run the verification suite before opening a pull request:
   ```bash
   PYTHONPATH=sdk/python python3 -m unittest discover -s tests -p "test_*.py" -v
   ```
   If Rust or Node.js toolchains are installed:
   ```bash
   cargo test --workspace
   cd sdk/nodejs && npm ci && npm run build && npm test
   ```
4. Update relevant documentation under `docs/` when changing container formats, cryptographic parameters, or APIs.

## Pull Requests
Please fill out `.github/pull_request_template.md` and ensure CI passes before requesting review.
