# Repository instructions

- Pocket Native is a Rust workspace; use the existing crate and frontend patterns.
- Run Linux tests in Ubuntu/WSL. The workspace test command is
  `cargo test --locked --workspace --features zakuro-gpu/gles`.
- Keep game-specific behavior in the existing per-game settings and profiles.
