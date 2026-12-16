# Contributing to biscuit-embedded

Keep the library in safe no_std Rust, without alloc, C dependencies or application secrets in diagnostics. Use only checked, bounded parsing. Treat lifetime, origin tracking, capacity failure and work limits as public API. Only an explicit Allow is a grant. Unknown features must fail closed.

Work locally in English. Require independent adversarial review of the plan and each material change. Provide the exact revision and test evidence. Resolve objections and obtain explicit agreement on the final revision. No release or remote publication without authorization. Keep private reports private.

Run cargo fmt --check, cargo clippy --locked --all-targets -- -D warnings, cargo test --locked and release tests. Cross-check both RV32 targets with core alone. Never infer physical latency from QEMU.
