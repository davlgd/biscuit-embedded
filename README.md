# biscuit-embedded

Verify Biscuit tokens and evaluate a bounded Datalog profile offline. This experimental Rust library targets constrained devices. It uses `no_std`, forbids unsafe code in the crate, has no allocator and uses ed25519-dalek 3.0.0 by default. The independent firmware benchmark contains an ESP-IDF entry point and a small Rust FFI adapter.

The default verifier covers a subset of [Biscuit 7.0.0](https://docs.rs/biscuit-auth/7.0.0/biscuit_auth/). The [compatibility report](REPORT.md) lists supported operations, memory costs and the cases still outside the profile. The original measurements use emulation. Cross-compilation checks library portability only.

## Try it

With Rust 1.100.1 and Cargo, run the [station example](examples/station.rs). It refills one receive buffer with two sealed test tokens and changes the requested operation. The application supplies the operation, resource, station, window state and sample status.

```bash
cargo run --locked --release --example station
```

```text
226 bytes, record -> Allow { policy: 0 }
907 bytes, record -> FailedCheck { check: 0 }
907 bytes, read -> Allow { policy: 0 }
226 bytes, erase -> NoMatch
```

The first token carries both rights. The six-block token adds a read-only restriction and four more checks. An application that only verifies the signatures would miss those restrictions.

## Make a decision

Add a path dependency on this directory and provide an independently selected issuer key. The following example authorizes a sensor read using the short sealed fixture. It deliberately omits revocation for this disposable example. Supply a current list of revoked block signatures in a real integration.

```rust
use biscuit_embedded::{Decision, Policy, Predicate, Query, Request, Root, Term::Str, Workspace};

let bytes = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/1.bc"));
let root = Root::new(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/root.pub")));
let facts = [Predicate::new("operation", &[Str("read")])];
let right = [Predicate::new("right", &[Str("sensor"), Str("read")])];
let queries = [Query::new(&right)];
let policies = [Policy::allow(&queries)];
let request = Request::new(&facts, &policies);
let mut scratch = [0; 512];
let mut workspace = const { Workspace::new() };
let result = workspace.decide(bytes, root, &[], &mut scratch, &request);
assert!(matches!(result, Ok(Decision::Allow { policy: 0 })));
```

Only `Ok(Decision::Allow { .. })` grants access. Explicit denial, failed checks and no matching policy are successful evaluations with negative results. Errors include unsupported features, invalid signatures, revocation, capacity exhaustion, missing policies, expression errors and work exhaustion. Treat them all as refusals.

- `Root::new` requires an absent root id and accepts signature versions 0 and 1. Match the expected optional id exactly. The id is routing metadata. Bind it to your trusted key selection outside the token. Set `min_signature_version` to 1 to require the newer encoding on every block.
- `verify` returns a borrowed, authenticated chain and checks revocation for each block. This snapshot expires when the trust or revocation policy changes. Open proofs contain private material. Protect the receive buffer, avoid logging it and clear it after its borrows end. Dalek's zeroize feature is enabled. The caller retains responsibility for input and scratch memory.
- `Workspace::decode` validates the supported payload schema. `Workspace::authorize` reloads the verified token, derives facts, checks all obligations and applies policies in order. Prefer `decide` to refresh trust and revocation on every call.
- Application requests use [typed predicates and queries](src/logic/api.rs). A query joins all predicates and applies all filters. A check or policy uses the disjunction of its queries. Use `Query::always()` for an explicit catch-all. Both `filter` and `trusting` replace their entire list. An empty scope list restores default trust.
- Authorizer queries trust local and authority facts by default. An explicit scope retains local facts and selects the listed authorities or external signing keys. Every derived fact retains the origin of its rule and of every input fact. Use authoritative application predicates carefully, including when trusting issuer facts of the same name.

## Optional ECDSA verification

Enable Cargo features `p384` or `p256` independently for RustCrypto 0.14.0 with default features disabled. Both support compressed SEC1 keys and canonical DER signatures. The Ed25519 entry points `verify`, `Workspace::decide` and `seal_for_read` keep their original restrictions even when features are enabled.

With the `p384` feature, for an Ed25519 root permitting P-384 delegation and only P-384 third parties, use the following policy.

```rust
# #[cfg(feature="p384")]
# {
use biscuit_embedded::{Algorithms, Root, Trust};
# let configured_root = &[0u8;32];
let mut trust = Trust::from(Root::new(configured_root));
trust.allowed = Algorithms::ED25519.with(Algorithms::P384);
trust.external = Algorithms::P384;
trust.min_signature_version = 1;
# }
```

Pass this policy and a fresh list of borrowed revocation records to `Workspace::decide_with`. For an ECDSA root set `trust.key` to a trusted `PublicKey::P384` or `PublicKey::P256`. Every signer and next key must be permitted globally. The external allowlist further restricts third parties. Select trusted keys independently of the token and use `Scope::SignedByKey` to import their facts.

`verify_with` returns the authenticated chain with typed third-party keys via `signer`. Its `revocation_ids()` iterator yields the transmitted signature of each block. Supply issuer records in full, including variable-length DER identifiers. Verification recognizes equivalent ECDSA identifiers by normalizing local copies. It checks up to 256 records of 1–104 bytes per request, potentially parsing every record for every ECDSA block. Budget stack separately from scratch and workspace. Open proofs are borrowed secrets and require the same protection as the original receive buffer.

## Storage

The decoder borrows payloads, strings and byte values directly. It stores typed metadata and indexes in fixed arrays. Dalek's strict verifier requires a contiguous message, so one signed message is assembled in caller scratch. A scratch buffer of `MAX_TOKEN + 256` bytes covers the supported envelope. The 512-byte benchmark buffer is specific to those samples.

A workspace retains input and application borrows for its lifetime. Resetting lengths only makes entries logically inaccessible. It does not erase their bytes or shorten the borrow. End the workspace borrow before refilling a receiver. The example uses request-local storage. A static workspace taking static references is suitable for immutable fixtures. See the [measurements](REPORT.md) before choosing a task stack. The measured watermarks are not safe limits.

## Check the project

Run `cargo test --locked` for host tests. Run `bash tools/check.sh` for formatting, lint, host debug and release tests, the example, docs, core-only builds for RV32IMC, RV32IMAC, Armv7E-M, Armv8-M Mainline and WebAssembly and the saved measurements. The latter requires rust-src, rustfmt, Clippy, Python 3.12+ and Bash. The bare-metal build uses a scoped RUSTC_BOOTSTRAP setting for Cargo build-std. Dependencies are locked. The sysroot follows the installed Rust toolchain.

[tools/corpus.py](tools/corpus.py) regenerates the fixtures and typed requests from a local, SHA-256-checked biscuit-auth 7.0.0 crate archive. The translation is restricted to that fixture grammar. See [test material](tests/v7-notice.md). Never use the samples for real access. [AGENTS.md](AGENTS.md) records the review process.

## Contribute

This independent implementation is experimental. The application must supply its trusted root and fresh revocation policy. Use [the review guide](AGENTS.md) and run the checks above. AI-assisted contributions are welcome without mandatory disclosure. Report security concerns privately to the maintainer. Keep tokens and device credentials out of issues and logs.

Distributed under [Apache-2.0](https://github.com/davlgd/biscuit-embedded/blob/main/LICENSE). The [C implementation](https://github.com/davlgd/biscuit-c) is separate. See also [shared tests](https://github.com/davlgd/biscuit-embedded-tests) and [Atelier](https://github.com/davlgd/biscuit-atelier).

## Changes in 0.2

Use `Decision::allowed_policy(result)` to extract the index of a successful allow. It returns `None` on all denials and errors. The counters from `Workspace::stats()` may be partial after a failure. Verification resets them before starting each `decide`.

Datalog `matches` accepts a literal pattern with up to 48 atoms. Supported atoms are ASCII letters and digits, space, underscore, slash, hyphen, dot (one Unicode scalar except LF) and one inclusive range such as `[0-9]` with ASCII alphanumeric endpoints. A single trailing `+` on an atom requires one or more occurrences. Search is unanchored. Other operators and dynamic patterns are rejected at decode time. Each atom visited for each input character costs a work step. There is no recursive search or allocation.

## Optional delegation in 0.3

Enable `attenuation` for `seal_for_read`. It verifies an open Ed25519 chain and its revocation identifiers, appends the single check `check if operation("read");` and verifies the sealed output. This helper makes no access decision. It requires a first-party chain without a root id, one to seven blocks, and a canonical open proof at the end. Set the minimum parent signature version with `Root`. The new block always uses signature version 1. Its standard symbols require no additions to the parent symbol table.

**Trust contract.** The application must supply exactly one operation fact per decision. Reserve this predicate for the application. In particular, a trusted issuer or trusted rule supplying a second operation could satisfy the check on a write. Use an issuer and policies that enforce this contract. Every consumer must still authorize the resulting chain and check current revocations. The open parent retains its original rights.

The caller supplies a fresh, independent 32-byte seed from a cryptographically secure generator for each seal. Erase it after use. Protect and erase the open parent and temporary storage. Never log any of them. Output needs 160 bytes beyond the parent length and must fit MAX_TOKEN. Use only a successful returned slice. The [Unix interop harness](https://github.com/davlgd/biscuit-embedded/blob/main/examples/delegate.rs) accepts disposable fixture data only. It reads a public root followed by a binary open token from stdin and writes the sealed child to stdout.
