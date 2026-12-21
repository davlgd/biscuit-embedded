# Embedded verification results

Original board measurements from 0.1.0, 17 December 2026. All board builds and tests were local. No USB, hardware, radio, storage or transport workload was involved.

## Compatibility

Version 0.4.0 adds an explicit mixed-chain policy. The [profile tests](tests/conformance.rs) match 42 of 54 outcomes by default, 44 with either curve and 46 with both. Eight Datalog validations remain unsupported. Samples 036, 037, 040 and 041 use real application requests, Ed25519 roots, open proofs and three revocation identifiers apiece. [Sealed fixtures](tests/ecdsa.rs) cover ECDSA roots and transitions back to Ed25519. The original measurements below apply to the historical default build.

### Ed25519 baseline

The [corpus test](tests/conformance.rs) exercises 54 validations over 41 official samples from biscuit-auth 7.0.0. It compares outcomes by error category or the index of the allowing policy. It does not compare the text or the full list of failing checks. The host test translates supported sample authorizers to typed Rust. There is no runtime Datalog source parser.

| Stage | Observations |
| --- | --- |
| Envelope and chain | 32 authenticated tokens, five expected format or signature errors and four unsupported ECDSA tokens. The test compares recorded Ed25519 revocation ids where available. |
| Decode after authentication | 24 decoded, unbound variable in 018, forward symbol reference in 039, six outside the supported language. |
| End-to-end | 42 matching outcomes of 50 Ed25519 validations. Eight explicitly unsupported Ed25519 validations and four ECDSA validations are reported separately. |

The [per-case results](measurements/outcomes.txt) use zero-based validation indexes. For the eight unsupported Datalog validations the harness supplies an empty application request and requires the decoder to return Unsupported before the policy stage. The relevant token features include extended regex and sets (017), lazy expressions and closures (032), collections and type operations (033, 034), external functions (035) and try expressions (038). Samples can exercise several features at once. The four ECDSA samples are 036, 037, 040 and 041. These 12 refusals are excluded from the 42 matches.

The binary profile accepts Ed25519 signature formats 0 and 1, sealed and open proofs, and version 1 external signatures on third-party blocks. It applies [Dalek strict verification](https://docs.rs/ed25519-dalek/3.0.0/ed25519_dalek/struct.VerifyingKey.html#method.verify_strict). The manual Protobuf decoder accepts minimal varints and known fields in the projected schema. It rejects duplicate singular fields, unknown fields, unsupported wire types and invalid references. First-party blocks see only the symbol and public-key prefix through their own block. Each external block has isolated tables.

Datalog block versions 3 through 6 have feature gates. The subset includes facts, joins, derived facts, authority, previous and signing-key scopes, existential and nonempty universal checks, reject, ordered allow and deny policies, integers, dates, booleans, null, strings, bytes and flat homogeneous sets. Expressions support checked integer arithmetic, bitwise operations, comparisons, eager Boolean operators, type names, lengths, string matching by prefix, suffix or substring, and set membership. String concatenation is unsupported at evaluation. Set union and intersection, arrays, maps, general regex, closures, FFI and try expressions are outside the profile. The typed application API offers scalar arguments and a smaller set of comparison filters. Limits or unsupported operations never fall through to an allow decision.

## Resource contract

All capacities are per request and shared between token data, local authorizer data and derived facts. Some inputs reach a different cap before a listed maximum. Zeroing a logical length does not wipe borrowed data.

| Resource | Bound |
| --- | ---: |
| Token bytes / blocks including authority | 8192 / 8 |
| Revocation ids / external scope entries per local query | 256 / 16 |
| Custom symbols / public keys visible at one time | 96 / 16 |
| Facts including derivations / predicate terms | 80 / 256 |
| Distinct sets / member slots including temporary construction | 24 / 64 |
| Body predicates / predicates in a single join | 128 / 32 |
| Rules including queries / checks / policies | 80 / 64 / 16 |
| Variables per rule / expression stack depth | 12 / 16 |
| Expressions / operations | 96 / 256 |
| Default / maximum evaluation steps | 20,000 / 1,000,000 |

Joins are iterative. The budget charges candidate traversal, term matching, expression instructions, derivation and duplicate checks, including unsuccessful joins. Each non-final round adds a fact. The unit is a logical step. Individual string and set comparisons have data-dependent costs. Cryptography, parsing and importing the request have independent size bounds. No wall-clock deadline is enforced.

## Station benchmark

The [six-block sample](tests/data/6.bc) is 907 bytes and carries seven signatures. The harness also runs one and three blocks. Each case verifies from the original bytes. Verify-only includes decoding. The allow and deny cases rebuild five ambient facts and a right policy. Denial exercises either a missing right or a failed token check. [Raw summaries](measurements/station.csv) include both time scales and memory columns.

| Six-block read | C5 app | Added app | Added static HP SRAM | C3 peak task stack | C3 extra heap | C3 guest M instructions |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Static fixture storage | 269,616 | 147,296 | 16,548 | 8,112 | 0 | 20.634 |
| Local workspace | 269,504 | 147,184 | 0 | 24,384 | 0 | 20.644 |

All sizes are bytes. The C5 control retains fixtures and the harness and uses 122,320 image bytes and 44,996 static HP SRAM bytes. The C3 workspace is 15,704 bytes. The benchmark provides 512 additional bytes of signature scratch. The static variant keeps these in dedicated storage for immutable fixture data. The local variant places both on the task stack using a const initializer. The latter better represents transient inputs. Neither version budgets the receiver's buffer. Stack and static totals already include the workspace where applicable. These are sample watermarks, not worst-case stack bounds. The 12 KiB stack goal was met only with separate storage.

The earlier, separate comparison on the same fixtures recorded 17.064 M guest instructions and a 209,072-byte app for full C ref10, and 21.341 M and 1,321,504 bytes for default-feature Rust with an atomic portability patch. The compact Rust reference used 706,608 bytes. The local profile now needs about 21% more guest instructions than C and a much smaller image than the full Rust verifier. This subset has less language coverage. The older benchmark used different control binaries. Compare complete image sizes across projects. The timing metric is guest work on C3, with no C5 wall-time claim.

## Reproduce

Tested with Rust 1.100.1, rust-src, ESP-IDF 6.1.1, Espressif GCC 15.2, Espressif QEMU 9.2.2 (20260417) and Python 3.12+. Use an ESP-IDF shell and make qemu-system-riscv32 available on PATH. The firmware crate is independent of the host test harness. Its release profile enables overflow checks for biscuit-embedded and uses standard optimized release settings for its dependencies, including Dalek. The core library also uses explicit checked arithmetic for Datalog integers and input bounds. The board adapter alone uses unsafe FFI and exclusive access to static benchmark storage. It requires the single non-reentrant ESP-IDF main task in this harness.

```bash
. "$HOME/esp/esp-idf/export.sh"
(cd board && bash build.sh esp32c3 control station local)
(cd board && bash build.sh esp32c5 control station local)
python3 tools/results.py --capture
```

The capture command replaces the local measurements. Run `python3 tools/results.py` to validate the saved runs without rebuilding. [Image hashes](measurements/images.csv) identify this build. Binaries and SDK files are omitted. Build paths and timestamps can change hashes.

C5 sizes come from RV32IMAC app binaries and linker summaries. Execution uses RV32IMC ESP32-C3 firmware under [QEMU instruction counting](https://www.qemu.org/docs/master/devel/tcg-icount.html) with no network. ESP-IDF is configured for 160 MHz with a 64 KiB task stack. Each case runs once to warm up and ten times for the median. Shift 0 uses 1,000 guest instructions per virtual microsecond and shift 1 uses 500. The normalized medians differ by less than 0.02%. These figures include guest runtime and interrupts. Local 8-bit heap minima are monitored per call. Stack watermarks are cumulative and include the framework.
