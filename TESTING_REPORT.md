# Testing report: test/hardening-mutation-fuzz (2026-12-30)

Scope: a review of the test suite for short-circuits, a curated mutation harness,
seeded fuzz tests. No product source was changed.

## How to run

    PYTHONPATH=src python3 -m pytest src/tests -q
    python3 src/tests/mutation/run_mutations.py          # all mutants (--list, ids, --against a,b)
    FUZZ_ITERATIONS=2000 FUZZ_SEED=7 PYTHONPATH=src python3 -m pytest src/tests/test_hardening.py -q

The fuzz defaults are 200 iterations and seed 20261230, and failures name
`FUZZ_SEED`, the target and the iteration. Mutant runs use 60 iterations. The
harness refuses to run on a dirty target and always restores the original bytes.

## Counts

| | passed | xfailed (strict) |
|---|---|---|
| baseline | 29 | 0 |
| after | 46 | 3 |

There are no live suites and nothing was skipped.

## Short-circuits found and fixed

| file | problem | fix |
|---|---|---|
| src/tests/test_twofa.py (all TOTP tests) | every expected code came from `code_for`, the function under test. The tests were self-consistent, so a wrong truncation offset, a missing sign-bit mask or the wrong counter byte order would still have passed (mutants R05 to R07 survived) | added the RFC 6238 Appendix B SHA-1 vectors as an independent oracle (`test_codes_match_the_rfc_6238_vectors`) |
| (none) | `SecondFactor.verify` had no tests at all | covered: only enabled methods verify, a declared but unimplemented method never verifies, and TOTP enabled without a verifier refuses |

## Mutation testing

20 mutants on twofa.py, secondfactor.py and config.py.
**Original suite: 11 killed, 9 survived. Hardened suite: 20 killed, 0 survived.**

| id | file | mutation | original suite | hardened suite | killed by |
|---|---|---|---|---|---|
| R01 | `twofa.py` | replay guard removed (a spent counter is accepted again) | killed | killed | `test_twofa.py::test_a_code_cannot_be_replayed_within_its_window` |
| R02 | `twofa.py` | skew widened to two steps | killed | killed | `test_twofa.py::test_skew_is_one_step_either_way_and_no_more` |
| R03 | `twofa.py` | skew narrowed to zero | killed | killed | `test_twofa.py::test_skew_is_one_step_either_way_and_no_more` |
| R04 | `twofa.py` | secret floor lowered to 10 bytes (80-bit secrets accepted) | killed | killed | `test_twofa.py::test_a_secret_below_the_floor_is_refused` |
| R05 | `twofa.py` | dynamic-truncation offset taken from the first byte | survived | killed | `test_hardening.py::test_codes_match_the_rfc_6238_vectors` |
| R06 | `twofa.py` | sign bit not masked off | survived | killed | `test_hardening.py::test_codes_match_the_rfc_6238_vectors` |
| R07 | `twofa.py` | counter packed little-endian | survived | killed | `test_hardening.py::test_codes_match_the_rfc_6238_vectors` |
| R08 | `twofa.py` | code length not checked (5- or 7-digit codes compared) | killed | killed | `test_twofa.py::test_malformed_codes_are_refused_without_comparing` |
| R09 | `twofa.py` | accepted counter not recorded (replay possible) | killed | killed | `test_twofa.py::test_a_code_cannot_be_replayed_within_its_window` |
| R10 | `twofa.py` | spaces in a typed code not removed | survived | killed | `test_hardening.py::test_fuzz_only_the_exact_current_window_codes_are_accepted` |
| R11 | `secondfactor.py` | webauthn treated as implemented | killed | killed | `test_safety_posture.py::test_a_factor_this_build_cannot_verify_fails_closed` |
| R12 | `secondfactor.py` | verify ignores whether the method is enabled | survived | killed | `test_hardening.py::test_second_factor_verifies_only_enabled_methods` |
| R13 | `secondfactor.py` | unknown method falls through as success | survived | killed | `test_hardening.py::test_a_declared_but_unimplemented_method_never_verifies` |
| R14 | `secondfactor.py` | method names not case-folded from config | survived | killed | `test_hardening.py::test_second_factor_verifies_only_enabled_methods` |
| R15 | `config.py` | peer check: empty allowlist admits even off-loopback | survived | killed | `test_hardening.py::test_fuzz_peer_allowed_matches_ipaddress_and_never_trusts_garbage` |
| R16 | `config.py` | unparseable peer admitted | killed | killed | `test_safety_posture.py::test_peer_matching` |
| R17 | `config.py` | '0.0.0.0' treated as loopback | killed | killed | `test_safety_posture.py::test_off_loopback_without_an_allowlist_is_refused` |
| R18 | `config.py` | malformed allowlist not reported | killed | killed | `test_safety_posture.py::test_a_malformed_allowlist_is_refused_rather_than_ignored` |
| R19 | `config.py` | max_objects bound off-by-one (0 accepted) | survived | killed | `test_hardening.py::test_fuzz_numeric_env_values` |
| R20 | `config.py` | second-factor problems not included in readiness | killed | killed | `test_safety_posture.py::test_a_password_alone_is_never_enough` |

## Fuzz targets (src/tests/test_hardening.py, helpers src/tests/_fuzzlib.py)

| target | property |
|---|---|
| TOTP verify | a code is accepted exactly when, after stripping spaces, it is one of the window plus or minus one step; anything that is not 6 ASCII digits (NUL, newline, signs, 1e5000, 0x, 100k) is 'malformed code' and a wrong 6-digit code is 'incorrect code' |
| secret configuration | configured if and only if the secret is valid base32 of at least 16 bytes |
| peer allow-list | agrees with `ipaddress` for v4/v6/CIDR; garbage peers and garbage lists are never trusted |
| SecondFactor.from_config | usable only for exactly {totp} with a valid secret (case and padding tolerated; homoglyph, NUL, '*', unknown methods are not); an unusable config without TOTP never verifies |
| RM_MAX_OBJECTS | any value (out-of-range numbers, 5000-digit, Arabic-Indic digit, 0x, text) parses to the int or falls back to 50 without raising; problems() reports max_objects exactly when it is <= 0 |
| /readyz | never returns 500 under hostile configuration |

## Product bugs (pinned, not fixed)

- **Non-ASCII digits crash TOTP verification** (low; the result is a 500-type error, not a bypass). `'١٢٣٤٥٦'`, `'²²²²²²'` and `'１２３４５６'` pass `str.isdigit()`, and `hmac.compare_digest` then raises TypeError instead of the function returning `(False, "malformed code")`. Pinned: `test_hardening.py::test_non_ascii_digits_are_refused_as_malformed` (strict xfail, `raises=TypeError`, 3 params).

## Gaps and recommendations (not pinned)

- `problems()` does not report `hold_days <= 0`.
- `verify()` with a non-str code raises AttributeError instead of returning malformed.

## Resolved (fix/hardening-findings, 2026-12-30)

| bug | fix |
|---|---|
| non-ASCII digits crash TOTP verification | `src/redaction_manager/twofa.py` `Verifier.verify`: the code must be ASCII digits (`isascii() and isdigit()`), so Arabic-Indic, superscript and fullwidth digits return `(False, "malformed code")` instead of raising TypeError from `hmac.compare_digest` |
| (gap) non-str code raises AttributeError | same function: a non-str code (int, bytes, list) returns `(False, "malformed code")`; None was and is malformed |

The strict xfail is now a normal test (plus a mixed `12345٦` case), with a new
`test_a_non_str_code_is_malformed_not_a_crash`; the TOTP fuzz target now draws
non-ASCII digits and non-str codes. Mutants R08 and R10 re-anchored; new R21,
R22: **22 killed, 0 survived**.

Counts after: 54 passed, 0 xfailed (`PYTHONPATH=src python3 -m pytest src/tests -q`);
test_hardening at FUZZ_ITERATIONS=1000, seeds 1 and 99: 25 passed.

`problems()` not reporting `hold_days <= 0` was left for a decision; it is
resolved below (decision 4).

## Resolved by decision (2026-12-30)

| item | decision | fix |
|---|---|---|
| `problems()` does not report `hold_days <= 0` | 4: out-of-range config values are rejected and logged, naming key and value | `src/redaction_manager/config.py` `Config.problems`: `hold_days <= 0` reports `hold_days must be positive: RM_HOLD_DAYS=<v>`; an `RM_PORT` outside 1..65535 reports `port out of range 1..65535: RM_PORT=<v>`; the `max_objects` message now names `RM_MAX_OBJECTS=<v>`. This repo's pattern is readiness, not a startup refusal: `/readyz` answers 503 with the problems, and `main()` logs each one at WARNING on start |

Tests: `test_safety_posture.py::test_a_hold_of_zero_or_fewer_days_is_refused_naming_the_key`,
`::test_a_port_outside_1_to_65535_is_refused_naming_the_key`,
`::test_the_max_objects_message_names_the_key_and_value`; fuzz
`test_hardening.py::test_fuzz_bounded_env_values_are_reported_out_of_range`
(RM_HOLD_DAYS and RM_PORT, out-of-range and unparseable values), and the
`/readyz` fuzz now draws bad hold_days and ports. Mutants R23 (hold_days
`<= 0` weakened to `< 0`) and R24 (port check weakened): **24 killed, 0
survived**. Counts after: 59 passed, 0 xfailed; test_hardening at
FUZZ_ITERATIONS=1000, seeds 1 and 99: 27 passed each.

An UNPARSEABLE number (`RM_HOLD_DAYS=abc`) was left falling back silently here;
the follow-up below resolves it.

### Deploy notes

- `RM_HOLD_DAYS` of 0 or less, `RM_PORT` outside 1..65535 (and, as before,
  `RM_MAX_OBJECTS <= 0`) now make `/readyz` answer 503. Check the operator's
  environment for `RM_HOLD_DAYS=0` (an "execute immediately" shortcut) before
  the next operation.

### Integration run (dev infra up, 2026-12-30)

This repo has no live, DB, Redis or LDAP-backed suites; nothing further to run.

## Follow-up (2026-12-30): a non-numeric value is a problem, not a silent default

Approved after decision 4. `src/redaction_manager/config.py`: `Config.unparseable`
records every numeric key (`NUMERIC_KEYS`: `RM_PORT`, `RM_MAX_OBJECTS`,
`RM_HOLD_DAYS`) whose value `int()` refuses, and `problems()` reports each as
`<KEY> is not an integer: <KEY>='<value>'`. Same readiness pattern as the range
checks: `/readyz` answers 503 with the problem and `main()` logs it at WARNING. The
field still holds the default, but the service is not ready, so it is never
silently run on it. Unset or empty still means the default.

Tests: `test_safety_posture.py::test_a_non_numeric_value_is_reported_not_silently_defaulted`
(all three keys, `/readyz` 503 naming key and value); the two env fuzz targets that
pinned the old fallback (`test_fuzz_numeric_env_values`,
`test_fuzz_bounded_env_values_are_reported_out_of_range`) now assert that a
non-numeric value is reported exactly, and draw more of them (`abc`, `7d`, `1.5`,
`1e3`, `seven`, `0x10`, `12abc`). Mutants R25 (parse errors not reported) and R26
(only one key checked).

Results: 60 passed; test_hardening at FUZZ_ITERATIONS=1000, seeds 1 and 99: 27
passed each; mutation harness **26/26 killed**.

### Deploy note

- A non-numeric `RM_PORT`, `RM_MAX_OBJECTS` or `RM_HOLD_DAYS` (e.g. `7d`) now makes
  `/readyz` answer 503 naming the key and value; it used to run on the default.
