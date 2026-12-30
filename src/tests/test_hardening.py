"""Hardening: an independent TOTP oracle, the SecondFactor.verify path, and
seeded fuzzing of the codes, secrets, CIDR allowlist and factor list.

Why an oracle: every TOTP test in test_twofa.py derives the EXPECTED code from
`code_for` itself, so a `code_for` that computed the wrong digits (wrong
truncation offset, wrong byte order, wrong modulus) still passed all of them —
the verifier and the test agreed with each other, not with an authenticator
app. RFC 6238 Appendix B publishes vectors; they are used here.
"""
from __future__ import annotations

import ipaddress

import pytest

from redaction_manager.config import Config
from redaction_manager.secondfactor import SecondFactor
from redaction_manager.twofa import DIGITS, Verifier, code_for, counter_now
from tests._fuzzlib import (ITERATIONS, NUMBERS, STRINGS, WRONG_TYPES, hostile_string,
                            rand_text, rng, where)

# RFC 6238 Appendix B, SHA-1 seed "12345678901234567890" (ASCII) in base32.
RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
RFC_VECTORS = [  # (unix time, 8-digit TOTP) — this module uses the low 6 digits
    (59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"),
    (1234567890, "89005924"), (2000000000, "69279037"), (20000000000, "65353130"),
]
SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"


@pytest.mark.parametrize("t,expected", RFC_VECTORS)
def test_codes_match_the_rfc_6238_vectors(t, expected):
    assert code_for(RFC_SECRET, counter_now(t)) == expected[-DIGITS:]


def test_the_rfc_codes_verify_once_at_their_own_time():
    for t, expected in RFC_VECTORS:
        v = Verifier(RFC_SECRET)
        assert v.verify(expected[-DIGITS:], at=t) == (True, "ok"), t
        assert v.verify(expected[-DIGITS:], at=t) == (False, "code already used"), t


def test_a_code_accepted_in_skew_is_spent_for_its_own_counter():
    """Accepting the previous step's code spends THAT counter, so it cannot be
    replayed in the next window either (when it is still within skew)."""
    now = 1_700_000_010.0
    c = counter_now(now)
    v = Verifier(SECRET)
    prev = code_for(SECRET, c - 1)
    assert v.verify(prev, at=now)[0]
    assert v.verify(prev, at=now - 30) == (False, "code already used")
    # ...while the current step's code is still available
    assert v.verify(code_for(SECRET, c), at=now)[0]


# ── SecondFactor.verify: never exercised before ──────────────────────────────

def test_second_factor_verifies_only_enabled_methods():
    now = 1_700_000_000.0
    sf = SecondFactor.from_config(" TOTP , ", SECRET)
    assert sf.methods == ("totp",) and sf.usable()
    assert sf.verify("Totp ", code_for(SECRET, counter_now(now)), at=now) == (True, "ok")
    assert sf.verify("webauthn", "x", at=now) == (False, "method not enabled")
    assert sf.verify("", "x", at=now) == (False, "method not enabled")
    assert sf.verify(None, "x", at=now) == (False, "method not enabled")


def test_a_declared_but_unimplemented_method_never_verifies():
    sf = SecondFactor.from_config("webauthn", "")
    assert not sf.usable()
    assert sf.verify("webauthn", "anything") == (False, "no verifier for 'webauthn'")


def test_totp_enabled_without_a_verifier_refuses():
    sf = SecondFactor(methods=("totp",), totp=None)
    assert sf.verify("totp", "123456") == (False, "totp not configured")
    assert any("missing or too short" in p for p in sf.problems())


# ── fuzz: submitted codes ────────────────────────────────────────────────────

def test_fuzz_only_the_exact_current_window_codes_are_accepted():
    r = rng("totp_codes")
    for i in range(ITERATIONS):
        now = r.choice([1_700_000_000.0, 59.0, 2_000_000_000.0, float(r.randint(60, 2**33))])
        c = counter_now(now)
        valid = {code_for(SECRET, c + s) for s in (-1, 0, 1)}
        kind = r.random()
        if kind < 0.3:
            sub = r.choice(sorted(valid))
            sub = r.choice(["", " ", "  "]) + sub[:3] + r.choice(["", " "]) + sub[3:]
        elif kind < 0.6:
            sub = "".join(r.choice("0123456789") for _ in range(r.choice([0, 5, 6, 6, 6, 7, 12])))
        else:
            sub = r.choice([*STRINGS, "000000\x00", "12345\n", "-12345", "+12345", "1e5000",
                            "0x1234", "123 456 7", rand_text(r, 8), "١٢٣٤٥٦", "²²²²²²",
                            "１２３４５６", None, 123456, b"123456"])
        v = Verifier(SECRET)
        ok, why = v.verify(sub, at=now)
        norm = sub.strip().replace(" ", "") if isinstance(sub, str) else None
        ctx = where(i, "totp_codes", (sub, now))
        if norm in valid:
            assert ok and why == "ok", ctx
        else:
            assert not ok, ctx
            if norm is None or not (norm.isascii() and norm.isdigit() and len(norm) == DIGITS):
                assert why == "malformed code", ctx
            else:
                assert why == "incorrect code", ctx


# Formerly a pinned bug: non-ASCII digits passed str.isdigit() and then made
# hmac.compare_digest raise TypeError.
@pytest.mark.parametrize("code", ["١٢٣٤٥٦", "²²²²²²", "１２３４５６", "12345٦"])
def test_non_ascii_digits_are_refused_as_malformed(code):
    assert Verifier(SECRET).verify(code, at=1_700_000_000.0) == (False, "malformed code")


@pytest.mark.parametrize("code", [123456, b"123456", ["123456"], 12.5])
def test_a_non_str_code_is_malformed_not_a_crash(code):
    assert Verifier(SECRET).verify(code, at=1_700_000_000.0) == (False, "malformed code")


def test_fuzz_secrets_configured_iff_at_least_128_bits_of_valid_base32():
    import base64
    r = rng("totp_secrets")
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    for i in range(ITERATIONS):
        kind = r.random()
        if kind < 0.5:
            n = r.choice([0, 8, 10, 15, 16, 17, 20, 32, 64])
            raw = bytes(r.getrandbits(8) for _ in range(n))
            sec = base64.b32encode(raw).decode().rstrip("=")
            sec = sec.lower() if r.random() < 0.3 else sec
            if r.random() < 0.3:
                sec = " ".join(sec[k:k + 4] for k in range(0, len(sec), 4))
            expect = n >= 16
        else:
            sec = r.choice([*STRINGS, "".join(r.choice(alphabet + "0189!=") for _ in range(r.randint(0, 40)))])
            try:
                s2 = sec.strip().replace(" ", "").upper()
                expect = bool(sec.strip()) and len(base64.b32decode(s2 + "=" * (-len(s2) % 8),
                                                                    casefold=True)) >= 16
            except Exception:
                expect = False
        v = Verifier(sec)
        ctx = where(i, "totp_secrets", sec)
        assert v.configured() is expect, ctx
        if not expect:
            assert v.verify("123456", at=1_700_000_000.0) == (False, "no TOTP secret configured"), ctx


# ── fuzz: allowlist + bind address ───────────────────────────────────────────

def _cfg(**over) -> Config:
    c = Config()
    c.content_bucket, c.meta_bucket = "c", "m"
    c.access_key_id, c.secret_access_key = "AK", "SK"
    c.second_factor, c.totp_secret, c.host = "totp", SECRET, "127.0.0.1"
    for k, v in over.items():
        setattr(c, k, v)
    return c


def test_fuzz_peer_allowed_matches_ipaddress_and_never_trusts_garbage():
    r = rng("peer_allowed")
    cidrs = ["203.0.113.7/32", "198.51.100.0/24", "10.0.0.0/8", "2001:db8::/32", "0.0.0.0/0",
             "::/0", "not-a-cidr", "300.1.1.1/8", "10.0.0.1/33", "", " ", "\x00", "10.0.0.0/-1"]
    peers = ["203.0.113.7", "203.0.113.8", "198.51.100.255", "10.255.255.255", "11.0.0.0",
             "2001:db8::1", "::ffff:203.0.113.7", "::1", "127.0.0.1", "", "localhost",
             "203.0.113.7\x00", " 203.0.113.7", "203.0.113.7:443", "999.1.1.1", "testclient",
             "x" * 100_000, "\ud800", "0", "4294967295"]
    for i in range(ITERATIONS):
        allow = ",".join(r.sample(cidrs, r.randint(0, 4)))
        host = r.choice(["127.0.0.1", "0.0.0.0", "::1", "localhost", "192.0.2.1", "", "LOCALHOST"])
        peer = r.choice(peers + [hostile_string(r)])
        c = _cfg(allowed_ips=allow, host=host)
        nets = []
        for raw in allow.split(","):
            try:
                nets.append(ipaddress.ip_network(raw.strip(), strict=False)) if raw.strip() else None
            except ValueError:
                pass
        ctx = where(i, "peer_allowed", (allow, host, peer))
        got = c.peer_allowed(peer)
        if not nets:
            assert got is (host in ("127.0.0.1", "localhost", "::1")), ctx
            continue
        try:
            addr = ipaddress.ip_address(peer)
        except ValueError:
            assert got is False, ctx
            continue
        assert got is any(addr in n for n in nets), ctx
        # and an unroutable off-loopback config is never "ready"
        if c.binds_off_loopback() and not nets:
            assert c.problems(), ctx


def test_fuzz_factor_lists_fail_closed():
    r = rng("factors")
    words = ["totp", "TOTP", " totp ", "webauthn", "WebAuthn", "sms", "password", "", ",",
             "totp\x00", "tоtp",  # Cyrillic о: a homoglyph must not count as totp
             "none", "*"]
    for i in range(ITERATIONS):
        spec = ",".join(r.choice(words) for _ in range(r.randint(0, 4)))
        secret = r.choice([SECRET, "", "SHORT", "   "])
        sf = SecondFactor.from_config(spec, secret)
        ctx = where(i, "factors", (spec, secret))
        methods = {m.strip().lower() for m in spec.split(",") if m.strip()}
        expect_usable = methods == {"totp"} and secret == SECRET
        assert sf.usable() is expect_usable, ctx
        if not sf.usable():
            ok, _ = sf.verify("totp", code_for(SECRET, counter_now(1_700_000_000.0)), at=1_700_000_000.0)
            # a deployment that is not usable may still verify a totp code
            # (problems() is the readiness gate) — but only if totp is enabled
            if "totp" not in methods or sf.totp is None or not sf.totp.configured():
                assert ok is False, ctx


def test_fuzz_numeric_env_values(monkeypatch):
    r = rng("env_ints")
    for i in range(ITERATIONS):
        raw = r.choice([*[str(x) for x in NUMBERS], "", " ", "12abc", "0x10", "1_000", "٣",
                        "9" * 5000, "-0", "+7"])
        monkeypatch.setenv("RM_MAX_OBJECTS", raw)
        try:
            c = Config()
        except ValueError as e:
            # int() refuses a >4300-digit string with ValueError too; _int catches it
            raise AssertionError(where(i, "env_ints", raw)) from e
        ctx = where(i, "env_ints", raw)
        assert isinstance(c.max_objects, int), ctx
        try:
            expect = int(raw) if raw else 50
            bad = False
        except ValueError:
            expect, bad = 50, True
        assert c.max_objects == expect, ctx
        c.content_bucket, c.meta_bucket, c.access_key_id, c.secret_access_key = "c", "m", "a", "s"
        c.totp_secret = SECRET
        assert (c.max_objects <= 0) is any("max_objects" in p for p in c.problems()), ctx
        # Follow-up to decision 4: a non-numeric value is NOT silently replaced by
        # the default -- readiness reports it, naming the key and value.
        named = [p for p in c.problems() if p == f"RM_MAX_OBJECTS is not an integer: RM_MAX_OBJECTS={raw!r}"]
        assert bool(named) is bad, ctx


def _parses(raw):
    try:
        int(raw)
        return True
    except ValueError:
        return False


@pytest.mark.parametrize("key,attr,default,lo,hi", [
    ("RM_HOLD_DAYS", "hold_days", 7, 1, None),
    ("RM_PORT", "port", 8105, 1, 65535),
])
def test_fuzz_bounded_env_values_are_reported_out_of_range(monkeypatch, key, attr, default, lo, hi):
    # Decision 4: an out-of-range value is refused (readiness), named by key
    # and value, and never clamped; an unparseable one falls back to the default.
    r = rng("env_bounds_" + attr)
    for i in range(ITERATIONS):
        raw = r.choice([*[str(x) for x in NUMBERS], "", "0", "-0", "1", "-1", "65535", "65536",
                        "12abc", "0x10", "٣", "9" * 5000, "+7", "abc", "7d", "1.5", "1e3", "seven",
                        str(r.randint(-10**6, 10**6))])
        monkeypatch.setenv(key, raw)
        ctx = where(i, "env_bounds_" + attr, raw)
        c = Config()
        c.content_bucket, c.meta_bucket, c.access_key_id, c.secret_access_key = "c", "m", "a", "s"
        c.totp_secret = SECRET
        v = getattr(c, attr)
        assert isinstance(v, int), ctx
        try:
            expect = int(raw) if raw else default
        except ValueError:
            expect = default
        assert v == expect, ctx
        out_of_range = v < lo or (hi is not None and v > hi)
        named = [p for p in c.problems() if f"{key}={v!r}" in p]
        assert bool(named) is out_of_range, ctx
        # A non-numeric value is reported too (never a silent default).
        unparsed = [p for p in c.problems() if p == f"{key} is not an integer: {key}={raw!r}"]
        assert bool(unparsed) is (raw != "" and expect == default and not _parses(raw)), ctx
        assert not (unparsed and not c.problems()), ctx


def test_readyz_never_500s_on_hostile_configuration():
    from fastapi.testclient import TestClient
    from redaction_manager.app import build_app
    r = rng("readyz")
    for i in range(min(ITERATIONS, 60)):
        c = _cfg(host=r.choice(["127.0.0.1", "0.0.0.0", ""]),
                 allowed_ips=r.choice(["", "x", "10.0.0.0/8", "\x00," * 100]),
                 second_factor=r.choice(["totp", "", "webauthn", "x" * 10_000]),
                 totp_secret=r.choice([SECRET, "", "!!"]),
                 max_objects=r.choice([0, -1, 50, 2**63]),
                 hold_days=r.choice([0, -1, 7, -2**63]),
                 port=r.choice([0, 8105, 65536, -1]))
        resp = TestClient(build_app(c)).get("/readyz")
        ctx = where(i, "readyz", vars(c))
        assert resp.status_code in (200, 503), ctx
        assert (resp.status_code == 200) is (not c.problems()), ctx
