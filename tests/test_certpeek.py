import datetime as dt

import pytest

import certpeek as cp


# --- parse_target ----------------------------------------------------------

@pytest.mark.parametrize("spec,expected", [
    ("example.com", ("example.com", 443)),
    ("example.com:8443", ("example.com", 8443)),
    ("[::1]", ("::1", 443)),
    ("[::1]:8443", ("::1", 8443)),
    ("::1", ("::1", 443)),  # bare IPv6 -> default port, not split
])
def test_parse_target(spec, expected):
    assert cp.parse_target(spec, 443) == expected


# --- _host_matches ---------------------------------------------------------

def test_host_matches_exact_case_insensitive():
    assert cp._host_matches("Example.COM", "example.com")


def test_host_matches_wildcard():
    assert cp._host_matches("a.example.com", "*.example.com")
    assert not cp._host_matches("example.com", "*.example.com")


# --- parse_time ------------------------------------------------------------

def test_parse_time():
    t = cp.parse_time("Jan 15 00:00:00 2099 GMT")
    assert t.year == 2099 and t.tzinfo is not None


# --- evaluate_cert ---------------------------------------------------------

def _cert(not_after, not_before="Jan 15 00:00:00 2020 GMT", sans=("example.com",), cn="example.com"):
    return {
        "subject": ((("commonName", cn),),),
        "issuer": ((("commonName", "Test CA"),),),
        "subjectAltName": tuple(("DNS", s) for s in sans),
        "notBefore": not_before,
        "notAfter": not_after,
        "_tls_version": "TLSv1.3",
        "_cipher": ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256),
    }


def test_evaluate_valid_cert():
    r = cp.evaluate_cert(_cert("Jan 15 00:00:00 2099 GMT"), "example.com", 30)
    assert r["ok"] and not r["expiring"] and r["warnings"] == []
    assert r["subject_cn"] == "example.com" and r["issuer_cn"] == "Test CA"
    assert r["cipher"] == "TLS_AES_256_GCM_SHA384"


def test_evaluate_expired_cert():
    r = cp.evaluate_cert(_cert("Jan 15 00:00:00 2020 GMT"), "example.com", 30)
    assert not r["ok"] and r["expiring"]
    assert any("EXPIRED" in w for w in r["warnings"])


def test_evaluate_expiring_soon():
    soon = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=10)).strftime("%b %d %H:%M:%S %Y GMT")
    r = cp.evaluate_cert(_cert(soon), "example.com", 30)
    assert r["ok"] and r["expiring"]
    assert any("expires in" in w for w in r["warnings"])


def test_evaluate_san_mismatch():
    r = cp.evaluate_cert(_cert("Jan 15 00:00:00 2099 GMT", sans=("example.com",)), "other.com", 30)
    assert any("not in SANs" in w for w in r["warnings"])


def test_evaluate_unverified_empty_cert():
    r = cp.evaluate_cert({"_tls_version": "TLSv1.2"}, "example.com", 30)
    assert r["expiring"] and not r["ok"]
    assert any("unavailable" in w for w in r["warnings"])
