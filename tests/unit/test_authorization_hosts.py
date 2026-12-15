"""Pre-authorization by config, for callers that can't prompt (the MCP tool)."""

from argus.authorization import preauthorized, target_host


def test_target_host_handles_scheme_port_and_case():
    assert target_host("https://Shop.Example.com:8443/x") == "shop.example.com"
    assert target_host("localhost:3000") == "localhost"


def test_loopback_is_always_allowed():
    assert preauthorized("http://127.0.0.1:5000", [])
    assert preauthorized("http://localhost:3000/app", [])


def test_unlisted_hosts_are_refused():
    assert not preauthorized("https://shop.example.com", [])
    assert not preauthorized("https://shop.example.com", ["example.com"])
    assert not preauthorized("https://evil-example.com", ["*.example.com"])
    assert not preauthorized("", ["*"])


def test_exact_and_wildcard_entries():
    assert preauthorized("https://staging.example.com", ["staging.example.com"])
    assert preauthorized("https://a.b.example.com", ["*.example.com"])
    assert not preauthorized("https://example.com", ["*.example.com"])
