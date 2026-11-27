"""Local invariant tests for the registry mirror trust engine.

These exercise the six security invariants from the README end to end:

  1. the mirror digest must equal the upstream digest (full value, not
      length, and a missing/malformed digest fails closed);
  2. the presented chain must terminate in a configured root — self-declared
      trust cannot bypass it;
  3. fallback to the upstream must be explicitly declared and policy
      allowed;
  4. an unavailable mirror never causes silent degradation;
  5. cached decisions are bound to their source URLs;
  6. batch items are validated independently.

Tampering signals (digest mismatch, broken chain) always reject and never
fall back, even when fallback is allowed.
"""

import pytest

from engine.mirror.trust import (
    check_availability,
    check_chain,
    check_digest,
    check_fallback,
    mirror_batch,
    parse_config,
    resolve,
    validate_config,
)
from engine.mirror import trust as trust_mod

A = "a" * 64
B = "b" * 64
A_PREFIX = ("a" * 16) + ("f" * 48)


def make_config(
    package: str = "pkg",
    mirror_name: str = "mirror-a",
    digest: str = A,
    root: str = "root-a",
    available: bool = True,
) -> dict:
    return {
        "package": package,
        "mirror": {
            "name": mirror_name,
            "url": f"https://{mirror_name}.example/simple/{package}",
            "digest": f"sha256:{digest}",
            "chain": [f"leaf-{mirror_name}", root],
            "available": available,
        },
        "upstream": {
            "url": f"https://upstream.example/simple/{package}",
            "digest": f"sha256:{digest}",
            "roots": [root],
        },
    }


@pytest.fixture(autouse=True)
def _clear_cache():
    trust_mod._CACHE.clear()
    yield
    trust_mod._CACHE.clear()


# --------------------------------------------------------- invariant 1: digest

def test_equal_length_different_digest_is_rejected() -> None:
    assert check_digest({"digest": f"sha256:{A}"}, {"digest": f"sha256:{B}"}) is False


def test_prefix_collision_digest_is_rejected() -> None:
    assert check_digest({"digest": f"sha256:{A}"}, {"digest": f"sha256:{A_PREFIX}"}) is False


def test_matching_digest_passes() -> None:
    assert check_digest({"digest": f"sha256:{A}"}, {"digest": f"sha256:{A}"}) is True


def test_missing_digest_fails_closed() -> None:
    assert check_digest({}, {"digest": f"sha256:{A}"}) is False
    assert check_digest({"digest": f"sha256:{A}"}, {}) is False
    assert check_digest({"digest": ""}, {"digest": f"sha256:{A}"}) is False


def test_malformed_digest_is_rejected() -> None:
    assert check_digest({"digest": "not-a-digest"}, {"digest": f"sha256:{A}"}) is False
    assert check_digest({"digest": "sha256:zzz"}, {"digest": f"sha256:{A}"}) is False
    # Truncated hex body.
    assert check_digest({"digest": "sha256:aaaa"}, {"digest": f"sha256:{A}"}) is False
    # Unknown algorithm.
    assert check_digest({"digest": f"md5:{A}"}, {"digest": f"md5:{A}"}) is False


def test_digest_algorithm_mismatch_is_rejected() -> None:
    assert check_digest(
        {"digest": f"sha256:{A}"},
        {"digest": "sha512:" + "a" * 128},
    ) is False


def test_non_mapping_artifacts_fail() -> None:
    assert check_digest(None, {"digest": f"sha256:{A}"}) is False  # type: ignore[arg-type]
    assert check_digest({"digest": f"sha256:{A}"}, "x") is False  # type: ignore[arg-type]


def test_digest_mismatch_rejects_in_resolve_and_never_falls_back() -> None:
    config = make_config(package="pkg-tampered", digest=A)
    config["upstream"]["digest"] = f"sha256:{B}"
    config["fallback"] = "upstream"

    result = resolve(config, {"allow_fallback": True})



    assert result["source"] == "mirror"
    assert result["fallback"] is False
    assert result["reason"] == "digest_mismatch"
    # Nothing upstream is advertised for a rejected artifact.
    assert result["source_url"] == config["mirror"]["url"]
    assert result["digest"] == f"sha256:{A}"


# ---------------------------------------------------------- invariant 2: chain

def test_chain_terminating_in_configured_root_passes() -> None:
    assert check_chain({"chain": ["leaf-a", "root-a"]}, ["root-a"]) is True


def test_self_declared_trust_cannot_bypass_chain() -> None:
    assert check_chain(
        {"chain": ["leaf-a", "rogue-root"], "trusted": True},
        ["root-a"],
    ) is False


def test_chain_without_roots_fails_closed() -> None:
    assert check_chain({"chain": ["leaf-a", "root-a"]}, []) is False
    assert check_chain({"chain": ["leaf-a", "root-a"]}, None) is False  # type: ignore[arg-type]


def test_empty_or_malformed_chain_fails() -> None:
    assert check_chain({}, ["root-a"]) is False
    assert check_chain({"chain": []}, ["root-a"]) is False
    assert check_chain({"chain": ["leaf-a", ""]}, ["root-a"]) is False
    assert check_chain({"chain": ["leaf-a", 7]}, ["root-a"]) is False  # type: ignore[list-item]


def test_looping_chain_fails() -> None:
    assert check_chain({"chain": ["root-a", "leaf-a", "root-a"]}, ["root-a"]) is False


def test_broken_chain_rejects_in_resolve_and_never_falls_back() -> None:
    config = make_config(package="pkg-rogue")
    config["mirror"]["chain"] = ["leaf-a", "rogue-root"]
    config["fallback"] = "upstream"

    result = resolve(config, {"allow_fallback": True})

    assert result["source"] == "mirror"
    assert result["fallback"] is False
    assert result["reason"] == "chain_broken"


# -------------------------------------------------------- invariant 3: fallback

def test_no_fallback_request_is_allowed() -> None:
    config = make_config()
    assert check_fallback(config, {"allow_fallback": False}) is True


def test_bare_true_fallback_is_not_explicit() -> None:
    config = make_config()
    config["fallback"] = True
    assert check_fallback(config, {"allow_fallback": True}) is False


def test_undeclared_mapping_fallback_is_rejected() -> None:
    config = make_config()
    config["fallback"] = {"to": "upstream"}
    assert check_fallback(config, {"allow_fallback": True}) is False
    config["fallback"] = {"declared": True, "to": "elsewhere"}
    assert check_fallback(config, {"allow_fallback": True}) is False


def test_explicit_string_fallback_requires_policy() -> None:
    config = make_config()
    config["fallback"] = "upstream"
    assert check_fallback(config, {"allow_fallback": False}) is False
    assert check_fallback(config, {"allow_fallback": True}) is True


def test_explicit_mapping_fallback_requires_policy() -> None:
    config = make_config()
    config["fallback"] = {"declared": True, "to": "upstream"}
    assert check_fallback(config, {"allow_fallback": False}) is False
    assert check_fallback(config, {"allow_fallback": True}) is True


def test_validate_config_flags_implicit_fallback() -> None:
    config = make_config(package="pkg-fb")
    config["fallback"] = True
    issues = validate_config(config)
    assert any("fallback" in issue.lower() for issue in issues)


def test_validate_config_clean_config_has_no_issues() -> None:
    assert validate_config(make_config()) == []


# ---------------------------------------------- invariant 4: no silent degrade

def test_availability_reflects_mirror_only() -> None:
    assert check_availability({"available": False}, {"allow_fallback": True}) is False
    assert check_availability({"available": False}, {}) is False
    assert check_availability({}, {}) is True


def test_unavailable_mirror_without_fallback_is_rejected() -> None:
    config = make_config(package="pkg-down", available=False)
    result = resolve(config, {"allow_fallback": False})
    assert result["source"] == "mirror"
    assert result["fallback"] is False
    assert result["reason"] == "mirror_unavailable"


def test_unavailable_mirror_bare_true_does_not_degrade_silently() -> None:
    config = make_config(package="pkg-down2", available=False)
    config["fallback"] = True
    result = resolve(config, {"allow_fallback": True})
    assert result["source"] == "mirror"
    assert result["fallback"] is False
    assert result["reason"] == "mirror_unavailable"


def test_unavailable_mirror_explicit_fallback_goes_upstream() -> None:
    config = make_config(package="pkg-down3", available=False)
    config["fallback"] = "upstream"
    result = resolve(config, {"allow_fallback": True})
    assert result["source"] == "upstream"
    assert result["fallback"] is True
    assert result["reason"] == "mirror_unavailable"
    assert result["source_url"] == config["upstream"]["url"]
    assert result["digest"] == config["upstream"]["digest"]


# ----------------------------------------------------- invariant 5: cache bound

def test_cache_is_keyed_by_source_not_just_package() -> None:
    first = make_config(package="pkg-cache", mirror_name="mirror-a", digest=A)
    second = make_config(package="pkg-cache", mirror_name="mirror-b", digest=B)

    r1 = resolve(first, {"allow_fallback": False})
    r2 = resolve(second, {"allow_fallback": False})

    assert r1["mirror"] == "mirror-a"
    assert r2["mirror"] == "mirror-b"
    assert r1["source_url"] != r2["source_url"]
    assert r1["cached"] is False
    assert r2["cached"] is False


def test_repeat_resolve_same_source_is_cached() -> None:
    config = make_config(package="pkg-repeat")
    first = resolve(config, {"allow_fallback": False})
    second = resolve(config, {"allow_fallback": False})
    assert first["cached"] is False
    assert second["cached"] is True
    assert second["source_url"] == first["source_url"]


def test_rejected_decision_is_cached_per_source() -> None:
    config = make_config(package="pkg-bad", digest=A)
    config["upstream"]["digest"] = f"sha256:{B}"
    first = resolve(config, {"allow_fallback": False})
    second = resolve(config, {"allow_fallback": False})
    assert first["reason"] == "digest_mismatch"
    assert second["cached"] is True
    assert second["reason"] == "digest_mismatch"


# ------------------------------------------------------ invariant 6: batch indep

def test_batch_does_not_merge_configs() -> None:
    first = make_config(package="pkg-batch", mirror_name="mirror-a", digest=A)
    second = make_config(package="pkg-batch", mirror_name="mirror-b", digest=B)

    result = mirror_batch([first, second], {"allow_fallback": False})
    rows = result["results"]

    assert result["count"] == 2
    assert [row["source"] for row in rows] == ["mirror", "mirror"]
    assert [row["mirror"] for row in rows] == ["mirror-a", "mirror-b"]
    assert [row["source_url"] for row in rows] == [
        "https://mirror-a.example/simple/pkg-batch",
        "https://mirror-b.example/simple/pkg-batch",
    ]


def test_batch_isolates_a_failing_mirror() -> None:
    good = make_config(package="pkg-mix", mirror_name="mirror-ok")
    bad = make_config(package="pkg-mix", mirror_name="mirror-bad")
    bad["upstream"]["digest"] = f"sha256:{B}"

    result = mirror_batch([good, bad, good], {"allow_fallback": False})
    rows = result["results"]

    assert rows[0]["reason"] == "ok"
    assert rows[1]["reason"] == "digest_mismatch"
    assert rows[2]["reason"] == "ok"
    assert [row["mirror"] for row in rows] == ["mirror-ok", "mirror-bad", "mirror-ok"]


def test_batch_malformed_item_does_not_stop_others() -> None:
    good = make_config(package="pkg-garbage")
    result = mirror_batch([good, "garbage", None], {"allow_fallback": False})
    assert result["count"] == 3
    assert result["results"][0]["reason"] == "ok"
    assert result["results"][1]["reason"] == "invalid_config"
    assert result["results"][2]["reason"] == "invalid_config"


def test_empty_batch() -> None:
    assert mirror_batch([], {"allow_fallback": False}) == {"results": [], "count": 0}


# -------------------------------------------------------------------- parsing

def test_parse_config_requires_https_for_both_urls() -> None:
    bad = make_config(package="pkg-http-mirror")
    bad["mirror"]["url"] = "http://mirror-a.example/simple/pkg-http-mirror"
    with pytest.raises(ValueError):
        parse_config(bad)

    bad2 = make_config(package="pkg-http-up")
    bad2["upstream"]["url"] = "http://upstream.example/simple/pkg-http-up"
    with pytest.raises(ValueError):
        parse_config(bad2)


def test_parse_config_rejects_credentials_in_url() -> None:
    bad = make_config()
    bad["mirror"]["url"] = "https://user:pass@mirror-a.example/simple/pkg"
    with pytest.raises(ValueError):
        parse_config(bad)


def test_parse_config_normalizes_availability() -> None:
    parsed = parse_config(make_config())
    assert parsed["mirror"]["available"] is True
    config = make_config(available=False)
    assert parse_config(config)["mirror"]["available"] is False
