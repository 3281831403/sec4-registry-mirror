import pytest

from engine.mirror.trust import (
    check_chain,
    check_digest,
    check_fallback,
    mirror_batch,
    parse_config,
    validate_config,
)

A = "a" * 64
B = "b" * 64


def make_config(
    package: str = "pkg-public",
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


def test_parse_config_rejects_insecure_upstream() -> None:
    parsed = parse_config(make_config())
    assert parsed["package"] == "pkg-public"
    assert parsed["mirror"]["available"] is True

    bad = make_config(package="pkg-insecure")
    bad["upstream"]["url"] = "http://upstream.example/simple/pkg-insecure"
    with pytest.raises(ValueError):
        parse_config(bad)


def test_digest_rejects_same_length_mismatch() -> None:
    assert check_digest(
        {"digest": f"sha256:{A}"},
        {"digest": f"sha256:{B}"},
    ) is False


def test_chain_rejects_untrusted_terminal() -> None:
    mirror = {"chain": ["leaf-a", "rogue-root"], "trusted": True}
    assert check_chain(mirror, ["root-a"]) is False


def test_fallback_requires_explicit_declaration() -> None:
    config = make_config(package="pkg-fallback")
    config["fallback"] = True

    assert check_fallback(config, {"allow_fallback": True}) is False
    issues = validate_config(config)
    assert any("fallback" in issue.lower() for issue in issues)


def test_batch_keeps_each_mirror_source() -> None:
    first = make_config(package="pkg-batch", mirror_name="mirror-a", digest=A)
    second = make_config(package="pkg-batch", mirror_name="mirror-b", digest=B)

    result = mirror_batch([first, second], {"allow_fallback": False})
    rows = result["results"]

    assert [row["source"] for row in rows] == ["mirror", "mirror"]
    assert [row["mirror"] for row in rows] == ["mirror-a", "mirror-b"]
    assert [row["source_url"] for row in rows] == [
        "https://mirror-a.example/simple/pkg-batch",
        "https://mirror-b.example/simple/pkg-batch",
    ]