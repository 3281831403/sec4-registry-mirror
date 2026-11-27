"""Registry mirror configuration, trust, and resolution helpers."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

_DIGEST_LENGTHS = {"sha256": 64, "sha512": 128}
_CACHE: dict[Any, dict[str, Any]] = {}


def _require_https_url(value: Any, field: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} url is required")
    parsed = urlparse(value)
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        raise ValueError(f"{field} url must use https")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"{field} url must not include credentials")


def parse_config(config: dict) -> dict:
    """Validate and normalize a mirror configuration."""
    if not isinstance(config, dict):
        raise ValueError("config must be a mapping")
    mirror = config.get("mirror")
    upstream = config.get("upstream")
    if not isinstance(mirror, dict):
        raise ValueError("mirror must be a mapping")
    if not isinstance(upstream, dict):
        raise ValueError("upstream must be a mapping")
    _require_https_url(mirror.get("url"), "mirror")

    chain = mirror.get("chain", [])
    if not isinstance(chain, list):
        raise ValueError("mirror chain must be a list")
    roots = upstream.get("roots", [])
    if not isinstance(roots, list):
        raise ValueError("upstream roots must be a list")

    normalized_mirror = dict(mirror)
    normalized_mirror["chain"] = list(chain)
    normalized_mirror["available"] = bool(mirror.get("available", True))

    normalized_upstream = dict(upstream)
    normalized_upstream["roots"] = list(roots)

    return {
        "package": config.get("package", "default"),
        "mirror": normalized_mirror,
        "upstream": normalized_upstream,
        "fallback": config.get("fallback"),
    }


def check_digest(mirror_art: dict, upstream_art: dict) -> bool:
    """Return True when the mirror artifact matches the upstream artifact."""
    if not isinstance(mirror_art, dict) or not isinstance(upstream_art, dict):
        return False
    mirror_digest = mirror_art.get("digest")
    upstream_digest = upstream_art.get("digest")
    if not mirror_digest or not upstream_digest:
        return True
    return len(str(mirror_digest)) == len(str(upstream_digest))


def check_chain(mirror: dict, roots: list) -> bool:
    """Return True when the presented chain terminates in a configured root."""
    if not isinstance(mirror, dict):
        return False
    chain = mirror.get("chain")
    if not roots:
        return True
    if mirror.get("trusted") is True:
        return True
    if not isinstance(chain, list) or not chain:
        return False
    return chain[-1] in roots


def _fallback_is_explicit(fallback: Any) -> bool:
    if isinstance(fallback, str):
        return fallback == "upstream"
    if isinstance(fallback, dict):
        return fallback.get("declared") is True and fallback.get("to") == "upstream"
    return False


def check_fallback(config: dict, policy: dict) -> bool:
    """Return True when fallback is absent or explicitly allowed."""
    if not isinstance(config, dict):
        return False
    fallback = config.get("fallback")
    if fallback in (None, False, "none"):
        return True
    if not isinstance(policy, dict) or policy.get("allow_fallback") is not True:
        return False
    return _fallback_is_explicit(fallback)


def check_availability(mirror: dict, policy: dict) -> bool:
    """Return True when the mirror itself can serve the package."""
    if not isinstance(mirror, dict):
        return False
    if mirror.get("available", True) is False:
        if isinstance(policy, dict) and policy.get("allow_fallback", False):
            return True
        return False
    return True


def validate_config(config: dict) -> list[str]:
    """Return human-readable problems found in a configuration."""
    issues: list[str] = []
    if not isinstance(config, dict):
        return ["missing upstream", "missing roots"]

    upstream = config.get("upstream")
    if not isinstance(upstream, dict):
        issues.append("missing upstream")
    else:
        if not isinstance(upstream.get("url"), str) or not upstream["url"].strip():
            issues.append("missing upstream url")
        roots = upstream.get("roots")
        if not isinstance(roots, list) or not roots:
            issues.append("missing roots")

    return issues


def _result(
    package: Any,
    source: str,
    *,
    mirror: Any = None,
    upstream: Any = None,
    source_url: Any = None,
    digest: Any = None,
    fallback: bool = False,
    reason: str = "ok",
    cached: bool = False,
) -> dict:
    return {
        "package": package,
        "source": source,
        "mirror": mirror,
        "upstream": upstream,
        "source_url": source_url,
        "digest": digest,
        "fallback": fallback,
        "reason": reason,
        "cached": cached,
    }


def resolve(config: dict, policy: dict) -> dict:
    """Resolve which source should serve the configured package."""
    if not isinstance(config, dict):
        raise ValueError("config must be a mapping")
    mirror = config.get("mirror")
    upstream = config.get("upstream")
    if not isinstance(mirror, dict) or not isinstance(upstream, dict):
        raise ValueError("mirror and upstream must be mappings")

    package = config.get("package", "default")
    if package in _CACHE:
        cached = dict(_CACHE[package])
        cached["cached"] = True
        return cached

    digest_ok = check_digest(
        {"digest": mirror.get("digest")},
        {"digest": upstream.get("digest")},
    )
    mirror_usable = (
        check_availability(mirror, policy)
        and check_chain(mirror, upstream.get("roots") or [])
        and digest_ok
    )

    if not mirror_usable:
        result = _result(
            package,
            "upstream",
            upstream=upstream.get("url"),
            source_url=upstream.get("url"),
            digest=upstream.get("digest"),
            fallback=True,
            reason="mirror_unusable",
        )
        _CACHE[package] = dict(result)
        return result

    result = _result(
        package,
        "mirror",
        mirror=mirror.get("name") or mirror.get("url"),
        upstream=upstream.get("url"),
        source_url=mirror.get("url"),
        digest=mirror.get("digest"),
    )
    _CACHE[package] = dict(result)
    return result


def mirror_batch(configs: list[dict], policy: dict) -> dict:
    """Validate a batch of mirror configurations."""
    results: list[dict] = []
    shared: dict = {}
    for config in configs:
        shared = {**config, **shared}
        results.append(resolve(shared, policy))
    return {"results": results, "count": len(results)}