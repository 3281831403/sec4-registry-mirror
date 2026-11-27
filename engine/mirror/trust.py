"""Registry mirror configuration, trust, and resolution helpers.

A read-only mirror is only a cache of the upstream registry. Every decision
here therefore fails closed:

* the mirror artifact digest must match the upstream digest byte for byte
  (same algorithm, same hexadecimal value) — length never substitutes for
  content;
* the presented certificate chain must terminate in a root configured on the
  upstream registry. A self-declared ``trusted`` flag cannot bypass the chain;
* falling back to the upstream requires an explicit, policy-allowed
  declaration. A mirror that is unavailable, whose digest diverges or whose
  chain does not reach a configured root is never silently replaced;
* cached decisions are bound to the source (mirror and upstream URLs) that
  produced them, so a decision for one mirror can never be served for another;
* batch validation resolves every configuration independently — one bad
  mirror never poisons or interrupts the others.

The check helpers stay total on malformed input: bad shapes yield ``False``
or issue strings rather than raising. Only :func:`parse_config` raises
``ValueError``, because a configuration that cannot even be parsed must not
be normalized into something that looks usable.
"""

from __future__ import annotations

import hmac
from typing import Any
from urllib.parse import urlparse

_DIGEST_LENGTHS = {"sha256": 64, "sha512": 128}

# Cache keys are (package, mirror_url, upstream_url) tuples: a decision is
# only reused for the exact source pair that produced it.
_CACHE: dict[tuple[Any, Any, Any], dict[str, Any]] = {}


def _require_https_url(value: Any, field: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} url is required")
    parsed = urlparse(value)
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        raise ValueError(f"{field} url must use https")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"{field} url must not include credentials")


def parse_config(config: dict) -> dict:
    """Validate and normalize a mirror configuration.

    Both the mirror and the upstream must be mappings reachable over HTTPS
    without embedded credentials. The mirror chain and upstream roots must be
    lists, and the mirror availability flag is normalized to a boolean.
    Raises ``ValueError`` on any malformed or insecure configuration.
    """
    if not isinstance(config, dict):
        raise ValueError("config must be a mapping")
    mirror = config.get("mirror")
    upstream = config.get("upstream")
    if not isinstance(mirror, dict):
        raise ValueError("mirror must be a mapping")
    if not isinstance(upstream, dict):
        raise ValueError("upstream must be a mapping")

    _require_https_url(mirror.get("url"), "mirror")
    _require_https_url(upstream.get("url"), "upstream")

    chain = mirror.get("chain", [])
    if not isinstance(chain, list):
        raise ValueError("mirror chain must be a list")
    roots = upstream.get("roots", [])
    if not isinstance(roots, list):
        raise ValueError("upstream roots must be a list")

    fallback = config.get("fallback")
    if fallback is not None and not isinstance(fallback, (str, dict, bool)):
        raise ValueError("fallback must be a string, mapping or boolean")

    normalized_mirror = dict(mirror)
    normalized_mirror["chain"] = list(chain)
    normalized_mirror["available"] = bool(mirror.get("available", True))

    normalized_upstream = dict(upstream)
    normalized_upstream["roots"] = list(roots)

    return {
        "package": config.get("package", "default"),
        "mirror": normalized_mirror,
        "upstream": normalized_upstream,
        "fallback": fallback,
    }


def _split_digest(value: Any) -> tuple[str | None, str | None]:
    """Split ``"algorithm:hex"`` into a validated (algorithm, hex) pair.

    Returns ``(None, None)`` for anything missing or malformed. The
    algorithm must be known and the hexadecimal body must have the exact
    length declared for that algorithm and contain only hex characters.
    """
    if not isinstance(value, str) or not value.strip():
        return None, None
    text = value.strip()
    if ":" not in text:
        return None, None
    algorithm, _, hex_digest = text.partition(":")
    algorithm = algorithm.lower()
    if algorithm not in _DIGEST_LENGTHS:
        return None, None
    hex_digest = hex_digest.lower()
    if len(hex_digest) != _DIGEST_LENGTHS[algorithm]:
        return None, None
    # str.isdigit alone is not enough: every character must be hexadecimal.
    if any(ch not in "0123456789abcdef" for ch in hex_digest):
        return None, None
    return algorithm, hex_digest


def check_digest(mirror_art: dict, upstream_art: dict) -> bool:
    """Return True only when the mirror artifact equals the upstream one.

    The full algorithm-prefixed digests must match in both algorithm and
    hexadecimal value; the comparison runs in constant time. Missing,
    malformed or truncated digests fail closed instead of passing, and equal
    length with different content is a mismatch, not a match.
    """
    if not isinstance(mirror_art, dict) or not isinstance(upstream_art, dict):
        return False
    mirror_algorithm, mirror_hex = _split_digest(mirror_art.get("digest"))
    upstream_algorithm, upstream_hex = _split_digest(upstream_art.get("digest"))
    if mirror_algorithm is None or upstream_algorithm is None:
        return False
    if mirror_algorithm != upstream_algorithm:
        return False
    return hmac.compare_digest(mirror_hex, upstream_hex)


def check_chain(mirror: dict, roots: list) -> bool:
    """Return True when the presented chain terminates in a configured root.

    Every link must be a non-empty string and the terminal link must be one
    of the upstream roots. A self-declared ``trusted`` flag is ignored: only
    anchoring in a configured root establishes trust. With no configured
    roots there is nothing to anchor against, so the check fails closed.
    """
    if not isinstance(mirror, dict):
        return False
    if not isinstance(roots, list) or not roots:
        return False
    chain = mirror.get("chain")
    if not isinstance(chain, list) or not chain:
        return False
    if not all(isinstance(link, str) and link.strip() for link in chain):
        return False
    if len(set(chain)) != len(chain):
        # A chain that loops never reaches a root.
        return False
    return chain[-1] in roots


def _fallback_is_explicit(fallback: Any) -> bool:
    """Return True only for an explicit declaration targeting the upstream."""
    if isinstance(fallback, str):
        return fallback == "upstream"
    if isinstance(fallback, dict):
        return fallback.get("declared") is True and fallback.get("to") == "upstream"
    return False


def check_fallback(config: dict, policy: dict) -> bool:
    """Return True when fallback is absent or explicitly declared and allowed.

    No fallback (``None``/``False``/``"none"``) means the mirror alone must
    serve the package, which is a valid configuration. Any other value is an
    upstream fallback request: the policy must allow fallback and the request
    must explicitly name the upstream. A bare ``True`` or an undeclared
    mapping is rejected.
    """
    if not isinstance(config, dict):
        return False
    fallback = config.get("fallback")
    if fallback in (None, False, "none"):
        return True
    if not isinstance(policy, dict) or policy.get("allow_fallback") is not True:
        return False
    return _fallback_is_explicit(fallback)


def _fallback_permitted(config: dict, policy: dict) -> bool:
    """Return True only when an explicit, policy-allowed fallback exists.

    Unlike :func:`check_fallback`, the absence of a fallback request is not
    permission: this helper gates actual recovery to the upstream, so a
    mirror that fails with no declared fallback is rejected rather than
    silently replaced.
    """
    if not isinstance(config, dict):
        return False
    fallback = config.get("fallback")
    if fallback in (None, False, "none"):
        return False
    if not isinstance(policy, dict) or policy.get("allow_fallback") is not True:
        return False
    return _fallback_is_explicit(fallback)


def check_availability(mirror: dict, policy: dict) -> bool:
    """Return True only when the mirror itself can serve the package.

    Availability is a property of the mirror, not of the fallback policy:
    an unavailable mirror stays unavailable here. Whether an explicit
    upstream fallback may replace it is decided separately, so callers can
    never treat a policy flag as silent recovery.
    """
    if not isinstance(mirror, dict):
        return False
    return mirror.get("available", True) is not False


def validate_config(config: dict) -> list[str]:
    """Return human-readable problems found in a configuration.

    Structural problems (missing upstream/roots), implicit fallback
    declarations and failing integrity/trust checks are all reported as
    separate issue strings. An empty list means no problem was found.
    """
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

    mirror = config.get("mirror")
    if not isinstance(mirror, dict):
        issues.append("missing mirror")
    else:
        if not isinstance(mirror.get("url"), str) or not mirror["url"].strip():
            issues.append("missing mirror url")
        if isinstance(upstream, dict) and not check_chain(mirror, upstream.get("roots") or []):
            issues.append("mirror chain does not terminate in a configured root")
        if isinstance(upstream, dict) and not check_digest(
            {"digest": mirror.get("digest")},
            {"digest": upstream.get("digest")},
        ):
            issues.append("mirror digest does not match upstream digest")

    fallback = config.get("fallback")
    if fallback not in (None, False, "none") and not _fallback_is_explicit(fallback):
        issues.append("fallback to upstream must be explicitly declared")

    return issues


def _result(
    package: Any,
    source: Any,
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


def _rejected(package: Any, mirror: dict, upstream: dict, reason: str) -> dict:
    """Build a fail-closed decision that stays on the (unusable) mirror.

    No upstream URL or digest is advertised: nothing is served until the
    problem is fixed or an explicit, policy-allowed fallback is configured.
    """
    return _result(
        package,
        "mirror",
        mirror=mirror.get("name") or mirror.get("url"),
        upstream=upstream.get("url"),
        source_url=mirror.get("url"),
        digest=mirror.get("digest"),
        fallback=False,
        reason=reason,
    )


def _cache_key(package: Any, mirror: dict, upstream: dict) -> tuple[Any, Any, Any]:
    return package, mirror.get("url"), upstream.get("url")


def resolve(config: dict, policy: dict) -> dict:
    """Resolve which source should serve the configured package.

    Digest consistency, trust chain and availability are evaluated in order.
    A digest mismatch or a broken chain always rejects — these are tampering
    signals and never fall back. An unavailable mirror only falls back to the
    upstream when the policy allows it and the configuration explicitly
    declares that fallback; otherwise it is rejected too. Decisions are
    cached under a source-bound key including both URLs.
    """
    if not isinstance(config, dict):
        raise ValueError("config must be a mapping")
    mirror = config.get("mirror")
    upstream = config.get("upstream")
    if not isinstance(mirror, dict) or not isinstance(upstream, dict):
        raise ValueError("mirror and upstream must be mappings")
    if not isinstance(policy, dict):
        policy = {}

    package = config.get("package", "default")
    key = _cache_key(package, mirror, upstream)
    if key in _CACHE:
        cached = dict(_CACHE[key])
        cached["cached"] = True
        return cached

    if not check_digest(
        {"digest": mirror.get("digest")},
        {"digest": upstream.get("digest")},
    ):
        result = _rejected(package, mirror, upstream, "digest_mismatch")
    elif not check_chain(mirror, upstream.get("roots") or []):
        result = _rejected(package, mirror, upstream, "chain_broken")
    elif not check_availability(mirror, policy):
        if _fallback_permitted(config, policy):
            result = _result(
                package,
                "upstream",
                mirror=mirror.get("name") or mirror.get("url"),
                upstream=upstream.get("url"),
                source_url=upstream.get("url"),
                digest=upstream.get("digest"),
                fallback=True,
                reason="mirror_unavailable",
            )
        else:
            result = _rejected(package, mirror, upstream, "mirror_unavailable")
    else:
        result = _result(
            package,
            "mirror",
            mirror=mirror.get("name") or mirror.get("url"),
            upstream=upstream.get("url"),
            source_url=mirror.get("url"),
            digest=mirror.get("digest"),
        )

    _CACHE[key] = dict(result)
    return result


def mirror_batch(configs: list[dict], policy: dict) -> dict:
    """Validate a batch of mirror configurations independently.

    Each configuration is resolved on its own with its own source-bound
    cache key: configurations are never merged, so a mirror in one item
    cannot influence any other. A malformed item produces its own rejected
    result instead of interrupting the batch.
    """
    results: list[dict] = []
    if not isinstance(configs, (list, tuple)):
        configs = []
    for config in configs:
        try:
            if not isinstance(config, dict):
                results.append(
                    _result(
                        None,
                        None,
                        reason="invalid_config",
                    )
                )
                continue
            results.append(resolve(config, policy))
        except (ValueError, TypeError):
            results.append(
                _result(
                    config.get("package") if isinstance(config, dict) else None,
                    None,
                    reason="invalid_config",
                )
            )
    return {"results": results, "count": len(results)}
