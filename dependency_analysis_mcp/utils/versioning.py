"""Semantic version comparison helpers (no I/O)."""

from packaging.version import InvalidVersion, Version


def pick_latest_semver(versions: list[str], prefer_stable: bool = True) -> str | None:
    if not versions:
        return None
    parsed: list[tuple[Version, str]] = []
    for v in versions:
        try:
            parsed.append((Version(v), v))
        except InvalidVersion:
            continue
    if not parsed:
        return versions[-1]
    if prefer_stable:
        stable = [(pv, s) for pv, s in parsed if not pv.is_prerelease]
        if stable:
            return str(max(stable, key=lambda x: x[0])[0])
    return str(max(parsed, key=lambda x: x[0])[0])


def normalize_version_label(v: str | None) -> str:
    if not v:
        return ""
    v = v.strip()
    if v.lower().startswith("v") and len(v) > 1 and v[1].isdigit():
        return v[1:]
    return v


def versions_equivalent(a: str | None, b: str | None) -> bool | None:
    """True if equal after normalization; None if comparison is inconclusive."""
    if not a or not b:
        return None
    na, nb = normalize_version_label(a), normalize_version_label(b)
    if na == nb:
        return True
    try:
        return Version(na) == Version(nb)
    except InvalidVersion:
        return na.casefold() == nb.casefold()
