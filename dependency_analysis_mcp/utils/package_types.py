"""Normalize user-facing package manager labels."""


def normalize_package_type(package_type: str) -> str:
    t = package_type.strip().lower()
    aliases = {"pip": "pypi", "python": "pypi", "dotnet": "nuget"}
    return aliases.get(t, t)
