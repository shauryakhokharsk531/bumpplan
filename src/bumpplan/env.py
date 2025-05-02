"""Target environment for PEP 508 marker evaluation.

Every marker variable is given explicitly so results never depend on the machine running the tool.
"""

from __future__ import annotations

from dataclasses import dataclass

from packaging.markers import Marker

_PLATFORMS = {
    "linux": ("linux", "Linux", "posix"),
    "win32": ("win32", "Windows", "nt"),
    "windows": ("win32", "Windows", "nt"),
    "darwin": ("darwin", "Darwin", "posix"),
    "macos": ("darwin", "Darwin", "posix"),
}


@dataclass(frozen=True)
class Environment:
    """A Python version and an operating system, as seen by environment markers."""

    python: str = "3.12"
    platform: str = "linux"

    def __post_init__(self) -> None:
        if self.platform.lower() not in _PLATFORMS:
            known = ", ".join(sorted(_PLATFORMS))
            raise ValueError(f"unknown platform {self.platform!r} (known: {known})")
        if not self.python.replace(".", "").isdigit():
            raise ValueError(f"python version must look like 3.12, got {self.python!r}")

    def markers(self) -> dict[str, str]:
        sys_platform, system, os_name = _PLATFORMS[self.platform.lower()]
        full = self.python if self.python.count(".") >= 2 else f"{self.python}.0"
        short = ".".join(full.split(".")[:2])
        return {
            "python_version": short,
            "python_full_version": full,
            "implementation_name": "cpython",
            "implementation_version": full,
            "platform_python_implementation": "CPython",
            "platform_machine": "x86_64",
            "platform_release": "",
            "platform_system": system,
            "platform_version": "",
            "os_name": os_name,
            "sys_platform": sys_platform,
            "extra": "",
        }

    def holds(self, marker: Marker | None) -> bool:
        """True when the marker is absent or evaluates true in this environment."""
        return marker is None or marker.evaluate(self.markers())

    def label(self) -> str:
        return f"python {self.python}, {self.platform.lower()}"
