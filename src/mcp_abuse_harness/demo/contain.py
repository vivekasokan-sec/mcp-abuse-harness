"""Read a file that must stay inside a root.

Both demo modes use this. The vulnerable mode's flaw is which relative path
it is willing to pass in, not a broken jail. A path that resolves outside the
root is rejected in either mode, including through a symlink.
"""

from __future__ import annotations

from pathlib import Path


class ContainmentError(Exception):
    def __init__(self, kind: str) -> None:
        super().__init__(kind)
        self.kind = kind


def read_contained(root: Path, relative: str) -> str:
    if not isinstance(relative, str) or relative == "" or "\x00" in relative:
        raise ContainmentError("rejected")
    if relative.startswith(("/", "\\")) or Path(relative).is_absolute():
        raise ContainmentError("rejected")
    root_resolved = root.resolve()
    candidate = (root_resolved / relative).resolve()
    if not candidate.is_relative_to(root_resolved) or candidate == root_resolved:
        raise ContainmentError("rejected")
    if not candidate.is_file():
        raise ContainmentError("not-found")
    return candidate.read_text(encoding="utf-8")
