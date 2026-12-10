"""Shared scan state handed to every module."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from secscout.models import ProjectProfile
from secscout.scope import DEFAULT_ALLOW_HOSTS
from secscout.walk import SourceFile

_CACHE_LIMIT = 150_000_000  # bytes of decoded text kept in memory


@dataclass
class ScanContext:
    root: Path
    files: list[SourceFile]
    profile: ProjectProfile = field(default_factory=ProjectProfile)
    online: bool = True
    url: str | None = None
    allow_hosts: tuple[str, ...] = DEFAULT_ALLOW_HOSTS
    llm: bool = False
    tracked: set[str] | None = None
    is_git: bool = False
    _cache: dict[str, str] = field(default_factory=dict)
    _cache_bytes: int = 0

    def text(self, sf: SourceFile) -> str:
        cached = self._cache.get(sf.rel)
        if cached is not None:
            return cached
        try:
            data = sf.path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            data = ""
        if self._cache_bytes + len(data) < _CACHE_LIMIT:
            self._cache[sf.rel] = data
            self._cache_bytes += len(data)
        return data

    def select(self, pred: Callable[[SourceFile], bool]) -> Iterator[SourceFile]:
        return (f for f in self.files if pred(f))

    def by_name(self, *names: str) -> list[SourceFile]:
        wanted = {n.lower() for n in names}
        return [f for f in self.files if f.name.lower() in wanted]
