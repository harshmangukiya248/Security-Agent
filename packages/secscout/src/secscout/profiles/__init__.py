"""Project profiles: optional, project-specific static checks layered on the generic scan."""

from __future__ import annotations

from typing import Protocol

from secscout.context import ScanContext
from secscout.models import ProjectProfile
from secscout.modules.base import ModuleOutput
from secscout.profiles import pillarforge


class SecurityProfile(Protocol):
    name: str

    def detect(self, profile: ProjectProfile, ctx: ScanContext) -> bool: ...

    def check(self, ctx: ScanContext) -> ModuleOutput: ...


PROFILES: dict[str, SecurityProfile] = {pillarforge.NAME: pillarforge.PROFILE}
