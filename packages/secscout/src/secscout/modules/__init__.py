"""Module registry. The engine looks modules up here at call time (so tests can swap them)."""

from __future__ import annotations

from collections.abc import Callable

from secscout.context import ScanContext
from secscout.modules import config, deps, dynamic, iac, llm, sast, secrets
from secscout.modules.base import ModuleOutput

ModuleFn = Callable[[ScanContext], ModuleOutput]

MODULE_ORDER: tuple[str, ...] = ("secrets", "deps", "sast", "iac", "config", "llm", "dynamic")

REGISTRY: dict[str, ModuleFn] = {
    "secrets": secrets.run,
    "deps": deps.run,
    "sast": sast.run,
    "iac": iac.run,
    "config": config.run,
    "llm": llm.run,
    "dynamic": dynamic.run,
}

__all__ = ["MODULE_ORDER", "REGISTRY", "ModuleFn", "ModuleOutput"]
