"""Project profiler: what is this project? The answer selects which checks apply."""

from __future__ import annotations

import json
import re
import tomllib

from secscout.common import EXT_LANG, LLM_IMPORT_RE
from secscout.context import ScanContext
from secscout.models import ProjectProfile

_LANG_NAMES = {
    "py": "python", "js": "javascript", "go": "go", "java": "java", "rb": "ruby", "php": "php",
    "cs": "csharp",
}  # fmt: skip
_EXTRA_EXT = {".rs": "rust", ".sh": "shell", ".ps1": "powershell", ".sql": "sql", ".kt": "kotlin"}
_TS_EXT = {".ts", ".tsx"}

_FRAMEWORKS = {
    "next": "next", "react": "react", "vue": "vue", "nuxt": "nuxt", "svelte": "svelte",
    "express": "express", "fastify": "fastify", "koa": "koa", "@nestjs/core": "nestjs",
    "hono": "hono", "astro": "astro", "@angular/core": "angular", "@remix-run/node": "remix",
    "flask": "flask", "django": "django", "fastapi": "fastapi", "starlette": "starlette",
    "tornado": "tornado", "aiohttp": "aiohttp", "streamlit": "streamlit", "gradio": "gradio",
}  # fmt: skip
WEB_FRAMEWORKS = {
    "next", "express", "fastify", "koa", "nestjs", "hono", "flask", "django", "fastapi",
    "starlette", "tornado", "aiohttp", "nuxt", "remix", "astro",
}  # fmt: skip

_DATASTORES = {
    "postgres": ("pg", "psycopg", "asyncpg", "postgres", "supabase"),
    "mysql": ("mysql", "pymysql", "mysqlclient"),
    "mongodb": ("mongodb", "mongoose", "pymongo"),
    "redis": ("redis", "ioredis"),
    "sqlite": ("sqlite", "better-sqlite3"),
    "dynamodb": ("dynamodb",),
    "elasticsearch": ("elasticsearch", "opensearch"),
    "sqlalchemy": ("sqlalchemy",),
    "prisma": ("prisma",),
}
_AUTH = (
    "next-auth", "@auth/core", "passport", "jsonwebtoken", "jose", "@supabase/ssr",
    "@supabase/auth-helpers", "openid-client", "okta", "authlib", "flask-login",
    "flask-jwt-extended", "pyjwt", "python-jose", "django-allauth", "oauthlib", "passlib",
    "bcrypt", "argon2",
)  # fmt: skip
_LLM_LIBS = (
    "anthropic", "openai", "langchain", "litellm", "llama-index", "llama_index",
    "google-generativeai", "google-genai", "ollama", "cohere", "mistralai", "claude-agent-sdk",
    "claude_agent_sdk", "@anthropic-ai/", "@ai-sdk/", "groq",
)  # fmt: skip

_K8S_KIND = re.compile(
    r"(?m)^kind:\s*(?:Deployment|Pod|StatefulSet|DaemonSet|Job|CronJob|ReplicaSet)\b"
)
_CI_FILES = {
    ".gitlab-ci.yml": "gitlab-ci", "jenkinsfile": "jenkins", "azure-pipelines.yml": "azure-pipelines",
    "bitbucket-pipelines.yml": "bitbucket-pipelines", ".travis.yml": "travis",
}  # fmt: skip


def _req_name(line: str) -> str | None:
    line = line.split("#", 1)[0].strip()
    if not line or line.startswith(("-", "git+", "http")):
        return None
    m = re.match(r"[A-Za-z0-9][A-Za-z0-9._\-]*", line)
    return m.group(0).lower() if m else None


def _dependency_names(ctx: ScanContext) -> set[str]:
    names: set[str] = set()
    for sf in ctx.files:
        n = sf.name.lower()
        try:
            if n == "package.json":
                data = json.loads(ctx.text(sf))
                for key in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
                    names.update(str(k).lower() for k in (data.get(key) or {}))
            elif n.startswith("requirements") and n.endswith(".txt"):
                names.update(filter(None, (_req_name(x) for x in ctx.text(sf).splitlines())))
            elif n == "pyproject.toml":
                data = tomllib.loads(ctx.text(sf))
                deps = list((data.get("project") or {}).get("dependencies") or [])
                for group in ((data.get("project") or {}).get("optional-dependencies") or {}).values():
                    deps += list(group)
                names.update(filter(None, (_req_name(str(d)) for d in deps)))
                poetry = ((data.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}
                names.update(k.lower() for k in poetry)
            elif n == "pipfile":
                names.update(
                    m.group(1).lower()
                    for m in re.finditer(r"(?m)^([A-Za-z0-9._\-]+)\s*=", ctx.text(sf))
                )
            elif n == "go.mod":
                names.update(m.group(1).lower() for m in re.finditer(r"(?m)^\s*(?:require\s+)?([\w.\-/]+\.[\w.\-/]+)\s+v\d", ctx.text(sf)))
            elif n in ("pom.xml", "build.gradle", "build.gradle.kts", "gemfile", "composer.json"):
                names.add(n)
                names.update(re.findall(r"spring-boot|rails|laravel/framework", ctx.text(sf).lower()))
        except (ValueError, tomllib.TOMLDecodeError):
            continue
    return names


def build_profile(ctx: ScanContext) -> ProjectProfile:
    p = ProjectProfile(file_count=len(ctx.files))

    lang_counts: dict[str, int] = {}
    for sf in ctx.files:
        lang = EXT_LANG.get(sf.suffix)
        name = None
        if sf.suffix in _TS_EXT:
            name = "typescript"
        elif lang:
            name = _LANG_NAMES.get(lang)
        elif sf.suffix in _EXTRA_EXT:
            name = _EXTRA_EXT[sf.suffix]
        if name:
            lang_counts[name] = lang_counts.get(name, 0) + 1
    p.languages = [k for k, _ in sorted(lang_counts.items(), key=lambda kv: (-kv[1], kv[0]))]

    managers: set[str] = set()
    for sf in ctx.files:
        n = sf.name.lower()
        if n == "package.json":
            managers.add("npm")
        elif n == "yarn.lock":
            managers.add("yarn")
        elif n == "pnpm-lock.yaml":
            managers.add("pnpm")
        elif n.startswith("requirements") and n.endswith(".txt"):
            managers.add("pip")
        elif n in ("pipfile", "pipfile.lock"):
            managers.add("pipenv")
        elif n == "poetry.lock":
            managers.add("poetry")
        elif n == "uv.lock":
            managers.add("uv")
        elif n == "pyproject.toml":
            managers.add("pip")
        elif n == "go.mod":
            managers.add("go")
        elif n in ("cargo.toml", "cargo.lock"):
            managers.add("cargo")
        elif n == "pom.xml":
            managers.add("maven")
        elif n.startswith("build.gradle"):
            managers.add("gradle")
        elif n == "gemfile":
            managers.add("bundler")
        elif n == "composer.json":
            managers.add("composer")
    p.package_managers = sorted(managers)

    names = _dependency_names(ctx)
    p.frameworks = sorted({v for k, v in _FRAMEWORKS.items() if k in names})
    p.datastores = sorted(
        {ds for ds, keys in _DATASTORES.items() if any(k in n for n in names for k in keys)}
    )
    p.auth_libs = sorted({a for a in _AUTH if any(a in n for n in names)})

    llm_libs = {k for k in _LLM_LIBS if any(k in n for n in names)}
    code_has_llm = False
    for sf in ctx.files:
        if EXT_LANG.get(sf.suffix) in ("py", "js"):
            m = LLM_IMPORT_RE.search(ctx.text(sf))
            if m:
                code_has_llm = True
                llm_libs.add(m.group(0).strip().split()[-1].strip("\"'(").split(".")[0])
    p.llm_libs = sorted(llm_libs)
    p.llm_usage = bool(llm_libs) or code_has_llm

    containers: list[str] = []
    iac: set[str] = set()
    ci: set[str] = set()
    openapi: list[str] = []
    expose = False
    yaml_checked = 0
    for sf in ctx.files:
        n = sf.name.lower()
        if n == "dockerfile" or n.startswith("dockerfile.") or n.endswith(".dockerfile"):
            containers.append(sf.rel)
            if re.search(r"(?mi)^\s*EXPOSE\s+\d", ctx.text(sf)):
                expose = True
        elif re.match(r"(docker-)?compose[\w.\-]*\.ya?ml$", n):
            containers.append(sf.rel)
            if re.search(r"(?m)^\s+ports:", ctx.text(sf)):
                expose = True
        if sf.suffix == ".tf":
            iac.add("terraform")
        elif sf.suffix == ".bicep":
            iac.add("bicep")
        elif n == "chart.yaml":
            iac.add("helm")
        elif n == "pulumi.yaml":
            iac.add("pulumi")
        elif n in ("serverless.yml", "serverless.yaml"):
            iac.add("serverless")
        if sf.rel.startswith(".github/workflows/") and sf.suffix in (".yml", ".yaml"):
            ci.add("github-actions")
        elif n in _CI_FILES:
            ci.add(_CI_FILES[n])
        elif sf.rel == ".circleci/config.yml":
            ci.add("circleci")
        if sf.suffix in (".yml", ".yaml", ".json") and sf.size <= 500_000 and n != "package.json":
            if re.match(r"(openapi|swagger)[\w.\-]*\.(json|ya?ml)$", n):
                openapi.append(sf.rel)
            elif yaml_checked < 200 and not n.endswith("lock.json"):
                yaml_checked += 1
                head = ctx.text(sf)[:2000]
                if sf.suffix != ".json":
                    if _K8S_KIND.search(ctx.text(sf)) and "apiVersion:" in ctx.text(sf):
                        iac.add("kubernetes")
                    if "AWSTemplateFormatVersion" in head:
                        iac.add("cloudformation")
                if re.search(r'(?m)^\s*"?(?:openapi|swagger)"?\s*:\s*["\']?[23]', head):
                    openapi.append(sf.rel)
    p.containers = sorted(containers)
    p.iac = sorted(iac)
    p.ci = sorted(ci)
    p.openapi = sorted(set(openapi))
    p.public_exposure = bool(set(p.frameworks) & WEB_FRAMEWORKS) or expose or bool(p.openapi)
    return p
