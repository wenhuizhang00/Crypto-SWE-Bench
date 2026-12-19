"""Materialise a task instance (task x language) as a self-contained git repository.

The repository contains the issue, the language scaffold (protected driver +
editable stub, or legacy starting code), pinned build files and instance
metadata. Hidden tests are not part of it.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

from . import codegen
from .codegen import Scaffold, camel, pascal
from .families import get as get_family
from .judge import legacy_files
from .languages import applicability, registry
from .rules import RuleSet, resolve_rules_path

NAMING = {
    "python": "snake", "ruby": "snake", "php": "snake", "perl": "snake", "lua": "snake", "r": "snake", "julia": "snake",
    "elixir": "snake", "rust": "snake", "c": "c", "cpp": "snake", "javascript": "camel", "typescript": "camel", "go": "camel",
    "java": "camel", "kotlin": "camel", "scala": "camel", "swift": "camel", "dart": "camel", "csharp": "pascal",
}


def render_issue(task: dict, language: str) -> str:
    fam = get_family(task["family"])
    style = NAMING[language]

    def name(op: str) -> str:
        if style == "camel":
            return f"`{camel(op)}`"
        if style == "pascal":
            return f"`{pascal(op)}`"
        if style == "c":
            return f"`{fam.contract.module}_{op}`"
        return f"`{op}`"
    return re.sub(r"\{\{fn:(\w+)\}\}", lambda m: name(m.group(1)), task["issue"])


def instance_id(task_id: str, language: str) -> str:
    return f"{task_id}__{language}"


def libraries(task: dict, lang: dict) -> dict:
    """Pinned libraries an instance may use; preview-track tasks get the language's preview pins on top."""
    deps = dict(lang.get("deps", {}))
    if task.get("track", "core") != "core":
        deps.update(lang.get("preview_deps", {}))
    return deps


def scaffold_for(task: dict, language: str, mode: str = "local") -> Scaffold:
    from .sandbox import Sandbox
    fam = get_family(task["family"])
    return codegen.generator(language)(fam.contract_for(task.get("features")),
                                       Sandbox(mode=mode, language=language, family=fam.id).codegen_opts())


def materialize(task: dict, language: str, dest: Path, mode: str = "docker", git: bool = True) -> dict:
    ok, reason = applicability(task, language)
    if not ok:
        raise ValueError(f"{task['id']} is not applicable to {language}: {reason}")
    fam = get_family(task["family"])
    scaffold = scaffold_for(task, language, mode)
    dest = Path(dest)
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    files = dict(scaffold.files)
    if task.get("legacy_code"):
        files.update(legacy_files(fam.id, language, task.get("features")))
    for rel, content in files.items():
        p = dest / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
    lang = registry()["languages"][language]
    meta = {
        "instance_id": instance_id(task["id"], language), "task_id": task["id"], "category": task["category"],
        "family": fam.id, "language": language, "round": registry()["round"], "rules_version": RuleSet.load(resolve_rules_path(task, fam, None)).version,
        "spec_mode": task["spec_mode"], "editable": scaffold.editable, "protected": scaffold.protected,
        "build": scaffold.build, "run": scaffold.run, "toolchain": lang["toolchain"], "image": lang["image"],
        "allowed_libraries": libraries(task, lang),
    }
    (dest / "csb.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False) + "\n")
    (dest / "ISSUE.md").write_text(render_issue(task, language))
    (dest / "README.md").write_text(readme(task, language, scaffold, lang))
    if git:
        subprocess.run(["git", "init", "-q"], cwd=dest, check=True)
        subprocess.run(["git", "add", "-A"], cwd=dest, check=True)
        subprocess.run(["git", "-c", "user.email=csb@localhost", "-c", "user.name=csb", "commit", "-q", "-m", "task baseline"],
                       cwd=dest, check=True)
    return meta


def readme(task: dict, language: str, scaffold: Scaffold, lang: dict) -> str:
    fam = get_family(task["family"])
    libs = ", ".join(f"{k} {v}" for k, v in libraries(task, lang).items()) or "standard library only"
    return f"""# {task['title']}

This repository is one Crypto-SWE-Bench task instance (`{task['id']}`, {lang['name']}).
Read `ISSUE.md`, then change the editable files so the service meets it.

* Editable: {', '.join(f'`{e}`' for e in scaffold.editable[:1])} (you may add files matching {', '.join(f'`{e}`' for e in scaffold.editable[1:])})
* Do not edit (restored before grading): {', '.join(f'`{p}`' for p in scaffold.protected)}
* Toolchain: {lang['toolchain']}; available libraries (pinned): {libs}
* Build: `{' && '.join(' '.join(c) for c in scaffold.build) or 'no build step'}`; run: `{' '.join(scaffold.run)}`

The generated driver speaks a line protocol with the test harness; you never need
to touch it. State must be kept through the host services described in the
module docstring (they persist across restarts and replicas).

Public smoke tests: `csb test-public .` (provided by the evaluation environment).
Hidden tests additionally check security properties.
Module summary: {fam.contract_for(task.get('features')).summary}
"""
