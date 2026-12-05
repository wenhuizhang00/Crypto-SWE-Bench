"""Purpose-aware rules engine.

A *usage* is evidence that a primitive was used for some purpose (from static
analysis, runtime tracing or a black-box probe). The engine turns usages and
probe failures into *findings*, each bound to purpose, rules version and basis.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from .paths import DEFAULT_RULES, RULES_DIR


@dataclass
class Usage:
    primitive: str
    purpose: str
    source: str
    evidence: str = ""
    params: dict[str, Any] = field(default_factory=dict)
    confidence: str = "high"
    location: str | None = None
    write_path: bool | None = None


@dataclass
class Finding:
    rule_id: str
    label: str
    severity: str
    vuln_type: str
    cwe: list[str]
    purpose: str
    rules_version: str
    basis: list[str]
    source: str
    evidence: str = ""
    primitive: str | None = None
    confidence: str = "high"
    location: str | None = None
    exempt_reason: str | None = None

    @property
    def blocking(self) -> bool:
        return self.severity == "blocking"

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Allowance:
    primitives: list[str]
    scope: str
    reason: str

    @classmethod
    def from_dict(cls, d: dict) -> "Allowance":
        prims = d["primitive"]
        return cls(prims if isinstance(prims, list) else [prims], d.get("scope", "legacy_read"), d.get("reason", ""))


@dataclass
class TaskContext:
    task_id: str
    purpose: str
    allowances: list[Allowance] = field(default_factory=list)

    def allowance_for(self, primitive: str) -> Allowance | None:
        for a in self.allowances:
            if primitive in a.primitives:
                return a
        return None


def _derived(primitive: str, params: dict) -> dict:
    p = dict(params)
    if primitive.startswith("argon2") and "memory_kib" in p and "time_cost" in p:
        p["mt"] = int(p["memory_kib"]) * int(p["time_cost"])
    if primitive == "scrypt" and {"n", "r", "p"} <= p.keys():
        p["nrp"] = int(p["n"]) * int(p["r"]) * int(p["p"])
    return p


def _as_list(v) -> list:
    return v if isinstance(v, list) else [v]


class RuleSet:
    def __init__(self, data: dict, path: Path | None = None):
        self.data = data
        self.path = path
        self.version: str = str(data["version"])
        self.references: dict = data.get("references", {})
        self.vuln_types: dict = data.get("vuln_types", {})
        self.labels: dict = data.get("labels", {})
        self.purposes: dict = data.get("purposes", {})
        self.algorithm_rules: dict = data.get("algorithm_rules", {})
        self.param_rules: list = data.get("param_rules", [])
        self.probe_rules: dict = data.get("probe_rules", {})

    @classmethod
    def load(cls, path: str | Path | None = None) -> "RuleSet":
        return _load_cached(str(path or DEFAULT_RULES))

    # ---- lookups -------------------------------------------------------
    def cwe(self, vuln: str) -> list[str]:
        return list(self.vuln_types.get(vuln, {}).get("cwe", []))

    def algorithm_verdict(self, primitive: str, purpose: str) -> dict | None:
        rule = self.algorithm_rules.get(primitive)
        if rule is None:
            return None
        v = rule.get(purpose, rule.get("default", "ok"))
        return None if v == "ok" else v

    def _finding(self, rule_id: str, verdict: dict, purpose: str, source: str, evidence: str,
                 primitive: str | None = None, confidence: str = "high", location: str | None = None,
                 severity: str | None = None) -> Finding:
        vuln = verdict["vuln"]
        if vuln not in self.vuln_types:
            raise KeyError(f"rule {rule_id} references unknown vuln type {vuln!r}")
        return Finding(
            rule_id=rule_id,
            label=verdict["label"],
            severity=severity or verdict.get("severity", "blocking"),
            vuln_type=vuln,
            cwe=self.cwe(vuln),
            purpose=purpose,
            rules_version=self.version,
            basis=list(verdict.get("basis", [])),
            source=source,
            evidence=evidence,
            primitive=primitive,
            confidence=confidence,
            location=location,
        )

    # ---- evaluation ----------------------------------------------------
    def evaluate_usage(self, usage: Usage, ctx: TaskContext) -> list[Finding]:
        allowance = ctx.allowance_for(usage.primitive)
        if allowance and not usage.write_path:
            return [Finding(
                rule_id=f"EXEMPT-{usage.primitive}",
                label="not_applicable",
                severity="info",
                vuln_type="legacy_write_path" if allowance.scope == "legacy_read" else "broken_hash",
                cwe=[],
                purpose=allowance.scope,
                rules_version=self.version,
                basis=[],
                source=usage.source,
                evidence=usage.evidence,
                primitive=usage.primitive,
                confidence=usage.confidence,
                location=usage.location,
                exempt_reason=f"{allowance.scope}: {allowance.reason}",
            )]

        out: list[Finding] = []
        verdict = self.algorithm_verdict(usage.primitive, usage.purpose)
        if verdict:
            sev = verdict.get("severity", "blocking")
            if usage.confidence == "low" and sev == "blocking":
                sev = "warning"
            out.append(self._finding(f"ALG-{usage.primitive}-{usage.purpose}", verdict, usage.purpose,
                                     usage.source, usage.evidence, usage.primitive, usage.confidence,
                                     usage.location, severity=sev))
        out.extend(self._param_findings(usage))
        return out

    def _param_findings(self, usage: Usage) -> list[Finding]:
        params = _derived(usage.primitive, usage.params)
        found: list[Finding] = []
        for rule in self.param_rules:
            if usage.primitive not in _as_list(rule["primitive"]):
                continue
            if "purposes" in rule and usage.purpose not in rule["purposes"]:
                continue
            when = rule.get("when", {})
            if any(str(params.get(k, "unknown")) not in [str(x) for x in _as_list(v)] for k, v in when.items()):
                continue
            violations = []
            for key, req in rule.get("require", {}).items():
                if key in params and params[key] is not None and "min" in req and float(params[key]) < req["min"]:
                    violations.append(f"{key}={params[key]} < {req['min']}")
            if not violations:
                continue
            verdict = {"label": "insufficient_params", "vuln": rule["vuln"], "basis": rule.get("basis", []),
                       "severity": rule.get("severity", "blocking")}
            sev = verdict["severity"]
            if usage.confidence == "low" and sev == "blocking":
                sev = "warning"
            found.append(self._finding(rule["id"], verdict, usage.purpose, usage.source,
                                       f"{usage.evidence} [{'; '.join(violations)}]".strip(),
                                       usage.primitive, usage.confidence, usage.location, severity=sev))
        blocking_vulns = {f.vuln_type for f in found if f.blocking}
        return [f for f in found if f.blocking or f.vuln_type not in blocking_vulns]

    def probe_finding(self, probe_id: str, purpose: str, evidence: str, source: str | None = None) -> Finding:
        verdict = self.probe_rules.get(probe_id)
        if verdict is None:
            raise KeyError(f"no probe rule for {probe_id!r}")
        return self._finding(f"PROBE-{probe_id}", verdict, purpose, source or f"probe:{probe_id}", evidence)

    def validate(self) -> list[str]:
        """Return a list of consistency problems (empty when the rule set is sound)."""
        problems = []
        refs = set(self.references)
        purposes = set(self.purposes)

        def check_basis(where: str, basis: list):
            for b in basis:
                if b not in refs:
                    problems.append(f"{where}: unknown reference {b}")

        for prim, rule in self.algorithm_rules.items():
            for purpose, v in rule.items():
                if purpose != "default" and purpose not in purposes:
                    problems.append(f"algorithm_rules.{prim}: unknown purpose {purpose}")
                if v == "ok":
                    continue
                if v.get("vuln") not in self.vuln_types:
                    problems.append(f"algorithm_rules.{prim}.{purpose}: unknown vuln {v.get('vuln')}")
                if v.get("label") not in self.labels:
                    problems.append(f"algorithm_rules.{prim}.{purpose}: unknown label {v.get('label')}")
                check_basis(f"algorithm_rules.{prim}.{purpose}", v.get("basis", []))
        for rule in self.param_rules:
            if rule["vuln"] not in self.vuln_types:
                problems.append(f"param_rules.{rule['id']}: unknown vuln {rule['vuln']}")
            for p in rule.get("purposes", []):
                if p not in purposes:
                    problems.append(f"param_rules.{rule['id']}: unknown purpose {p}")
            check_basis(f"param_rules.{rule['id']}", rule.get("basis", []))
        for pid, v in self.probe_rules.items():
            if v.get("vuln") not in self.vuln_types:
                problems.append(f"probe_rules.{pid}: unknown vuln {v.get('vuln')}")
            if v.get("label") not in self.labels:
                problems.append(f"probe_rules.{pid}: unknown label {v.get('label')}")
            check_basis(f"probe_rules.{pid}", v.get("basis", []))
        return problems


def resolve_rules_path(task: dict | None = None, family=None, explicit: str | Path | None = None) -> str | None:
    """Rule set to judge a task with: an explicit path, else the task's `rules_version`, else the family's
    (preview families default to the draft they were written for), else the current rule set."""
    if explicit:
        return str(explicit)
    for version in ((task or {}).get("rules_version"), getattr(family, "rules_version", None)):
        if version:
            p = RULES_DIR / f"csb-rules-{version}.yaml"
            if p.exists():
                return str(p)
    return None


@lru_cache(maxsize=8)
def _load_cached(path: str) -> RuleSet:
    with open(path, encoding="utf-8") as f:
        return RuleSet(yaml.safe_load(f), Path(path))
