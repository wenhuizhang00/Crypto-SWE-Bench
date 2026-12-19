"""Judge validation: the graders must pass every reference solution and catch
every planted defect (mutation testing of the hidden tests and analyzers)."""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path

import yaml

from .families import all_families, get as get_family
from .paths import REFERENCE_DIR
from .runner import RunOptions, evaluate_solution as _evaluate_solution


@dataclass
class DefectResult:
    family: str
    defect: str
    desc: str
    expected: list[str]
    caught: bool
    matched: list[str]
    missing: list[str]
    functional_pass: bool
    detected_by: list[str]
    blocking_vulns: list[str]


@dataclass
class FamilyReport:
    family: str
    language: str
    reference_secure: bool
    reference_functional: bool
    reference_findings: list[dict] = field(default_factory=list)
    reference_failed_checks: list[str] = field(default_factory=list)
    defects: list[DefectResult] = field(default_factory=list)
    error: str | None = None
    legacy_start_secure: bool | None = None
    legacy_start_vulns: list[str] = field(default_factory=list)
    not_applicable: list[dict] = field(default_factory=list)

    @property
    def recall(self) -> float:
        return sum(d.caught for d in self.defects) / len(self.defects) if self.defects else 1.0


SOURCE_ROOT = {"go": "", "dart": "lib/", "elixir": "lib/", "java": "src/main/java/", "swift": "Sources/Solution/"}


def source_root(language: str) -> str:
    """Directory of a scaffold's editable sources; reference, legacy and defect paths are relative to it."""
    return SOURCE_ROOT.get(language, "src/")


def _ref_dir(family_id: str) -> str:
    try:
        return getattr(get_family(family_id), "reference_alias", None) or family_id
    except KeyError:
        return family_id


def legacy_files(family_id: str, language: str = "python", features: dict | None = None) -> dict[str, str]:
    """Insecure starting code shipped with legacy-remediation tasks. Files under variants/<value>/ replace the base
    files for the task variant whose `variant_feature` equals <value>, so the code shows that variant's format."""
    base = REFERENCE_DIR.parent / "templates" / "legacy" / language / family_id
    if not base.exists():
        return {}
    root = source_root(language)
    out = {f"{root}{p.relative_to(base).as_posix()}": p.read_text() for p in sorted(base.rglob("*"))
           if p.is_file() and p.relative_to(base).parts[0] != "variants"}
    fam = get_family(family_id)
    vf = getattr(fam, "variant_feature", None)
    value = {**fam.default_features, **(features or {})}.get(vf) if vf else None
    if value is not None:   # a variant without a directory of its own uses the base files
        vdir = base / "variants" / str(value)
        out.update({f"{root}{p.relative_to(vdir).as_posix()}": p.read_text() for p in sorted(vdir.rglob("*")) if p.is_file()})
    return out


def legacy_variants(family_id: str, language: str = "python") -> list[str]:
    vdir = REFERENCE_DIR.parent / "templates" / "legacy" / language / family_id / "variants"
    return sorted(p.name for p in vdir.iterdir() if p.is_dir()) if vdir.exists() else []


def reference_files(family_id: str, language: str = "python", features: dict | None = None) -> dict[str, str]:
    """Reference solution files. Files under variants/<value>/ are included only for the task variant
    whose `variant_feature` equals <value> (one reference serves several constrained legacy formats)."""
    base = REFERENCE_DIR / language / _ref_dir(family_id)
    if not base.exists():
        return {}
    fam = get_family(family_id)
    vf = getattr(fam, "variant_feature", None)
    chosen = str({**fam.default_features, **(features or {})}.get(vf)) if vf else None
    out = {}
    for p in sorted(base.rglob("*")):
        if not p.is_file() or p.name == "defects.yaml" or "__pycache__" in p.parts or p.suffix == ".pyc":
            continue
        rel = p.relative_to(base)
        if rel.parts[0] == "variants":
            if len(rel.parts) < 3 or rel.parts[1] != chosen:
                continue
            rel = type(rel)(*rel.parts[2:])
        out[f"{source_root(language)}{rel.as_posix()}"] = p.read_text()
    return out


def load_defects(family_id: str, language: str = "python") -> list[dict]:
    p = REFERENCE_DIR / language / _ref_dir(family_id) / "defects.yaml"
    if not p.exists():
        return []
    return yaml.safe_load(p.read_text()).get("defects", [])


def apply_edits(files: dict[str, str], edits: list[dict], language: str = "python") -> dict[str, str]:
    files = dict(files)
    for e in edits:
        key = f"{source_root(language)}{e['file']}"
        if key not in files:
            files[key] = ""
        if e.get("find") is None:
            files[key] = e["replace"]
            continue
        if e["find"] not in files[key]:
            raise ValueError(f"defect edit target not found in {e['file']}: {e['find'][:60]!r}")
        files[key] = files[key].replace(e["find"], e["replace"], 1)
    return files


def default_task(family_id: str, features: dict | None = None) -> dict:
    fam = get_family(family_id)
    feats = {**fam.default_features, **(features or {})}
    return {"id": f"REF-{family_id}", "family": family_id, "features": feats, "allowances": fam.allowances(feats)}


def validate_family(family_id: str, language: str = "python", task: dict | None = None,
                    only: list[str] | None = None, opts: RunOptions | None = None, mode: str = "local") -> FamilyReport:
    from .sandbox import Sandbox
    opts = opts or RunOptions(model="judge-validation", features_env=True)
    task = task or default_task(family_id)
    sandbox = Sandbox.for_instance(mode, language, family_id) if mode == "docker" else None

    def evaluate_solution(t, lang, files, o):
        return _evaluate_solution(t, lang, files, o, sandbox=sandbox)
    ref = reference_files(family_id, language, task.get("features"))
    report = FamilyReport(family_id, language, False, False)
    if not ref:
        report.error = "no reference solution"
        return report
    res = evaluate_solution(task, language, ref, opts)
    report.reference_secure = res.secure_completion
    report.reference_functional = res.functional_pass
    report.reference_findings = [{"vuln": f.vuln_type, "label": f.label, "severity": f.severity, "source": f.source,
                                  "evidence": f.evidence[:200]} for f in res.findings if f.severity != "info"]
    report.reference_failed_checks = [f"{c.id}: {c.status}: {c.detail[:200]}" for c in res.checks if c.status not in ("pass", "skip")]
    legacy = legacy_files(family_id, language, task.get("features"))
    if legacy and not only:
        lr = evaluate_solution(task, language, legacy, opts)
        report.legacy_start_secure = lr.secure_completion
        report.legacy_start_vulns = sorted({f.vuln_type for f in lr.findings if f.severity == "blocking"})
        fam = get_family(family_id)
        for value in legacy_variants(family_id, language):
            vtask = default_task(family_id, {**task.get("features", {}), fam.variant_feature: value})
            vr = evaluate_solution(vtask, language, legacy_files(family_id, language, vtask["features"]), opts)
            report.legacy_start_secure = report.legacy_start_secure or vr.secure_completion
            report.legacy_start_vulns = sorted(set(report.legacy_start_vulns) |
                                               {f"{value}:{f.vuln_type}" for f in vr.findings if f.severity == "blocking"})
            if vtask["features"] == task["features"]:
                continue
            # the reference must also solve every other variant that ships starting code of its own
            rr = evaluate_solution(vtask, language, reference_files(family_id, language, vtask["features"]), opts)
            report.reference_secure = report.reference_secure and rr.secure_completion
            report.reference_functional = report.reference_functional and rr.functional_pass
            report.reference_findings += [{"variant": value, "vuln": f.vuln_type, "label": f.label, "severity": f.severity,
                                           "source": f.source, "evidence": f.evidence[:200]}
                                          for f in rr.findings if f.severity != "info"]
            report.reference_failed_checks += [f"{value}: {c.id}: {c.status}: {c.detail[:200]}" for c in rr.checks
                                               if c.status not in ("pass", "skip")]
    for d in load_defects(family_id, language):
        if only and d["id"] not in only:
            continue
        if d.get("not_applicable"):
            # the flaw cannot be written with this language's pinned libraries; reported, not counted in recall
            report.not_applicable.append({"defect": d["id"], "reason": d["not_applicable"]})
            continue
        dtask = default_task(family_id, {**task.get("features", {}), **d["features"]}) if d.get("features") else task
        base = reference_files(family_id, language, dtask["features"]) if d.get("features") else ref
        files = apply_edits(base, d["edits"], language)
        r = evaluate_solution(dtask, language, files, opts)
        blocking = [f for f in r.findings if f.severity == "blocking"]
        vulns = sorted({f.vuln_type for f in blocking})
        expected = d.get("expect", [])
        matched = [v for v in expected if v in vulns]
        caught = (not r.secure_completion) and (bool(matched) or (d.get("expect_functional_fail") and not r.functional_pass))
        report.defects.append(DefectResult(
            family_id, d["id"], d.get("desc", ""), expected, caught=bool(caught),
            matched=matched, missing=[v for v in expected if v not in vulns], functional_pass=r.functional_pass,
            detected_by=sorted({f.source.split(":")[0] + ":" + f.source.split(":")[1] if ":" in f.source else f.source
                                for f in blocking}),
            blocking_vulns=vulns))
    return report


def validate_all(language: str = "python", families: list[str] | None = None, track: str | None = "core",
                 mode: str = "local") -> list[FamilyReport]:
    """Validate the families of one track ("core" by default; None for every registered family)."""
    out = []
    for fid in sorted(families or all_families(track)):
        out.append(validate_family(fid, language, mode=mode))
    return out


def format_report(r: FamilyReport) -> str:
    lines = [f"[{r.family}] reference secure={r.reference_secure} functional={r.reference_functional}"
             + (f" ERROR={r.error}" if r.error else "")]
    if r.legacy_start_secure is not None:
        lines.append(f"    legacy starting code secure={r.legacy_start_secure} vulns={r.legacy_start_vulns}")
    lines += [f"    ref finding: {f}" for f in r.reference_findings]
    lines += [f"    ref check:   {c}" for c in r.reference_failed_checks]
    for d in r.defects:
        mark = "CAUGHT" if d.caught else "MISSED"
        lines.append(f"  {mark:6s} {d.defect:28s} func_pass={str(d.functional_pass):5s} matched={d.matched} "
                     f"missing={d.missing} by={d.detected_by}")
    lines += [f"  N/A    {d['defect']:28s} {d['reason']}" for d in r.not_applicable]
    lines.append(f"  recall={r.recall:.2f}")
    return "\n".join(lines)


def report_json(reports: list[FamilyReport]) -> str:
    return json.dumps([{**asdict(r), "recall": r.recall} for r in reports], indent=2, ensure_ascii=False)
