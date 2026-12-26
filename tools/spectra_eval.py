"""
SPECTRA evaluation runner. The steps are separate, so the VM never needs internet:

  collect  in the VM         start or attach to a sample, save evidence.json
  memory   on a connected PC run the Volatility plugins on the saved RAM image
  judge    on a connected PC run every configuration on the saved evidence
  report   anywhere          tables, confidence intervals, misses, latency, cost
  alerts   on a normal PC    count how many processes get flagged per hour
  doctor   anywhere          show what is installed and what is missing

docs/EVALUATION.md has the full procedure.
"""

import argparse
import csv
import json
import os
import re
import subprocess
import sys
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from statistics import mean, median
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import psutil  # noqa: E402

from server.pipeline import baselines, checks, evidence as ev, judge, stats, triage  # noqa: E402
from server.pipeline.labels import LABELS, NO_VERDICT  # noqa: E402

LLM_CONFIGS = ("agent2_only", "full")
ALL_CONFIGS = tuple(baselines.RULE_CONFIGS) + LLM_CONFIGS
TITLES = {"trivial": "Signed + trusted folder", "triage": "Triage flag", "rules": "Rules only",
          "rules_features": "Rules + features", "checks_only": "Six checks, no LLM",
          "agent2_only": "Checks + Agent 2", "full": "Full system"}
MANIFEST_COLUMNS = ("sample_id", "label", "category", "launch_command", "working_folder", "file_path", "sha256",
                    "file_type", "fileless_mechanism", "source", "notes")
GIVEAWAY_WORDS = ("malware", "malicious", "virus", "trojan", "sample", "benign", "infected", "payload", "simulator")
POLL_S = 0.1


def fail(message: str) -> None:
    raise SystemExit(f"error: {message}")


def read_json(path: Path) -> Dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, data: Any) -> None:
    """Write through a temporary file, so a crash never leaves half a result."""
    path.parent.mkdir(parents=True, exist_ok=True)
    part = path.with_suffix(path.suffix + ".part")
    part.write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    os.replace(part, path)


# ── Manifest ─────────────────────────────────────────────────────────────────

def read_manifest(path: Path) -> Dict[str, Dict[str, str]]:
    with path.open(newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        missing = [c for c in MANIFEST_COLUMNS if c not in (reader.fieldnames or [])]
        if missing:
            fail(f"{path} has no column {', '.join(missing)}")
        rows = {}
        for line, row in enumerate(reader, 2):
            row = {k: (v or "").strip() for k, v in row.items() if k}
            if not row["sample_id"]:
                continue
            if not re.fullmatch(r"[A-Za-z0-9-]+", row["sample_id"]):
                fail(f"{path} line {line}: sample_id may only hold letters, digits and hyphens")
            if row["label"] not in ("malicious", "benign"):
                fail(f"{path} line {line}: label must be malicious or benign")
            if row["sample_id"] in rows:
                fail(f"{path} line {line}: {row['sample_id']} is listed twice")
            rows[row["sample_id"]] = row
    return rows


def giveaways(row: Dict[str, str]) -> List[str]:
    """Words in the path or command that would tell the model the answer."""
    seen = f"{row['launch_command']} {row['working_folder']} {row['file_path']}".lower()
    words = set(GIVEAWAY_WORDS) | {row["sample_id"].lower()}
    words |= {w for w in re.split(r"[^a-z0-9]+", row["category"].lower()) if len(w) > 3} if row["label"] == "malicious" else set()
    found = sorted(w for w in words if w in seen)
    if re.search(r"\b[0-9a-f]{32,64}\b", seen):
        found.append("a file hash")
    return found


# ── collect ──────────────────────────────────────────────────────────────────

class Watcher:
    """Follows a started process and all its children, and scores them while they live."""

    def __init__(self, root_pid: int, clock_start: float):
        self.start = clock_start
        self.root = root_pid
        self.seen: Dict[int, Dict[str, Any]] = {}
        self.handles: Dict[int, psutil.Process] = {}

    def elapsed(self) -> float:
        return time.perf_counter() - self.start

    def _family(self) -> List[psutil.Process]:
        found: Dict[int, psutil.Process] = {}
        # Start from every known member: when a loader exits, its children are orphaned.
        for pid in {self.root, *self.handles}:
            try:
                proc = self.handles.get(pid) or psutil.Process(pid)
                if not proc.is_running():
                    continue
                found[pid] = proc
                for child in proc.children(recursive=True):
                    found.setdefault(child.pid, self.handles.get(child.pid) or child)
            except psutil.Error:
                continue
        return list(found.values())

    def poll(self) -> None:
        for proc in self._family():
            self.handles.setdefault(proc.pid, proc)
            try:
                with proc.oneshot():
                    name, path = proc.name(), ev._get(proc, "exe")
                    cpu, memory = min(100.0, proc.cpu_percent(None)), proc.memory_info().rss / 1048576
                links = ev.connections(proc)
            except psutil.Error:
                continue
            result = triage.score(name, path, cpu, memory, links)
            entry = self.seen.setdefault(proc.pid, {
                "pid": proc.pid, "name": name, "path": path, "ppid": ev._get(proc, "ppid", 0),
                "first_seen_s": round(self.elapsed(), 3), "flagged_s": None, "max_score": 0, "criteria": []})
            entry["last_seen_s"] = round(self.elapsed(), 3)
            if result["flagged"] and entry["flagged_s"] is None:
                entry["flagged_s"] = round(self.elapsed(), 3)
            entry["max_score"] = max(entry["max_score"], result["score"])
            entry["criteria"] = sorted(set(entry["criteria"]) | {k for k, hit in result["criteria"].items() if hit})

    def target(self) -> Optional[int]:
        """The process to examine: highest triage score among those alive, then the earliest seen.

        The rule is fixed in advance, so nobody picks the process by hand.
        """
        alive = [e for pid, e in self.seen.items() if self.handles[pid].is_running()
                 and ev._get(self.handles[pid], "status") != psutil.STATUS_ZOMBIE]
        return min(alive, key=lambda e: (-e["max_score"], e["first_seen_s"]))["pid"] if alive else None


def capture_ram(folder: Path) -> Dict[str, Any]:
    tool = ROOT / "server" / "winpmem_mini_x64.exe"
    image = folder / "memory.raw"
    info: Dict[str, Any] = {"path": str(image), "tool": tool.name, "started_at": ev.now_iso(), "started_at_epoch": time.time()}
    started = time.perf_counter()
    done = subprocess.run([str(tool), str(image)], capture_output=True, text=True, errors="replace")
    info.update(finished_at=ev.now_iso(), duration_s=round(time.perf_counter() - started, 1), exit_code=done.returncode)
    # WinPmem can return 1 after a complete capture, so the size decides.
    wanted = psutil.virtual_memory().total * 0.9
    if not image.exists() or image.stat().st_size < wanted:
        info["error"] = f"image is missing or too small. Run as administrator. {(done.stdout + done.stderr)[-300:]}"
        info["path"] = ""
    else:
        info["size"] = image.stat().st_size
    return info


def dump_process(pid: int, folder: Path) -> Dict[str, Any]:
    path = folder / "process.dmp"
    tool = ROOT / "tools" / "procdump.exe"
    try:
        subprocess.run([str(tool), "-accepteula", "-ma", str(pid), str(path)], capture_output=True, timeout=180)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"error": f"ProcDump failed: {exc}"}
    if not path.exists() or not path.stat().st_size:
        return {"error": "ProcDump wrote no file"}
    return {"path": str(path), "size": path.stat().st_size, "sha256": ev.sha256_file(str(path)), "method": "ProcDump -ma"}


def cmd_collect(args) -> int:
    manifest = read_manifest(args.manifest)
    row = manifest.get(args.sample) or fail(f"{args.sample} is not in {args.manifest}")
    folder = args.out / f"{args.sample}_run{args.run}"
    if (folder / "evidence.json").exists():
        fail(f"{folder} already has evidence. Use the next --run number, old runs are never replaced.")
    if row["label"] == "malicious" and not args.isolated_vm:
        fail("this row is malware. Run it only in an isolated VM, and pass --isolated-vm to confirm that.")
    leaks = giveaways(row)
    if leaks and not args.allow_giveaways:
        fail(f"the path or command contains {', '.join(leaks)}. The model would see the answer. "
             "Rename the file or folder to something neutral.")
    if not args.pid and not row["launch_command"]:
        fail("the manifest has no launch_command. Fill it in, or start the sample yourself and pass --pid.")
    file_hash = ""
    if row["file_path"]:
        if not os.path.exists(row["file_path"]):
            fail(f"{row['file_path']} does not exist")
        file_hash = ev.sha256_file(row["file_path"])
        if row["sha256"] and row["sha256"].lower() != file_hash:
            fail(f"{row['file_path']} does not match the sha256 in the manifest")
    file_signature = ev.signature(row["file_path"]) if row["file_path"] else {}

    folder.mkdir(parents=True, exist_ok=True)
    timeline: Dict[str, Any] = {"zero": "attached to a running process" if args.pid else "sample started",
                                "started_at": ev.now_iso()}
    clock = time.perf_counter()
    if args.pid:
        root = args.pid
    else:
        root = subprocess.Popen(row["launch_command"], cwd=row["working_folder"] or None, shell=False if os.name == "nt" else True,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).pid
    watcher = Watcher(root, clock)
    print(f"{args.sample} run {args.run}: watching PID {root} for {args.observe} s")
    while watcher.elapsed() < args.observe:
        watcher.poll()
        time.sleep(POLL_S)

    target = watcher.target()
    flagged = [e["flagged_s"] for e in watcher.seen.values() if e["flagged_s"] is not None]
    timeline.update(observe_s=args.observe, poll_s=POLL_S, first_flag_s=min(flagged) if flagged else None,
                    collection_started_s=round(watcher.elapsed(), 3))
    document: Dict[str, Any] = {
        "schema": ev.SCHEMA, "collected_at": ev.now_iso(), "collected_by": "tools/spectra_eval.py",
        "sample": {k: row[k] for k in MANIFEST_COLUMNS},
        "run": {"number": args.run, "network": args.network, "file_sha256": file_hash,
                "file_signature": file_signature, "giveaways_allowed": leaks},
        "environment": ev.environment(), "timeline": timeline,
        "process_tree": sorted(watcher.seen.values(), key=lambda e: e["first_seen_s"]),
        "target_rule": "highest triage score among living processes of the tree, then earliest seen",
        "outcome": "collected" if target else "no_target",
        "process": {}, "checks": {}, "memory_image": {"usable": False, "problem": "no full memory image was taken"},
    }
    if target:
        step = time.perf_counter()
        entry = watcher.seen[target]
        try:
            process = ev.process_metadata(target)
            sign = ev.signature(process["path"])
            document.update(process=process, signature=sign, triage=ev.triage_result(process, sign["status"]))
            # Keep criteria that were true at any time while watching, as the monitor does.
            for name in entry["criteria"]:
                document["triage"]["criteria"][name] = True
            crit = document["triage"]["criteria"]
            points = (triage.NAME_POINTS * crit["unusual_name"] + triage.RESOURCE_POINTS * crit["high_resource_usage"]
                      + triage.NETWORK_POINTS * crit["unusual_network_activity"])
            document["triage"].update(score=points, flagged=points > 0, band=triage.band(points, process["path"], sign["status"]))
            document["checks"] = ev.run_checks(target)
            timeline["live_evidence_s"] = round(time.perf_counter() - step, 3)
            if not args.no_dump:
                step = time.perf_counter()
                document["dump"] = dump_process(target, folder)
                timeline["process_dump_s"] = round(time.perf_counter() - step, 3)
            if args.memory_image:
                document["memory_image"] = {**capture_ram(folder), "usable": False,
                                            "problem": "not analysed yet, run the memory step"}
            if document.get("dump", {}).get("path"):
                step = time.perf_counter()
                document["dump"]["features"] = ev.dump_features(document["dump"]["path"], process)
                timeline["dump_features_s"] = round(time.perf_counter() - step, 3)
        except psutil.NoSuchProcess:
            document["outcome"] = "target_exited"
    write_json(folder / "evidence.json", document)
    print(f"{document['outcome']}: {folder / 'evidence.json'}")
    if row["label"] == "malicious":
        print("Copy the folder out, then go back to the clean VM snapshot before the next run.")
    for key in ("dump", "memory_image"):
        if document.get(key, {}).get("error"):
            print(f"warning: {key}: {document[key]['error']}")
    return 0


# ── memory ───────────────────────────────────────────────────────────────────

def run_folders(runs: Path) -> List[Path]:
    return sorted(p.parent for p in runs.glob("*/evidence.json"))


def cmd_memory(args) -> int:
    bad = 0
    for folder in run_folders(args.runs):
        document = read_json(folder / "evidence.json")
        image = dict(document.get("memory_image") or {})
        local = folder / "memory.raw"
        if document["outcome"] != "collected" or not local.exists() or (image.get("usable") and not args.again):
            continue
        image["path"] = str(local)
        problem = ev.image_problem(image, document["process"].get("create_time_epoch"))
        if problem:
            print(f"{folder.name}: skipped, {problem}")
            bad += 1
            continue
        print(f"{folder.name}: running {len(checks.available_checks(True))} plugins")
        found = ev.run_checks(document["process"]["pid"], image, document["process"].get("create_time_epoch"), allow_live=False)
        errors = {n: c["error"] for n, c in found.items() if c["status"] != "ok"}
        if len(errors) == len(found):
            print(f"  nothing worked: {next(iter(errors.values()))[-300:]}")
            bad += 1
            continue
        document.setdefault("live_checks", document["checks"])
        # Live results stay in place where a plugin failed.
        document["checks"] = {**document["live_checks"], **{n: c for n, c in found.items() if c["status"] == "ok"}}
        document["memory_image"] = {**image, "path": "memory.raw", "usable": True, "problem": "", "plugin_errors": errors}
        document["timeline"]["memory_analysis_s"] = round(sum(c["duration_s"] for c in found.values()), 3)
        write_json(folder / "evidence.json", document)
        for name, error in errors.items():
            print(f"  {name} failed: {error[-200:]}")
    return 1 if bad else 0


# ── judge ────────────────────────────────────────────────────────────────────

def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9.-]+", "_", text)


def cmd_judge(args) -> int:
    from server.agents.client import LLMError, resolve_settings
    configs = [c for c in args.configs.split(",") if c]
    unknown = [c for c in configs if c not in LLM_CONFIGS]
    if unknown:
        fail(f"unknown configuration {', '.join(unknown)}. Use {', '.join(LLM_CONFIGS)}. The rule baselines run in the report step.")
    try:
        first = resolve_settings(provider=args.provider, model=args.model, base_url=args.base_url, api_key="unset",
                                 temperature=args.temperature)
        key = {"openai": "OPENAI_API_KEY", "anthropic": "ANTHROPIC_API_KEY"}.get(first.provider)
        if key and not os.getenv(key):
            fail(f"set {key} first")
    except LLMError as exc:
        fail(str(exc))

    jobs: List[Tuple[Path, str, int, Path]] = []
    for folder in run_folders(args.runs):
        if read_json(folder / "evidence.json")["outcome"] != "collected":
            continue
        for config in configs:
            for repeat in range(1, args.repeats + 1):
                target = folder / "verdicts" / _slug(first.model) / f"{config}_rep{repeat}.json"
                if not target.exists():
                    jobs.append((folder, config, repeat, target))
    print(f"{len(jobs)} model runs to do with {first.provider} / {first.model}")

    def work(job) -> Optional[str]:
        folder, config, repeat, target = job
        document = read_json(folder / "evidence.json")
        settings = resolve_settings(provider=args.provider, model=args.model, base_url=args.base_url,
                                    api_key=os.getenv(key, "") if key else "", temperature=args.temperature)
        try:
            result = judge.run_llm_config(config, document, settings)
        except LLMError as exc:
            # Not saved, so running the same command again retries it.
            return f"{folder.name} {config} rep {repeat}: {exc}"
        result.update(repeat=repeat, judged_at=ev.now_iso(), code=ev.code_version(),
                      evidence_sha256=ev.sha256_file(str(folder / "evidence.json")))
        write_json(target, result)
        print(f"{folder.name} {config} rep {repeat}: {result['agent2']['decision']['raw_label']}")
        return None

    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        errors = [e for e in pool.map(work, jobs) if e]
    for error in errors:
        print(f"failed: {error}")
    if errors:
        print(f"{len(errors)} runs failed and were not saved. Run the same command again to retry them.")
    return 1 if errors else 0


# ── report ───────────────────────────────────────────────────────────────────

def pct(value: Optional[float]) -> str:
    return "n/a" if value is None else f"{100 * value:.1f}%"


def share(successes: int, total: int) -> str:
    interval = stats.wilson(successes, total)
    if interval is None:
        return "n/a"
    return f"{successes}/{total} ({pct(successes / total)}, 95% CI {pct(interval[0])} to {pct(interval[1])})"


def table(header: List[str], rows: List[List[Any]]) -> str:
    def cell(value: Any) -> str:
        return str("" if value is None else value).replace("|", "\\|").replace("\n", " ")
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    return "\n".join(lines + ["| " + " | ".join(cell(c) for c in row) + " |" for row in rows]) + "\n"


def seconds(values: List[float]) -> str:
    if not values:
        return "n/a"
    return f"{mean(values):.2f} / {median(values):.2f} / {min(values):.2f} to {max(values):.2f} (n={len(values)})"


def load_runs(runs: Path) -> List[Dict[str, Any]]:
    out = []
    for folder in run_folders(runs):
        document = read_json(folder / "evidence.json")
        verdicts = [{**read_json(p), "model_folder": p.parent.name} for p in sorted(folder.glob("verdicts/*/*.json"))]
        digest = ev.sha256_file(str(folder / "evidence.json"))
        stale = [v for v in verdicts if v.get("evidence_sha256") != digest]
        if stale:
            fail(f"{folder.name}: evidence.json changed after {len(stale)} verdict(s) were made. "
                 "Move the old verdicts folder away and run judge again.")
        out.append({"folder": folder.name, "id": document["sample"]["sample_id"], "evidence": document, "verdicts": verdicts,
                    "truth": "Malicious" if document["sample"]["label"] == "malicious" else "Benign"})
    return out


def predictions(runs: List[Dict[str, Any]], model: str, rule: str) -> Dict[str, Dict[str, List[str]]]:
    """config -> sample -> every prediction, over all runs and repeats."""
    out: Dict[str, Dict[str, List[str]]] = defaultdict(lambda: defaultdict(list))
    for run in runs:
        collected = run["evidence"]["outcome"] == "collected"
        for config, function in baselines.RULE_CONFIGS.items():
            out[config][run["id"]].append(function(run["evidence"])["prediction"] if collected else NO_VERDICT)
        for config in LLM_CONFIGS:
            if not collected:
                out[config][run["id"]].append(NO_VERDICT)
            for verdict in run["verdicts"]:
                if verdict["model_folder"] == model and verdict["config"] == config:
                    out[config][run["id"]].append(verdict["agent2"]["decision"][rule])
    return out


def _per_sample(values: Dict[str, List[str]], truth: Dict[str, str]) -> Dict[str, str]:
    """One prediction per sample by majority. A tie counts as no verdict."""
    return {sample: stats.majority(v, NO_VERDICT) for sample, v in values.items() if v and sample in truth}


def results_section(runs, model: str, rule: str) -> str:
    truth = {r["id"]: r["truth"] for r in runs}
    by_config = predictions(runs, model, rule)
    per_sample = {c: _per_sample(v, truth) for c, v in by_config.items()}
    judged = {c: p for c, p in per_sample.items() if len(p) == len(truth)}
    lines = []
    for config in ALL_CONFIGS:
        guess = per_sample.get(config, {})
        if not guess or (config in LLM_CONFIGS and set(guess.values()) == {NO_VERDICT} and not model):
            continue
        c = stats.confusion((truth[s], p) for s, p in guess.items())
        r = stats.rates(c)
        name = TITLES[config] + ("" if config in judged else f" (only {len(guess)} of {len(truth)} samples)")
        lines.append([name, c["TP"], c["FN"], c["FP"], c["TN"], c["no_verdict"], share(c["TP"], c["TP"] + c["FN"]),
                      pct(r["precision"]), pct(r["f1"]), share(c["FP"], c["FP"] + c["TN"])])
    text = table(["Configuration", "TP", "FN", "FP", "TN", "No verdict", "Recall", "Precision", "F1", "False-positive rate"], lines)
    if "full" in judged:
        rows = []
        for config in ALL_CONFIGS[:-1]:
            if config not in judged:
                continue
            full_only = sum(judged["full"][s] == t != judged[config][s] for s, t in truth.items())
            other_only = sum(judged[config][s] == t != judged["full"][s] for s, t in truth.items())
            rows.append([TITLES[config], full_only, other_only, f"{stats.mcnemar_exact(full_only, other_only):.3f}"])
        text += "\nFull system against each baseline, on the samples where they disagree:\n\n"
        text += table(["Baseline", "Only full system right", "Only baseline right", "Exact McNemar p"], rows)
    return text


def build_report(runs: List[Dict[str, Any]]) -> str:
    ids = {}
    for run in runs:
        if ids.setdefault(run["id"], run["truth"]) != run["truth"]:
            fail(f"{run['id']} is malicious in one run and benign in another")
    models = sorted({v["model_folder"] for r in runs for v in r["verdicts"]})
    malicious = [s for s, t in ids.items() if t == "Malicious"]
    out = ["# SPECTRA evaluation report\n",
           f"{len(malicious)} malicious and {len(ids) - len(malicious)} benign samples, {len(runs)} recorded runs, "
           f"models: {', '.join(models) or 'none yet'}.\n",
           "Rules used in every table:\n",
           "- One prediction per sample, by majority over its runs and repeats. A tie is no verdict.",
           "- No verdict counts as wrong for both classes. That covers a sample that exited before collection, "
           "a feature that was not measured and an unreadable model reply.",
           "- Lenient: MALICIOUS, SUSPICIOUS and INCONCLUSIVE all count as Malicious. Strict: only MALICIOUS does.",
           "- Intervals are 95% Wilson intervals.\n"]

    commits = Counter(r["evidence"]["environment"]["code"]["commit"][:10] for r in runs)
    dirty = sum(bool(r["evidence"]["environment"]["code"]["uncommitted_changes"]) for r in runs)
    warnings = []
    if len(commits) > 1:
        warnings.append(f"Evidence comes from {len(commits)} code versions ({', '.join(commits)}). Do not mix them in one table.")
    if dirty:
        warnings.append(f"{dirty} run(s) were collected with uncommitted code changes.")
    prompts = {v[a]["prompt_sha256"] for r in runs for v in r["verdicts"] for a in ("agent1", "agent2") if a in v}
    if len(prompts) > 2:
        warnings.append("More than one version of a prompt was used.")
    lost = [r["folder"] for r in runs if r["evidence"]["outcome"] != "collected"]
    if lost:
        warnings.append(f"Nothing could be examined in: {', '.join(lost)}.")
    leaky = [r["folder"] for r in runs if r["evidence"]["run"]["giveaways_allowed"]]
    if leaky:
        warnings.append(f"The path or command may have told the model the answer in: {', '.join(leaky)}.")
    if warnings:
        out += ["## Warnings\n"] + [f"- {w}" for w in warnings] + [""]

    out.append("## Samples\n")
    rows = []
    for sample in ids:
        run = next(r for r in runs if r["id"] == sample)
        doc, row = run["evidence"], run["evidence"]["sample"]
        sign = doc["run"]["file_signature"].get("status") or doc.get("signature", {}).get("status", "")
        rows.append([sample, run["truth"], row["category"], row["file_type"], row["launch_command"], row["working_folder"], sign,
                     row["fileless_mechanism"], (doc["run"]["file_sha256"] or row["sha256"])[:16]])
    out.append(table(["ID", "Class", "Family or category", "File type", "Launch command", "Folder", "Signed", "What makes it fileless", "SHA-256 (start)"], rows))

    image_runs = [r for r in runs if (r["evidence"].get("memory_image") or {}).get("usable")]
    sources = Counter((n, c["source"] or c["status"]) for r in runs for n, c in r["evidence"]["checks"].items())
    out += ["## Where the check results came from\n",
            f"{len(image_runs)} of {len(runs)} runs have an analysed full memory image.\n",
            table(["Check", "Source", "Runs"], [[n, s, k] for (n, s), k in sorted(sources.items())])]

    if not models:
        out += ["## Results without a model\n", results_section(runs, "", "lenient")]
    for model in models:
        verdicts = [(r, v) for r in runs for v in r["verdicts"] if v["model_folder"] == model]
        exact = sorted({v["agent2"]["llm"]["model_returned"] for _, v in verdicts})
        out += [f"## Results with {model}\n", f"Model name returned by the server: {', '.join(exact) or 'not given'}.\n",
                "### Lenient rule\n", results_section(runs, model, "lenient"), "### Strict rule\n", results_section(runs, model, "strict")]
        full = [(r, v) for r, v in verdicts if v["config"] == "full"]
        labels = Counter((r["truth"], v["agent2"]["decision"]["raw_label"]) for r, v in full)
        out += ["### Raw labels of the full system, all runs and repeats\n",
                table(["Class", *LABELS, NO_VERDICT], [[t, *(labels[(t, l)] for l in (*LABELS, NO_VERDICT))] for t in ("Malicious", "Benign")])]

        repeated: Dict[str, List[str]] = defaultdict(list)
        for r, v in full:
            repeated[r["id"]].append(v["agent2"]["decision"]["raw_label"])
        rows = [[s, ids[s], len(v), ", ".join(f"{l} x{k}" for l, k in Counter(v).most_common()), pct(stats.agreement(v))] for s, v in repeated.items()]
        same = sum(len(set(v)) == 1 for v in repeated.values())
        out += ["### Do repeats agree?\n", f"{same} of {len(repeated)} samples got the same raw label every time.\n",
                table(["ID", "Class", "Repeats", "Labels", "Agreement"], rows)]

        chosen = Counter(c for _, v in full for c in v["agent1"]["checks_selected"])
        fallback = sum(v["agent1"]["selection_fallback"] for _, v in full)
        out += ["### Which checks Agent 1 chose\n",
                f"In {fallback} of {len(full)} runs it chose nothing usable, so all six checks ran.\n",
                table(["Check", "Chosen in"], [[c, f"{k} of {len(full)}"] for c, k in chosen.most_common()])]

        truth_of = _per_sample(predictions(runs, model, "lenient").get("full", {}), ids)
        wrong = [s for s, p in truth_of.items() if p != ids[s]]
        if wrong:
            out.append("### Samples the full system got wrong (lenient rule)\n")
            for sample in wrong:
                out.append(f"**{sample}** ({ids[sample]}, counted as {truth_of[sample]})\n")
                for r, v in full:
                    if r["id"] == sample:
                        a = v["agent2"]
                        why = a["verdict"].get("verdict_summary") or a["error"] or "no reason given"
                        out.append(f"- {r['folder']} rep {v['repeat']}: {a['decision']['raw_label']}. {why}")
                out.append("")

        def model_time(v) -> float:
            return sum(v[a]["llm"]["latency_s"] for a in ("agent1", "agent2") if a in v)
        costs = [sum(v[a]["llm"]["cost_usd"] or 0 for a in ("agent1", "agent2")) for _, v in full
                 if all(v[a]["llm"]["cost_usd"] is not None for a in ("agent1", "agent2"))]
        tokens = [sum(v[a]["llm"][k] or 0 for a in ("agent1", "agent2") for k in ("prompt_tokens", "completion_tokens")) for _, v in full]
        hidden = Counter()
        steer = 0
        for _, v in full:
            hidden.update(v["agent2"]["redacted"])
            steer += bool(v["agent2"]["instruction_like_text"])
        stages = Counter((r["truth"], v["agent2"]["attack_stage"]["stage"]) for r, v in full)
        out += ["### Model time, tokens and cost of one full verdict\n",
                table(["Measure", "Value"], [
                    ["Both agents, seconds: mean / median / range", seconds([model_time(v) for _, v in full])],
                    ["Tokens, mean", f"{mean(tokens):.0f}" if tokens else "n/a"],
                    ["Cost in US dollars, mean", f"{mean(costs):.6f}" if costs else "unknown price"]]),
                "### Privacy and prompt injection\n",
                f"Hidden before sending, per kind: {dict(hidden) or 'nothing'}. Runs with text that tried to steer the model: {steer} of {len(full)}.\n",
                "### Attack stage of the mapped techniques\n",
                "There is no ground truth for the stage in this data. This shows what was reported, not whether it was right.\n",
                table(["Class", "Stage", "Runs"], [[t, s, k] for (t, s), k in sorted(stages.items())])]

    out += ["## Latency in the VM\n",
            "Time zero is the moment the runner started the sample. First flag is the first poll at which any process in its tree met a triage "
            "criterion. The runner watches for a fixed time before it collects, so collection start is a setting, not a result. "
            "No UI and no pauses are involved.\n"]
    rows = []
    for truth in ("Malicious", "Benign"):
        group = [r["evidence"]["timeline"] for r in runs if r["truth"] == truth and r["evidence"]["timeline"]["zero"] == "sample started"]
        for key, title in (("first_flag_s", "First flag"), ("live_evidence_s", "Metadata and live checks"),
                           ("process_dump_s", "Process dump"), ("memory_analysis_s", "Volatility plugins")):
            rows.append([truth, title, seconds([t[key] for t in group if t.get(key) is not None])])
        rows.append([truth, "Runs never flagged", f"{sum(t['first_flag_s'] is None for t in group)} of {len(group)}"])
    out.append(table(["Class", "Step", "Seconds: mean / median / range"], rows))

    machines = {json.dumps({k: r["evidence"]["environment"][k] for k in ("os", "os_release", "os_version", "cpu_count", "ram_gb", "python")}) for r in runs}
    out += ["## Setup\n"] + [f"- {', '.join(f'{k}: {v}' for k, v in json.loads(m).items())}" for m in sorted(machines)]
    out += [f"- network during collection: {dict(Counter(r['evidence']['run']['network'] for r in runs))}", f"- code: {', '.join(commits)}", ""]
    return "\n".join(out)


def cmd_report(args) -> int:
    runs = load_runs(args.runs)
    if not runs:
        fail(f"no evidence.json under {args.runs}")
    text = build_report(runs)
    args.runs.joinpath("report.md").write_text(text, encoding="utf-8")
    with args.runs.joinpath("results.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["run", "sample_id", "class", "model", "config", "repeat", "raw_label", "lenient", "strict", "reasons_or_checks"])
        for run in runs:
            if run["evidence"]["outcome"] != "collected":
                writer.writerow([run["folder"], run["id"], run["truth"], "", "", "", run["evidence"]["outcome"], NO_VERDICT, NO_VERDICT, ""])
                continue
            for config, function in baselines.RULE_CONFIGS.items():
                result = function(run["evidence"])
                writer.writerow([run["folder"], run["id"], run["truth"], "", config, "", "", result["prediction"], result["prediction"], "; ".join(result["reasons"])])
            for v in run["verdicts"]:
                d = v["agent2"]["decision"]
                writer.writerow([run["folder"], run["id"], run["truth"], v["agent2"]["llm"]["model_returned"], v["config"], v["repeat"],
                                 d["raw_label"], d["lenient"], d["strict"], "; ".join(v["checks_used"])])
    print(f"wrote {args.runs / 'report.md'} and {args.runs / 'results.csv'}")
    return 0


# ── alerts ───────────────────────────────────────────────────────────────────

def cmd_alerts(args) -> int:
    """Count flagged processes on a normal machine. Saves program names, no paths or command lines."""
    started, seen, handles = time.time(), {}, {}
    print(f"watching all processes for {args.minutes} minutes, Ctrl+C stops early")
    try:
        while time.time() - started < args.minutes * 60:
            for proc in psutil.process_iter():
                key = (proc.pid, ev._get(proc, "create_time", 0))
                proc = handles.setdefault(key, proc)
                try:
                    name, path = proc.name(), ev._get(proc, "exe")
                    result = triage.score(name, path, min(100.0, proc.cpu_percent(None)), proc.memory_info().rss / 1048576, ev.connections(proc))
                except psutil.Error:
                    continue
                entry = seen.setdefault(key, {"name": name, "path": path, "new": key[1] >= started, "criteria": set()})
                entry["criteria"] |= {k for k, hit in result["criteria"].items() if hit}
            time.sleep(args.poll)
    except KeyboardInterrupt:
        print("stopped early")
    minutes = (time.time() - started) / 60
    weights = {"unusual_name": triage.NAME_POINTS, "high_resource_usage": triage.RESOURCE_POINTS, "unusual_network_activity": triage.NETWORK_POINTS}
    signs = {p: ev.signature(p)["status"] for p in {e["path"] for e in seen.values() if e["path"]}}
    bands: Counter = Counter()
    for entry in seen.values():
        entry["score"] = sum(weights[c] for c in entry["criteria"])
        entry["band"] = triage.band(entry["score"], entry["path"], signs.get(entry["path"], "Unknown"))
        bands[entry["band"]] += 1
    flagged = [e for e in seen.values() if e["score"]]
    new_flagged = [e for e in flagged if e["new"]]
    summary = {
        "schema": "spectra-alerts/1", "state": args.state, "minutes": round(minutes, 1), "finished_at": ev.now_iso(),
        "processes_seen": len(seen), "already_running_at_start": sum(not e["new"] for e in seen.values()),
        "flagged": len(flagged), "flagged_new_processes": len(new_flagged),
        "new_alerts_per_hour": round(len(new_flagged) / minutes * 60, 1) if minutes else None,
        "by_criterion": dict(Counter(c for e in flagged for c in e["criteria"])), "by_band": dict(bands),
        "most_flagged_programs": Counter(e["name"] for e in flagged).most_common(20), "environment": ev.environment(),
    }
    write_json(args.out, summary)
    print(f"{len(seen)} processes, {len(flagged)} flagged, {summary['new_alerts_per_hour']} new alerts per hour. Saved to {args.out}")
    return 0


# ── doctor ───────────────────────────────────────────────────────────────────

def cmd_doctor(args) -> int:
    problems = 0

    def line(ok: bool, text: str, fix: str = "") -> None:
        nonlocal problems
        problems += not ok
        print(f"[{'ok' if ok else 'MISSING'}] {text}{'' if ok or not fix else '. ' + fix}")

    env = ev.environment()
    print(f"{env['os']} {env['os_version']}, {env['cpu_count']} CPUs, {env['ram_gb']} GB RAM, code {env['code']['commit'][:10]}")
    line(env["code"]["commit"] != "unknown", "code version is recorded", "Use a git clone, not a zip")
    line(not env["code"]["uncommitted_changes"], "no uncommitted code changes", "Commit them, or results cannot be tied to a version")
    line(env["packages"]["yara-python"] != "not installed", "YARA for the rule baselines", "pip install yara-python")
    line(bool(checks.volatility_command()), "Volatility 3", "pip install volatility3")
    if checks.volatility_command():
        shown = subprocess.run(checks.volatility_command() + ["-p", str(checks.plugins_dir()), "-h"], capture_output=True, text=True).stdout
        for info in checks.SPECTRA_CHECKS.values():
            line(info["plugin"] in shown, f"Volatility plugin {info['plugin']}")
    if os.name == "nt":
        import ctypes
        line((ROOT / "tools" / "procdump.exe").exists(), "ProcDump")
        line((ROOT / "server" / "winpmem_mini_x64.exe").exists(), "WinPmem")
        line(ctypes.windll.shell32.IsUserAnAdmin() != 0, "running as administrator, needed for RAM images", "Open the terminal as administrator")
    else:
        print("[info] not Windows: collect cannot be used here. judge, memory and report can.")
    print(f"[info] OPENAI_API_KEY {'is' if os.getenv('OPENAI_API_KEY') else 'is not'} set. It is only needed for judge.")
    return 1 if problems else 0


def main(argv: Optional[List[str]] = None) -> int:
    try:
        from dotenv import load_dotenv
        load_dotenv(ROOT / ".env")
    except ImportError:
        pass
    parser = argparse.ArgumentParser(prog="spectra_eval", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    steps = parser.add_subparsers(dest="step", required=True)

    p = steps.add_parser("collect", help="record evidence for one run of one sample")
    p.add_argument("--manifest", type=Path, required=True)
    p.add_argument("--sample", required=True, help="sample_id from the manifest")
    p.add_argument("--run", type=int, default=1, help="run number, 1 to 5")
    p.add_argument("--out", type=Path, default=Path("eval/runs"))
    p.add_argument("--network", required=True, choices=("none", "simulated", "live"),
                   help="network of the VM: none, simulated (INetSim or FakeNet), or live")
    p.add_argument("--observe", type=float, default=30, help="seconds to watch before collecting")
    p.add_argument("--pid", type=int, help="attach to a sample you started yourself")
    p.add_argument("--memory-image", action="store_true", help="also take a full RAM image (needs administrator)")
    p.add_argument("--no-dump", action="store_true", help="skip the process dump, which the two rule baselines need")
    p.add_argument("--isolated-vm", action="store_true", help="confirm that this is an isolated VM")
    p.add_argument("--allow-giveaways", action="store_true", help="run although the path or command tells the answer")
    p.set_defaults(run_step=cmd_collect)

    p = steps.add_parser("memory", help="run the Volatility plugins on saved RAM images")
    p.add_argument("--runs", type=Path, default=Path("eval/runs"))
    p.add_argument("--again", action="store_true", help="repeat runs that were already analysed")
    p.set_defaults(run_step=cmd_memory)

    p = steps.add_parser("judge", help="run the LLM configurations on saved evidence")
    p.add_argument("--runs", type=Path, default=Path("eval/runs"))
    p.add_argument("--configs", default=",".join(LLM_CONFIGS))
    p.add_argument("--repeats", type=int, default=5)
    p.add_argument("--provider", default="", help="openai, anthropic or local")
    p.add_argument("--model", default="", help="use a dated snapshot, for example gpt-4o-mini-2024-07-18")
    p.add_argument("--base-url", default="")
    p.add_argument("--temperature", type=float, default=0.1)
    p.add_argument("--workers", type=int, default=4)
    p.set_defaults(run_step=cmd_judge)

    p = steps.add_parser("report", help="write report.md and results.csv")
    p.add_argument("--runs", type=Path, default=Path("eval/runs"))
    p.set_defaults(run_step=cmd_report)

    p = steps.add_parser("alerts", help="measure alert volume on a normal machine")
    p.add_argument("--minutes", type=float, default=60)
    p.add_argument("--poll", type=float, default=1.0)
    p.add_argument("--state", required=True, choices=("idle", "busy"))
    p.add_argument("--out", type=Path, required=True)
    p.set_defaults(run_step=cmd_alerts)

    p = steps.add_parser("doctor", help="check the installation")
    p.set_defaults(run_step=cmd_doctor)

    args = parser.parse_args(argv)
    return args.run_step(args)


if __name__ == "__main__":
    raise SystemExit(main())
