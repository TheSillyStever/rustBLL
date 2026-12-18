import json
import os
import shutil
import subprocess
from pathlib import Path

bins = Path(r"CaseStudy\testcases\rust-url-benchmark\binaries")
out_dir = Path(r"evaluation\bench_out")

#shutil.rmtree(out_dir, ignore_errors=True)
out_dir.mkdir(parents=True, exist_ok=True)

wrapper = out_dir / "_wrapper.py"
export_path = Path(r"framework\export\export.py").resolve()
wrapper.write_text(
    "import ida_auto, runpy\n"
    "ida_auto.auto_wait()\n"
    f"runpy.run_path(r'{export_path}', run_name='__main__')\n",
    encoding="utf-8",
)

expected_path = bins.parent / "expected.json"
expected = json.loads(expected_path.read_text(encoding="utf-8"))

env = dict(os.environ)
env["FLOSS_CACHE_ENABLE"] = "0"

total_s2_tp = 0
total_s2_fp = 0
total_s2_fn = 0
total_s2_use_tp = 0
total_s2_use_fp = 0
total_s2_use_fn = 0
total_fd_tp = 0
total_fd_fp = 0
total_fd_fn = 0
total_fd_partial = 0
total_fr_tp = 0
total_fr_fp = 0
total_fr_fn = 0
total_fr_partial = 0
report_lines = []

for name in sorted(expected.keys()):
    src = bins / name
    stem = Path(name).stem

    # 1 export.py and extract_slices.py
    copied = out_dir / name
    shutil.copy(src, copied)
    subprocess.run(
        [r"C:\Program Files\IDA Professional 9.4\idat.exe", "-A", f"-S{wrapper.resolve()}", str(copied.resolve())],
        capture_output=True,
    )

    facts_file = out_dir / f"{stem}.facts.json"
    s2_file = out_dir / f"{stem}.stage2.json"
    if (out_dir / "facts.json").exists():
        (out_dir / "facts.json").replace(facts_file)
        subprocess.run(
            ["python", r"framework\export\extract_slices.py", str(facts_file), str(s2_file)],
            capture_output=True,
        )

    s2_exact = set()
    s2_uses = set()
    if s2_file.exists():
        s2_data = json.loads(s2_file.read_text(encoding="utf-8"))
        for art in s2_data.get("artifacts", []):
            if art.get("exact"):
                s2_exact.add(art["text"])
        for call in s2_data.get("calls", []):
            for sl in call.get("slices", []):
                s2_uses.add((call["callee"], sl["text"]))

    # 2 FLOSS default
    fd_file = out_dir / f"{stem}.floss_default.json"
    fd_run = subprocess.run(
        [r"evaluation\floss.exe", "-j", str(src)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
    )
    fd_file.write_text(fd_run.stdout, encoding="utf-8")

    fd_strings = set()
    if fd_run.stdout.strip():
        fd_data = json.loads(fd_run.stdout)
        for cat, items in fd_data.get("strings", {}).items():
            if cat == "language_strings_missed":
                continue
            for item in items:
                fd_strings.add(item["string"])

    # 3 FLOSS --language rust
    fr_file = out_dir / f"{stem}.floss_rust.json"
    fr_run = subprocess.run(
        [r"evaluation\floss.exe", "-j", "--language", "rust", str(src)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
    )
    fr_file.write_text(fr_run.stdout, encoding="utf-8")

    fr_strings = set()
    if fr_run.stdout.strip():
        fr_data = json.loads(fr_run.stdout)
        for cat, items in fr_data.get("strings", {}).items():
            if cat == "language_strings_missed":
                continue
            for item in items:
                fr_strings.add(item["string"])

    # cmp with expected.json
    want_raw = []
    for r in expected[name]["raw_strings"]:
        want_raw.append(r["value"])

    want_uses = []
    for u in expected[name]["uses"]:
        want_uses.append((u["sink"], u["value"]))

    want_raw_set = set(want_raw)
    want_uses_set = set(want_uses)

    s2_tp = 0
    s2_fn = 0
    fd_tp = 0
    fd_fn = 0
    fd_partial = 0
    fr_tp = 0
    fr_fn = 0
    fr_partial = 0

    for w in want_raw:
        if w in s2_exact:
            s2_tp += 1
        else:
            s2_fn += 1

        if w in fd_strings:
            fd_tp += 1
        else:
            fd_fn += 1
            for s in fd_strings:
                if w in s:
                    fd_partial += 1
                    break

        if w in fr_strings:
            fr_tp += 1
        else:
            fr_fn += 1
            for s in fr_strings:
                if w in s:
                    fr_partial += 1
                    break

    s2_fp = 0
    for s in s2_exact:
        if s not in want_raw_set:
            s2_fp += 1

    fd_fp = 0
    for s in fd_strings:
        if s not in want_raw_set:
            fd_fp += 1

    fr_fp = 0
    for s in fr_strings:
        if s not in want_raw_set:
            fr_fp += 1

    s2_use_tp = 0
    s2_use_fn = 0
    for u in want_uses:
        if u in s2_uses:
            s2_use_tp += 1
        else:
            s2_use_fn += 1

    s2_use_fp = 0
    for u in s2_uses:
        if u not in want_uses_set:
            s2_use_fp += 1

    total_s2_tp += s2_tp
    total_s2_fp += s2_fp
    total_s2_fn += s2_fn
    total_s2_use_tp += s2_use_tp
    total_s2_use_fp += s2_use_fp
    total_s2_use_fn += s2_use_fn
    total_fd_tp += fd_tp
    total_fd_fp += fd_fp
    total_fd_fn += fd_fn
    total_fd_partial += fd_partial
    total_fr_tp += fr_tp
    total_fr_fp += fr_fp
    total_fr_fn += fr_fn
    total_fr_partial += fr_partial

    line = (
        f"{name}: "
        f"Stage2 raw TP={s2_tp} FP={s2_fp} FN={s2_fn} "
        f"Stage2 uses TP={s2_use_tp} FP={s2_use_fp} FN={s2_use_fn} "
        f"FLOSS default TP={fd_tp} FP={fd_fp} FN={fd_fn} (partial={fd_partial}) "
        f"FLOSS rust TP={fr_tp} FP={fr_fp} FN={fr_fn} (partial={fr_partial}) "
    )
    print(line, flush=True)
    report_lines.append(line)
    report_lines.append(f"stage2: {s2_file.resolve()}")
    report_lines.append(f"floss_default: {fd_file.resolve()}")
    report_lines.append(f"floss_rust: {fr_file.resolve()}")

suml = [
    "",
    f"Stage 2 Raw Exact: TP={total_s2_tp} FP={total_s2_fp} FN={total_s2_fn} ",
    f"Stage 2 Call site attributions: TP={total_s2_use_tp} FP={total_s2_use_fp} FN={total_s2_use_fn} ",
    f"FLOSS default Exact: TP={total_fd_tp} FP={total_fd_fp} FN={total_fd_fn} (partial={total_fd_partial}) ",
    f"FLOSS rust Exact: TP={total_fr_tp} FP={total_fr_fp} FN={total_fr_fn} (partial={total_fr_partial}) ",
]

for sl in suml:
    print(sl)
    report_lines.append(sl)

report_file = out_dir / "results.txt"
report_file.write_text("\n".join(report_lines) + "\n", encoding="utf-8")
print(f"\nSaved to {report_file.resolve()}")
