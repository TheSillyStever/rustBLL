import json
import subprocess
from pathlib import Path

bins = Path(r"CaseStudy\testcases\rust-url-benchmark\binaries")
out_dir = Path(r"evaluation\bench_out")

expected_path = bins.parent / "expected.json"
expected = json.loads(expected_path.read_text(encoding="utf-8"))

manifest_path = bins.parent / "manifest.json"
manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
split_by_name = {}
profile_by_name = {}
for item in manifest["binaries"]:
    split_by_name[item["name"]] = item["split"]
    profile_by_name[item["name"]] = item["profile"]

total_s3_tp = 0
total_s3_fp = 0
total_s3_fn = 0
total_log_ok = 0
total_log_want = 0

total_full_tp = 0
total_full_fp = 0
total_full_fn = 0
total_full_part_tp = 0
total_full_part_fp = 0
total_full_part_fn = 0
total_full_amb = 0

total_noasm_tp = 0
total_noasm_fp = 0
total_noasm_fn = 0
total_noasm_part_tp = 0
total_noasm_part_fp = 0
total_noasm_part_fn = 0
total_noasm_amb = 0

total_noctx_tp = 0
total_noctx_fp = 0
total_noctx_fn = 0
total_noctx_part_tp = 0
total_noctx_part_fp = 0
total_noctx_part_fn = 0
total_noctx_amb = 0

dev_s3_tp = 0
dev_s3_fp = 0
dev_s3_fn = 0
eval_s3_tp = 0
eval_s3_fp = 0
eval_s3_fn = 0

o3_s3_tp = 0
o3_s3_fp = 0
o3_s3_fn = 0
oz_s3_tp = 0
oz_s3_fp = 0
oz_s3_fn = 0

dev_s4_tp = 0
dev_s4_fp = 0
dev_s4_fn = 0
eval_s4_tp = 0
eval_s4_fp = 0
eval_s4_fn = 0

o3_s4_tp = 0
o3_s4_fp = 0
o3_s4_fn = 0
oz_s4_tp = 0
oz_s4_fp = 0
oz_s4_fn = 0

report_lines = []

for name in sorted(expected.keys()):
    stem = Path(name).stem
    s2_file = out_dir / f"{stem}.stage2.json"
    if not s2_file.exists():
        print(f"{name}: missing {s2_file} (run evaluation\\run.py first)")
        continue

    s3_file = out_dir / f"{stem}.stage3.json"
    s3_noctx_file = out_dir / f"{stem}.stage3_noctx.json"
    s4_full_file = out_dir / f"{stem}.stage4_full.json"
    s4_noasm_file = out_dir / f"{stem}.stage4_noasm.json"
    s4_noctx_file = out_dir / f"{stem}.stage4_noctx.json"

    # 1 Stage 3 classify and Stage 3 --no-context
    subprocess.run(
        ["python", r"framework\classify.py", str(s2_file), str(s3_file)],
        capture_output=True,
    )
    subprocess.run(
        ["python", r"framework\classify.py", "--no-context", str(s2_file), str(s3_noctx_file)],
        capture_output=True,
    )

    # 2 Stage 4 assemble: Full, --no-assembler, and --no-context
    subprocess.run(
        ["python", r"framework\assemble.py", str(s3_file), str(s4_full_file)],
        capture_output=True,
    )
    subprocess.run(
        ["python", r"framework\assemble.py", "--no-assembler", str(s3_file), str(s4_noasm_file)],
        capture_output=True,
    )
    subprocess.run(
        ["python", r"framework\assemble.py", str(s3_noctx_file), str(s4_noctx_file)],
        capture_output=True,
    )

    s3_data = json.loads(s3_file.read_text(encoding="utf-8"))
    s4_full_data = json.loads(s4_full_file.read_text(encoding="utf-8"))
    s4_noasm_data = json.loads(s4_noasm_file.read_text(encoding="utf-8"))
    s4_noctx_data = json.loads(s4_noctx_file.read_text(encoding="utf-8"))

    s3_rel = set()
    for r in s3_data.get("relevant", []):
        s3_rel.add((r["value"], r["role"]))

    full_comp = set()
    full_part = set()
    full_amb = 0
    for ch in s4_full_data.get("channels", []):
        if ch.get("status") == "complete":
            full_comp.add((ch["raw"], ch["uri"], ch["callee"]))
        elif ch.get("status") == "partial":
            full_part.add((ch["scheme"], ch["host"], ch["callee"]))
        elif ch.get("status") == "ambiguous":
            full_amb += 1

    noasm_comp = set()
    noasm_part = set()
    noasm_amb = 0
    for ch in s4_noasm_data.get("channels", []):
        if ch.get("status") == "complete":
            noasm_comp.add((ch["raw"], ch["uri"], ch["callee"]))
        elif ch.get("status") == "partial":
            noasm_part.add((ch["scheme"], ch["host"], ch["callee"]))
        elif ch.get("status") == "ambiguous":
            noasm_amb += 1

    noctx_comp = set()
    noctx_part = set()
    noctx_amb = 0
    for ch in s4_noctx_data.get("channels", []):
        if ch.get("status") == "complete":
            noctx_comp.add((ch["raw"], ch["uri"], ch["callee"]))
        elif ch.get("status") == "partial":
            noctx_part.add((ch["scheme"], ch["host"], ch["callee"]))
        elif ch.get("status") == "ambiguous":
            noctx_amb += 1

    # cmp with expected.json
    want_rel = []
    for r in expected[name]["relevant"]:
        want_rel.append((r["value"], r["role"]))
    want_rel_set = set(want_rel)

    want_comp = []
    for u in expected[name]["expected_urls"]:
        want_comp.append((u["raw"], u["uri"], u["sink"]))
    want_comp_set = set(want_comp)

    want_part = []
    if expected[name].get("partial"):
        pu = expected[name]["partial_url"]
        want_part.append((pu["scheme"], pu["host"], pu["sink"]))
    want_part_set = set(want_part)

    # Stage 3 counts
    s3_tp = 0
    s3_fn = 0
    for w in want_rel:
        if w in s3_rel:
            s3_tp += 1
        else:
            s3_fn += 1

    s3_fp = 0
    for g in s3_rel:
        if g not in want_rel_set:
            s3_fp += 1

    log_want = 0
    log_ok = 0
    for u in expected[name]["uses"]:
        if u["role"] == "log":
            log_want += 1
            suppressed = False
            for call in s3_data.get("calls", []):
                if call.get("callee") == u["sink"]:
                    for sl in call.get("slices", []):
                        if sl.get("text") == u["value"] and sl.get("relevance") == "irrelevant":
                            suppressed = True
            if suppressed:
                log_ok += 1

    # Stage 4 Full counts
    full_tp = 0
    full_fn = 0
    for w in want_comp:
        if w in full_comp:
            full_tp += 1
        else:
            full_fn += 1

    full_fp = 0
    for g in full_comp:
        if g not in want_comp_set:
            full_fp += 1

    full_part_tp = 0
    full_part_fn = 0
    for w in want_part:
        if w in full_part:
            full_part_tp += 1
        else:
            full_part_fn += 1

    full_part_fp = 0
    for g in full_part:
        if g not in want_part_set:
            full_part_fp += 1

    # Stage 4 --no-assembler counts
    noasm_tp = 0
    noasm_fn = 0
    for w in want_comp:
        if w in noasm_comp:
            noasm_tp += 1
        else:
            noasm_fn += 1

    noasm_fp = 0
    for g in noasm_comp:
        if g not in want_comp_set:
            noasm_fp += 1

    noasm_part_tp = 0
    noasm_part_fn = 0
    for w in want_part:
        if w in noasm_part:
            noasm_part_tp += 1
        else:
            noasm_part_fn += 1

    noasm_part_fp = 0
    for g in noasm_part:
        if g not in want_part_set:
            noasm_part_fp += 1

    # Stage 4 --no-context counts
    noctx_tp = 0
    noctx_fn = 0
    for w in want_comp:
        if w in noctx_comp:
            noctx_tp += 1
        else:
            noctx_fn += 1

    noctx_fp = 0
    for g in noctx_comp:
        if g not in want_comp_set:
            noctx_fp += 1

    noctx_part_tp = 0
    noctx_part_fn = 0
    for w in want_part:
        if w in noctx_part:
            noctx_part_tp += 1
        else:
            noctx_part_fn += 1

    noctx_part_fp = 0
    for g in noctx_part:
        if g not in want_part_set:
            noctx_part_fp += 1

    total_s3_tp += s3_tp
    total_s3_fp += s3_fp
    total_s3_fn += s3_fn
    total_log_ok += log_ok
    total_log_want += log_want

    total_full_tp += full_tp
    total_full_fp += full_fp
    total_full_fn += full_fn
    total_full_part_tp += full_part_tp
    total_full_part_fp += full_part_fp
    total_full_part_fn += full_part_fn
    total_full_amb += full_amb

    total_noasm_tp += noasm_tp
    total_noasm_fp += noasm_fp
    total_noasm_fn += noasm_fn
    total_noasm_part_tp += noasm_part_tp
    total_noasm_part_fp += noasm_part_fp
    total_noasm_part_fn += noasm_part_fn
    total_noasm_amb += noasm_amb

    total_noctx_tp += noctx_tp
    total_noctx_fp += noctx_fp
    total_noctx_fn += noctx_fn
    total_noctx_part_tp += noctx_part_tp
    total_noctx_part_fp += noctx_part_fp
    total_noctx_part_fn += noctx_part_fn
    total_noctx_amb += noctx_amb

    if split_by_name.get(name) == "dev":
        dev_s3_tp += s3_tp
        dev_s3_fp += s3_fp
        dev_s3_fn += s3_fn
        dev_s4_tp += full_tp
        dev_s4_fp += full_fp
        dev_s4_fn += full_fn
    else:
        eval_s3_tp += s3_tp
        eval_s3_fp += s3_fp
        eval_s3_fn += s3_fn
        eval_s4_tp += full_tp
        eval_s4_fp += full_fp
        eval_s4_fn += full_fn

    if profile_by_name.get(name) == "3":
        o3_s3_tp += s3_tp
        o3_s3_fp += s3_fp
        o3_s3_fn += s3_fn
        o3_s4_tp += full_tp
        o3_s4_fp += full_fp
        o3_s4_fn += full_fn
    else:
        oz_s3_tp += s3_tp
        oz_s3_fp += s3_fp
        oz_s3_fn += s3_fn
        oz_s4_tp += full_tp
        oz_s4_fp += full_fp
        oz_s4_fn += full_fn

    line = (
        f"{name}: "
        f"Stage3 TP={s3_tp} FP={s3_fp} FN={s3_fn} (log={log_ok}/{log_want}) "
        f"Stage4 Full TP={full_tp} FP={full_fp} FN={full_fn} (partial={full_part_tp}/{len(want_part)} amb={full_amb}) "
        f"NoAsm TP={noasm_tp} FP={noasm_fp} FN={noasm_fn} (partial={noasm_part_tp}/{len(want_part)} amb={noasm_amb}) "
        f"NoCtx TP={noctx_tp} FP={noctx_fp} FN={noctx_fn} (partial={noctx_part_tp}/{len(want_part)} amb={noctx_amb})"
    )
    print(line, flush=True)
    report_lines.append(line)
    report_lines.append(f"stage3: {s3_file.resolve()}")
    report_lines.append(f"stage4_full: {s4_full_file.resolve()}")
    report_lines.append(f"stage4_noasm: {s4_noasm_file.resolve()}")
    report_lines.append(f"stage4_noctx: {s4_noctx_file.resolve()}")

suml = [
    "",
    f"Stage 3 Relevant: TP={total_s3_tp} FP={total_s3_fp} FN={total_s3_fn} (log_suppressed={total_log_ok}/{total_log_want})",
    f"Stage 3 Split dev: TP={dev_s3_tp} FP={dev_s3_fp} FN={dev_s3_fn} | eval: TP={eval_s3_tp} FP={eval_s3_fp} FN={eval_s3_fn}",
    f"Stage 3 Profile -O3: TP={o3_s3_tp} FP={o3_s3_fp} FN={o3_s3_fn} | -Oz: TP={oz_s3_tp} FP={oz_s3_fp} FN={oz_s3_fn}",
    f"Stage 4 Full: Complete TP={total_full_tp} FP={total_full_fp} FN={total_full_fn} | Partial TP={total_full_part_tp} FP={total_full_part_fp} FN={total_full_part_fn} | Ambiguous={total_full_amb}",
    f"Stage 4 Full Split dev: TP={dev_s4_tp} FP={dev_s4_fp} FN={dev_s4_fn} | eval: TP={eval_s4_tp} FP={eval_s4_fp} FN={eval_s4_fn}",
    f"Stage 4 Full Profile -O3: TP={o3_s4_tp} FP={o3_s4_fp} FN={o3_s4_fn} | -Oz: TP={oz_s4_tp} FP={oz_s4_fp} FN={oz_s4_fn}",
    f"Stage 4 --no-assembler: Complete TP={total_noasm_tp} FP={total_noasm_fp} FN={total_noasm_fn} | Partial TP={total_noasm_part_tp} FP={total_noasm_part_fp} FN={total_noasm_part_fn} | Ambiguous={total_noasm_amb}",
    f"Stage 4 --no-context: Complete TP={total_noctx_tp} FP={total_noctx_fp} FN={total_noctx_fn} | Partial TP={total_noctx_part_tp} FP={total_noctx_part_fp} FN={total_noctx_part_fn} | Ambiguous={total_noctx_amb}",
]

for sl in suml:
    print(sl)
    report_lines.append(sl)

report_file = out_dir / "results3-4.txt"
report_file.write_text("\n".join(report_lines) + "\n", encoding="utf-8")
print(f"\nSaved to {report_file.resolve()}")
