import shutil
import subprocess
import sys
from pathlib import Path

ida_path = r"C:\Program Files\IDA Professional 9.4\idat.exe"

if len(sys.argv) < 2:
    print("Usage: python framework\\main.py <binary_path>")
    sys.exit(1)

src = Path(sys.argv[1]).resolve()
if not src.exists():
    print(f"File not found: {src}")
    sys.exit(1)

fw_dir = Path(__file__).resolve().parent
export_script = fw_dir / "export" / "export.py"
slices_script = fw_dir / "export" / "extract_slices.py"
classify_script = fw_dir / "classify.py"
assemble_script = fw_dir / "assemble.py"

out_dir = Path("out") / src.stem
out_dir.mkdir(parents=True, exist_ok=True)

copied = out_dir / src.name
shutil.copy(src, copied)

wrapper = out_dir / "_wrapper.py"
wrapper.write_text(
    "import ida_auto, runpy\n"
    "ida_auto.auto_wait()\n"
    f"runpy.run_path(r'{export_script}', run_name='__main__')\n",
    encoding="utf-8",
)

facts_file = out_dir / "facts.json"
slices_file = out_dir / "slices.json"
classified_file = out_dir / "classified.json"
channels_file = out_dir / "channels.json"

subprocess.run([ida_path, "-A", f"-S{wrapper.resolve()}", str(copied.resolve())], check=True)
if not facts_file.exists():
    print("Stage 1 failed: facts.json not produced")
    sys.exit(1)

subprocess.run([sys.executable, str(slices_script), str(facts_file), str(slices_file)], check=True)
subprocess.run([sys.executable, str(classify_script), str(slices_file), str(classified_file)], check=True)
subprocess.run([sys.executable, str(assemble_script), str(classified_file), str(channels_file)], check=True)

print(channels_file.resolve())
