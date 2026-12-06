#!/usr/bin/env python3
"""Generate and build the fixed Windows x64 benchmark matrix."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parent
TARGET = "x86_64-pc-windows-msvc"
RUST_VERSION = "1.85.1"
RUST_COMMIT = "4eb161250e340c8f48f66e2b929ef4a5bed7c181"
TARGET_COMPONENT = "lib/rustlib/" + TARGET + "/lib"
VENDOR = Path("vendor/obfstr-0.4.4/src")
UPSTREAM_CRATE_SHA256 = "d0d354e9a302760d07e025701d40534f17dd1fe4c4db955b4e3bd2907c63bdee"
OBFSTR_SEED = "rust-url-recovery-benchmark-v1-7c61e59d"
NAMING_SEED = "rust-url-recovery-benchmark-v1-file-order-6904ef"
SOURCE_DATE_EPOCH = "1742256000"
EXPORTS = ("fixture_http", "fixture_parts", "fixture_wide", "fixture_log")
DYNAMIC_ENV = "FIXTURE_ROUTE"
MAX_SUFFIX = 47
CASES = ("direct", "adjacent", "owned", "fragmented", "dynamic", "obfuscated", "unicode", "logging")
PROFILES = ("3", "z")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def json_file(path, value):
    path.write_bytes((json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))


def matrix():
    data = json.loads((ROOT / "cases.json").read_text(encoding="utf-8"))
    for split in ("dev", "eval"):
        if set(data[split]) != set(CASES):
            raise ValueError(f"Wrong cases in {split}")
        variants = [(case, profile) for case in CASES for profile in PROFILES]
        variants.sort(key=lambda pair: sha256(f"{NAMING_SEED}/{split}/{pair[0]}/{pair[1]}".encode("ascii")))
        for number, (case, profile) in enumerate(variants, start=1):
            yield f"{split}_{number:02d}.exe", split, case, profile, data[split][case]


def literal(value):
    # The fixtures only need JSON escapes also supported by Rust string literals.
    if any(ord(char) < 0x20 for char in value):
        raise ValueError("Unexpected control character")
    return json.dumps(value, ensure_ascii=False)


def call(sink, value):
    return f"    {sink}({value}.as_ptr(), {value}.len());"


def parts(scheme, host, path):
    return (
        "    fixture_parts(\n"
        f"        {scheme}.as_ptr(), {scheme}.len(),\n"
        f"        {host}.as_ptr(), {host}.len(),\n"
        f"        {path}.as_ptr(), {path}.len(),\n"
        "    );"
    )


def render_dynamic(spec):
    prefix = literal(spec["prefix"])
    prefix_len = len(spec["prefix"].encode("ascii"))
    return f"""
const PREFIX_LEN: usize = {prefix_len};
const MAX_SUFFIX: usize = {MAX_SUFFIX};
static PREFIX: [u8; PREFIX_LEN] = *b{prefix};

#[inline(never)]
unsafe fn route_from_arg(suffix: &[u8]) {{
    let mut path = [0u8; PREFIX_LEN + MAX_SUFFIX];
    for (index, slot) in path[..PREFIX_LEN].iter_mut().enumerate() {{
        *slot = read_volatile(PREFIX.as_ptr().add(index));
    }}
    let path = &mut path[..PREFIX_LEN + suffix.len()];
    path[PREFIX_LEN..].copy_from_slice(suffix);
{parts(literal(spec["scheme"]), literal(spec["host"]), "path")}
}}

unsafe fn run_fixture() {{
    let mut suffix = [0u8; MAX_SUFFIX + 1];
    let count = GetEnvironmentVariableA(
        b"{DYNAMIC_ENV}\\0".as_ptr(), suffix.as_mut_ptr(), suffix.len() as u32,
    ) as usize;
    if count == 0 || count >= suffix.len() {{
        ExitProcess(2);
    }}
    let suffix = &suffix[..count];
    if !suffix.iter().all(|&b| b.is_ascii_alphanumeric() || b"-._~".contains(&b)) {{
        ExitProcess(2);
    }}
    route_from_arg(suffix);
}}
"""


def render_case(case, profile, spec):
    if case == "dynamic":
        return render_dynamic(spec)

    lines = ["", "unsafe fn run_fixture() {"]
    if case == "direct":
        lines += [f"    let url = {literal(spec['url'])};", call("fixture_http", "url")]
        if spec["also_log_profile"] == profile:
            lines.append(call("fixture_log", "url"))
    elif case == "adjacent":
        url, log = spec["url"], spec["log"]
        lines += [
            f"    let backing = concat!({literal(url)}, {literal(log)});",
            f"    let (url, message) = backing.split_at({len(url.encode('utf-8'))});",
            call("fixture_http", "url"),
            call("fixture_log", "message"),
        ]
    elif case == "owned":
        lines += [
            f"    let url = alloc::string::String::from({literal(spec['url'])});",
            call("fixture_http", "url"),
        ]
    elif case == "fragmented":
        lines += [parts(*(literal(value) for value in group)) for group in spec["pairs"]]
    elif case == "obfuscated":
        lines += [
            f"    obfstr::obfstr! {{ let url = {literal(spec['url'])}; }}",
            call("fixture_http", "url"),
        ]
    elif case == "unicode":
        wide = spec["utf16"].encode("utf-16-le")
        units = [int.from_bytes(wide[i:i + 2], "little") for i in range(0, len(wide), 2)]
        lines += [
            f"    let utf8 = {literal(spec['utf8'])};",
            f"    static UTF16: [u16; {len(units) + 1}] = [",
        ]
        for start in range(0, len(units), 10):
            lines.append("        " + ", ".join(f"0x{u:04x}" for u in units[start:start + 10]) + ",")
        lines += [
            "        0x0000,",
            "    ];",
            call("fixture_http", "utf8"),
            "    fixture_wide(UTF16.as_ptr(), UTF16.len() - 1);",
        ]
    elif case == "logging":
        lines += [call("fixture_log", literal(value)) for value in spec["values"]]
    else:
        raise ValueError(f"Unknown case {case}")

    return "\n".join([*lines, "}", ""])


def compiler_flags(profile, work, sysroot):
    return [
        "--edition=2021", f"--target={TARGET}", f"--sysroot={sysroot}",
        f"--remap-path-prefix={work}=/benchmark",
        f"--remap-path-prefix={sysroot}=/rust-toolchain",
        "-Ctarget-cpu=x86-64", f"-Copt-level={profile}", "-Ccodegen-units=1",
        "-Cpanic=abort", "-Cdebuginfo=0", "-Cembed-bitcode=yes",
    ]


def build(output, rustc):
    env = os.environ.copy()
    env.pop("RUSTC_BOOTSTRAP", None)
    fixed_env = {
        "OBFSTR_SEED": OBFSTR_SEED, "SOURCE_DATE_EPOCH": SOURCE_DATE_EPOCH,
        "LC_ALL": "C", "TZ": "UTC",
    }
    env.update(fixed_env)

    def capture(args):
        return subprocess.check_output([rustc, *args], env=env, text=True).strip()

    version = capture(["-vV"])
    fields = dict(line.split(": ", 1) for line in version.splitlines()[1:])
    if fields["release"] != RUST_VERSION or fields["commit-hash"] != RUST_COMMIT:
        raise SystemExit(f"Expected rustc {RUST_VERSION} ({RUST_COMMIT}), found {version}")
    sysroot = Path(capture(["--print", "sysroot"])).resolve()
    host = fields["host"]
    target_lib = sysroot / TARGET_COMPONENT
    if not target_lib.is_dir():
        raise SystemExit(f"Install the {TARGET} standard-library component for rustc {RUST_VERSION}")
    # Use the selected sysroot compiler directly when building from a temporary cwd.
    rustc = str(sysroot / "bin" / ("rustc.exe" if os.name == "nt" else "rustc"))
    lld = sysroot / "lib" / "rustlib" / host / "bin" / (
        "rust-lld.exe" if os.name == "nt" else "rust-lld"
    )
    if not lld.is_file():
        raise SystemExit(f"Missing Rust-bundled linker {lld}")
    if os.name != "nt" and "linux" in host:
        # Also works with directly installed release components outside of rustup.
        env["LD_LIBRARY_PATH"] = str(sysroot / "lib")
    linker_version = subprocess.check_output(
        [str(lld), "-flavor", "link", "--version"], env=env, text=True,
    ).strip()

    output.mkdir(parents=True, exist_ok=True)
    base = (ROOT / "src/fixture.rs").read_text(encoding="utf-8")
    dependency_sources = {
        path.relative_to(ROOT).as_posix(): sha256(path.read_bytes())
        for path in sorted((ROOT / VENDOR).rglob("*.rs"))
    }
    entries = []
    vendor_commands = {}
    with tempfile.TemporaryDirectory(prefix="rust-url-build-") as directory:
        work = Path(directory).resolve()
        for subdir in ("generated", "binaries", "deps", "tmp"):
            (work / subdir).mkdir()
        shutil.copytree(ROOT / VENDOR, work / VENDOR)
        for key in ("TMPDIR", "TMP", "TEMP"):
            env[key] = str(work / "tmp")

        def run(args):
            subprocess.run([rustc, *args], check=True, cwd=work, env=env)
            return ["{rustc}", *(
                arg.replace(str(work), "{work}").replace(str(sysroot), "{sysroot}")
                for arg in args
            )]

        for profile in PROFILES:
            vendor_commands[profile] = run([
                (VENDOR / "lib.rs").as_posix(), "--crate-name=obfstr", "--crate-type=rlib",
                *compiler_flags(profile, work, sysroot),
                "-Cmetadata=obfstr_0_4_4_fixed_seed",
                "-o", f"deps/libobfstr_o{profile}.rlib",
            ])

        for name, split, case, profile, spec in matrix():
            crate = Path(name).stem
            source_rel = f"generated/{crate}.rs"
            source = (base + render_case(case, profile, spec)).encode("utf-8")
            (work / source_rel).write_bytes(source)
            binary_rel = f"binaries/{name}"
            args = [
                source_rel, f"--crate-name={crate}", "--crate-type=bin",
                *compiler_flags(profile, work, sysroot),
                "-Clto=fat", "-Cstrip=symbols", f"-Cmetadata={crate}",
                "-Clinker-flavor=lld-link", f"-Clinker={lld}", "-Cdefault-linker-libraries=no",
                "-Clink-arg=/ENTRY:fixture_entry", "-Clink-arg=/SUBSYSTEM:CONSOLE,6.00",
                "-Clink-arg=/NODEFAULTLIB", "-Clink-arg=/OPT:REF", "-Clink-arg=/OPT:NOICF",
                "-Clink-arg=/Brepro", "-Clink-arg=/INCREMENTAL:NO",
                "-Clink-arg=/DEBUG:NONE", "-Clink-arg=/NOIMPLIB",
                *(f"-Clink-arg=/EXPORT:{sink}" for sink in EXPORTS),
            ]
            inputs = {source_rel: sha256(source)}
            if case == "obfuscated":
                args += ["--extern", f"obfstr=deps/libobfstr_o{profile}.rlib"]
                inputs.update(dependency_sources)
            command = run([*args, "-o", binary_rel])
            binary = (work / binary_rel).read_bytes()
            entries.append({
                "name": name, "path": binary_rel, "split": split, "case": case,
                "profile": profile, "source": source_rel, "source_sha256": sha256(source),
                "source_inputs": inputs,
                "source_inputs_sha256": sha256(json.dumps(inputs, sort_keys=True).encode("utf-8")),
                "binary_sha256": sha256(binary), "binary_bytes": len(binary),
                "rustc_argv": command,
            })

        for subdir in ("generated", "binaries"):
            (output / subdir).mkdir(exist_ok=True)
        for entry in entries:
            for relative in (entry["source"], entry["path"]):
                shutil.copyfile(work / relative, output / relative)

    json_file(output / "manifest.json", {
        "schema_version": 1, "target": TARGET, "rustc_verbose_version": version,
        "linker_version": linker_version, "build_environment_overrides": fixed_env,
        "filename_order_seed": NAMING_SEED,
        "argv_placeholders": {
            "{rustc}": "rustc executable in the selected sysroot's bin directory",
            "{work}": "temporary compiler working directory (cwd)",
            "{sysroot}": "rustc --print sysroot",
        },
        "compiler_temp_environment": {key: "{work}/tmp" for key in ("TMPDIR", "TMP", "TEMP")},
        "linux_linker_environment": {"LD_LIBRARY_PATH": "{sysroot}/lib"} if "linux" in host else {},
        "toolchain_sha256": {
            "rustc": sha256(Path(rustc).read_bytes()),
            "rust-lld": sha256(lld.read_bytes()),
            "target_rlibs": {
                path.name: sha256(path.read_bytes())
                for crate in ("core", "alloc", "compiler_builtins", "panic_abort")
                for path in sorted(target_lib.glob(f"lib{crate}-*.rlib"))
            },
        },
        "case_spec_sha256": sha256((ROOT / "cases.json").read_bytes()),
        "base_source_sha256": sha256((ROOT / "src/fixture.rs").read_bytes()),
        "build_py_sha256": sha256(Path(__file__).read_bytes()),
        "obfstr": {
            "version": "0.4.4", "crates_io_package_sha256": UPSTREAM_CRATE_SHA256,
            "sources": dependency_sources, "rustc_argv_by_profile": vendor_commands,
        },
        "binaries": entries,
    })


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rustc", default=os.environ.get("RUSTC", "rustc"))
    parser.add_argument("--output", type=Path, default=ROOT)
    args = parser.parse_args()
    compiler = shutil.which(args.rustc)
    if compiler is None:
        parser.error(f"rustc executable not found: {args.rustc}")
    # Preserve the rustup proxy basename if the toolchain is selected through rustup.
    build(args.output.resolve(), os.path.abspath(compiler))


if __name__ == "__main__":
    main()
