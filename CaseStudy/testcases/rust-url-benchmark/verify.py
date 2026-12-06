#!/usr/bin/env python3
"""Check final PE structure, entry-reachable control flow and sink arguments."""
import argparse
from collections import deque
import json
from pathlib import Path
from urllib.parse import quote, urlsplit

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_CALL, CS_GRP_JUMP, CS_GRP_RET
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
import pefile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9,
    UC_X86_REG_R10, UC_X86_REG_R11, UC_X86_REG_RSP,
)

from build import DYNAMIC_ENV, EXPORTS, MAX_SUFFIX, ROOT, TARGET, json_file, matrix, sha256


NETWORK = frozenset({"fixture_http", "fixture_parts", "fixture_wide"})
DEFAULT_INPUTS = ("alpha-17", "tile_2027.north~west")
HEAP_APIS = {"GetProcessHeap", "HeapAlloc", "HeapFree"}
BASE = {"stack": 0x70000000, "heap": 0x71000000, "api": 0x72000000}
ARENA_SIZE = 0x10000
PAGE = 0x1000


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def hex_rva(address):
    return f"0x{address:08x}"


def round_up(value, alignment):
    return (value + alignment - 1) & -alignment


def spec_calls(case, profile, spec, suffix=None):
    def http(value):
        return ("fixture_http", [value])

    def log(value):
        return ("fixture_log", [value])

    if case == "direct":
        return [http(spec["url"])] + (
            [log(spec["url"])] if spec["also_log_profile"] == profile else []
        )
    if case == "adjacent":
        return [http(spec["url"]), log(spec["log"])]
    if case in ("owned", "obfuscated"):
        return [http(spec["url"])]
    if case == "fragmented":
        return [("fixture_parts", group) for group in spec["pairs"]]
    if case == "dynamic":
        return [("fixture_parts", [spec["scheme"], spec["host"], spec["prefix"] + (suffix or "")])]
    if case == "unicode":
        return [http(spec["utf8"]), ("fixture_wide", [spec["utf16"]])]
    if case == "logging":
        return [log(value) for value in spec["values"]]
    raise ValueError(f"Unknown case {case}")


def arguments(sink):
    if sink == "fixture_parts":
        return ("scheme", "host", "path")
    if sink == "fixture_log":
        return ("log",)
    return ("url",)


def encoding(sink):
    return "UTF-16LE" if sink == "fixture_wide" else "UTF-8"


def validate_corpus(fixtures):
    diversity = {split: (set(), set(), set()) for split in ("dev", "eval")}
    dual_use_count = 0
    for _, split, case, profile, spec in fixtures:
        calls = spec_calls(case, profile, spec)
        if case == "direct" and len(calls) == 2:
            dual_use_count += 1
        if profile != "3":
            continue
        if case == "fragmented":
            require(len(calls) == 2, "Fragmented fixture must have two groups")
            require(all(len({args[i] for _, args in calls}) == 2 for i in (1, 2)),
                    "Fragmented groups need different hosts and paths")
        if case == "unicode":
            require(not spec["utf8"].isascii() and not spec["utf16"].isascii(),
                    "Each Unicode URL must contain non-ASCII characters")
            require(any(ord(ch) > 0xffff for ch in spec["utf16"]), "Wide URL needs a surrogate pair")
        hosts, lengths, queries = diversity[split]
        for sink, args in calls:
            if case == "direct" and sink == "fixture_log":
                continue  # The one deliberately shared HTTP/log literal.
            value = f"{args[0]}://{args[1]}{args[2]}" if sink == "fixture_parts" else args[0]
            if sink == "fixture_log" and not value.startswith(("http://", "https://")):
                continue
            parsed = urlsplit(value)
            require(parsed.scheme in {"http", "https"} and parsed.hostname.endswith(".invalid"),
                    f"URL outside the benchmark namespace: {value}")
            require(parsed.hostname not in hosts, f"Duplicate hostname in {split}: {value}")
            hosts.add(parsed.hostname)
            lengths.add(len(parsed.path.encode("utf-8")))
            if case != "dynamic":
                require(bool(parsed.query) and parsed.query not in queries, f"Repeated or missing query: {value}")
                queries.add(parsed.query)
    require(dual_use_count == 1, "Expected exactly one direct HTTP/log dual-use executable")
    for label, dev, evaluation in zip(("hosts", "UTF-8 path lengths", "queries"), *diversity.values()):
        require(dev.isdisjoint(evaluation), f"Development/evaluation {label} overlap: {dev & evaluation}")


class Image:
    def __init__(self, data, case):
        self.data = data
        self.pe = pefile.PE(data=data)
        header = self.pe.FILE_HEADER
        optional = self.pe.OPTIONAL_HEADER
        require(header.Machine == 0x8664 and optional.Magic == 0x20b, "Expected x86-64 PE32+")
        require(header.Characteristics & 0x02 and not header.Characteristics & 0x2000,
                "Expected an executable image with no DLL flag")
        require(header.PointerToSymbolTable == header.NumberOfSymbols == 0, "COFF symbols present")
        debug = {record.struct.Type for record in getattr(self.pe, "DIRECTORY_ENTRY_DEBUG", [])}
        require(debug == {16}, f"Unexpected PE debug directory types: {debug}")
        require(not hasattr(self.pe, "DIRECTORY_ENTRY_DELAY_IMPORT"), "Delay import table present")
        require(not hasattr(self.pe, "DIRECTORY_ENTRY_TLS"), "TLS directory present")
        require(not optional.DATA_DIRECTORY[14].VirtualAddress, "CLR runtime header present")
        self.entry = optional.AddressOfEntryPoint
        self.base = optional.ImageBase
        self.mapped = self.pe.get_memory_mapped_image()
        self.image_size = optional.SizeOfImage

        symbols = self.pe.DIRECTORY_ENTRY_EXPORT.symbols
        require(len(symbols) == 4 and all(s.name and not s.forwarder for s in symbols),
                "Expected four named, unforwarded exports")
        self.exports = {s.name.decode("ascii"): s.address for s in symbols}
        require(set(self.exports) == set(EXPORTS) and len(set(self.exports.values())) == 4,
                "Missing or folded sink exports")
        require(self.entry not in self.exports.values(), "Entry point aliases a sink")
        require(all(self.executable(rva) for rva in (self.entry, *self.exports.values())),
                "Entrypoint or export outside executable code")
        self.by_rva = {rva: name for name, rva in self.exports.items()}

        imports = self.pe.DIRECTORY_ENTRY_IMPORT
        require(len(imports) == 1 and imports[0].dll.lower() == b"kernel32.dll",
                "Unexpected imported library")
        self.iat = {imp.address - self.base: imp.name.decode("ascii") for imp in imports[0].imports}
        allowed = {"ExitProcess"}
        if case == "dynamic":
            allowed.add("GetEnvironmentVariableA")
        if case == "owned":
            allowed.update(HEAP_APIS)
        require(set(self.iat.values()) == allowed and len(self.iat) == len(allowed),
                f"Unexpected imports: {self.iat}")

    def executable(self, rva):
        section = self.pe.get_section_by_rva(rva)
        return (section is not None and section.Characteristics & 0x20000000
                and rva < section.VirtualAddress + section.Misc_VirtualSize)

    def raw_locations(self, value):
        offset = self.data.find(value)
        matches = []
        while offset != -1:
            matches.append({"file_offset": hex_rva(offset), "rva": hex_rva(self.pe.get_rva_from_offset(offset))})
            offset = self.data.find(value, offset + 1)
        return matches


def reachable_sites(image):
    """Follow direct call/branch targets and modeled IAT edges from the PE entry."""
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    pending = deque([image.entry])
    parents = {image.entry: None}
    sites = {}

    while pending:
        rva = pending.popleft()
        require(image.executable(rva), f"Control flow leaves executable code at {hex_rva(rva)}")
        ins = next(decoder.disasm(image.mapped[rva:rva + 15], rva, 1), None)
        require(ins is not None, f"Cannot decode instruction at {hex_rva(rva)}")
        nxt = rva + ins.size
        successors = []
        if ins.group(CS_GRP_CALL) or ins.group(CS_GRP_JUMP) or ins.mnemonic.startswith("loop"):
            operand = ins.operands[0]
            is_call = ins.group(CS_GRP_CALL)
            is_conditional = not is_call and ins.mnemonic != "jmp"
            if operand.type == X86_OP_IMM:
                target = operand.imm
                successors.append(target)
                if target in image.by_rva:
                    require(is_call or not is_conditional, "Unexpected conditional branch into a sink")
                    sites[rva] = {
                        "rva": hex_rva(rva), "instruction": "call" if is_call else "tail_jump",
                        "machine_bytes": ins.bytes.hex(), "sink": image.by_rva[target],
                        "target_rva": hex_rva(target),
                    }
                if is_call or is_conditional:
                    successors.append(nxt)
            elif operand.type == X86_OP_MEM and operand.mem.base == X86_REG_RIP and not operand.mem.index:
                api = image.iat.get(nxt + operand.mem.disp)
                require(api is not None, f"Unresolved RIP-relative edge at {hex_rva(rva)}")
                if is_call and api != "ExitProcess":
                    successors.append(nxt)
            else:
                raise ValueError(f"Unresolved indirect edge at {hex_rva(rva)}: {ins.mnemonic} {ins.op_str}")
        elif not ins.group(CS_GRP_RET) and ins.mnemonic not in ("int3", "ud2"):
            require(ins.mnemonic not in ("int", "syscall", "sysenter"), f"Unexpected {ins.mnemonic}")
            successors.append(nxt)

        for successor in successors:
            if successor not in parents:
                parents[successor] = rva
                pending.append(successor)

    for rva, site in sites.items():
        # This is the number of decoded CFG edges on the static witness path.
        steps = 0
        while parents[rva] is not None:
            rva = parents[rva]
            steps += 1
        site["entry_path_edges"] = steps
    return sites, len(parents)


class Run:
    def __init__(self, image, sites, route):
        self.image, self.sites, self.route = image, sites, route
        self.uc = Uc(UC_ARCH_X86, UC_MODE_64)
        self.uc.mem_map(image.base, image.image_size)
        self.uc.mem_write(image.base, image.mapped)
        for addr in BASE.values():
            self.uc.mem_map(addr, ARENA_SIZE)
        self.apis = {}
        for index, (rva, name) in enumerate(sorted(image.iat.items())):
            address = BASE["api"] + index * 16
            self.apis[address] = name
            self.uc.mem_write(address, b"\xc3")
            self.uc.mem_write(image.base + rva, address.to_bytes(8, "little"))
        self.uc.mem_protect(image.base, image.image_size, UC_PROT_READ)
        for section in image.pe.sections:
            flags = section.Characteristics
            perms = ((UC_PROT_READ if flags & 0x40000000 else 0)
                     | (UC_PROT_WRITE if flags & 0x80000000 else 0)
                     | (UC_PROT_EXEC if flags & 0x20000000 else 0))
            length = round_up(max(section.Misc_VirtualSize, section.SizeOfRawData), PAGE)
            self.uc.mem_protect(image.base + section.VirtualAddress, length, perms)
        self.uc.mem_protect(BASE["api"], ARENA_SIZE, UC_PROT_READ | UC_PROT_EXEC)
        for area in ("stack", "heap"):
            self.uc.mem_protect(BASE[area], ARENA_SIZE, UC_PROT_READ | UC_PROT_WRITE)

        self.uc.reg_write(UC_X86_REG_RSP, BASE["stack"] + ARENA_SIZE - 0x48)
        self.uc.hook_add(UC_HOOK_CODE, self.on_instruction)
        self.previous = None
        self.exit_code = None
        self.calls = []
        self.api_trace = []
        self.heap_events = []
        self.live_allocations = {}
        self.heap_offset = 0
        self.steps = 0

    def uint64(self, addr):
        return int.from_bytes(self.uc.mem_read(addr, 8), "little")

    def read_arg(self, ptr, count, enc):
        wide = enc == "UTF-16LE"
        require(0 < count <= 4096, f"Suspicious sink length {count}")
        require(not wide or ptr % 2 == 0, "Unaligned UTF-16 pointer")
        length = count * (2 if wide else 1)
        raw = bytes(self.uc.mem_read(ptr, length))
        if wide:
            require(self.uc.mem_read(ptr + length, 2) == b"\0\0", "Missing UTF-16 NUL")
        arg = {
            "value": raw.decode(enc), "encoding": enc, "length": count,
            "length_unit": "u16_code_units" if wide else "bytes",
        }
        if self.image.base <= ptr and ptr + length <= self.image.base + self.image.image_size:
            rva = ptr - self.image.base
            require(self.image.mapped[rva:rva + length] == raw, "Image-backed argument was modified")
            arg.update(storage="image", rva=hex_rva(rva))
        elif BASE["stack"] <= ptr and ptr + length <= BASE["stack"] + ARENA_SIZE:
            arg.update(storage="stack")
        elif ptr in self.live_allocations and length <= self.live_allocations[ptr]:
            arg.update(storage="live_heap_allocation", allocation_size=self.live_allocations[ptr])
        else:
            raise ValueError(f"Unrecognized argument storage {ptr:#x}")
        if wide:
            arg["nul_terminated"] = True
        return arg

    def on_instruction(self, uc, addr, size, _):
        self.steps += 1
        rva = addr - self.image.base
        if addr in self.apis:
            self.call_api(self.apis[addr])
        if rva in self.image.by_rva:
            sink = self.image.by_rva[rva]
            site = self.sites.get(self.previous)
            require(site is not None and site["sink"] == sink, f"Execution reached unexpected sink {sink}")
            registers = [uc.reg_read(reg) for reg in (UC_X86_REG_RCX, UC_X86_REG_RDX,
                                                     UC_X86_REG_R8, UC_X86_REG_R9)]
            rsp = uc.reg_read(UC_X86_REG_RSP)
            require(rsp % 16 == 8, "Sink has invalid Win64 stack alignment")
            if site["instruction"] == "call":
                require(self.uint64(rsp) == self.image.base + self.previous + len(bytes.fromhex(site["machine_bytes"])),
                        "Stack return address does not match call instruction")
            if sink == "fixture_parts":
                registers += [self.uint64(rsp + 0x28), self.uint64(rsp + 0x30)]
            else:
                registers = registers[:2]
            args = [self.read_arg(ptr, count, encoding(sink))
                    for ptr, count in zip(registers[::2], registers[1::2])]
            self.calls.append({"callsite": site["rva"], "sink": sink, "arguments": args})
        self.previous = rva

    def call_api(self, name):
        reg = self.uc.reg_read
        rcx, rdx, r8 = (reg(reg_id) for reg_id in (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8))
        require(reg(UC_X86_REG_RSP) % 16 == 8, f"Invalid Win64 stack alignment at {name}")
        self.api_trace.append(name)
        if name == "ExitProcess":
            self.exit_code = rcx & 0xffffffff
            self.uc.emu_stop()
            return
        if name == "GetEnvironmentVariableA":
            cap = r8 & 0xffffffff
            expected = DYNAMIC_ENV.encode("ascii") + b"\0"
            require(self.uc.mem_read(rcx, len(expected)) == expected, "Incorrect environment name")
            require(cap == MAX_SUFFIX + 1, "Unexpected environment buffer size")
            if self.route is None:
                result = 0
            else:
                supplied = self.route.encode("ascii")
                if len(supplied) >= cap:
                    result = len(supplied) + 1
                else:
                    self.uc.mem_write(rdx, supplied + b"\0")
                    result = len(supplied)
        elif name == "GetProcessHeap":
            result = BASE["heap"]
        elif name == "HeapAlloc":
            require(rcx == BASE["heap"] and rdx == 0 and 0 < r8 < ARENA_SIZE,
                    "Unexpected HeapAlloc arguments")
            result = BASE["heap"] + self.heap_offset
            self.heap_offset += round_up(r8, 16)
            require(self.heap_offset <= ARENA_SIZE, "Emulated heap overflow")
            self.live_allocations[result] = r8
            self.heap_events.append({"api": name, "size": r8, "sinks_seen": len(self.calls)})
        elif name == "HeapFree":
            require(rcx == BASE["heap"] and rdx == 0 and r8 in self.live_allocations,
                    "Unexpected HeapFree arguments")
            size = self.live_allocations.pop(r8)
            self.heap_events.append({"api": name, "size": size, "sinks_seen": len(self.calls)})
            result = 1
        else:
            raise ValueError(f"Unhandled API {name}")
        for register in (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9,
                         UC_X86_REG_R10, UC_X86_REG_R11):
            self.uc.reg_write(register, 0xcccccccccccccccc)
        self.uc.reg_write(UC_X86_REG_RAX, result)

    def execute(self):
        self.uc.emu_start(self.image.base + self.image.entry, 0, count=200_000)
        require(self.exit_code is not None, f"No ExitProcess after {self.steps} instructions")
        require(not self.live_allocations, "Unfreed heap allocation")
        return {
            "environment": {DYNAMIC_ENV: self.route} if "GetEnvironmentVariableA" in self.image.iat.values() else {},
            "exit_code": self.exit_code, "executed_instructions": self.steps,
            "api_trace": self.api_trace, "heap_events": self.heap_events, "calls": self.calls,
        }


def make_oracle(image, observed, case, profile, spec):
    oracle = {"raw_strings": [], "uses": [], "relevant": [], "expected_urls": [], "partial": False}
    raw_seen = set()
    relevant_seen = set()
    for (sink, values), event in zip(spec_calls(case, profile, spec), observed):
        callsite = event["callsite"]
        enc = encoding(sink)
        for argument, value, evidence in zip(arguments(sink), values, event["arguments"]):
            prefix = case == "dynamic" and argument == "path"
            role = "path_prefix" if prefix else argument
            use = {
                "value": value, "encoding": enc, "role": role, "sink": sink,
                "callsite": callsite, "argument": argument, "match": "prefix" if prefix else "exact",
            }
            if prefix:
                use["runtime_remainder"] = "unknown"
            else:
                use["length"] = evidence["length"]
                use["length_unit"] = evidence["length_unit"]
            oracle["uses"].append(use)
            if (value, enc) not in raw_seen:
                raw_seen.add((value, enc))
                locations = image.raw_locations(value.encode(enc))
                runtime_decoded = case == "obfuscated"
                require(bool(locations) != runtime_decoded, f"Unexpected on-disk representation for {value}")
                oracle["raw_strings"].append({
                    "value": value, "encoding": enc,
                    "representation": "runtime_decoded" if runtime_decoded else "contiguous_pe_bytes",
                    "pe_locations": locations,
                })
            if sink in NETWORK and (value, role) not in relevant_seen:
                relevant_seen.add((value, role))
                oracle["relevant"].append({"value": value, "role": role})
        if case == "dynamic":
            oracle["partial"] = True
            oracle["partial_url"] = {
                "scheme": spec["scheme"], "host": spec["host"], "path_prefix": spec["prefix"],
                "runtime_remainder": "unknown", "sink": sink, "callsite": callsite,
                "encoding": enc,
            }
        elif sink in NETWORK:
            raw = f"{values[0]}://{values[1]}{values[2]}" if sink == "fixture_parts" else values[0]
            oracle["expected_urls"].append({
                "raw": raw, "uri": quote(raw, safe=":/?&=+%#[]!$'()*,;@~"),
                "sink": sink, "callsite": callsite, "argument_encoding": enc,
            })
    return oracle


def verify_fixture(data, case, profile, spec):
    image = Image(data, case)
    sites, decoded = reachable_sites(image)
    planned_sinks = sorted(sink for sink, _ in spec_calls(case, profile, spec))
    require(sorted(site["sink"] for site in sites.values()) == planned_sinks,
            f"Wrong entry-reachable sink sites: {sites}")
    inputs = DEFAULT_INPUTS if case == "dynamic" else (None,)
    runs = []
    for route in inputs:
        run = Run(image, sites, route).execute()
        observed = [(event["sink"], [arg["value"] for arg in event["arguments"]]) for event in run["calls"]]
        require(run["exit_code"] == 0 and observed == spec_calls(case, profile, spec, route),
                f"Unexpected sink arguments or exit code for {route!r}: {observed}")
        require({call["callsite"] for call in run["calls"]} == {site["rva"] for site in sites.values()},
                "Execution did not cover the statically reachable sink sites")
        runs.append(run)

    calls = runs[0]["calls"]
    oracle = make_oracle(image, calls, case, profile, spec)
    checks = ["pe32_plus_amd64", "four_distinct_unforwarded_sink_exports", "stripped_no_coff_or_codeview",
              "kernel32_import_allowlist", "entry_cfg_exact_sink_edges", "emulated_abi_arguments_exact"]
    if case == "adjacent":
        url, message = (event["arguments"][0] for event in calls)
        blob = (spec["url"] + spec["log"]).encode("utf-8")
        require(url["storage"] == message["storage"] == "image", "Adjacent slices are not image-backed")
        start = int(url["rva"], 16)
        require(int(message["rva"], 16) == start + url["length"], "A gap or overlap separates the slices")
        require(b"\0" not in blob and image.mapped[start:start + len(blob)] == blob,
                "Adjacent URL and log are not contiguous without NUL")
        oracle["backing_storage"] = [{
            "value": blob.decode("utf-8"), "encoding": "UTF-8", "rva": url["rva"],
            "split_at_bytes": url["length"], "nul_between_slices": False,
        }]
        checks.append("adjacent_pointer_delta_and_bytes")
    elif case == "direct":
        require(all(event["arguments"][0]["storage"] == "image" for event in calls),
                "Direct literal was not passed from the image")
        if len(calls) == 2:
            require(calls[0]["arguments"][0]["rva"] == calls[1]["arguments"][0]["rva"],
                    "Direct HTTP/log uses do not share the same literal")
            checks.append("same_literal_at_distinct_http_and_log_callsites")
    elif case == "owned":
        arg = calls[0]["arguments"][0]
        require(arg["storage"] == "live_heap_allocation" and arg["allocation_size"] == arg["length"],
                "Owned URL was not passed from a live, URL-sized heap allocation")
        require(runs[0]["heap_events"] == [
            {"api": "HeapAlloc", "size": arg["length"], "sinks_seen": 0},
            {"api": "HeapFree", "size": arg["length"], "sinks_seen": 1},
        ], "Unexpected allocation/sink/free order")
        checks.append("url_sized_heap_allocation_at_sink_then_freed")
    elif case == "fragmented":
        require(all(arg["storage"] == "image" for call in calls for arg in call["arguments"]),
                "A fragmented component is not image-backed")
        expected_pairs = [f"{scheme}://{host}{path}" for scheme, host, path in spec["pairs"]]
        require([url["raw"] for url in oracle["expected_urls"]] == expected_pairs,
                "Fragmented URLs contain missing or spurious combinations")
        require(all(url.encode() not in image.data for url in expected_pairs),
                "A fragmented full URL is embedded in the PE")
        checks.append("two_distinct_fragment_pairings_no_complete_pe_literal")
    elif case == "dynamic":
        paths = [run["calls"][0]["arguments"][2] for run in runs]
        require(paths[0]["value"] != paths[1]["value"], "External input did not change the sink path")
        require(all(path["storage"] == "stack" and path["value"].encode() not in image.data for path in paths),
                "A runtime path was image-backed or its full value appeared on disk")
        require(all(run["api_trace"] == ["GetEnvironmentVariableA", "ExitProcess"] for run in runs),
                "Dynamic fixture did not read external input")
        for invalid in (None, "bad/path", "x" * (MAX_SUFFIX + 1)):
            run = Run(image, sites, invalid).execute()
            require(run["exit_code"] == 2 and not run["calls"], f"Invalid runtime input accepted: {invalid!r}")
            runs.append(run)
        checks.append("two_environment_inputs_change_path_missing_invalid_oversize_rejected")
    elif case == "obfuscated":
        require(calls[0]["arguments"][0]["storage"] == "stack", "Decoded URL did not reach the sink from stack")
        require(all(spec["url"].encode(enc) not in image.data for enc in ("utf-8", "utf-16-le")),
                "Obfuscated full plaintext URL appears in the PE")
        checks.append("plaintext_absent_from_pe_runtime_decoded_url_verified")
    elif case == "unicode":
        narrow, wide = (event["arguments"][0] for event in calls)
        value = spec["utf16"]
        units = value.encode("utf-16-le")
        require(narrow["storage"] == wide["storage"] == "image", "Unicode argument is not image-backed")
        require(wide["length"] == len(units) // 2 > len(value), "Wide length is not the UTF-16 code unit count")
        require(units + b"\0\0" in image.data and value.encode("utf-8") not in image.data,
                "Wide literal or its file encoding is incorrect")
        require(all(item["raw"] != item["uri"] for item in oracle["expected_urls"]),
                "Raw Unicode and percent-encoded URI must be distinct")
        checks.append("raw_utf8_and_nul_terminated_utf16_units_no_utf8_wide_duplicate")
    elif case == "logging":
        require(not oracle["relevant"] and not oracle["expected_urls"], "Logging produced a network result")
        checks.append("zero_entry_reachable_network_sinks")
    return oracle, {
        "entry_rva": hex_rva(image.entry),
        "export_rvas": {name: hex_rva(rva) for name, rva in image.exports.items()},
        "imports": {"kernel32.dll": sorted(image.iat.values())},
        "reachable_instructions": decoded,
        "callsites": [sites[rva] for rva in sorted(sites)],
        "runs": runs, "checks": checks,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, default=ROOT, help="directory containing a build output")
    parser.add_argument("--check", action="store_true", help="compare existing JSONs instead of rewriting them")
    args = parser.parse_args()
    root = args.directory.resolve()
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    require(manifest["target"] == TARGET, "Wrong manifest target")
    for path, key in (("cases.json", "case_spec_sha256"), ("src/fixture.rs", "base_source_sha256"),
                      ("build.py", "build_py_sha256")):
        require(sha256((ROOT / path).read_bytes()) == manifest[key], f"Source hash mismatch for {path}")
    for path, digest in manifest["obfstr"]["sources"].items():
        require(sha256((ROOT / path).read_bytes()) == digest, f"Dependency source hash mismatch for {path}")
    fixtures = list(matrix())
    validate_corpus(fixtures)
    require(len(fixtures) == len(manifest["binaries"]) == 32, "Expected exactly 32 fixtures")
    require({path.name for path in (root / "binaries").iterdir()} == {f[0] for f in fixtures},
            "Unexpected or missing file in the binary directory")

    expected = {}
    verification = {}
    for (name, split, case, profile, spec), entry in zip(fixtures, manifest["binaries"]):
        require((entry["name"], entry["split"], entry["case"], entry["profile"]) == (name, split, case, profile),
                f"Manifest matrix mismatch at {name}")
        data = (root / entry["path"]).read_bytes()
        source = (root / entry["source"]).read_bytes()
        require(sha256(data) == entry["binary_sha256"] and len(data) == entry["binary_bytes"],
                f"Binary hash or size mismatch for {name}")
        require(sha256(source) == entry["source_sha256"], f"Source hash mismatch for {name}")
        inputs = {entry["source"]: entry["source_sha256"]}
        if case == "obfuscated":
            inputs.update(manifest["obfstr"]["sources"])
        require(entry["source_inputs"] == inputs
                and entry["source_inputs_sha256"] == sha256(json.dumps(inputs, sort_keys=True).encode("utf-8")),
                f"Source input hashes mismatch for {name}")
        try:
            expected[name], verification[name] = verify_fixture(data, case, profile, spec)
        except Exception as exc:
            raise RuntimeError(f"{name}: {exc}") from exc
        print(f"{name}: {len(verification[name]['callsites'])} sink site(s) verified")

    outputs = {"expected.json": expected, "verification.json": verification}
    for filename, value in outputs.items():
        path = root / filename
        if args.check:
            require(json.loads(path.read_text(encoding="utf-8")) == value, f"{filename} is stale or altered")
        else:
            json_file(path, value)
    print(f"Verified {len(expected)} optimized PE executables.")


if __name__ == "__main__":
    main()
