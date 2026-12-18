# String centred Static Analysis of Rust Malware with Recovery and Semantic Classification of String Artifacts for Communication Channel Reconstruction

---

### 1. Introduction
#### 1.1 Context and Monitovation
For several decades C++ and C was one of the leading choices for developers generally ranking almost consistently on the 7th and 8th place since Q4 of 2021 [@github_innovation2026]. But notably Rust has been more or less steadily climbing from 35th to 20th. This is further relevant considering how praised it gets regarding it providing memory and type safety without gc and with almost no runtime overhead, so it can match C performance in systems. Its single-ownership model also makes security, isolation, and verification easier and cheaper, turning formerly research-heavy mechanisms into practical, commoditized tools.
Additionally this is backed up by existing complex projects. "Multiple projects have demonstrated that Rust is suitable for building low-level high-performance systems [...]" [@hotos2017_rust, p. 2 (labeled as page 157)]

Interestingly the push towards developing using Rust doesnt seem to stagnate since these reports. Prominent figures, like David Heinemeier Hansson seem to significantly push towards Rust development using LLMs [@dhh2026]. This statement is also applicable to bad actors using badly aligned or uncensored/abliterated models.

Malware being a subset of software, allows such features to extrapolate to malware as well; In other words programming language advantages that benefit legitimate systems software can also benefit malicious software. While static analysis frameworks are heavily optimized for C style binaries, modern languages like Rust introduce complications for reverse engineers due to differences in runtime initialization, function inlining, and data representation [@xiao2026].

String inspection is commonly used during the initial stages of triaging a sample to educationally guess the functionality and possibly give xrefs for subsequent analysis [@lowleveltv]

Because Rust represents strings differently (containing a base address and an explicit 64-bit length field rather than relying on null byte termination (like C does), detailed in Section 2), disassemblers that depend on C string heuristics fail to isolate string boundaries properly [@xiao2026]

#### 1.2 Research Question and Hypotheses

The following analysis examines the extent to which a string-centred static-analysis framework, derived from general malware string-analysis methods, recover, semantically classify and reconstruct communication-channel artifacts in optimized Rust malware?

The rough plan is to divide this into 4 pipeline stages, namely Export and Recovery, which shall obtain an exact value or an explicitly partial value from bytes and permitted constant derivations; Classification, assigns a role to a value in a particular use; Assembly, produces a complete, partial or ambiguous configuration while retaining the supporting evidence.

Therefore, it may well be theorized that...
1... a static analysis operating on decompiler representations is expected to somewhat accurately isolate Rust string boundaries and resolve deterministic compiletime obfuscation, while hitting limits whenever values depend on runtime input or significantly more complex cross-function data flow.

2... combining recovered artifacts with local call site context should separate communication relevant strings from noise (e.g. logging) to allow complete or explicitly partial channel reconstruction, tho compiler inlining or abstraction layers may reduce classification certainty

3... decoupling binary extraction from downstream analysis is expected to make classification and assembly tool independent, contrastfully transferring the extraction frontend to other reverse-engineering frameworks will likely depend on how closely their intermediate representations align

### 2. Technical background and Problem Analysis

#### 2.1 String representations
Static analysis of Rust binaries is confronted by 3 string related challenges.

![ Fig 1. Both IDA Pro 9.4 and Binary Ninja 6.0.10601 on a VM fail to separate catboxmoe url from previous byte](./logbuch/media/idabinjadisplayJ.png)

The obvious one is the different representations of strings in binaries that professional tools still struggle nowadays [Fig 1]. The standard C-style Strings have to simply terminate with \0 [@microsoft_cstrings]. Rusts &str, read only string, on the other hand uses a fat pointer, that implies that e.g. a declared variable let test: &str = "abcdabcd"; will carry 2 words (16 bytes, 8 bytes more than C), one contains the pointer to the .rdata (read-only data) section of the binary [@rust_std_str]. The mutable string "let mut test = String::from("abccba")" adds one word (24 bytes total), which contains the capacity [@rust_slices; @rust_strings; @rust_std_string], As long as the length <= capacity new characters may be appended instead of calling expensive heap reallocation [@rust_std_string]. 
Worse still Windows APIs (e.g. in our case Networking) often require null terminated UTF-16LE strings (2 bytes per char, with every odd byte usually 0x00), subsequently an analyzer must handle both UTF8 slices and UTF-16LE buffers.
Consequently, a Rustaware analyzer cannot rely on null terminated scans and must instead recover explicit (pointer, length) pairs from binary data and call sites..

#### 2.2 Compiler Optimization, Stripping + Obfuscation
Crucially the Compiler Optimisations, stripping and obfuscation cannot be ignored, similar to C++ (GCC, Clang) Rust has a few primary release levels, those include -O3 (optimize for speed, has inlining, loop unrolls, quite a lot of "Single Instruction Multiple data" SIMD) and -Oz (optimize for size), runtime is slower but significantly smaller with repetitive tasks in separate functions, more loops, etc [@nethercote_perf]
Custom function names (and other symbols) are also obviously stripped, luckily the standard most common library code can be recognized by reverse engineering tools using signatures/patterns and be thereupon named.
Compiletime string obfuscation packages such as obfstr! aim to defeat automated bulk static scanners, primarily by forcing calculations to be done before access. At compile time, the macro generates a deterministic pseudorandom byte keystream (via a seeded XorShift generator), XOR-encrypts the string literal, and embeds only the ciphertext and the keystream constants in the binary. Interestingly obfstr! shifts the data pointer by an obfuscated offset and routes it through a small non-inlined helper function that computes the inverse arithmetic and bit-rotation offset at runtime to hide what code references this ciphertext. Immediately before the string is used, the binary reads the encrypted bytes in fixed-width chunks (using volatile reads so the compiler cannot optimize the obfuscation away) and XORs them with the keystream into a temporary stack buffer. [@casualx_obfstr] Consequently, raw byte scanners see neither plaintext nor direct cross-references; yet because every keystream byte and pointer offset is derived purely from compiletime constants, a static evaluator with a virtual stack and bounded helper inlining can reconstruct the original string without executing the binary.

#### 2.3 Decompiler Intermediate Representations + HexRays ctree
Assembly language exposes lower level processor operations, including register usage, memory accesses, and stack manipulation, making direct analysis of machine instructions comparatively complex. Hex-Rays abstracts machine code into a "C-like Abstract Syntax Tree (ctree)" consisting of statements (loops, branches) and expressions (variables, arithmetic, calls), that IDA Pro builds when decompiling a function [@elastic_hexrays; @hexrays_primer], the following graph shows an example of that:

![Fig 2 A screenshot of IDA Pros Pseudocode decompilation of a function in dev07.exe alongside the ctree visualized by hrdevhelper plugin](./logbuch/media/dev7example.png)

In the top pseudocode view, the decompiler fails, because two separate strings are packed continuously in memory without a stopping character, causing the URL and log message to display adjacently together as "...amberpalette loaded...". The flowchart ctree nodes on the bottom left (a representation of the ctree by HRDevHelper plugin) show that fixture_http grabs that combined string from the start but explicitly caps the read at length 0x2F (47 bytes), stopping after "amber". On the right, the ctree reveals that fixture_log jumps into that exact same string at offset 47 (via the idx node) and reads a length of 0x1F (31 bytes), slicing out "palette loaded [marble edition]".
Because such structured representations hide low-level CPU complexity, they directly motivate both the tool selection in Chapter 3 and the evaluator designed in Chapter 4.

### 3. Scope, Methodology and Experimental Setup
#### 3.1 Scope, Constraints, Basic Tooling
Initially the specifics of the setting, along with its constraints and scope, must be established in order to prevent scope creep.

The diagnostic workflow used to evaluate symbol recovery and string extraction follows common methodologies established for modern compiled binary analysis [@xiao2026].

Neither the malware executable nor any of the compiled test controls shall be launched, attached to a debugger, this tool is static only after all.
Going further the focus is only on x86-64 Windows Portable Executables architecture [@microsoft_pe] and limited to the test controls and the single case study itself for evaluation

IDA Pro will be used as the main binding and info provider, specifically IDAPython.
IDA still seems to be the Industry standard with the most established Tooling
You might argue that Binary Ninja is Objectively better for the Task, because of its Medium+High Intermediate Language, which abstracts away registers and stack layouts into variables while at the same time keeping semantic expressions, which would make building static analysis rules (e.g. locating parameter length pairs) much simpler [@bnil_overview]. Yet there are two simple reasons for this: first, a license is unavailable and proficiency in Binary Ninja is lower than in IDA; second, it does not help with the main problem, as both tools fail to adequately separate strings (see Fig. 1). Ghidra could be a third option, but it is a different system altogether, relying on High P-Code, which differs significantly in its decompilation and requires considerably more handling [@bulazel2019_pcode].

#### 3.2 Benchmark suite
32 compiled binaries will be used in addition to the real world sample. These include:
| Name | Bins amount | What It Tests | Expected Result |
|---|---:|---|---|
| direct | 4 | URL literal passed to HTTP sink | Complete URL |
| adjacent | 4 | URL and log text packed contiguously | Isolated URL only |
| owned | 4 | heap-allocated String::from() URL | Complete URL |
| fragmented | 4 | scheme, host, and path passed separately | 2 assembled URLs per binary |
| dynamic | 4 | static scheme+host, runtime env variable path | partial template |
| obfuscated | 4 | obfstr! encrypted URL | Decoded complete URL |
| unicode | 4 | UTF-8 URL + UTF-16LE wide URL | Both URLs exact |
| logging | 4 | Decoy URLs and file paths sent only to logs | 0 channels |

Each sample gets 2 build profiles (one optimized for speed, one for size) and 2 executables for development and for eval. All of them were written by an LLM, such blinded benchmark construction is beneficial in our case, while more common in biology, these practices can be applied to CS quite well [@salman_testers], separating developers from test construction and evaluation; testers usually favor confirmatory test cases; which is undesirable; while the goals were defined in our more or less vague prompt, specifics were still kept out alongside prompting for the speration of "dev" binaries, where I may decompile and inspect those alongside "eval" that shall only be used for later evaluation of the framework.
With these so called fixtures complete control over the ground truth (GT) is maintained, allowing later evaluation with precision.
All 32 fixtures were compiled with rustc 1.85.1 and obfstr 0.4.4 [@casualx_obfstr] with symbols stripped and -O3 and -Oz. For every binary, the accompanying expected.json defines stage specific GT: raw_strings (plain expected values, 78 total) and uses (callsites, 81 total) for Stage 2; relevant (expected (value, role) pairs, 58 total) + logging calls in uses (21 total) for Stage 3; and expected_urls (32 complete (raw, uri, sink) channels) + partial_url (4 runtime-dependent (scheme, host, sink) templates) for Stage 4.
#### 3.3 Case study
For the case study a sample I got to acquire randomly is used after numerous reports of this being used in a "Cloudflare verification scam", where it is requested to execute a powershell command which downloads and runs this malware.
And lastly I cannot ensure full blind setup for the case study. Funnily the malware author (likely separate from the one that compiled the malware and distributes it) embeds a link to the public repo of the malware for anyone to use. I had a glance at the cargo.toml to understand what is being dealt with; so its not a strictly non source informed research. (Moreover there doesnt seem to me that there is a reliable way to determine the commit or other changes for it to be perfect GT). 
#### 3.4 Evaluation Metrics, AI Tooling Transparency
Framework performance is measured using standard Information Retrieval metrics like True Positives (TP), False Positives (FP), and False Negatives (FN) combined into Recall (out of all that exist, what % was caught?) = (TP)/(TP+FN); Precision (out of everything flagged what % was real?) being (TP)/(TP+FP); F1 Score (balanced): (2 \* Precision \* Recall)/(Precision + Recall)
[@manning2008_eval]. True Negatives are omitted because counting non-string bytes across a binary is not very informative. Evaluation is done at three levels: 
1. Stage 2 raw string and call-site recovery compared against Mandiant's FLARE-FLOSS, 
2. Stage 3 role classification and Stage 4 channel assembly including two ablation tests (--no-assembler and --no-context) to isolate each module's contribution
3. real-world validation on ShadowSniff ("stengs" executable)

For transparency, the research question, 4 stage architecture, JSON data contracts, evaluation scripts, and failure analyses were designed and verified by me. JetBrains PyCharm AI Autocomplete significantly assisted with Python syntax, while frontier LLMs assisted with documentation lookup, blinded generation of the 32 benchmark fixtures. All tool usage is logged in the List of Aids and accompanying development log.

### 4. Framework Theory

![Fig 3 sketchofframework](./logbuch/media/sketchofframework.png)

Since modularity is desired, everything is strictly separated into 4 major Modules.
Each shall be independent and may be improved without tweaking the others. 
Confining IDA Pro strictly to Stage 1 allows Stages 2 through 4 to run "offline" in pure Python on standardized JSON files (export.py: facts.json -> extract_slices.py: slices.json -> classify.py: classified.json -> assemble.py: channels.json). This separation makes later analysis tool independent and allows mistakes to be traced unambiguously to their originating stage. main.py simply executes these stages one by one given and input binary (in the sketch as orchestrator).

#### 4.1 Export
This one should be quite simple, can be regarded as the equivallent of "Adapter" in Fig 3. This is the only part coupled onto a decompiler.

The script can be well reduced to its 3 main objectives namely 
  1. to dump each raw binary segment of the executable
  2. dump all the strings IDA Pro considers automatically (normally for a C binary)
  3. serialize and dump IDA Pros ctree (expressions, statements, local variable stack offsets, pointer scaling/arithmetic, etc) for each decompiled function in the binary IDA finds
Under the acknowledgment of the larger size of the ISA of CISC (like single instruction multiple data, SIMD instructions together are well over thousands of instructions) alongside HexRays assumption that everything shall be represented in C calling conventions, IDAs ctree makes parsing easier with the simple reason of it having a predictable structure and set of C level AST operations. A popular cpu emulator like github.com/unicorn-engine/unicorn has around 500k lines of code (according to ghloc.dev), this implementation can be kept at less than 1k thanks to the ctree (well and to our more limited scope); with the tradeoff of inheriting some decompiler export limitations. [@liu2020_decompilation]

#### 4.2 Slices Extractor

Subjectively the most interesting script, as it searches for (ptr, length aka &str) pairs in the previously dumped json.
This may be achived trough three phases in the script
To begin with, the data segments (the ones considered to be non executing segments) are scanned in 8 byte chunks reading every pair of 64bit integers (little endian) as (ptr, leng). If 2 <= leng <= 999 and ptr, ptr + leng falls inside any loaded segment and decodes as printable UTF-8 this is considered a success and recorded towards our findings json with a "recovery": "data_segment" marking. 

Now the earlier discussed ctree needs to be partially evaluated. The AST statements are walked in execution order (stmt func responsible for directing that):
This is best illustrated in a flow chart:
![Fig 4 A flowchart showing how the folder works](./logbuch/media/folderflowcharteasy.png)
When walking each functions AST ptr,length pairs are tracked (which e.g. are passed in calls or written to the stack) alongsize statically evaluating transformations of bytes (including deterministic obfstr decryption loops)
Many noteworthy internals were developed first as more primitive "cheats" to get past some problems, yet they were elegant enough for me to consider expanding them into a more interconnected system.
One example would be the Sparse Memory, a simple python dictionary mapping addresses to byte values, nonexisting entries are simply treated as unknown (so it naturally tracks which bytes can be statically known and which arent) also allowing easier access to some particular macros like HIWORD(x) which extracts the Bytes 2-3 of an integer [@hexrays_helpers]
The Virtual Stack in cooperation with the Memory allows (not allocates) to write on a 16MB range, local stack variables ("stkoff") map to addresses inside that frame, allows for simulated memcpy, memset and obfstr stack decryption loops, to read and write bytes safely. Stack is itself set quite high at address 0x7000_0000_0000_0000, Windows x64 user-mode virtual addresses typically go upto 0x0000_7FFF_FFFF_FFFF [@microsoft_vas], this enables adequately differentiating where strings come from (binary addresses)
The Literals segment/pool is to address how HexRays embeds literal strings inside the ctree rather than referencing binary .rdata addresses, the evaluator places all that into these synthetic addresses so if something points to it, be it real binary memory, stack or inline literal is handeled consistently.
Another aspect are runtime (e.g. env variables or external API returns) or considtional branch dependent values are evaluated to Unknown, for instance when an if condition cannot be determined statically, a memory backup is saved, the yes branch is run, the written memory is saved, restored to run the no branch, and the memory snapshots are compared, if identical bytes are present in both, they are kept.

Sadly budgeting had to be implemented, specifically for overall steps and also loops and the depth the folder can go to into its sub calls (e.g. if there is a small function, take our obfstr! for example as a small helper function it is a seperate call that returns relevant bytes for later recovery) and since infinite loops somehow need to be prevented, exponential runtime increase (if depth was more than the currently set value 2 i.e. at most one helper level below the top-level function), somewhat generous budgets where introduced.

To handle Windows APIs that expect UTF-16LE (wide) text, the evaluator also checks call-site buffers of even byte length where every second byte is mainly 0x00 (or terminated by two zero bytes), decoding them to UTF-8 while preserving their original encoding with a tag. The detection are also using calle name hints (since it usually has the suffix W).

Lastly if both still somehow didnt recover all, the IDA Pro strings are taken as fallback, since in most cases they wont be identical to the ones recovered (see Fig 1: our recovery could start with https, while IDAs is Jhttps) IDAs strings are only kept if less than 50% is found in previously recovered strings (this includes the not recovered ones)


#### 4.3 Semantic Role Classification
After the Stage 2 recovery of raw strings and call-site slices, well usually programs also include debug logs, file paths, general text which can interfere with our goal of extracting valid URLs, so this leads to the requirement of proving network transmission and labeling all irrelevant strings. Therefore Stage 3 identifies and separates the syntaxis from semantic role of the artifacts as much as possible.

Every artifact is being tested against the HTTP(S) RFC 3986 rules. [@ietf_rfc3986] Invalid inputs are considered text and valid recive a raw version and % encoded uri, classification uses the following:
| Criteria | Values | Purpose |
|---|---|---|
| Form | uri, text | RFC 3986 syntax validation |
| Role | url, scheme, host, path, log, uri, unresolved | Functional meaning within a call |
| Relevance | evidenced, plausible, irrelevant, unresolved | Strength of behavioral proof for communication |
| Determinacy | complete, partial, ambiguous, unresolved | Explicit uncertainty state passed to Stage 4 |

A table is maintained mapping known sink functions to arg position roles (e.g. fixture_http maps arg 0 to url). 
Importantly, Stage 3 is designed as a proof of concept depending on contracts rather than a detector of network libraries. Sink table is currently hardcoded and maps specific benchmark signatures , this means the evaluation tests 2 quite contrasting groups, the 32 benchmark binaries with known sink contracts (testing whether role classification, noise filtering and assembly work when API contracts are available), the other the 0 known sinks on stripped ShadowSniff (testing how conservatively Stage 3 degrades into triage mode when no sink contract exist).
Aside from that, problematic is also when the same string literal is used in different contexts, dev_03.exe passes for example a URL to both fixture_http and fixture_log
To handle such reuse Stage 3 deduplicates repeated entries and classifies every callsite use on its own before computing a summary for each artifact. Equally important is what happens when no sink contract applies, in other words if a valid URI only appears e.g. at a memory copy function (memcpy) or at an unlabeled callee, Stage 3 may not claim network intent, instead its simply labeled as "memory_copy" or "unknown" marked as plausible, missing arguments are recorded explicitly in missing_roles
Out of curiosity to monitor the benefits of context of call sites a --no-context ablation switch was added, which disables sink contracts entirely which subsequently allows to adequately measure the gain from plausible to evidenced.

#### 4.4 Channel Configuration Assembly
Consuming only Stage 3s semantic roles relevance levels and the missing roles. Evidenced scheme, host and path roles may be joined into a complete channel. If path is incomplete out of reasons like it being dynamic it is marked as partial retaining the missing roles.
Alternatively if a call passes an evidenced url, Stage 4 emits a complete channel as well, yet if a call passes a plausible URI at a memory_copy or unknown callee, Stage 4 emits an ambiguous channel preserving sink_kind (allowing analysts to filter out raw memory copies in one step).
Irrelevant slices are discarded

In earlier versions the assumption arose that scheme host and paths may be close to each other e.g. in different calls within the same function. Infuriatingly after testing it was disproven with the simple reason of a function being able to run multiple endpoints setup and mixing unrelated hosts with path was considered unacceptable. Restricting assembly to a single call site gave us 0 hallucinated URL combination while preserving the history of a artifact, with the trade off that channels remain unmerged (see Section 5.3 later).

A --no-assembler flag was implemented to evaluate Stage 4s exact recall contribution

### 5. Evaluation
The next logical step would be to benchmark the stages. This is particularly critical since false positives should be avoided, assess misses or possibly regression over time.
As mentioned above there are 32 binaries with controlled source code and subsequently access to exactly know what strings to expect. Furthermore there is a real world (+stripped) Rust malware "ShadowSniff" with its source code. 
As of testing export.py / extract_slices.py and classify.py / assemble.py on 15.12.2026 and 16.12.2026, respectively, modifying the framework after evaluation would not be meaningful for the purposes of this study. Evaluation will run once; therefore, export.py and extract_slices.py remain pinned to commit 0df166ce282fe496d5c5c6d8b23f1a427f53442b and classify.py and assemble.py to 7170ac6f2b8f52e99df8d292e3c998df31711d1b. Examination of the binaries and the reasons behind the results was done on or after 16.12.2026, so classification and assembly remained partially blinded. IDAs analysis databases are also left in the repo on GitHub for possible reproduction alongside the JSONs generated by each stage. Dynamic features of IDA (like online recognition and metadata-sharing service "Lumina") were disabled. evaluation/run.py (assuming IDA Pro is installed and has a license) and evaluation/run3-4.py can reproduce the benchmark results. These are available in the Github repository under evaluation/bench_out/

#### 5.1 Evaluation of Stage 2: recovery
Here both this framework and competitor Mandiant's FLARE-FLOSS (v4.0.0-alpha.2) [@flare_floss] (a stable version 3.2.0 cannot be used since it had encountered bugs applying rust language specification for its emulation), a static string extractor that includes Rust specific heuristics and emulation based decoding, are evaluated. Obviously but crucially, this comparison is restricted to Stage 2 rather than the full pipeline of our framework since FLOSS is designed to emit flat lists of candidate strings (static, stack, tight, and decoded) and does not perform semantic role classification (Stage 3), or channel assembly (Stage 4). Benchmarking FLOSS against Stage 3 or Stage 4 would therefore conflate missing features with extraction errors, whereas isolating Stage 2 enables a more or less fair evaluation of raw string recovery accuracy, boundary separation, and noise, while also clarifying what value Stages 3+4 add beyond just string extraction.

Applying metrics defined in Section 3.4 and running an automated evauator which scores against raw_strings and uses in expected.json yields
[Please view evaluation/bench_out/results.txt for full log]

applying the formulas outlined in section 3.4 and the output from log, yields:
| System / Metric | TP | FP | FN | Partial (of FN) | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Stage 2 Extract Slices (exact=True) | 73 | 2 | 5 | / | 73/(73+2)=97.3% | 73/(73+5)=93.6% | (2 * 93.6% * 97.3%)/(93.6% + 97.3%)= 95.4% |
| Stage 2 All Artifacts (incl IDA fallback) | 73 | 256 | 5 | / | 22.2% | 93.6% | 35.9% |
| Stage 2 Call site Uses | 72 | 6 | 9 | / | 92.3% | 88.9% | 90.6% |
| FLARE-FLOSS (default) | 16 | 632 | 62 | 54 | 2.5% | 20.5% | 4.4% |
| FLARE-FLOSS (--language rust) | 70 | 655 | 8 | 4 | 9.7% | 89.7% | 17.4% |

What is particularly noteworthy is how 4/5 misses occur in "dynamic" binaries (see detailed log in evaluation/bench_out/results.txt). This can be attributed to how length of a path is constructed at runtime so a argument is dynamically unknown (while a static prefix path exists /session/lookup it exists in .rdata rather than passed as a (ptr, len) and could be recovered with the IDA Pro fallback, sadly glued onto another string unseparated), The 5th, in eval_04.exe (obfuscated, -Oz) inspecting its facts json shows sub_140001174 passing a "sizeof" node without its operand byte width as qmemcpy length argument, Stage 2 therefore evaluates length to Unknown and emits 0 calls in eval_04.stage2.json
The 4 additional call-site misses occur in owned binaries; inspecting dev_05.facts.json (at sub_1400014D0) shows that String::from() allocates a heap buffer via external Windows HeapAlloc, copies the string into it with qmemcpy, and passes the returned heap pointer to fixture_http. Because external HeapAlloc evaluates to Unknown in Stage 2, the raw string is recovered at qmemcpy, but the pointer entering fixture_http cannot be traced back to those bytes.
2 FPs both come from dev_02.exe where a qmemcpy seems to copy the URL in 2 chuncks before calling fixture http with the complete URL, which resulted in it being seperate. Similar story at the Call site uses. Because Stage 2 acts as a lossless evidence collector, these copies are intentionally retained.

FLOSS quite low Precision comes from its core philosophy of extracting all possible strings from the binary, which includes everything possible including import names like kernel32.dll, section headers, etc) whereas Stage 2 restricts recovery to (ptr, len) slices and call site arguments, it shall not be established that FLOSS is worse, which is the opposite for obfuscated fixtures where it managed to get 4/4 vs Stage 2s 3/4, due to its Instruction-level emulation. 
Specifying --language rust raises FLOSS's Recall from 20.5% to 89.7% (70/78, leaving only 4 partial merges), outperforming Stage 2 on obfuscated (4/4 vs 3/4) and dynamic (12/12 vs 8/12) fixtures. Stage 2 still leads overall (93.6% vs. 89.7%), and recovers 8/8 unicode URLs, whereas FLOSS scores 0/8 because it drops all four UTF-16LE strings and leaves an extra trailing character attached to all four multi-byte UTF-8 URLs
Without specifying the language and letting FLOSS autodetect one, it fails at this because stripped binaries remove compiler markers which FLOSS relies on. Which makes Recall the only adequate measurement when comparing.

#### 5.2 Evaluation of Stages 3 + 4
Stage 3, 4 are checked against more stricter semantic GT in expected.json. Since these stages build on the outputs of previous, these are reused.
As noted in Section 4.3 these fixtures measure the best case known-sink upper bound.
Stage 4 is scored on whether complete channels match expected_urls (diffientiating between raw string, %encoded uri and target sink fields) (partial channels evaluation is based on scheme, host, sink).
[Please view evaluation/bench_out/results3-4.txt for full log]

| Slice | Stage 3 TP / Exp | FP | Precision | Recall | F1 | Stage 4 Complete TP / Exp |
|---|---:|---:|---:|---:|---:|---:|
| All 32 | 49 / 58 | 0 | 100.0% | 84.5% | 91.6% | 27 / 32 (84.4%) |
| dev | 24 / 28 | 0 | 100.0% | 85.7% | 92.3% | 14 / 16 (87.5%) |
| eval (unseen before) | 25 / 30 | 0 | 100.0% | 83.3% | 90.9% | 13 / 16 (81.3%) |
| -O3 | 25 / 29 | 0 | 100.0% | 86.2% | 92.6% | 14 / 16 (87.5%) |
| -Oz | 24 / 29 | 0 | 100.0% | 82.8% | 90.6% | 13 / 16 (81.3%) |

to see what Stages 3 and 4 each contribute on their own Stage 4 was evauated in full model alongside the 2 ablation runs

| cfg | TP / Exp | FP | FN | Precision | Recall | F1 | Partial | Ambiguous |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Full (context + assembler) | 27 / 32 | 0 | 5 | 100.0% | 84.4% | 91.5% | 4 / 4 | 5 |
| --no-assembler | 19 / 32 | 0 | 13 | 100.0% | 59.4% | 74.5% | 0 / 4 | 5 |
| --no-context | 19 / 32 | 14 | 13 | 57.6% | 59.4% | 58.5% | 0 / 4 | 0 |

Turning off assembler keeps Precision at 100% but drops Recall by 25% and loses all partial templates, because none of the fragmented URLs or dynamic are joined together. In --no-context mode, Stage 4 easens its abstention rule and promotes every URI at any call site directly to complete (simulating a context-free baseline); disabling context also prevents role assignment (scheme/host/path), causing both precision at 57.6% and multi-part recall at 59.4% to drop.
It looks like turning off context collapses everything by including adding 14 false positives as complete channels (8 decoy URLs in logging, 1 logged URL copy in dev_03.exe, 4 unverified qmemcpy copes in owned and the 32byte qmemcpy prefix in dev_02.exe) dropping Precision from 100% to 57.6%.
Inspecting the evaluation/bench_out/results3-4.txt confirms that no errors originate in Stages 3 or 4, every missed complete channel may be traced directly to a few Stage 1/2 limitation from Section 5.1. On the other hand it is positive that missing evidence does not produce invalid channels. The owned copies are "ambiguous", the 4 dynamic paths become "partial" templates and eval_04 drop completely.

#### 5.3 ShadowSniff
(see evaluation/shadowsniff.txt on github for commands to evaluate)
To evaluate the Stages in a 0 sink stripped enviroment the framework and FLOSS properly compile time GT would be needed. Due to its absence it was decided that a source code scan for non comment http(s):// url literal would be feasible to figure out the "potential" of possible strings assuming none were added when compiling the malware. This yields 10 URLs which can be split into 3 groups, namel 6 active HTTP URLs in its compiled payload modules, 2 embedded text URLs (one html footer and one readme note) as well as 2 alternative uploader backends, (they seem to be selectable when building(otherwise optimized away as unused code))

| URL | Category in src | Stage 2 | Stage 3+4 | FLOSS (default) | FLOSS (--lang rust) |
|---|---|---|---|---|---|
| https://ipinfo.io/json | Active HTTP (obfstr!) | Exact (A155) | CH6-CH8 (ambiguous) | Absent | Absent |
| https://ip.wtf | Active HTTP (obfstr!) | Exact (A152) | CH3-CH5 (ambiguous) | Absent | Absent |
| https://catbox.moe/user/api.php | Active HTTP (&str) | Exact (A230) | CH9-CH10 (ambiguous) | Partial (Jhttps://...) | Exact |
| https://github.com/sqlerrorthing/ShadowSniff | Embedded HTML | In A11 | Suppressed (0 ch.) | In text | In text |
| https://upload.gofile.io/uploadFile | Build-optional uploader (obfstr!) | Absent | Absent | Absent | Absent |
| https://api.telegram.org/bot | Active HTTP template prefix | IDA fallback (A532, exact=false) | Plausible URI (0 ch.) | Exact | Exact |
| https://tmpfiles.org/api/v1/upload | Build-optional uploader (obfstr!) | Absent | Absent | Absent | Absent |
| https://www.nirsoft.net/utils/passwordfox.html | Embedded log README text | In A283 | Suppressed (0 ch.) | In text | In text |
| `https://discord.com/api/v9/users/@me` | Active HTTP (obfstr!) | Exact (A44) | CH1-CH2 (ambiguous) | Absent | Absent |
| `https://discord.com/channels/@me` | Active Referer header (obfstr!) | Absent | Absent | Absent | Absent |

| Summary | Stage 2 | FLOSS (default) | FLOSS (--language rust) |
|---|---:|---:|---:|
| Active HTTP URLs exact | 4 / 6 extact + 1 fallback (1 missed: sizeof) | 1 / 6 (+1 partial) | 2 / 6 |
| Total output strings emitted | 1600 (-> 5 URIs in Stage 3) | 12809 | 14205 |

2 reults are particularly worth to be emphasized

First, Stage 2 recovered 4/6 active HTTP URLs alongside additional communication strings (such as the assumable Telegram bot token (A216) or API methods) + 1 via IDA fallback. The known miss seems to be related to a obfstr! encrypted Referer header `https://discord.com/channels/@me`, which is caused by the exact same sizeof limitation previously identified on eval_04.exe
Second, with no specific contracts for stengs Stage 3 managed to filter artifacts down to 5 plausible URIs amd filtering the embedded text URLs (in A11, A283), Stage 4 emitted then 10 ambiguozs channels, across four endpoints without emitting any false complete claim. The fifth URI (https://api.telegram.org/bot) intentionally produces 0 assembled channels because its token and methods are formatted across three separate functions


### 6. Discussion and Transferability
#### 6.1 Hypothesis Verdicts
Examining our 3 Hypotheses again in regard to chapter 5 leads to these verdicts:
1. Partial evaluation over Hex-Rays ctree manages to isolate string boundaries and resolves obfstr! encryption reliably across both synthetic data and a stripped real malware. As predicted it reaches boundaries whenever strings depend on enviroment inputs. Current limitations are unexported decompiler nodes and heap handling (see Section 7.2).
2. In the known sinks suite, local call site contracts eliminate logging and copy FPs and enable complete or partial assembly. This can be confimed by the precision drop when context was ablated, in the 0 sink stripped context missing function naming prevent evidenced levels, yet conservative abstention still filters quite a lot of artifacts down to 5 candidates URIs.
3. Stages 3+4 consume only slices.json and do not depend on IDA or its specifics making them tool independent. Superficial investigation on Binary Ninja (MLIL/HLIL) [@bnil_overview] that Moving stages 1+2 would be realistic, would require with some moderate adapter effort to different decompiler behaviors. Ghidra (High P-Code/Clang AST) is dramatically more problematic in regard to its divergence from C-like AST by for example Ghidra's High P-Code relies on lower-level register-transfer operations over varnodes rather than a C-like syntax tree, but still assumably possible. [@bulazel2019_pcode]

#### 6.2 Position against FLARE-FLOSS
The comparison of Section 5.1 and 5.3 shows how controlled benchmarks alone can mislead.
On smaller very controlled fixtures FLOSS --language rust is superior to our Stage 2 regarding obfuscated binaries because its CPU emulator executes instructions directly without decompiler export complications, yet looking at a real malware sample the circumstances flip, on the significantly larger ShadowSniff binary it produces only 14 emulation recovered strings (amid over 14205 total strings it produces). None of these included obfstr encrypted HTTP URLs. By contrast uniform ctree partial evaluation recovers 4/6 active HTTP URLs (+1 ida fallback). 

#### 6.3 Limitations
A few limitations have to be stated concerning transferability. First Stage 3s sink table is a proof of concept contract configured for the benchmark APIs to be exact it shows a possible upper bound when sink contracts are known, conversely real stripped malware relies on the conservative triage mode shown in Section 5.3. In addition of many unsupported AST statements/expressions like goto, empty, switch, sizeof, try and other more nieche ones.
Second, as scoped earlier the evaluation only covers x86-64 Windows PE binaries, contrarily Linux ELF binaries, other/newer obfuscation crates or even worse packed executables were not developed for or tested and on Shadowsniff evaluation unselected uploader modules at the malwares compile time cannot be scored as true misses due to the lack of GT
Third, while inspecting ShadowSniff's repository prevented a strictly blind case study, scanning every non-comment payload URL eliminates cherry-picking for evaluation, and enforcing zero hardcoded rules alongside blinded dev/eval fixtures (which scored nearly identically) should mitigate confirmation bias [@salman_testers].

### 7. Conclusion and Outlook
#### 7.1 Answer to the Research Question
Based on a synthesis of the acquired knowledge, the guiding question can be answered within boundaries. A decoupled string-centered static workflow build on Hex-Rays ctree accomplishes isolating Rust string slices and resolves compile time obfstr! obfuscation macros across both controlled fixtures and stripped malware, separates communication endpoints from logging and copy noise with the condition of sink contracts existing and degrades to partial or ambiguous triage outputs when symbols or runtime input are absent. Current implementation hits limits on heap allocations, unimplemented decompiler nodes and stripped multi function formatting wrappers.

#### 7.2 Future Work
Subsequent to our answer these extensions shall directly address the deficits, namely (1) adding a synthetic HEAP address range to be alongside STACK and LIT ranges to track HeapAlloc buffers into call sites (would resolve 4 owned misses); (2) exporting other operands (a specific example would be our sizeof); (3) propagating Windows networking imports such as WinHttpConnect upward into stripped wrappers that pass these strings which should upgrade most plausible endpoints to evidenced (or irrelevant) without much hardcoding.

#### 7.3 Reflection
Concluding I can say that developing and evaluating this framework demonstrated how strongly strict modularity supports empirical reverse engineering as isolating each stage made every failure, both inside the prototype (where synthetic fixture eval_04.exe predicted the exact same sizeof gap later observed in ShadowSniff) and inside an established baseline like FLOSS, traceable to an artifact or source file. Most valuable was learning how designing a static analyzer to abstain honestly (partial and ambiguous reporting) shall be just as important for trustworthy triage as recovering another string.

---
### Glossary:
- Ablation Test: An experiment that disables one component of a system at a time (here --no-context or --no-assembler) to measure how much that component contributes on its own.
- Artifact: Any discrete item extracted from a binary during static analysis, such as a recovered string, URL, or call record. (here A followed by number e.g. A67)
- Call Site / Callee: The call site is the location in code where a function is invoked; the callee is the target function being called.
- Sink: A function whose arguments indicate behavioral intent; for instance, an HTTP request function is a communication sink, but a logging function is an irrelevant sink.
- Contract (Data Contract / Sink Contract): A specification defining expected structure or meaning. A data contract fixes the JSON format passed between pipeline stages; a sink contract maps a known function's argument positions to their semantic roles (e.g., argument 0 of fixture_http carries a url).
- Cross-Reference (xref): A link recorded by a disassembler showing which instructions or functions reference a specific memory address or function.
- Dead-Code Elimination: A compiler optimization that removes unreachable functions or unused modules from the final binary (e.g., unselected uploader backends in ShadowSniff).
- Deterministic: Producing the same result purely from fixed inputs and compile-time constants, without depending on runtime user input or system state.
- Fixture (Test Fixture): A small, controlled executable compiled from known source code so the exact expected output (ground truth) is known in advance.
- Garbage Collection (GC): Automatic runtime memory management (used in languages like Java or Python) that tracks and frees unused memory during execution; Rust avoids GC through compile-time ownership rules.
- Ground Truth (GT): The verified reference output used to score an automated analysis tool.
- Heap vs. Stack: Two primary regions of program memory. The stack stores short-lived local variables of a function call at fixed offsets; the heap stores dynamically allocated, growable buffers requested from the operating system at runtime (e.g., via HeapAlloc for Rust's String).
- Heuristic: A practical rule of thumb (such as scanning bytes until \0) that works in common cases but is not guaranteed to hold universally.
- memcpy / qmemcpy: Memory-copy operations that duplicate raw bytes from one buffer to another (qmemcpy is Hex-Rays' name for an inlined copy); observing a URL at a copy routine does not prove network transmission.
- Stripped Binary: A compiled executable whose developer-chosen function and variable names have been removed, leaving generic address labels such as sub_14000E127.
- Triage: The rapid initial inspection of an unknown malware sample to surface high-value indicators (such as communication endpoints) before deeper manual analysis.
---
#### Figures
Fig 1. A screenshot from a Windows virtual machine where both IDA Pro 9.4 and Binary Ninja 6.0.10601 fail to separate catboxmoe url from previous byte J
Fig 2. A screenshot of IDA Pros Pseudocode decompilation of a function sub_1400014C0 in dev07.exe alongside the ctree visualized by hrdevhelper plugin (github.com/patois/HRDevHelper)
Fig 3. An earlier high level plan of how the framework will be structured, selfmade on Miro
Includes following Pictures:
Ida Pro: https://image.www.ipros.com/public/product/image/2103115/IPROS7792511661307488191.jpg?w=560&h=560
Binary Ninja: https://binary.ninja/blog/images/10years/lockup-before-light.png
Ghidra: https://media.defense.gov/2023/Mar/06/2003173005/1920/1080/0/230306-D-IM742-4444.PNG
Fig 4. A simplified flowchart showing how the folder works in extract_slices.py, a more detailed version available in the Appendix, selfmade on Miro

---
List of Aids: IDA Pro 9.4 (+HRDevHelper plugin), FLARE-FLOSS, rustc 1.85.1, Binary Ninja, Python 3.11.9, Miro for the Figures, JetBrains Pycharm (including AI code suggestions/completion), LLMs, more detailed usage here: 


---
The rest of appendix can be found at https://github.com/TheSillyStever/rustBLL

---

References:
[@xiao2026] C. Xiao, "Reverse Engineering Rust Malware in 2026," presented at RustConf 2026, Rust Foundation, Oct. 1, 2026. https://youtu.be/M1QckVPRqZ4 (Accessed on 19.10.2026)
[@github_innovation2026] GitHub, "Programming languages | GitHub Innovation Graph." https://innovationgraph.github.com/global-metrics/programming-languages (Accessed on 19.09.2026; Archived at: https://web.archive.org/web/20260919183625/https://innovationgraph.github.com/global-metrics/programming-languages)
[@hotos2017_rust] A. Balasubramanian, M. S. Baranowski, A. Burtsev, A. Panda, Z. Rakamarić, and L. Ryzhyk, "System Programming in Rust: Beyond Safety," in *HotOS 2017*, 2017. https://cs.nyu.edu/~apanda/assets/papers/hotos2017-rust.pdf (Accessed on 21.09.2026)
[@dhh2026] D. Heinemeier Hansson, "Rails World 2026 Opening Keynote," YouTube, 2026. https://youtu.be/vDjW_dRyKXY?t=1798 (Accessed on 19.10.2026)
[@lowleveltv] @LowLevelTV, "Every Level of Reverse Engineering Explained," YouTube. https://youtu.be/8vk5z9VAaBQ?t=37 (Accessed on 01.10.2026)
[@bnil_overview] Binary Ninja User Documentation, "Binary Ninja Intermediate Language: Overview." https://docs.binary.ninja/dev/bnil-overview.html (Accessed on 19.10.2026; Archived at: https://web.archive.org/web/20261019222934/https://docs.binary.ninja/dev/bnil-overview.html)
[@microsoft_cstrings] Microsoft, "C String Literals | Microsoft Learn." https://learn.microsoft.com/en-us/cpp/c-language/c-string-literals (Accessed on 20.10.2026)
[@rust_slices] The Rust Programming Language, "The Slice Type." https://doc.rust-lang.org/book/ch04-03-slices.html (Accessed on 20.10.2026; Archived at: https://web.archive.org/web/20261020220933/https://doc.rust-lang.org/book/ch04-03-slices.html)
[@rust_strings] The Rust Programming Language, "Storing UTF-8 Encoded Text with Strings." https://doc.rust-lang.org/book/ch08-02-strings.html (Accessed on 20.10.2026; Archived at: https://web.archive.org/web/20261020221208/https://doc.rust-lang.org/book/ch08-02-strings.html; see also https://doc.rust-lang.org/nomicon/vec/vec-layout.html)
[@rust_std_str] Rust Standard Library Documentation, "&str - Rust." https://doc.rust-lang.org/std/primitive.str.html (Accessed on 20.10.2026; Archived at: https://web.archive.org/web/20261020221513/https://doc.rust-lang.org/std/primitive.str.html)
[@rust_std_string] Rust Standard Library Documentation, "String in std::string - Rust." https://doc.rust-lang.org/std/string/struct.String.html (Accessed on 20.10.2026; Archived at: https://web.archive.org/web/20261020221649/https://doc.rust-lang.org/std/string/struct.String.html)
[@salman_testers] I. Salman, P. Rodriguez, B. Turhan, A. Tosun, and A. Güreller, "What Leads to a Confirmatory or Disconfirmatory Behavior of Software Testers?," *IEEE Transactions on Software Engineering*, vol. 48, no. 4, pp. 1351–1368, 2022. https://ieeexplore.ieee.org/document/9179007 (Accessed on 10.12.2026; Archived at: https://web.archive.org/web/20261210164859/https://ieeexplore.ieee.org/document/9179007)
[@elastic_hexrays] Elastic Security Labs, "Introduction to Hex-Rays decompilation internals." https://www.elastic.co/security-labs/threat-command/introduction-to-hexrays-decompilation-internals#ctree (Accessed on 11.12.2026; Archived at: https://web.archive.org/web/20261211211401/https://www.elastic.co/security-labs/threat-command/introduction-to-hexrays-decompilation-internals#ctree)
[@hexrays_primer] E. Bachaalany, "Hex-Rays Decompiler primer," Hex-Rays Blog. https://hex-rays.com/blog/hex-rays-decompiler-primer (Accessed on 11.12.2026; Archived at: https://web.archive.org/web/20261211211556/https://hex-rays.com/blog/hex-rays-decompiler-primer)
[@nethercote_perf] N. Nethercote, "Build Configuration," *The Rust Performance Book*. https://nnethercote.github.io/perf-book/build-configuration.html (Accessed on 13.12.2026; Archived at: https://web.archive.org/web/20261213184857/https://nnethercote.github.io/perf-book/build-configuration.html)
[@microsoft_vas] Microsoft, "Virtual Address Spaces - Windows drivers | Microsoft Learn." https://learn.microsoft.com/en-us/windows-hardware/drivers/gettingstarted/virtual-address-spaces (Accessed on 14.12.2026; Archived at: https://web.archive.org/web/20261214182621/https://learn.microsoft.com/en-us/windows-hardware/drivers/gettingstarted/virtual-address-spaces)
[@hexrays_helpers] I. Skochinsky, "Igor’s tip of the week #67: Decompiler helpers," Hex-Rays Blog. https://hex-rays.com/blog/igors-tip-of-the-week-67-decompiler-helpers (Accessed on 14.12.2026; Archived at: https://web.archive.org/web/20261214183425/https://hex-rays.com/blog/igors-tip-of-the-week-67-decompiler-helpers)
[@manning2008_eval] C. D. Manning, P. Raghavan, and H. Schütze, *Introduction to Information Retrieval* (Chapter 8: Evaluation in information retrieval), Cambridge University Press, 2008. https://nlp.stanford.edu/IR-book/pdf/08eval.pdf (Accessed on 15.12.2026; Archived at: https://web.archive.org/web/20260921165008/https://nlp.stanford.edu/IR-book/pdf/08eval.pdf)
[@casualx_obfstr] Casper, "obfstr (v0.4.4) - Rust." https://docs.rs/obfstr/0.4.4/obfstr/index.html (Accessed on 17.12.2026; Archived at: https://web.archive.org/web/20261217133845/https://docs.rs/obfstr/0.4.4/obfstr/index.html)
[@ietf_rfc3986] T. Berners-Lee, R. T. Fielding, and L. Masinter, "Uniform Resource Identifier (URI): Generic Syntax," IETF RFC 3986, 2005. https://www.rfc-editor.org/info/rfc3986/ (Accessed on 16.12.2026; Archived at: https://web.archive.org/web/20261216124931/https://www.rfc-editor.org/info/rfc3986/)
[@flare_floss] Mandiant, "Release v4.0.0-alpha.2 · mandiant/flare-floss · GitHub." https://github.com/mandiant/flare-floss/releases/tag/v4.0.0-alpha.2 (Accessed on 17.12.2026)
[@bulazel2019_pcode] A. Bulazel, "Working With Ghidra’s P-Code To Identify Vulnerable Function Calls," River Loop Security, 2019. https://riverloopsecurity.com/blog/2019/05/pcode/ (Accessed on 17.12.2026; Archived at: https://web.archive.org/web/20261217224349/https://riverloopsecurity.com/blog/2019/05/pcode/)
[@microsoft_pe] Microsoft, "PE Format - Win32 apps | Microsoft Learn." https://learn.microsoft.com/en-us/windows/win32/debug/pe-format (Accessed on 18.12.2026)
[@liu2020_decompilation] Z. Liu and S. Wang, "How Far We Have Come: Testing Decompilation Correctness of C Decompilers," in *Proceedings of the 29th ACM SIGSOFT International Symposium on Software Testing and Analysis (ISSTA 2020)*, 2020. https://dl.acm.org/doi/10.1145/3395363.3397370 (Accessed on 18.12.2026)
