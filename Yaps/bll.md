# String centred Static Analysis of Rust Malware with Recovery and Semantic Classification of String Artifacts for Communication Channel Reconstruction

---

>1. Introduction:

For several decades C++ and C was one of the leading choices for developers generally ranking almost consistently on the 7th and 8th place since Q4 of 2021 [@github_innovation2026]. But notably Rust has been more or less steadily climbing from 35th to 20th. This is further relevant considering how praised it gets regarding it providin memory and type safety without gc and with almost no runtime overhead, so it can match C performance in systems. Its single-ownership model also makes security, isolation, and verification easier and cheaper, turning formerly research-heavy mechanisms into practical, commoditized tools.
Additionally this is backed up by existing complex projects. "Multiple projects have demonstrated that Rust is suitable for building low-level high-performance systems [...]" [@hotos2017_rust, p. 2 (labeled as page 157)]

Interestingly the push towards developing using Rust doesnt seem to stagnate since these reports. Prominent figures, like David Heinemeier Hansson seem to significantly push towards Rust development using LLMs [@dhh2026]. This statement is also applicable to bad actors using badly aligned or uncensored/abliterated models.

Malware being a subset of software, allows such features to extrapolate to malware aswell; In other words programming language advantages that benefit legitimate systems software can also benefit malicious software. While static analysis frameworks are heavily optimized for C style binaries, modern languages like Rust introduce complecations for reverse engineers due to differences in runtime initialization, function inlining, and data representation [@xiao2026].

So you might ask what is to be considered when dealing with non conventional malware, aka here Rust...? Asking that will likely lead you to an bigger list which should definitely contain strings.
String inspection is commonly used during the initial stages of triaging a sample to educationally guess the functionality and possibly give xrefs for subsequent analysis [@lowleveltv]

Because Rust represents strings differently (containing a base address and a length byte rather than relying on null byte termination (like C does), detailed in Section 2), disassemblers that depend on C string heuristics fail to isolate string boundaries properly [@xiao2026]

1.2 Research Question and Hypotheseses

Let us investigate to what extent can a string-centred static-analysis framework, derived from general malware string-analysis methods, recover, semantically classify and reconstruct communication-channel artifacts in optimized Rust malware?

The rough plan is to divide this into 5/6 parts, namely recovery, which shall obtain an exact value or an explicitly partial value from bytes and permitted constant derivations; classification, assigns a role to a value in a particular use; Association, explains why components belong together; Reconstruction, produces a complete, partial or ambiguous configuration while retaining the supporting evidence; concluding with transferability and evaluation to judge them.

Therefore, we can well theorize that...
1... a static analysis operating on decompiler representations is expected to somewhat accurately isolate Rust string boundaries and resolve deterministic compiletime obfuscation, while hitting limits whenever values depend on runtime input or significantly more complex crossfunc data flow.

2... combining recovered artifacts with local call site context should separate communication relevant strings from noise (e.g. logging) to allow complete or explicitly partial channel reconstruction, tho compiler inlining or abstraction layers may reduce classification certainty

3... decoupling binary extraction from downstream analysis is expected to make classification and assembly tool independent, contrastfully transferring the extraction frontend to other reverse-engineering frameworks will likely depend on how closely their intermediate representations align

>2. The specifics of the Problem we are dealing with + Technical Background

2.1 String representations
Looking at Rusts strings I mainly discovered 3 larger Problems we want to address here.

![ Fig 1. Both IDA Pro 9.4 and Binary Ninja 6.0.10601 on a VM fail to sperate catboxmoe url from previous byte](./logbuch/media/idabinjadisplayJ.png)

The obvious one is the different representations of strings in binaries that professional tools still struggle nowadays [Fig 1]. The standard C-style Strings have to simply terminate with \0 [@carleton_mips]. Rusts &str, read only string, on the other hand uses a fat pointer, that implies that e.g. a variable we are declaring let test: &str = "tungtung"; will carry 2 words (16 bytes, 8 bytes more than C), one contains the pointer to the .data section of the binary [@rust_std_str]. The mutable string "let mut test = String::from("dopdop")" adds one word (24 bytes total), which contains the capacity [@rust_slices; @rust_strings; @rust_std_string], As long as the length <= capacity we may append new characters instead of calling [expensive allocation](logbuch/\!llm-usage.md?plain=1#L103). 
Worse still Windows APIs (e.g. in our case Networking) often require null terminated UTF-16LE strings (2 bytes per char, with every off byte usually 0x00), subsequently an analyzer must handle both UTF8 slices and UTF-16LE buffers.
Consequently, a Rustaware analyzer cannot rely on 00 terminated scans and must instead recover explicit (pointer, length) pairs from binary data and call sites..

2.2 Compiler Optimization, Stripping + Obfuscation
Crucially the Compiler Optimisations, stripping and obfuscation cannot be ignored, similar to C++ (GCC, Clang) Rust has a few primary release levels, those include -O3 (optimize for speed, has inlining, loop unrolls, quite a lot of "Single Instruction Multiple data" SIMD) and -Oz (optimize for size), runtime is slower but significantly smaller with repetitive tasks in sperate functions, more loops, etc [@nethercote_perf]
Custom function names (and other symbols) are also obviously stripped, luckily the standard most common library code can be recognized by reverse engineering tools using signatures/patterns and be thereupon named.
Compiletime string obfuscation packages such as obfstr! aim to defeat automated bulk static scanners, primarily by forcing calculations to be done before access. At compile time, the macro generates a deterministic pseudorandom byte keystream (via a seeded XorShift generator), XOR-encrypts the string literal, and embeds only the ciphertext in the binary. Interestingly obfstr! shifts the data pointer by an obfuscated offset and routes it through a small non-inlined helper function that computes the inverse arithmetic and bit-rotation offset at runtime to hide what code references this ciphertext. Immediately before the string is used, the binary reads the encrypted bytes in fixed-width chunks (using volatile reads so the compiler cannot optimize the obfuscation away) and XORs them with the keystream into a temporary stack buffer. Consequently, raw byte scanners see neither plaintext nor direct cross-references; yet because every keystream byte and pointer offset is derived purely from compiletime constants, a static evaluator with a virtual stack and bounded helper inlining can reconstruct the original string without executing the binary.

2.3 Decompiler Intermediate Representations + HexRays ctree
Assembly language exposes lower level processor operations, including register usage, memory accesses, and stack manipulation, making direct analysis of machine instructions comparatively complex. Hex-Rays abstracts machine code into a "C-like Abstract Syntax Tree (ctree)" consisting of statements (loops, branches) and expressions (variables, arithmetic, calls), that IDA Pro builds when decompiling a function [@elastic_hexrays; @hexrays_primer], the following graph shows an example of that:

![Fig 2 A screenshot of IDA Pros Pseudocode decompilation of a function in dev07.exe alongside the ctree visualized by hrdevhelper plugin](./logbuch/media/dev7example.png)

In the top pseudocode view, the decompiler fails, because two separate strings are packed continuously in memory without a stopping character, causing the URL and log message to display adjacently together as "...amberpalette loaded...". The flowchart ctree nodes on the bottom left (a representation of the ctree by HRDevHelper plugin) show that fixture_http grabs that combined string from the start but explicitly caps the read at length 0x2F (47 bytes), stopping after "amber". On the right, the ctree reveals that fixture_log jumps into that exact same string at offset 47 (via the idx node) and reads a length of 0x1F (31 bytes), slicing out "palette loaded [marble edition]".
Because such structured representations hide low-level CPU complexity, they directly motivate both the tool selection in Chapter 3 and the evaluator designed in Chapter 4.

>3. Scope, Methodology and Experimental Setup
3.1 Scope, Constraints, Basic Tooling
First off we got to deal with the specifics of the setting as well as constraints and scope so we dont encounter the good old Scope Creep.

The diagnostic workflow used to evaluate symbol recovery and string extraction follows common methodologies established for modern compiled binary analysis [@xiao2026].

Neither the malware executable nor any of the compiled test controls shall be launched, attached to a debugger, this tool is static only after all.
Going further we will be focusing only on x86-64 Windows Portable Executables architecture and limiting ourself to the test controls and the single case study itself for evaluation

We will be using IDA Pro as the main binding and info provider for us, specifically IDAPython.
IDA still seems to be the Industry standard with the most established Tooling and Persistent Tooling
You might argue that Binary Ninja is Objectively better for the Task, because of its Medium+High Intermediate Language, which abstracts away registers and stack layouts into variables while at the same time keeping semantic expressions, which would make building static analysis rules (e.g. locating parameter length pairs) much simpler [@bnil_overview]. Yet there are 2 very simple reasons for that: 1. I dont have a license and not as proficient in Binary Ninja as in IDA as most of the folk are, 2. It doesnt really help us at our main struggle, namely both seem to fail at adequately seperating strings (see Fig 1.).

3.2 Benchmark suite
32 compiled binaries will be used in addition to the real world sample. These include:
1. Plain URL literal sent to HTTP
2. URL and unrelated text stored continuously, then split into separate HTTP and log slices
3. URL allocated via String::from() and sent to HTTP
4. Scheme, host and path passed separately
5. Static scheme and host, runtime-generated path from environment input; verify two different inputs
6. obfstr!-encoded URL sent to HTTP; plaintext absent
7. One non-ASCII UTF-8 URL and one UTF-16LE null-terminated URL
8. Irrelevant URLs and file paths sent only to logging

Each sample gets 2 build profiles (one optimized for speed, one for size) and 2 executables for development and for eval. All of them were written by an LLM, such blinded benchmark construction is beneficial in our case, while more common in biology, these practices can be applied to CS quite well [@salman_testers], separating developers from test construction and evaluation; testers usually favor confirmatory test cases; we dont want that; while we defined what we want in our more or less vauge prompt, we still kept out specifics alongside prompting for the speration of "dev" binaries, where I may decompile and inspect those alongside "eval" that shall only be used for later evaluation of the framework.
With these so called fixtures we have complete control over the ground truth, and can later evaluate with precision.
3.3 Case study
For the case study we will use a sample I got to acquire randomly after numerous reports of this being used in a "Cloudflare verification scam", where it is requested to execute a powershell command which downloads and runs this malware.
And lastly I cannot ensure full blind setup for the case study. Funnily the malware author (likely separate from the one that compiled the malware and distributes it) embeds a link to the public repo of the malware for anyone to use. I had a glance at the cargo.toml to understand what we are dealing with; so its not a strictly non source informed research. (Moreover there doesnt seem to me that there is a reliable way to determine the commit or other changes for it to be perfect ground truth). 
3.4 Evaluation Metrics, AI Tooling Transparency
Framework performance is measured using standard Information Retrieval metrics like True Positives (TP), False Positives (FP), and False Negatives (FN) combined into Precision Recall (out of all that exist, what % did we catch?) = (TP)/(TP+FN); Precision (out of everything we flagged what % was real?) being (TP)/(TP+FP); F1 (balanced): (2 \* Precision \* Recall)/(Precision + Recall)
[@manning2008_eval]. True Negatives are omitted because counting non-string bytes across a binary is not very informative. Evaluation is done at three levels: 
1. Stage 2 raw string and call-site recovery compared against Mandiant's FLARE-FLOSS, 
2. Stage 3 role classification and Stage 4 channel assembly including two ablation tests (--no-assembler and --no-context) to isolate each module's contribution
3. real-world validation on ShadowSniff

For transparency, the research question, 4 stage architecture, JSON data contracts, evaluation scripts, and failure analyses were designed and verified by me. JetBrains PyCharm AI Autocomplete significantly assisted with Python syntax, while frontier LLMs assisted with documentation lookup, blinded generation of the 32 benchmark fixtures. All tool usage is logged in the List of Aids and accompanying development log.

>4 Framework Theory

![Fig 3 sketchofframework](./logbuch/media/sketchofframework.png)

Since we want modularity we will strictly separate all we will have 4 major Modules (with its functions).
Each shall be independent and may be improved without tweaking the others. 
Confining IDA Pro strictly to Stage 1 allows Stages 2 through 4 to run "offline" in pure Python on standardized JSON files (facts.json -> slices.json -> classified.json -> channels.json). This separation makes later analysis tool independent and allows mistakes to be traced unambiguously to their originating stage.

4.1 Export
This one should be quite simple, can be regarded as the equivallent of "Adapter" in Fig 3. This is the only part coupled onto a decompiler.

The script can be well reduced to its 3 main objectives namely 
  1. to dump each raw binary segment of the executable
  2. dump all the strings IDA Pro considers automatically (normally for a C binary)
  3. serialize and dump IDA Pros ctree (expressions, statements, local variable stack offsets, pointer scaling/arithmetic, etc) for each decompiled function in the binary IDA finds
Under the acknowledgment of the ridiculous size of the ISA of CISC (like single intstruction multiple data, SIMD instructions together are well over thousands of instructions) alongside HexRays assumption that everything shall be represented in C calling conventions, IDAs ctree makes parsing unfathomably easier with the simple reason of it having a predictable structure and set of C level AST operations. A popular cpu emulator like unicorn-engine/unicorn has around 0.5mil LOC (according to ghloc.dev), we shall be able to keep ours at less than 1k thanks to the ctree (well and to our more limited scope); with the tradeoff of derive with some decompiler oddities.

4.2 Slices Extractor

Subjectively the most interesting script, as we search for (ptr, lenght aka &str) pairs in the previously dumped json.
This may be achived trough three phases in the script
To begin with we scan the data segments (the ones considered to be non executing segments) in 8 byte chunks reading every pair of 64bit integers (little endian) as (ptr, leng). If 2 <= leng <= 999 and ptr, ptr + leng falls inside any loaded segment and decodes as printable UTF-8 we consider this as a success and record it towards our findings json with a "recovery": "data_segment" marking. 

Now the earlier discussed ctree needs to be partially evaluated. We walk the AST statements in execution order (stmt func responsible for directing that):
This is best illustrated in a flow chart:
![Fig 4 A flowchart showing how the folder works](./logbuch/media/folderflowcharteasy.png)
When walking each functions AST we track ptr,lenght pairs (which e.g. are passed in calls or written to the stack) alongsize statically evaluating transformations of bytes (including deterministic obfstr decryption loops)
Many noteworthy internals were developed first as more primitive "cheats" to get past some problems, yet they were elegant enough for me to consider expanding them into a more interconnected system.
One example would be the Sparse Memory, a simple python dictionary mapping adresses to byte values, nonexisting entries are simply treated as unknown (so it naturally tracks which bytes can be statically known and which arent) also allowing easier access to some particular macros like HIWORD(x) which reads the Bytes 2–3 of an 8byte variable [@hexrays_helpers]
The Virtual Stack in cooperation with the Memory allows (not allocates) to write on a 16MB range, local stack variables ("stkoff") map to adresses inside that frame, allows for simulated memcpy, memset and obfstr stack decryption loops, to read and write bytes safely. Stack is itself set quite high at adress 0x7000_0000_0000_0000, Windows adresses typically go upto 0x0000_7FFF_FFFF_FFFF [@microsoft_vas], this enables adequately differentiating where strings come from (binary adresses)
The Literals segment/pool is to address how HexRays embeds literal strings inside the ctree rather than referencing binary .rdata adresses, the evaluator places all that into these synthetic adresses so if something points to it, be it real binary memory, stack or inline literal is handeled consistently.
Another aspect are runtime (e.g. env variables or external API returns) or considtional branch dependent values are evaluated to Unknown, for instance when an if condition cannot be determined statically, we save memory backup, run the yes branch, save the written memory, restore run the no branch, and compare the memory snapshots, if identical bytes are present in both, we shall keep them.

Sadly budgeting had to be implemented, specifically for overall steps and also loops and the depth the folder can go to into its sub calls (e.g. if there is a small function, take our obfstr! for example as a small helper function it is a seperate call that returns relevant bytes for later recovery) and since we somehow need to prevent infinite loops, exponential runtime increase (if depth was more than our current 2), somewhat generous budgets where introduced.

To handle Windows APIs that expect UTF-16LE (wide) text, the evaluator also checks call-site buffers of even byte length where every second byte is mainly 0x00 (or terminated by two zero bytes), decoding them to UTF-8 while preserving their original encoding with a tag.

Lastly if both still somehow didnt recover all, we get the IDA Pro strings as fallback, since in most cases they wont be identical to the ones recovered (see Fig 1: our recovery could start with https, while IDAs is Jhttps) we only keep IDAs strings if less than 50% is found in previously recovered strings (this includes the not recovered ones)


4.3 Semantic Role Classification
After the Stage 2 recovery of raw strings and call-site slices, well usually programs also include debug logs, file paths, general text which can interfere with our goal of extracting valid URLs, so this leads to the requirement of proving network transmission and labeling all irrelevant strings. Therefore Stage 3 identifies and separates the syntaxis from semantic role of the artifacts as much as possible.

Every artifact is being tested against the RFC 3986 rules. [@ietf_rfc3986] Invalid inputs are considered text and valid recive a raw version and % encoded uri, we classify using the following:
| Criteria | Values | Purpose |
|---|---|---|
| Form | uri, text | RFC 3986 syntax validation |
| Role | url, scheme, host, path, log, uri, unresolved | Functional meaning within a call |
| Relevance | evidenced, plausible, irrelevant, unresolved | Strength of behavioral proof for communication |
| Determinacy | complete, partial, ambiguous, unresolved | Explicit uncertainty state passed to Stage 4 |

A table is maintained mapping known sink functions to arg position roles (e.g. fixture_http maps arg 0 to url). 
More problematic is when the same string literal is used in different contexts, dev_03.exe passes for example a URL to both fixture_http and fixture_log

Out of curiosity to monitor the benifits of context of call sites a --no-context ablation switch was added, which disables sink contracts entirely which subsequently allows to adequately measure the gain from plausible to evidenced.

4.4 Channel Configuration Assembly
Consuming only Stage 3s semantic roles relevance levels and the missing roles. We may join evidenced scheme, host and path roles into a complete channel. If path is incomplete out of reasons like it being dynamic we mark it as partial retaining the missing roles.
Alternatively if a call passes an evidenced url, Stage 4 emits a complete channel aswell, yet if a call passes a plausible URI at a memory_copy or unknown callee, Stage 4 emits an ambiguous channel preserving sink_kind (allowing analysts to filter out raw memory copies in one step).
Irrelevant slices are discarded

In earlier versions the assumption arose that scheme host and paths may be close to each other e.g. in different calls within the same function. Infuriatingly after testing it was disproven with the simple reason of a function being able to run multiple endpoints setup and mixing unrelated hosts with path was considered unacceptable. Restricting assembly to a single call site gave us 0 hallucinated URL combination while preserving the history of a artifact, with the trade off that channels remain unmerged (see example below in 5.4).

A --no-assembler flag was implemented to evaluate Stage 4s exact recall contribution

5. Evaluation
The next logical step would be to benchmark the stages. This is particularly critical since false positives should be avoided, assess misses or possibly regression over time.
As mentioned above we have 32 binaries whose source code we control and subsequently have access to exactly know what strings to expect. Furthermore we have a real world (+stripped) Rust malware "ShadowSniff" with its source code. 
As of testing export.py / extract_slices.py and classify.py / assemble.py on 15.12.2026 and 16.12.2026, respectively, modifying the framework after evaluation would not be meaningful for the purposes of this study. Evaluation will run once; therefore, export.py and extract_slices.py remain pinned to commit 0df166ce282fe496d5c5c6d8b23f1a427f53442b and classification.py and assembly.py to 7170ac6f2b8f52e99df8d292e3c998df31711d1b. Examination of the binaries and the reasons behind the results was done on or after 16.12.2026, so classification and assembly remained partially blinded. IDAs analysis databases are also left in the repo on GitHub for possible reproduction. Dynamic features of IDA (like online recognition and metadata-sharing service "Lumina") were disabled. evaluation/run.py (assuming IDA Pro is installed and has a license) and evaluation/run3-4.py can reproduce the benchmark results.

5.1 Evaluation of Stage 2: recovery
Here we evaluate both ours along with competitor Mandiant's FLARE-FLOSS (v4.0.0-alpha.2) (a stable version 3.2.0 cannot be used since it had encountered bugs applying rust language specification for its emulation), a static string extractor that includes Rust specific heuristics and emulation based decoding. Obviously but crucially, this comparison is restricted to Stage 2 rather than the full pipeline of our framework since FLOSS is designed to emit flat lists of candidate strings (static, stack, tight, and decoded) and does not perform semantic role classification (Stage 3), or channel assembly (Stage 4). Benchmarking FLOSS against Stage 3 or Stage 4 would therefore conflate missing features with extraction errors, whereas isolating Stage 2 enables a more or less fair evaluation of raw string recovery accuracy, boundary separation, and noise, while also clarifying what value Stages 3+4 add beyond just string extraction.

We will look at the standard Recall, Precision, F1 Score which are composed of True Positive (TP), False Positive (FP), False Negative (FN). (True negative kind of irrelevant here as it doesnt really make much sense to evaluate whether every random byte is a non string.) [@manning2008_eval]
Running evaluation\run.py which runs FLOSS and our Stage1+2 for each binary and then compares them to the expected.json (artifact list supplied by the LLM which created these test cases) yielding 
PS C:\Users\Arti\source\repos\BLL> python .\evaluation\run.py
[detailed per case log]
Stage 2 Raw Exact: TP=73 FP=2 FN=5
Stage 2 Call site attributions: TP=72 FP=6 FN=9
FLOSS default Exact: TP=16 FP=632 FN=62 (partial=54)
FLOSS rust Exact: TP=70 FP=655 FN=8 (partial=4)

Recall (out of all that exist, what % did we catch?) is defined as (TP)/(TP+FN) this means 73/(73+5) which results 93.6% for Stage 2
Precision  (out of everything we flagged what % was real?) being (TP)/(TP+FP) so 73/(73+2) = 97.3%
F1 (balanced): (2 \* Precision \* Recall)/(Precision + Recall) so (2 \* 93.6% \* 97.3%)/(93.6% + 97.3%) = 95.4%

applying this to all 4 we get the following data:
| System / Metric | TP | FP | FN | Partial (of FN) | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Stage 2 Raw Exact | 73 | 2 | 5 | — | 97.3% | 93.6% | 95.4% |
| Stage 2 Call site Uses | 72 | 6 | 9 | — | 92.3% | 88.9% | 90.6% |
| FLARE-FLOSS (default) | 16 | 632 | 62 | 54 | 2.5% | 20.5% | 4.4% |
| FLARE-FLOSS (--language rust) | 70 | 655 | 8 | 4 | 9.7% | 89.7% | 17.4% |

What is particularly noteworthy is how 4/5 misses occur in "dynamic" binaries (see detailed log in appendix). This can be attributed to how length of a path is constructed at runtime so a argument is dynamically unknown (while a static prefix path exists /session/lookup it exists in .rdata rather than passed as a (ptr, len) and could be recovered with the IDA Pro fallback), The 5th the URL seems to be decoded in Stage 2 on the virtual stack, somehow a "sizeof" expression used by a subsequent qmemcpy was missed, which caused the length to evaluate to Unknown, dropping the string.
The 4 additional call size misses (from 5 to 9) occur in owned binaries, Stage 2 recovers all 4 raw strings (at "qmemcpy()"), but String::from() seems to allocate extrenally to the heap breaking the pointer flow the Folder expects
2 FPs both come from dev_02.exe where a qmemcpy seems to copy the URL in 2 chuncks before calling fixture http with the complete URL, which resulted in it being seperate. Similar story at the Call site uses. Because Stage 2 acts as a lossless evidence collector, these copies are intentionally retained.

FLOSS quite low Precision comes from its core philosphy of extacting all possible strings from the binary, which includes everything possible including import names like kernel32.dll, section headers, etc) whereas Stage 2 restricts recovery to (ptr, len) slices and call site arguments, it shall not be established that FLOSS is worse, which is the opposite for obfuscated fixtures where it managed to get 4/4 vs Stage 2s 3/4, due to its Instruction-level emulation. Without specifying the language and letting FLOSS autodetect one, it fails at this because stripped binaries remove compiler markers which FLOSS relies on.

5.2 Evaluation of Stages 3 + 4

5.4 ShadowSniff

6. Discussion and Transferability
Examining our 3 Hypotheses lead to these verdicts:
1.
2.
3.

6.2 Postion against FLARE-FLOSS
On smaller very controlled fixtures v4.0.0-alpha.2 --language rust is superior to our Stage 2 regarding its 4/4 vs our 3/4 on obfuscated binaries, yet looking at a real malware sample the circumstances flip, 

7. Conclusion and Outlook
Based on a synthesis of the acquired knowledge, the guiding question can be answered with 

---
TODO glossary?
json pieces? 

---
Figures
Fig 1. A screenshot from a Windows virtual machine where both IDA Pro 9.4 and Binary Ninja 6.0.10601 fail to sperate catboxmoe url from previous byte J
Fig 2. A screenshot of IDA Pros Pseudocode decompilation of a function sub_1400014C0 in dev07.exe alongside the ctree visualized by hrdevhelper plugin (github.com/patois/HRDevHelper)
Fig 3. An earlier high level plan of how the framework will be structured, selfmade on Miro
Fig 4. A simplified flowchart showing how the folder works in extract_slices.py, a more detailed version available in the Appendix, selfmade on Miro

---
List of Aids: IDA Pro 9 (+HRDevHelper plugin), Python 3.11.9, Miro for the Figures, JetBrains Pycharm (including AI code suggestions/completion), LLMs, more detailed usage here: TODO

---

References:
[@xiao2026] C. Xiao, "Reverse Engineering Rust Malware in 2026," presented at RustConf 2026, Rust Foundation, Oct. 1, 2026. https://youtu.be/M1QckVPRqZ4 Accessed on 19.10.2026
[@github_innovation2026] A. Balasubramanian et al., "Programming languages | GitHub Innovation Graph" - https://innovationgraph.github.com/global-metrics/programming-languages Accessed on 19.09.2026; Archived at: https://web.archive.org/web/20260919183625/https://innovationgraph.github.com/global-metrics/programming-languages
[@hotos2017_rust] Github, "System Programming in Rust: Beyond Safety" - https://cs.nyu.edu/~apanda/assets/papers/hotos2017-rust.pdf Accessed on 21.09.2026 / ~18:00
[@dhh2026] "Rails World 2026 Opening Keynote - DHH - YouTube" - https://youtu.be/vDjW_dRyKXY?t=1798 Accessed on 19.10.2026 / ~15:30; [Relevant section](logbuch/19.10.2026.md?plain=1#L4) TODO check whether link working
[@lowleveltv] "@LowLevelTV - YouTube" ("Reasonable practitioner source") - https://youtu.be/8vk5z9VAaBQ?t=37 Accessed on 01.10.2026 / ~19:00; [Relevant section](logbuch/\!llm-usage.md?plain=1#L88)
[@bnil_overview] "Binary Ninja Intermediate Language: Overview - Binary Ninja User Documentation" - https://docs.binary.ninja/dev/bnil-overview.html Accessed on 19.10.2026 / ~00:30; Archived at: https://web.archive.org/web/20261019222934/https://docs.binary.ninja/dev/bnil-overview.html
[@carleton_mips] "Carleton University, "Chapter 15 - MIPS Assembly Language"" - https://people.scs.carleton.ca/~sivarama/org_book/org_book_web/solution_manual/org_soln_one/arch_book_solution_ch15.pdf Accessed on 20.10.2026 / ~18:30; Archived at: https://web.archive.org/web/20261020184702/https://people.scs.carleton.ca/~sivarama/org_book/org_book_web/solution_manual/org_soln_one/arch_book_solution_ch15.pdf
[@rust_slices] "The Slice Type - The Rust Programming Language" - https://doc.rust-lang.org/book/ch04-03-slices.html Accessed on 20.10.2026 / ~20:30; Archived at: https://web.archive.org/web/20261020220933/https://doc.rust-lang.org/book/ch04-03-slices.html
[@rust_strings] "Storing UTF-8 Encoded Text with Strings - The Rust Programming Language" - https://doc.rust-lang.org/book/ch08-02-strings.html Accessed on 20.10.2026 / ~21:00; Archived at: https://web.archive.org/web/20261020221208/https://doc.rust-lang.org/book/ch08-02-strings.html || Also contains information from https://doc.rust-lang.org/nomicon/vec/vec-layout.html
[@rust_std_str] "&str - Rust" - https://doc.rust-lang.org/std/primitive.str.html Accessed on 20.10.2026 / ~22:00; Archived at: https://web.archive.org/web/20261020221513/https://doc.rust-lang.org/std/primitive.str.html
[@rust_std_string] "String in std::string - Rust" - https://doc.rust-lang.org/std/string/struct.String.html Accessed on 20.10.2026 / ~22:30; Archived at: https://web.archive.org/web/20261020221649/https://doc.rust-lang.org/std/string/struct.String.html
[@salman_testers] Salman, I., Rodriguez, P., Turhan, B., Tosun, A., + Gureller, "What Leads to a Confirmatory or Disconfirmatory Behavior of Software Testers?" - https://ieeexplore.ieee.org/document/9179007 Accessed on 10.12.2026 / ~19:30; Archived at: https://web.archive.org/web/20261210164859/https://ieeexplore.ieee.org/document/9179007
[@elastic_hexrays] "Introduction to Hex-Rays decompilation internals" - https://www.elastic.co/security-labs/threat-command/introduction-to-hexrays-decompilation-internals#ctree Accessed on 11.12.2026 / ~22:00; Archived at: https://web.archive.org/web/20261211211401/https://www.elastic.co/security-labs/threat-command/introduction-to-hexrays-decompilation-internals#ctree
[@hexrays_primer] "Elias Bachaalany - Hex-Rays Decompiler primer" - https://hex-rays.com/blog/hex-rays-decompiler-primer Accessed on 11.12.2026 / ~22:00; Archived at: https://web.archive.org/web/20261211211556/https://hex-rays.com/blog/hex-rays-decompiler-primer
[@nethercote_perf] "Build Configuration - The Rust Performance Book" - https://nnethercote.github.io/perf-book/build-configuration.html Accessed on 13.12.2026 / ~19:00; Archived at: https://web.archive.org/web/20261213184857/https://nnethercote.github.io/perf-book/build-configuration.html
[@microsoft_vas] "Virtual Address Spaces - Windows drivers | Microsoft Learn" - https://learn.microsoft.com/en-us/windows-hardware/drivers/gettingstarted/virtual-address-spaces#:~:text=0x000%2700000000%20through%200x7FFF%27FFFFFFFF Accessed on 14.12.2026 / ~19:00; Archived at: https://web.archive.org/web/20261214182621/https://learn.microsoft.com/en-us/windows-hardware/drivers/gettingstarted/virtual-address-spaces
[@hexrays_helpers] "Igor’s tip of the week #67: Decompiler helpers – Hex Rays" - https://hex-rays.com/blog/igors-tip-of-the-week-67-decompiler-helpers Accessed on 14.12.2026 / ~19:30; Archived at: https://web.archive.org/web/20261214183425/https://hex-rays.com/blog/igors-tip-of-the-week-67-decompiler-helpers
[@manning2008_eval] "Manning, C. D., Raghavan, P., & Schütze, H. (2008). Introduction to Information Retrieval. Cambridge University Press (Chapter 8: Evaluation in information retrieval)" - https://nlp.stanford.edu/IR-book/pdf/08eval.pdf Accessed on 15.12.2026 / ~18:00; Archived at: https://web.archive.org/web/20260921165008/https://nlp.stanford.edu/IR-book/pdf/08eval.pdf (note, the original link is dead as of now, glory to webarchive)
[@ietf_rfc3986] "Berners-Lee, et al. - RFC 3986: Uniform Resource Identifier (URI): Generic Syntax" - https://www.rfc-editor.org/info/rfc3986/ Accessed on 16.12.2026 / ~19:30; Archived at: https://web.archive.org/web/20261216124931/https://www.rfc-editor.org/info/rfc3986/
