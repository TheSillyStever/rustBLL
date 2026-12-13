# String centred Static Analysis of Rust Malware with Recovery and Semantic Classification of String Artifacts for Communication Channel Reconstruction

---

>1. Introduction:

For several decades C++ and C was one of the leading choices for developers generally ranking almost consistently on the 7th and 8th place since Q4 of 2021 [1]. But notably Rust has been more or less steadily climbing from 35th to 20th. This is further relevant considering how praised it gets regarding it providin memory and type safety without gc and with almost no runtime overhead, so it can match C performance in systems. Its single-ownership model also makes security, isolation, and verification easier and cheaper, turning formerly research-heavy mechanisms into practical, commoditized tools.
Additionally this is backed up by existing complex projects. "Multiple projects have demonstrated that Rust is suitable for building low-level high-performance systems [...]" [2, page 2 (labeled as page 157)]

Interestingly the push towards developing using Rust doesnt seem to stagnate since these reports. Prominent figures, like David Heinemeier Hansson seem to significantly push towards Rust development using LLMs [3]. This statement is also applicable to bad actors using badly aligned or uncensored/abliterated models.

Malware being a subset of software, allows such features to extrapolate to malware aswell; In other words programming language advantages that benefit legitimate systems software can also benefit malicious software. While static analysis frameworks are heavily optimized for C style binaries, modern languages like Rust introduce complecations for reverse engineers due to differences in runtime initialization, function inlining, and data representation [0].

So you might ask what is to be considred when dealing with non conventional malware, aka here Rust...? Asking that will likely lead you to an bigger list which should definitely contain strings.
String inspection is commonly used during the initial stages of triaging a sample to educationally guess the functionality and possibly give xrefs for subsequent analysis [4]

Because Rust represents strings differently (containing a base address and a length byte rather than relying on null byte termination (like C does), detailed in Section 2), disassemblers that depend on C string heuristics fail to isolate string boundaries properly [0]

Let us investigate to what extent can a string-centred static-analysis framework, derived from general malware string-analysis methods, recover, semantically classify and reconstruct communication-channel artifacts in optimized Rust malware?

The rough plan is to divide this into 5/6 parts, namely recovery, which shall obtain an exact value or an explicitly partial value from bytes and permitted constant derivations; classification, assigns a role to a value in a particular use; Association, explains why components belong together; Reconstruction, produces a complete, partial or ambiguous configuration while retaining the supporting evidence; concluding with transferability and evaluation to judge them.

Therefore we can well theorize that...
1... a static analysis operating on decompiler representations is expected to somewhat accurately isolate Rust string boundaries and resolve deterministic compiletime obfuscation, while hitting limits whenever values depend on runtime input or significantly more complex crossfunc data flow.

2... combining recovered artifacts with local call site context should separate communication relevant strings from noise (e.g. logging) to allow complete or explicitly partial channel reconstruction, tho compiler inlining or abstraction layers may reduce classification certainty

3... decoupling binary extraction from downstream analysis is expected to make classification and assembly tool independent, contrastfully transferring the extraction frontend to other reverse-engineering frameworks will likely depend on how closely their intermediate representations align

>2. The specifics of the Problem we are dealing with + Basics

Looking at Rusts strings I mainly discovered 3 larger Problems we want to address here.

![ Fig 1. Both IDA Pro 9.4 and Binary Ninja 6.0.10601 on a VM fail to sperate catboxmoe url from previous byte](./logbuch/media/idabinjadisplayJ.png)

The obvious one is the different representations of strings in binaries that professional tools still struggle nowadays [Fig 1]. The standard C-style Strings have to simply terminate with \0 [6]. Rusts &str, read only string, on the other hand uses a fat pointer, that implies that e.g. a variable we are declaring let test: &str = "tungtung"; will carry 2 words (16 bytes, 8 bytes more than C), one contains the pointer to the .data section of the binary[9]. The mutable string "let mut test = String::from("dopdop")" adds one word (24 bytes total), which contains the capacity [7][8][10], As long as the length <= capacity we may append new characters instead of calling [expensive allocation](logbuch/\!llm-usage.md?plain=1#L103). 

>3. Scope, Setup and Contents

First off we got to deal with the specifics of the setting as well as constraints and scope so we dont encounter the good old Scope Creep.

The diagnostic workflow used to evaluate symbol recovery and string extraction follows common methodologies established for modern compiled binary analysis [0].

Neither the malware executable nor any of the compiled test controls shall be launched, attached to a debugger, this tool is static only after all.
Going further we will be focusing only on x86-64 Windows Portable Executables architecture and limiting ourself to the test controls and the single case study itself for evaluation

And lastly I cannot ensure full blind setup for the case study. Funnily the malware author (likely seperate from the one that compiled the malware and distributes it) embeds a link to the public repo of the malware for anyone to use. I had a glance at the cargo.toml to understand what we are dealing with; so its not a strictly non source informed research. (Moreover there doesnt seem to me that there is a reliable way to determine the commit or other changes for it to be perfect ground truth)

Therefore 32 compiled binaries will be used in addition to the real world sample. These include:
1. Plain URL literal sent to HTTP
2. URL and unrelated text stored continuously, then split into separate HTTP and log slices
3. URL allocated via String::from() and sent to HTTP
4. Scheme, host and path passed separately
5. Static scheme and host, runtime-generated path from environment input; verify two different inputs
6. obfstr!-encoded URL sent to HTTP; plaintext absent
7. One non-ASCII UTF-8 URL and one UTF-16LE null-terminated URL
8. Irrelevant URLs and file paths sent only to logging

Each sample gets 2 build profiles and 2 executables for development and for eval. All of them were written by an LLM, such blinded benchmark construction is beneficial in our case, while more common in biology these practices can be applied to CS quite well [11], separating developers from test construction and evaluation; testers usually favor confirmatory test cases; we dont want that; while we defined what we want in our more or less vauge prompt, we still kept out specifics alongside prompting for the speration of "dev" binaries, where I may decompile and inspect those alongside "eval" that shall only be used for later evaluation of the framework.

We will be using IDA Pro as the main binding and info provider for us, specifically IDAPython.
IDA still seems to be the Industry standard with the most established Tooling and Persistent Tooling
You might argue that Binary Ninja is Objectively better for the Task, because of its Medium+High Intermediate Language, which abstracts away registers and stack layouts into variables while at the same time keeping semantic expressions, which would make building static analysis rules (e.g. locating parameter length pairs) much simpler [5]. Yet there are 2 very simple reasons for that: 1. I dont have a license and not as proficient in Binary Ninja as in IDA as most of the folk are, 2. It doesnt really help us at our main struggle, namely both seem to fail at adequately seperating strings (see Fig 1.).


>4 Framework Theory

![r](./logbuch/media/sketchofframework.png)

Since we want modularity we will strictly separate all we will have 4 major Modules (with its functions).
Each shall be independent and may be improved without tweaking the others. 

1. Export
This one should be quite simple, can be regarded as the equivallent of "Adapter" in Fig 2

The script can be well reduced to its 3 main objectives namely 
  1. the simple dump of each binary segment of the executable
  2. the simple dump of all the strings IDA Pro considers
  3. the not so simple parse of IDA Pros ctree for each function in the binary

The so called ctree, that IDA Pro builds when decompiling a function [12][13], is a (in no way elegant) way of representing it in a C-level Abstract Syntax Tree, as you can see here:

![A screenshot of IDA Pros Pseudocode decompilation of a function is dev07.exe alongside the ctree visualized by hrdevhelper plugin](./logbuch/media/dev7example.png)

Under the acknowledgment of the ridiculous ISA of CISC (like single intstruction multiple data, all SIMD instructions together are well over thousands of instructions) alongside HexRays assumption that everything shall be represented in C calling conventions, IDAs ctree makes parsing unfathomably easier with the simple reason of it having a predictable structure. A popular cpu emulator like unicorn-engine/unicorn has around 0.5mil LOC (according to ghloc.dev), we shall be able to keep ours at less than 1k thanks to the ctree (well and to our more limited scope).

2. Slices Extractor

Subjectively the most interresting script, as we search for (ptr, lenght aka &str) pairs in the previously dumped json.
This may be achived trough 4 phases in the script
To begin with we scan the data segments (considered to be all non executing segments) in 8 byte chunks reading every pair of 64bit integers (little endian) as (ptr, leng). If 2 <= leng <= 999 and ptr, ptr + leng falls inside any loaded segment and decodes as printable UTF-8 we consider this as a success and record it towards our findings json with a "recovery": "data_segment" marking (TODO: relevance for later?). 

Now the earlier discussed ctree needs to be partially evaluated. We walk the AST statements in execution order (stmt func responsible for directing that):
This is best illustrated in a flow chart:
![A flowchart showing how the folder works](./logbuch/media/folderflowchart.png)
While the control flow is somewhat intuitive it gets more interresting when we get to evaluate an expression, as it may be

Lastly if both still somehow didnt recover all, we get the IDA Pro strings as fallback, since in most cases they wont be identical to the ones recovered (see Fig 1: our recovery could start with https, while IDAs is Jhttps) we only keep IDAs strings if less than 50% is found in previously recovered strings (this includes the not recovered ones)


2. Semantic Role Classification
TODO think, maybe by winhttp constructers
3. Channel Configuration Assembly
Assemble the specific fragments recovered; e.g. if a function takes multiple arguments that match together e.g. scheme, host, and path we shall take the effort to combine them if something is only partial it will be marked as incomplete

---

References:
[0] C. Xiao, "Reverse Engineering Rust Malware in 2026," presented at RustConf 2026, Rust Foundation, Oct. 1, 2026. https://youtu.be/M1QckVPRqZ4 Accessed on 19.10.2026
[1] A. Balasubramanian et al., "Programming languages | GitHub Innovation Graph" - https://innovationgraph.github.com/global-metrics/programming-languages Accessed on 19.09.2026; Archived at: https://web.archive.org/web/20260919183625/https://innovationgraph.github.com/global-metrics/programming-languages
[2] Github, "System Programming in Rust: Beyond Safety" - https://cs.nyu.edu/~apanda/assets/papers/hotos2017-rust.pdf Accessed on 21.09.2026 / ~18:00
[3] "Rails World 2026 Opening Keynote - DHH - YouTube" - https://youtu.be/vDjW_dRyKXY?t=1798 Accessed on 19.10.2026 / ~15:30; [Relevant section](logbuch/19.10.2026.md?plain=1#L4) TODO check whether link working
[4] "@LowLevelTV - YouTube" ("Reasonable practitioner source") - https://youtu.be/8vk5z9VAaBQ?t=37 Accessed on 01.10.2026 / ~19:00; [Relevant section](logbuch/\!llm-usage.md?plain=1#L88)
[5] "Binary Ninja Intermediate Language: Overview - Binary Ninja User Documentation" - https://docs.binary.ninja/dev/bnil-overview.html Accessed on 19.10.2026 / ~00:30; Archived at: https://web.archive.org/web/20261019222934/https://docs.binary.ninja/dev/bnil-overview.html
[6] "Carleton University, "Chapter 15 - MIPS Assembly Language"" - https://people.scs.carleton.ca/~sivarama/org_book/org_book_web/solution_manual/org_soln_one/arch_book_solution_ch15.pdf Accessed on 20.10.2026 / ~18:30; Archived at: https://web.archive.org/web/20261020184702/https://people.scs.carleton.ca/~sivarama/org_book/org_book_web/solution_manual/org_soln_one/arch_book_solution_ch15.pdf
[7] "The Slice Type - The Rust Programming Language" - https://doc.rust-lang.org/book/ch04-03-slices.html Accessed on 20.10.2026 / ~20:30; Archived at: https://web.archive.org/web/20261020220933/https://doc.rust-lang.org/book/ch04-03-slices.html
[8] "Storing UTF-8 Encoded Text with Strings - The Rust Programming Language" - https://doc.rust-lang.org/book/ch08-02-strings.html Accessed on 20.10.2026 / ~21:00; Archived at: https://web.archive.org/web/20261020221208/https://doc.rust-lang.org/book/ch08-02-strings.html || Also contains information from https://doc.rust-lang.org/nomicon/vec/vec-layout.html
[9] "&str - Rust" - https://doc.rust-lang.org/std/primitive.str.html Accessed on 20.10.2026 / ~22:00; Archived at: https://web.archive.org/web/20261020221513/https://doc.rust-lang.org/std/primitive.str.html
[10] "String in std::string - Rust" - https://doc.rust-lang.org/std/string/struct.String.html Accessed on 20.10.2026 / ~22:30; Archived at: https://web.archive.org/web/20261020221649/https://doc.rust-lang.org/std/string/struct.String.html
[11] Salman, I., Rodriguez, P., Turhan, B., Tosun, A., + Gureller, "What Leads to a Confirmatory or Disconfirmatory Behavior of Software Testers?" - https://ieeexplore.ieee.org/document/9179007 Accessed on 10.12.2026 / ~19:30; Archived at: https://web.archive.org/web/20261210164859/https://ieeexplore.ieee.org/document/9179007
[12] "Introduction to Hex-Rays decompilation internals" - https://www.elastic.co/security-labs/threat-command/introduction-to-hexrays-decompilation-internals#ctree Accessed on 11.12.2026 / ~22:00; Archived at: https://web.archive.org/web/20261211211401/https://www.elastic.co/security-labs/threat-command/introduction-to-hexrays-decompilation-internals#ctree
[13] "Hex-Rays Decompiler primer – Hex Rays" - https://hex-rays.com/blog/hex-rays-decompiler-primer Accessed on 11.12.2026 / ~22:00; Archived at: https://web.archive.org/web/20261211211556/https://hex-rays.com/blog/hex-rays-decompiler-primer
