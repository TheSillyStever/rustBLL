# String centred Static Analysis of Rust Malware with Recovery and Semantic Classification of String Artifacts for Communication Channel Reconstruction

---
Abstract:
TODO

---
>1. Introduction:

For several decades C++ and C was one of the leading choices for developers generally ranking almost consistently on the 7th and 8th place since Q4 of 2021 [1]. But notably Rust has been more or less steadily climbing from 35th to 20th. This is further relevant considering how praised it gets regarding it providin memory and type safety without gc and with almost no runtime overhead, so it can match C performance in systems. Its single-ownership model also makes security, isolation, and verification easier and cheaper, turning formerly research-heavy mechanisms into practical, commoditized tools.
Additionally this is backed up by existing complex projects. "Multiple projects have demonstrated that Rust is suitable for building low-level high-performance systems [...]" [2]
Malware being a subset of software, allows such features to extrapolate to malware aswell; In other words programming language advantages that benefit legitimate systems software can also benefit malicious software.

Interestingly the push towards developing using Rust doesnt seem to stagnate since these reports. Prominent figures, like David Heinemeier Hansson seem to significantly push towards Rust development using LLMs [3]. This statement is also applicable to bad actors using badly aligned or uncensored/abliterated models.

So you might ask what is to be considred when dealing with non conventional malware, aka here Rust...? Asking that will likely lead you to an bigger list which should definitely contain strings.
String inspection is commonly used during the initial stages of triaging a sample to educationally guess the functionality and possibly give xrefs for subsequent analysis [4]

Let us investigate to what extent can a string-centred static-analysis framework, derived from general malware string-analysis methods, recover, semantically classify and reconstruct communication-channel artifacts in optimized Rust malware?

>2. Scope, Setup and Contents
First off we got to deal with the specifics of the setting as well as constraints and scope so we dont encounter the good old Scope Creep.

Neither the malware executable nor any of the compiled test controls shall be launched, attached to a debugger, or passed to a CPU emulator, this tool is static only after all.
Going further we will be focusing only on x86-64 Windows Portable Executables architecture and limiting ourself to the test controls and the single case study itself for evaluation

And lastly I cannot ensure full blind setup for the case study. Funnily the malware author (likely seperate from the one that compiled the malware and distributes it) embeds a link to the public repo of the malware for anyone to use. I had a glance at the cargo.toml to understand what we are dealing with; so its not a strictly non source informed research. (Moreover there doesnt seem to me that there is a reliable way to determine the commit or other changes for it to be perfect ground truth)

Might be helpful to write down assumptions aswell TODO

The rough plan is to divide this into 5/6 parts, namely recovery, which shall obtain an exact value or an explicitly partial value from bytes and permitted constant derivations; classification, assigns a role to a value in a particular use; Association, explains why components belong together; Reconstruction, produces a complete, partial or ambiguous configuration while retaining the supporting evidence; concluding with transferability and evaluation to judge them.

---

References:
Troughout the project https://youtu.be/M1QckVPRqZ4 was used as a basis
[1] "Programming languages | GitHub Innovation Graph" - https://innovationgraph.github.com/global-metrics/programming-languages Accessed on 19.09.2026; Archived at: https://web.archive.org/web/20260919183625/https://innovationgraph.github.com/global-metrics/programming-languages
[2] "System Programming in Rust: Beyond Safety" - https://cs.nyu.edu/~apanda/assets/papers/hotos2017-rust.pdf Accessed on 21.09.2026 / ~18:00
[3] "Rails World 2026 Opening Keynote - DHH - YouTube" - https://youtu.be/vDjW_dRyKXY?t=1798 Accessed on 19.10.2026 / ~15:30; [Relevant section](.\logbuch\19.10.2026.md?plain=1#L4) TODO check whether link working
[4] "@LowLevelTV - YouTube" ("Reasonable practitioner source") - https://youtu.be/8vk5z9VAaBQ?t=37 Accessed on 01.10.2026 / ~19:00; [Relevant section](.\logbuch\\!llm-usage.md?plain=1#L83)
