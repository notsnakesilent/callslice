# callslice

callslice is a command line tool for Windows executables (PE32 and PE32+). It looks at every indirect call, indirect jump and syscall in a binary and tries to find out where the target comes from: the import table, `GetProcAddress`, a vtable, a jump table, a pointer that is decoded with xor or rol, and so on

## Categories

| Category | Meaning |
| :--- | :--- |
| `DIRECT_SYSCALL` | `syscall`, `sysenter` or `int 0x2e`, with the syscall number when it can be computed |
| `PEB_WALK` | the target is proven to come from the `PEB->Ldr` module list |
| `DYNAMIC_API_RESOLVE` | the target is the return value of `GetProcAddress`, `LdrGetProcedureAddress` or `LoadLibrary` |
| `IAT_RESOLVED` | an import table or delay-load slot |
| `OBFUSCATED_TARGET` | the pointer goes through xor, add, rol and similar before the call |
| `JUMP_TABLE` | a compiler switch table |
| `VTABLE_CALL` | object, then vtable, then slot |
| `STATIC_FPTR` | a function pointer stored in `.rdata` or `.data` |
| `CALLBACK_OR_ARG` | a function pointer that comes in as an argument |
| `UNKNOWN` | not resolved |



## Example
In `notepad.exe` the call at `0x140003554` goes through `__guard_dispatch_icall` and the real target is in `rax`. Ghidra does not say more than that. callslice follows `rax` back to a global that `sub_1400034c4` fills with the result of `GetProcAddress("NtQueryWnfStateData")`, and it writes that as a comment on the call. A breakpoint on the call in WinDbg shows `ntdll!NtQueryWnfStateData` in `rax`.

| Stage | Screenshot |
|-------|------------|
| Before | <img width="822" height="80" alt="image" src="https://github.com/user-attachments/assets/de02b456-1a6d-48c8-95be-ae23e245da66" /> |
| After | <img width="824" height="90" alt="image" src="https://github.com/user-attachments/assets/42946e21-1d2f-43b9-8913-2057ab9adc9a" /> |


| Type | Screenshot |
|------|-------|
| **DYNAMIC_API_RESOLVE** | <img src="https://github.com/user-attachments/assets/0a5da818-a81d-4564-8115-52d919a16043" width="814"> |
| **STATIC_FPTR** | <img width="830" height="112" alt="image" src="https://github.com/user-attachments/assets/d19ce1e7-3c22-494e-937c-5b5de71c9465" /> |
| **JUMP_TABLE** | <img width="824" height="72" alt="image" src="https://github.com/user-attachments/assets/082c7949-d0c6-41f5-9a71-aadb9af15986" /> |
| **VTABLE_CALL** | <img width="812" height="91" alt="image" src="https://github.com/user-attachments/assets/a184c54f-fa5f-4b2c-a816-bf7aa5a65a14" /> |
| **CALLBACK_OR_ARG** | <img width="956" height="76" alt="image" src="https://github.com/user-attachments/assets/de17f5fa-2940-4527-a0f0-d87829479047" /> |
| **OBFUSCATED_TARGET** | <img width="907" height="56" alt="image" src="https://github.com/user-attachments/assets/ac42c35e-f8e7-48ed-ae91-03e438d3c037" /> |
| **PEB_WALK** | <img width="836" height="90" alt="image" src="https://github.com/user-attachments/assets/c0f70051-ec8b-4710-bf16-1faebc67ae9c" /> |
| **DIRECT_SYSCALL** | <img width="858" height="74" alt="image" src="https://github.com/user-attachments/assets/c3a04646-9a3d-4532-ad87-991cd7677a43" /> |

## Usage

Options:

- `-suspicious`: show only DIRECT_SYSCALL, PEB_WALK, DYNAMIC_API_RESOLVE and OBFUSCATED_TARGET
- `-category`: comma separated list of categories to show
- `-min-conf`: hide findings below this confidence
- `-slice`: print the backward slice of each finding
- `-depth`: how many basic blocks to go back (default 16)
- `-max-insts`: instruction limit for one slice (default 40)
- `-include-iat`: also list direct calls through the import table (skipped by default)
- `-json`: write a JSON report
- `-ida`, `-ghidra`: write an annotation script
- `-limit`, `-workers`: see `-h`

The IDA script is IDAPython, so it needs IDA Pro. The Ghidra script is Python 3, so Ghidra has to be started with PyGhidra.

## Known issues

- PEB_WALK is reported only when the slice proves that the target comes from `PEB->Ldr`
- A `GetProcAddress` call counts as the origin only when the followed value is `rax`, a copy of `rax`, or a value saved in a callee-saved register. If the result sits in another volatile register, the answer is UNKNOWN
- Stepping over a call assumes the Windows x64 ABI keeps `rbx`, `rbp`, `rdi`, `rsi` and `r12` to `r15`, Hand-written assembly that breaks this could give a wrong answer
- For a global with more than one writer, the tool reports the writer with the highest precedence (DYNAMIC_API_RESOLVE, PEB_WALK, OBFUSCATED_TARGET, IAT_RESOLVED, then the lowest address) and lists all of them in `candidates` in the JSON
- `-suspicious` is noisy on Microsoft binaries. Resolving ntdll functions at run time and decoding pointers with xor is normal there.
