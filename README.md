# Go Binary Obfuscation Toolkit

A multi-layer Go binary obfuscation pipeline that combines source-code transformation, compiler-level obfuscation, and runtime protection to make reverse engineering prohibitively expensive.

## Overview

The toolkit operates as a staged pipeline:

```
Source Code
    │
    ▼
┌─────────────────────────────────┐
│  Stage 1: Source Transformer    │  Type-checked source rewriting
│  (cmd/transformer)              │  17 obfuscation passes
└─────────────────────────────────┘
    │
    ▼
┌─────────────────────────────────┐
│  Stage 2: Garble Compilation    │  garble -literals -tiny
│  (mvdan.cc/garble)              │  -trimpath -ldflags="-s -w"
└─────────────────────────────────┘
    │
    ▼
┌─────────────────────────────────┐
│  Stage 3: Integrity Hash        │  SHA-256 of .text / __text,
│  (cmd/inthash)                  │  printed only, not embedded
└─────────────────────────────────┘
    │
    ▼
┌─────────────────────────────────┐
│  Stage 4: Analysis              │  Size, symbols, strings,
│  (Makefile)                     │  secret leakage scan
└─────────────────────────────────┘
```

## Quick Start

```bash
# Prerequisites
go install mvdan.cc/garble@6ee5eb1c7cfa

# Build and compare normal vs obfuscated
make compare

# Run the obfuscated binary
make run

# Run just the transformer
make transformer
```

### `make compare` Output

```
                 Normal      Obfuscated
Size:            2707026     3098114
Symbols:         2864        58
Strings:         15287       4378
Secret leaks:    listed      0 (else the build fails)
Function names:  visible     0 (good)
```

## Architecture

```
go-obfuscation/
├── cmd/
│   ├── transformer/       CLI for source transformation
│   ├── demoapp/           Target application with embedded secrets
│   └── inthash/           Integrity hash computation tool
├── internal/
│   └── transform/         Core transformation engine (17 passes)
├── pkg/
│   ├── strenc/            AES-256-GCM encrypted string pool
│   ├── stringcrypt/       XOR string encryption + random identifiers
│   ├── vm/                Stack-based bytecode virtual machine
│   ├── syscallobf/        Obfuscated syscall dispatch
│   ├── integrity/         Binary .text section integrity verification
│   ├── antidebug/         Anti-debugging / anti-hooking checks
│   ├── antidbi/           Frida/DynamoRIO/Pin detection
│   ├── antivm/            VMware/VirtualBox/QEMU detection
│   ├── antiemul/          Emulator detection (timing, CPU, memory)
│   ├── antisandbox/       Sandbox detection (network, environment)
│   ├── pclntab/           gopclntab section corruption
│   ├── typewipe/          Go type metadata destruction
│   └── pageman/           Encrypted memory buffer management
└── Makefile               Full build pipeline
```

## Obfuscation Layers

### How the transformer works

The transformer reads one directory as one package and type-checks it. Each pass selects its targets in the syntax tree. After each pass, the transformer parses and type-checks the package again. If a check fails, the run stops and writes no files.

The source tree and the output have these requirements and limits:

- The source module must require `github.com/lukaszraczylo/go-obfuscation`, because the output can import `pkg/strenc` and `pkg/vm`.
- The transformer rejects symlinks and a destination inside the source tree.
- In a cgo package, a function that uses a C value keeps its body. The transformer still encrypts its strings where it can name their type. It checks these packages without the C side, so `go build` is the final check.
- Encrypted format strings are no longer constants, so `go vet` reports them. `go test` runs that check, so test transformed code with `-vet=off`.
- The transformer copies a nested module (a subdirectory with its own `go.mod`) unchanged.
- The transformer copies files that the build constraints exclude, and prints a warning. The output is for the `GOOS` and `GOARCH` of the run.
- The transformer does not copy `_test.go` files.
- A nested package in the output imports the original sibling packages by their import paths.

### 1. String Encryption (`pkg/strenc`)

The transformer replaces string literals and uses of string constants with calls to a generated function. The function has a random name and reads an AES-256-GCM encrypted pool.

These strings stay in plaintext:

- Strings of fewer than 2 bytes.
- Strings that the language requires to be constant, for example an array length. Constant declarations keep their text in the source, but a constant declaration adds no data to the binary.
- Strings in an expression that refers to another package, and constants of other packages.
- Strings whose type the transformer cannot name at that position.
- Files that the build constraints exclude.

The transformer prints a warning for most of these cases. It prints no warning for short strings, required constants or constants of other packages.

**How it works:**
- Each plaintext has a 4-byte length prefix and random padding to a 64-byte block.
- Each run makes a random 32-byte master seed.
- Each string has its own IV. HMAC-SHA256(masterKey, IV) gives its subkey.
- The pool is built on the first call, so package variable initialisers can use it.
- Every call decrypts again and allocates. Measure the hot paths of the transformed program.
- The seed is in the binary, so an analyst can decrypt the pool.

**Key derivation (`pkg/strenc/keyderive.go`):**
```
seed ──► HMAC-SHA256(seed, "strenc.masterkey.v1") ──► first 16 bytes
     ──► HMAC-SHA256(seed, "strenc.masterkey.v2") ──► last 16 bytes
     ──► 32-byte master key
```

### 2. Opaque Predicates

Injects conditional branches with an empty body at ~40% probability (from the 3rd top-level statement).

**6 expression variants:**
- `(a*7) % 7 == 0`
- `(a ^ a) == 0`
- `^(a | a) == ^a`
- `(a & a) == a`
- `len([N]byte{}) == 0` (always false)
- `(b + a) > (b + a - 1)`

The compiler can fold these constant expressions.

### 3. Dead Code Injection

Injects always-false conditional branches containing unreachable code at ~30% probability.

**6 always-false expression variants:**
- `(a - a) < 0`
- `func() bool { return 1 < 0 }()`
- `func() bool { var _x = a; return _x > _x }()`
- `func() bool { var _x int = a; _x -= a; return _x > 0 }()`
- `len([N]byte{}) < 0`
- `func() bool { return (a^a) > 0 && (a^a) < 0 }()`

### 4. Bogus Control Flow

Injects branches with no effect on behaviour at ~25% probability.

**4 bogus branch variants:**
- Modulo arithmetic loop: `v := int64(1); for i := 0; i < 10; i++ { v = v*7%49999999 }; return v == 1`
- Squared even check: `v := a*a; return v%2 == 0 && v > 0`
- Byte array length: `v := [4]byte{0x72, 0x6F, 0x6F, 0x74}; return len(v) == 4`
- Summation loop: `v := func() int { n := 0; for i := 1; i <= 100; i++ { n += i }; return n }()`

### 5. Indirect Dispatch

Sends direct calls of unexported functions through a wrapper that calls a function value.

```go
// Before:
token := generateToken(userID)

// After:
token := _call_x(userID)

//go:noinline
func _call_x(_a0 string) string { _call_x_f := generateToken; return _call_x_f(_a0) }
```

The pass skips `main`, `init`, methods, generic functions, exported functions and functions that call `recover`. It skips the whole package if the package reads stack frames (for example with `runtime.Caller`). The compiler can still turn the call into a direct call.

### 6. Control-Flow Flattening

Moves the top-level statements of a function into the cases of a state machine, in a random case order. Top-level variables move to the start of the function.

```go
// Before:                          // After:
func foo() int {                    func foo() int {
    a := 1                              var a int
    b := a + 2                          var b int
    return b                            state := 0
}                                       for {
                                            switch state {
                                            case 1: b = a + 2; state = 2
                                            case 0: a = 1; state = 1
                                            case 2: return b
                                            }
                                        }
                                    }
```

A function qualifies with 3 or more top-level statements, and the pass selects it with probability 0.4. The pass leaves a function unchanged in these cases:

- The function is `main` or `init`, or has a compiler directive other than `//go:noinline`.
- The function has a label, a `goto`, or a local constant or type declaration at the top level.
- A moved variable name also refers to something outside the function body.
- The transformer cannot name the type of a moved variable.

### 7. Code Splicing

The same state machine with 2-3 fragments, for functions with 5 or more top-level statements (probability 0.5).

### 8. Build ID

Adds a build identifier to each `main.go`:

```go
var _buildID_x = "BUILD_1780185895842347000_A3F2B1C9"

var _ = _buildID_x
```

The identifier is in the transformed source only. Nothing reads it, so the linker removes it from the binary.

### 9. Function Virtualization (`pkg/vm`)

Replaces the body of a single-`return` function with bytecode for a stack-based VM.

**Supported patterns:**
- `len(s) > N`, `len(s) == N`, `len(s) < N`, `len(s) >= N` with a `string` parameter and a `bool` result
- Two parameters: `a+b`, `a-b`, `a*b`, `a^b`, `a&b`, `a|b`
- One parameter and a constant: `a+N`, `a-N`, `a*N`, `a/N`, `a%N`, `a^N`, `a&N`, `a|N` (`N` is not zero for `/` and `%`)

The arithmetic patterns need `int64` parameters and result, or `int` on a 64-bit host.

**VM design (`pkg/vm/`):**
- 28 opcodes (0x00-0x1B) + 4 junk opcodes (0x1C-0x1F)
- Stack values XOR-masked with `0x5A5A5A5A5A5A5A5A` to resist memory analysis
- Opcode dispatch key: `0xA5` — all opcodes XOR'd before encoding
- Variable-length instruction encoding (1-9 bytes per instruction)
- External callout mechanism: `PUSH args..., PUSH arity, CALL funcID`
- Unknown opcodes silently consumed (breaks linear disassembly)

**Opcodes:**

| Opcode | Hex  | Arg   | Description |
|--------|------|-------|-------------|
| NOP    | 0x00 | none  | Anti-analysis padding |
| PUSH   | 0x01 | i64   | Push immediate |
| POP    | 0x02 | none  | Discard top |
| DUP    | 0x03 | none  | Duplicate top |
| ADD    | 0x04 | none  | a + b |
| SUB    | 0x05 | none  | a - b |
| MUL    | 0x06 | none  | a * b |
| DIV    | 0x07 | none  | a / b |
| MOD    | 0x08 | none  | a % b |
| XOR    | 0x09 | none  | a ^ b |
| AND    | 0x0A | none  | a & b |
| OR     | 0x0B | none  | a \| b |
| NOT    | 0x0C | none  | ~a |
| SHL    | 0x0D | i8    | a << n |
| SHR    | 0x0E | i8    | a >> n |
| CMP_EQ | 0x0F | none  | a == b ? 1 : 0 |
| CMP_LT | 0x10 | none  | a < b ? 1 : 0 |
| CMP_GT | 0x11 | none  | a > b ? 1 : 0 |
| JMP    | 0x12 | i32   | Unconditional jump |
| JZ     | 0x13 | i32   | Jump if zero |
| JNZ    | 0x14 | i32   | Jump if not zero |
| LOAD   | 0x15 | i16   | Load variable |
| STORE  | 0x16 | i16   | Store variable |
| CALL   | 0x17 | i16   | Call external function |
| RET    | 0x18 | none  | Return |
| HALT   | 0x19 | none  | Stop execution |
| SWAP   | 0x1A | i8    | Swap stack positions |
| ROT    | 0x1B | none  | Rotate top 3 |

**Junk opcodes:** The compiler inserts random junk opcodes (0x1C-0x1F) at ~33% probability between real instructions. The VM silently consumes them via the `default` case, breaking linear disassembly. Use `CompileWith(program, CompileOpts{NoJunk: true})` for deterministic output.

### 10. Anti-Disassembly Injection

Injects blocks such as `{ var v [N]byte; _ = v }` at ~15% of the top-level statements. The compiler can remove them.

### 11. Junk String Injection

Adds one array of 4-10 fake strings to each file. Nothing reads the array, so the linker removes it. The strings are in the transformed source, not in the binary.

### 12. MBA (Mixed Boolean-Arithmetic) Expressions

Replaces `+`, `-`, `^`, `&` and `|` on non-constant integers with calls of generic helpers.

```go
// Before:
x = a + b

// After:
x = _mba_x[int](a, b)

//go:noinline
func _mba_x[T integer](a, b T) T { return (a ^ b) + 2*(a&b) }
```

The identities are:

- `a + b` is `(a ^ b) + 2*(a&b)` or `(a | b) + (a & b)`
- `a - b` is `(a ^ b) - 2*((^a)&b)` or `a + (^b) + 1`
- `a ^ b` is `(a | b) - (a & b)` or `(a & (^b)) | ((^a) & b)`
- `a & b` is `(a | b) - (a ^ b)` or `(a + b) - (a | b)`
- `a | b` is `(a ^ b) + (a & b)` or `(a & (^b)) + b`

The pass skips an operation if an operand has a function call or a channel receive. It also skips an operation if a call or receive comes later in the same statement, to keep the order of evaluation.

### 13. Constant Blinding

Replaces integer constants of 10 or more, or -10 or less, in function bodies.

```go
// Before:
x = 42

// After:
x = int(int64(_blind_x(0xDEADBEEF12345678, 0xDEADBEEF12345652)))

//go:noinline
func _blind_x(a, b uint64) uint64 { return a ^ b }
```

Constants that the language requires to be constant stay. Both XOR operands are in the binary.

### 14. Function Splitting

The same state machine with 2-4 fragments, for functions with 8 or more top-level statements (probability 0.5).

### 15. Basic Block Reordering

Swaps `if` and `else` bodies under a negated condition. Shuffles the clauses of a `switch` only if the cases are distinct integer or string constants and no clause has `fallthrough`. A string case that String Encryption changed is not a constant, so that `switch` keeps its order.

### 16. Fake Function Signatures

Appends 2-5 dead `//go:noinline` functions to each file. Nothing calls them, so the linker removes them. The functions are in the transformed source, not in the binary.

### 17. Declaration Order

Permutes the function declarations of each file. `init` functions and other declarations keep their positions.

## Runtime Protection Packages

### Syscall Obfuscation (`pkg/syscallobf`)

Hides syscall numbers from static analysis using XOR-encoded dispatch.

- **Encoding:** Each syscall number is XOR'd with a random `uint64` dispatch key generated once via `sync.Once`
- **Linux (`syscall_linux.go`):** Wraps `ptrace`, `getpid`, `kill`, `openat`, `close`, `read`, `lseek`, `mmap`, `mprotect` with the `syscall.SYS_*` numbers of the target architecture (tested on amd64 and arm64)
- **Darwin (`syscall_darwin.go`):** Encoded `syscall.SYS_*` numbers for `ptrace`, `getpid`, `kill`, `open`, `close`, `read`, `lseek`, `mmap`, `mprotect`
- **Windows (`syscall_windows.go`):** `NtQueryInformationProcess`, `NtSetInformationThread` via `ntdll.dll` LazyDLL; `kernel32` ops; `NtProtectVirtualMemory` for mprotect. No syscall numbers are used or hidden. Compile-checked only

The anti-debugging package uses these for stealthy `/proc/self/mem` and `/proc/self/maps` access.

### Anti-Debugging (`pkg/antidebug`)

**`Check()` runs these probes and returns the first detection as an error:**

| Probe | Platform | Description |
|-------|----------|-------------|
| `checkPtrace()` | Linux | Reads `/proc/self/status` for non-zero `TracerPid` |
| `checkPtrace()` | Darwin | `sysctl` P_TRACED flag. A failed query is an error |
| `checkPtrace()` | Windows | `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess` (debug port, debug object, debug flags) |
| `disableCoreDump()` | Linux | Writes "0" to `/proc/self/coredump_filter` |
| `checkTiming()` | All | 1M loop iterations must complete in <200ms (detects single-stepping) |
| `checkEnv()` | All | `GODEBUG`, `DELVE_LISTENER`, `DEBUGINFOD_URL`, `RR_LOG_FILE`, `_JAVA_OPTIONS`; `LD_PRELOAD` on Linux; `DYLD_*` on Darwin. The error names the variable, not its value |
| `checkParentProcess()` | Linux | Reads `/proc/<ppid>/comm`, matches against 13 debugger names |
| `CheckHooks()` | All | Reads the first 8 bytes of `os.Exit`, `runtime.Goexit`, `fmt.Printf` and `os.ReadFile`; flags x86 JMP/INT3 on amd64, and B, BR, LDR+BR and BRK on arm64 |

`Check()` does not run any other probe. It does not use hardware breakpoint registers, the PEB, a SIGTRAP self-send or return address checks. The package holds unexported, untested code for those; nothing calls it. `CheckHardwareBreakpoints()` returns `false` on Darwin and Windows, and on Linux it returns an error because it does not attach to a process.

`antidebug` builds for linux/amd64, linux/arm64, darwin/arm64 and windows/amd64. The Windows code is compile-checked only; it has not run on Windows.

**Background goroutines:**
- `AntiAttach()` — polls `checkPtrace()` every 500ms, exits with code 66 on detection. On Darwin it first calls `ptrace(PT_DENY_ATTACH)`. On Windows it calls `ThreadHideFromDebugger`, which hides one OS thread only
- `AntiDump()` — re-disables core dumps every 2s (Linux only; a no-op elsewhere)

The Linux `/proc` reads use `syscallobf` raw syscalls to avoid `os.Open` hooks.

Probes fail open: a probe that cannot read its input reports nothing. The Darwin `sysctl` probe is the exception.

### Binary Integrity (`pkg/integrity`)

Compares the code in the executable file with an expected SHA-256.

| Format | Hashed bytes |
|--------|--------------|
| ELF | Entry point and every executable `PT_LOAD` segment (section headers are ignored) |
| Mach-O | Header, load commands and instruction sections. The UUID, code signature location and `__LINKEDIT` sizes are masked, so `codesign` can re-sign the binary |
| PE | Entry point and every executable section |

The format comes from the file, so `inthash` can hash a binary for another OS.

**Usage:**
```go
var expectedHash string // set by the second build

integrity.SetExpectedHashHex(expectedHash)
integrity.StartMonitor(30*time.Second, func(err error) {
    // tamper detected
})
```

```bash
# Build with a 64-character placeholder, hash, then build again with the hash.
go build -ldflags="-buildid= -X main.expectedHash=$(printf '0%.0s' $(seq 64))" -o app .
go run ./cmd/inthash app
go build -ldflags="-buildid= -X main.expectedHash=<hash>" -o app .
```

`-buildid=` is required: the Go build ID lies inside the hashed code and changes with the embedded value.

`Verify()` returns `nil` when no hash is set. `StartMonitor` spawns a goroutine that verifies at the given interval (with random initial jitter) and exits with code 66 on mismatch.

**Limits.** This raises analysis cost only. It does not detect:
- patches in memory
- changes to data, including read-only data and the expected hash itself
- a patched copy of the check
- on Darwin and Windows, a pristine file renamed over the path of the running process (Linux reads `/proc/self/exe`, the running inode; emulators such as Rosetta reopen it by path)

### Encrypted Memory (`pkg/pageman`)

`SecureBuffer` keeps a value encrypted in memory except while it is in use. A search of a core dump or memory image does not find the value. A debugger on the running process still can: it stops inside `Access`, or calls it.

**Features:**
- A new random key for each lock, split across three allocations and wiped on unlock
- SHA-256 keystream in counter mode, so no expanded cipher key stays on the heap
- `Access(fn)` — auto-unlock, execute callback with plaintext, auto-relock, also when the callback panics. The callback must not call methods of the same buffer (deadlock)
- `Close()` — zeros all data and key material
- Thread-safe via `sync.Mutex`

**Guard goroutine (`guard.go`):**
- Watches multiple `SecureBuffer`s
- `enforceAutoLock()` — re-locks buffers that exceeded their `autoLock` duration; a buffer in use is skipped until the next tick
- `checkMapsTampering()` — compares `/proc/self/maps` snapshots; force-locks all buffers if the memory map changed (detects debugger attachment / memory mapping modifications)

### Frida/DBI Detection (`pkg/antidbi`)

Detects Dynamic Binary Instrumentation frameworks (Frida, DynamoRIO, Intel Pin).

| Method | Platform | Description | `AntiAttach` |
|--------|----------|-------------|--------------|
| Memory maps | Linux | Mapped file names in `/proc/self/maps`: frida-agent, frida-gadget, libdynamorio, Pin (`pinbin`, `libpin3*`, `libpindwarf`), `linjector-*` | Yes |
| Unix sockets | Linux | Socket names in `/proc/net/unix` (system-wide) whose last element starts with `frida-`, `linjector-` or `re.frida.` | Yes |
| Frida port | All | TCP connect to 127.0.0.1:27042 (Frida default) | Yes |
| Thread names | Linux | Thread names equal to frida, gum-js-loop, linjector or pool-frida | Yes |
| Temp files | Linux | Names in `/tmp` that start with frida-, linjector- or gum- | No |
| Loaded images | Darwin | Checks DYLD_INSERT_LIBRARIES and the files mapped into this process for Frida, DynamoRIO and Pin module names. An installed module that is not loaded does not count | Yes |
| Environment | Linux, Darwin | Module file names in LD_PRELOAD or DYLD_* values | Darwin only |

Signatures match whole names, so a renamed module is not detected. `gmain` and `gdbus` are not signatures, because every GLib program has threads with those names. `AntiAttach` leaves out the `/tmp` scan, because any local user can create a matching file. There is no Mach port probe: it needs cgo. On Windows only the port probe runs.

`AntiAttach()` polls every 500ms and exits with code 66 on detection.

### VM Environment Detection (`pkg/antivm`)

Detects virtual machine environments to prevent sandbox analysis.

| Method | Platform | Description |
|--------|----------|-------------|
| DMI/SMBIOS | Linux | Reads `/sys/class/dmi/id/{sys_vendor,product_name}` for VMware/VirtualBox/QEMU/KVM/Xen/Parallels |
| MAC prefixes | All | Checks `00:0c:29` (VMware), `08:00:27` (VirtualBox), `52:54:00` (QEMU), `00:1c:42` (Parallels) |
| CPUID | Linux | Checks `/proc/cpuinfo` for hypervisor flag and QEMU CPU model strings |
| Disk devices | Linux | Reads `/sys/block/*/device/model` for VM disk names |
| PCI vendors | Linux | Checks vendor IDs: `15ad` (VMware), `80ee` (VirtualBox), `1234` (QEMU) |
| Timing | All | 100k tight loop; >10ms indicates VM exit overhead |
| Registry | Windows | Checks `HKLM\SYSTEM\CurrentControlSet\Services\Disk\Enum` |
| IOKit | Darwin | Checks `system_profiler` and `ioreg` output for VM devices |

### Anti-Emulation Detection (`pkg/antiemul`)

Detects emulated environments via timing and system characteristics.

- **Timing:** 1M iterations must complete in <500ms (emulators are 10-100x slower)
- **Memory:** System RAM <2GB is suspicious
- **Uptime:** System uptime <60s suggests freshly booted sandbox
- **Core count:** <2 CPU cores is suspicious
- **CPU model:** Checks `/proc/cpuinfo` for QEMU/Virtual/KVM strings (Linux)

### Sandbox Detection (`pkg/antisandbox`)

Detects sandbox-like network and environment characteristics.

- **Interface count:** ≤1 network interface is suspicious
- **MAC prefixes:** VM-specific MAC address prefixes
- **Hostname:** Checks for sandbox/cuckoo/malware/analysis in hostname
- **ARP table:** Empty `/proc/net/arp` is suspicious (Linux)

### gopclntab Corruption (`pkg/pclntab`)

Corrupts the `.gopclntab` section — the #1 tool for Go binary reverse engineering. Breaks IDA/Ghidra Go plugins, GoReSym, and `go tool objdump`.

**Post-compilation (`CorruptPclntab`):**
- Parses ELF/Mach-O/PE to find `.gopclntab` section
- XOR-encrypts function name strings with a random key
- Optionally scrambles magic header bytes and injects fake entries

**Go 1.27 limit:** the package does not recognise the pclntab header of Go 1.27 binaries. Name encryption returns an error, and `RuntimeCorrupt` does not work. Do not call `RuntimeCorrupt` on macOS: it also uses link-time addresses without the ASLR slide.

**Runtime (`RuntimeCorrupt`):**
- Reads `/proc/self/exe` (Linux) or binary path (macOS)
- Parses ELF/Mach-O headers in memory to locate pclntab
- Uses `mprotect` to make section writable, XOR-encrypts names in-place
- Handles all 3 Go pclntab magic variants (Go 1.2+, 1.16+, 1.18+)

### Type Information Stripping (`pkg/typewipe`)

Destroys Go type metadata that tools like Ghidra's Go type recovery depend on.

- **`.typelink`** section: Zeroed out (type linkage info)
- **`.itablink`** section: encrypted (interface method tables)
- **pclntab names:** Type name strings encrypted via mprotect + XOR

**Go 1.27 limit:** Go 1.27 binaries have no `.typelink` or `.itablink` section and use a pclntab header that this package does not recognise, so none of the three steps above takes effect.

**Warning:** Degrades reflection and panic output. Call during `init()` after the runtime has used type info for setup.

## Secrets

String encryption and garble hide a secret from `strings`. They do not hide it from someone who runs the binary. In a test on darwin/arm64, one `lldb` run that stopped at exit read both embedded secrets from memory. This was true for the transformer alone, for garble alone and for both together.

Use the first of these that fits:

1. **The program only checks the value.** Store its hash, and compare with `subtle.ConstantTimeCompare`. The value is not in the binary and not in memory. A plain SHA-256 is enough only for a long random token. A password needs a slow hash such as argon2id.
2. **The program uses the value.** Do not build it in. Read it at run time into a `[]byte`, use it, and wipe it with `clear`. An image then holds no secret. The value is readable while it is in use.
3. **The value must be in the binary.** Treat it as public for anyone who has the binary. `strenc.Pool.Use` wipes the plaintext after use, but the key is in the binary too.

In the same test, patterns 1 and 2 left no copy of the secret in writable memory at exit.

To keep a value that you loaded, put it in a `pageman.SecureBuffer` and read it only inside `Access`. Keep it as `[]byte`: a string copy stays in memory.

A Go string cannot be wiped, so every string that the transformer decrypts stays in memory. The transformer decrypts a `const` where the code uses it, but a package `var` at program start. `pkg/antidebug` and `pkg/antidbi` make a debugger harder to attach, but an attacker can patch them out.

## Transformer CLI

```
Usage: transformer -src <dir> -dst <dir> [flags]

Flags:
  -src string        Source directory to transform
  -dst string        Destination directory for transformed source
  -strings           Encrypt string literals (default true)
  -opaque            Inject opaque predicates (default true)
  -deadcode          Inject dead code (default true)
  -randomize         Randomize declaration order (default true)
  -indirect          Indirect function dispatch (default true)
  -bogus-cfg         Bogus control-flow injection (default true)
  -flatten           Control-flow flattening (default true)
  -vm                Virtualize simple functions into VM bytecode (default true)
  -buildid           Inject unique build ID constant (default true)
  -anti-disasm       Inject anti-disassembly junk variables (default true)
  -junk-strings      Inject fake strings into the source (default true)
  -splice            Splice function bodies into fragments (default true)
  -funcsplit         Split functions into state-machine fragments (default true)
  -bbreorder         Reorder if/else bodies and switch clauses (default true)
  -constblind        Blind integer constants (default true)
  -mba               Apply MBA substitutions (default true)
  -fakesigs          Inject fake functions (default true)
  -seed int          Build seed for polymorphic output (0 = use current timestamp)
```

## Build Pipeline

The `Makefile` orchestrates the full pipeline:

```makefile
# Stage 1: Source transformation
transformer -src cmd/demoapp -dst build/obfuscated/demoapp -seed=$(SEED)

# Stage 2: Garble compilation
garble -literals -tiny build -buildvcs=false -trimpath \
    -ldflags="-s -w -buildid=" -o build/demoapp-garbled ./build/obfuscated/demoapp

# Stage 3: Integrity hash (printed only; not embedded in the binary; a failure stops the build)
go run ./cmd/inthash build/demoapp-garbled

# Stage 4: Analysis
# - Binary size
# - Symbol count (nm)
# - String count (strings)
# - Secret leakage scan (a match fails the build)
# - Function name visibility
```

## Demo Application

`cmd/demoapp/main.go` contains intentionally leaked secrets for testing:

```go
const (
    apiKey    = "sk-proj-FAKE-KEY-1234567890abcdef"
    secretVal = "super-secret-license-key-DO-NOT-SHARE"
    dbConnStr = "postgres://..." // full dummy value in main.go
    jwtSecret = "my-jwt-signing-secret-2024"
)
var licenseKey = "LIC-XXXX-YYYY-ZZZZ-PRODUCTION"
```

`make obfuscated` (and thus `make compare`) fails if any of the scanned markers is readable in the obfuscated binary.

## Testing

```bash
# Run all package tests
go test ./...

# Run all tests fresh (no cache)
go test -count=1 ./...

# CI gate: vet + test in one step
make verify
```

### Test Coverage

| Package | Tests | Focus |
|---|---|---|
| `internal/transform` | differential and unit | Transforms `testdata/corpus` with all passes and with each pass alone, builds it, and compares the output with the original (`OBF_SEEDS` sets the number of seeds) |
| `pkg/strenc` | 7 | Per-binary key derivation, XOR stream, seed determinism |
| `pkg/stringcrypt` | 7 | CFB mode round-trip, padding, tamper detection |
| `pkg/pageman` | 14 | Page alignment, mprotect guards, size math, write-after-guard |
| `pkg/integrity` | 21 | Embedded hash across ELF, Mach-O and PE, patched and repointed binaries, replaced file, hex round-trip |
| `pkg/pclntab` | 12 | `readUint` bounds (incl. negative offset), parser validation, scramble, corrupt, encrypt |
| `pkg/antisandbox` | 6 | Hostname/MAC lists, `Check`/`CheckNetwork` delegation, no-panic on non-Linux |
| `pkg/antiemul` | 6 | `Check`/`checkCoreCount`/`checkMemory`/`checkUptime`/`checkTiming` no-panic; 1M-iter timing guard |
| `pkg/vm` | 21 | Arithmetic, bitwise, comparisons, jumps, callouts, determinism, junk opcodes |
| `pkg/syscallobf` | 3 | Syscall number resolution, table integrity |

Packages without tests: `cmd/demoapp`, `cmd/inthash`. Linux-only tests (`antidbi`, `typewipe`) run only on Linux.

### Makefile Targets

```bash
make help        # List all targets with descriptions
make all         # Build obfuscated binary (default)
make obfuscated  # Full pipeline: transform + garble + integrity hash
make normal      # Build unobfuscated binary for comparison
make compare     # Build both and print size/symbol/string comparison
make transformer # Build only the transformer tool
make inthash     # Build only the integrity hash tool
make run         # Build and run obfuscated binary
make run-normal  # Build and run unobfuscated binary
make test        # Run all package tests
make verify      # go vet + go test (CI gate)
make lint        # gofmt + go vet
make fmt         # gofmt -w on all sources (skips build/)
make clean       # Remove build artifacts
```

Note: `make vet` runs `go vet -unsafeptr=false` — a legitimate `uintptr→pointer` conversion is the darwin antidebug hook in `pkg/antidebug/antidebug_hook_darwin.go`, which reads function prologues for debugger detection.

## Requirements

- Go 1.27+. Tested on darwin/arm64, linux/amd64 and linux/arm64; windows/amd64 and darwin/amd64 are compile-checked only
- `garble` at commit `6ee5eb1c7cfa` (`go install mvdan.cc/garble@6ee5eb1c7cfa`), tested on darwin/arm64 with Go 1.27.5. With release v0.18.0 the binary crashes at start.
- No external Go dependencies (stdlib only)

## Limitations

- **Behaviour:** The type check does not prove equal behaviour. Test the transformed program. Line numbers, stack traces and allocation behaviour change.
- **Garble required:** Stage 2 depends on `mvdan.cc/garble` for name mangling, literal encryption, and binary stripping.
- **Simple function virtualization only:** The VM currently handles len-comparisons and arithmetic. Complex control flow is not virtualized.
- **Windows:** the runtime packages are compile-checked and the PE hash is tested on cross-built files; nothing has run on Windows.
