# FreeBSD coverage inventory

Coverage is partial for every command. Counts describe authored fixture bodies,
not exhaustive options or a proof of arbitrary commands. Runtime body counts
exclude changes that only rename fixture directories.

See [native command coverage by userland](../../docs/harness-coverage.md) for the
per-command VM execution comparison. Static-only analysis, shims and mocks do
not count toward that table; the macOS disclaimer remains explicit.

## Scale and Linux correspondence

| Dimension | Linux harness | FreeBSD matrix |
| --- | ---: | ---: |
| Generated command fixtures (runtime + analysis-only) | 806 | 1098 |
| Runtime fixtures | 608 | 1076 |
| Analysis-only fixtures | 198 | 22 |
| Generated Cedar policies | 100 | Same 100, plus 3 return-audit policies |
| Static builtin/dialect pairs | 367 | 367 |
| Union builtin names | 119 | 119 |
| Static builtin dialects | 7 | 7 |
| Additional required application commands | 63 | 25 |

The operating systems use different utility inventories and flags. The FreeBSD
matrix does not replay GNU commands and call them BSD coverage. The Linux
broken-input and application corpora are not claimed to be identical.

FreeBSD also has 22 analysis-only cases: 9 malformed inputs, 2 valid-but-unsupported
array assignments, 10 uncertainty/high-risk probes and one explicit URL/port/env
probe. These never execute. Smoke keeps 68 runtime bodies covering all 25 apps,
all four complexity levels and the same 22 analysis-only cases.

| Runtime family | Matrix cases |
| --- | ---: |
| BSD base commands, inspection and failure variants | 212 |
| Compound dataflows and wrappers | 700 |
| Functional application cases, including deliberate application errors | 109 |
| Builtins/control flow and supported native Bash/Zsh scripts | 55 |

| Complexity | Meaning | Matrix cases |
| --- | --- | ---: |
| 1 | Direct command/options/redirects | 219 |
| 2 | Pipelines, conjunctions, append and wrappers | 327 |
| 3 | Conditionals, case dispatch, groups and composed operations | 285 |
| 4 | Substitution, bounded loops, background/wait and deeper composition | 245 |

The seven text-command contexts are direct execution, a pipeline, conditional
append, an if guard, case/count, command substitution and a waited-for child.
Actual option variants remain visible in metadata rather than being replaced
with a context label.

## Representative BSD base variants

| Family | Authored variations |
| --- | --- |
| `cat`, `head`, `tail`, `wc` | Numbering, tabs/ends, squeezing, bytes/lines, attached/separated counts, reverse tail, stdin and spaced paths |
| `sort`, `uniq`, `cut`, `paste` | Keys, merge, stable/reverse/case options, counts, fields, delimiters, serial and parallel inputs |
| `grep`, `sed`, `tr` | Fixed/extended patterns, selected output, transforms and pipelines; BSD `sed -i ''`, suffix and attached-backup forms |
| `comm`, `join`, text formatters | Multiple inputs, selected/unpaired fields, formatting/column operations and stream contexts |
| Checksums/dumps | BSD digest flags, bounded/typed dumps and quoted file operands; these test I/O intent, not cryptographic strength |
| `stat`, `ls`, `find`, `du`, `readlink`, `realpath` | BSD format strings, link behavior, predicates, numeric/summary metadata and literal path assertions |
| `cp`, `mv`, `rm`, `rmdir` | Preserve, force, recursive, verbose, clusters, directories and spaced targets |
| `mkdir`, `chmod`, `touch`, `install` | Parent creation, octal/symbolic/recursive modes, timestamps/reference files, preservation and compare-copy |
| `tee`, `dd`, compressors, `tar`, `split`, `csplit` | Append, signal flags, block sizes, nontruncate output, archive/compression and output prefixes |
| `ln`, `mkfifo`, `truncate` | Hard/symbolic/forced links, FIFO modes, shortening, extending and reference sizes |
| Builtins/control flow | Quotes/empty args/globs, `test`, if/case/for/while/until, break/continue, functions, eval/source, traps, export/readonly/unset, umask and descriptor redirects |
| Failure paths | Read-only ISO mutations, existing/nonempty directories, no-match/missing inputs, failed tests and application-level error recovery |

A metadata lookup, same-inode comparison, mmap shortcut or size-only `wc` can
succeed without positive `read(2)` evidence. Required byte reads are separate
from the logical `file_read` effect. Application comparison oracles use BSD
`cmp`, which can mmap both files; CPU-only, network-receive and mmap-capable
probes therefore do not require positive byte-read returns. Every observed
scoped read is still checked against static effects or explicit `Unknown`.
Mutation attempts and successful data movement are likewise distinct.

## Native packaged application probes

Every command below must exist at its exact `/usr/local/bin/<command>` path and
have a successful DTrace exec witness. Probe results are checked against authored
values/files, not help text. Additional negative probes cover HTTP 404, an
unsupported wget scheme, invalid JSON/SQL, no-match search, absent Git objects
and invalid compressed input.

| Command | Functional variants | Required analysis mode |
| --- | --- | --- |
| `curl` | HTTP GET, file URL, output option/env wrapper, upload and PUT | Network/file subsets |
| `wget` | File/stdout HTTP output, POST file and header/equals forms | Network subsets |
| `git` | Object/file listing, local clone and apply | Git read/mutation subsets |
| `rsync` | Local copy, checksum, deletion and filters | Transfer/read/mutation subsets |
| `jq` | Key selection, arithmetic, slurp/arg and pipeline selection | File reads |
| `rg` | Fixed search, count, replacement and JSON composition | Explicit generic `Unknown` |
| `fd` | Exact file, extension, directories and delegated copy | Explicit generic `Unknown` |
| `tree` | Paths, directories, JSON and patterns | Explicit generic `Unknown` |
| `pv` | File stream, buffer size, rate-limited pipeline and multiple inputs | Explicit generic `Unknown` |
| `sqlite3` | Memory query, persisted database, CSV and JSON | Explicit generic `Unknown` |
| `python3.11` | JSON read, bounded computation, byte copy, stdin transform and ephemeral loopback bind/listen | Explicit generic `Unknown` |
| `perl` | Transform/count, in-place backup and autosplit | Explicit generic `Unknown` |
| `ruby` | Read/line transforms, bounded computation and binary copy | Explicit generic `Unknown` |
| `lua54` | File/stdin reads, bounded loop and byte copy | Explicit generic `Unknown` |
| `bash` | Read loop, arrays, pipefail and arithmetic via `-c` | Opaque arbitrary execution |
| `zsh` | Read loop, arrays, uppercase and arithmetic via `-c` | Opaque arbitrary execution |
| `gmake` | Copy build, force, parallel and explicit makefile/query | Opaque arbitrary execution |
| `cmake` | Copy/copy-if-different, configure and build without a compiler | Explicit generic `Unknown` |
| `ninja` | Default, serial/explicit, verbose and clean/rebuild | Explicit generic `Unknown` |
| `7zz` | Create/extract, stdout extraction, ZIP and test/extract | Explicit generic `Unknown` |
| `zip` | Junk paths, store/compress and stdin members | Archive mutation subsets |
| `unzip` | Stdout, directory extraction, overwrite and test/extract | Archive read/mutation subsets |
| `zstd` | Stream roundtrip, decompression, output option and single-thread forms | Compression read/mutation subsets |
| `socat` | HTTP stream, file stream, copy and stdin-created file | Existing network-oriented catalog subset |
| `yq` | YAML key/arithmetic, JSON conversion and YAML roundtrip | Explicit generic `Unknown` |

The Python/jq `yq` package is not the Go implementation. Ports applications
coexist with BSD base tools; they do not imply BSD option semantics for GNU
applications. Unknown/opaque modes are deliberate limitations, not assertions
that Abalone models every executed operation inside an interpreter or tool.

## What assertions establish

- Independently authored required intents, effect categories, literal paths,
  URL/port/environment evidence and explicit uncertainty are checked against IR.
  These are required subsets, not exact full-IR equality or complete attribution
  of every compound command's effect to an individual syscall.
- Both public APIs must agree for all 103 policies, without Cedar diagnostics.
  Baseline/explicit-forbid invariants and strict parser rejection are checked.
- Three audit policies additionally ground filesystem mutation/attempt behavior
  in actual return evidence. Read/network evidence needs a corresponding static
  effect or explicit uncertainty; a read-only permit cannot hide a mutation or
  Internet-family attempt.
- Loopback HTTP fixtures validate real clients; a bounded Python socket fixture
  also exercises actual bind/listen returns. There is no external network.
  Network targets/ports are static assertions; the trace's network category is
  family/attempt evidence, not a complete packet/endpoint audit.
- Scoped positive-byte writes, namespace/metadata changes, failed attempts,
  executable paths and integrity/completion are checked independently of exit
  status. A writable open alone is not a byte-write witness.

Native file-descriptor provenance includes shared open-file descriptions across
Capsicum descriptor passing and positively typed Ruby wakeup descriptors.
Final-reference cleanup prevents stale identity reuse. Paired tmpfs creation
returns prove empty-file creation without treating every successful `O_CREAT`
as creation. Live kernel table reads are observational snapshots, not a general
proof against arbitrary concurrent close/reuse or unsupported kernel behavior.

See [README.md](README.md) for isolation, unsupported syscalls/mmap behavior,
reproduction commands and recorded verification. FreeBSD evidence does not
establish macOS, OpenBSD, NetBSD, GNU or BusyBox compatibility.
