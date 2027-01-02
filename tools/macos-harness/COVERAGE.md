# macOS fixture coverage

This is a **partial authored inventory**, not a claim of native execution on
Linux or exhaustive CLI coverage. No macOS VM run has been recorded. Only a
completed, verified native report can establish execution/assertion outcomes.
`list --profile xcode --mode matrix` is the machine-readable source of fixture
IDs, commands, profiles, expectations, and functional oracles.

## Compiled inventory counts

These counts were obtained from the actual Linux-safe `list`/`check` CLI, not
native execution. All four selections passed their authored static contracts.

| Profile / mode | Runtime candidates | Analysis-only | Parser rejections |
| --- | ---: | ---: | ---: |
| CLT / smoke | 8 | 0 | 0 |
| CLT / matrix | 55 | 8 | 3 |
| Full Xcode / smoke | 9 | 0 | 0 |
| Full Xcode / matrix | 57 | 10 | 3 |

The full inventory has 34 distinct **primary fixture tool labels**, including
the generated APFS API probe. That is not a count of independently observed
native executables or completed macOS tests; native verification remains pending.

## Fixture families

| Family | Authored forms | Functional oracle / boundary |
| --- | --- | --- |
| BSD copy | `cp -a`, `-p`, `-X`, `-c`, `-R -P`, `-R -L`, `-R -H` | Destination bytes/mode/time, symlink handling and metadata suppression. `-c` is only a clone request; its exit does not prove clone use. |
| BSD file operations | `mv -n`, hard/symbolic `ln`, `install -m` | Existing destination/source preservation, link identity/target, content and exact mode. |
| BSD text/path/time | `sed -i ''`, `sed -E`, `find -E/-regex/-print0`, `xargs -0`, `stat -f`, `readlink`/modern `-f`, `date -j -u -f`, sort/uniq/cut pipeline | Exact edited/transformed bytes, NUL-safe spaced names, status formats, canonicalization and parse-only time formatting. No system clock changes. |
| Native shells | `/bin/sh`, Apple's `/bin/bash`, `/bin/zsh` | Explicit matching dialect. Functional array probes use opaque native interpreter bodies because direct array assignment remains unsupported by the product parser; uncertainty is retained. |
| Apple EAs/resource forks | `xattr -w/-wx/-d/-c`, `cp -p/-X`, `ditto --rsrc/--extattr/--norsrc/--noextattr` | Independently checks data fork and controlled `org.abalone.*`/`com.apple.ResourceFork` values. No quarantine removal on installed apps. |
| Apple ACLs/flags | `chmod +a/-N`, `chflags hidden/nodump`, `ls -ld@eO` | Controlled ACL add/remove and actual metadata visibility. No immutable/system flags, recursive host permissions or protected targets. |
| Property lists | `plutil` binary/XML conversion and raw extraction, fixture-only `PlistBuddy` set/add | Binary header, independently extracted values and edited dictionary members. No user/system preference domains. |
| APFS native APIs | direct `clonefile`, `COPYFILE_CLONE_FORCE | COPYFILE_ACL`, controlled sparse file | API success without copy fallback, independent original/clone writes/inodes, ACL preservation, logical length, allocated-block bound and edge bytes. No physical extent or host-storage-savings claim. |
| CLT compiler/build | `xcrun --sdk macosx clang`, local `make`, local Git init/add/commit/diff, Swift interpreter/compiler | Native private executables/results, explicit local identity, exact changed data. No packages, remote repository or signing credentials. |
| CLT Mach-O/archive/debug | `ar`, `ranlib`, `nm`, `otool`, `strings`, `lipo`, `dsymutil`, `dwarfdump` via `xcrun` | Archive-member bytes and linking, expected symbols/object type, two architecture slices, matching binary/dSYM UUIDs and real debug information. Foreign-architecture objects are not executed. |
| SDK discovery | `xcrun --show-sdk-version` | Labeled query-only; not counted as a compiler/build witness. |
| Full Xcode | unsigned local command-line C `.xcodeproj` build/run; separately labeled version query | Real project build/artifact execution, private absolute build roots, signing disabled. CLT-only profile excludes these rows. |
| Administrative analysis-only | APFS volume/snapshot operations, `tmutil`, `bless`, authenticated-root controls, keychain mutations, Xcode signing/install forms | Strings analyzed under all policies; never executed regardless of Cedar verdict. No disk images/mounts, SIP changes, keychain access or installation. |
| Parser rejection | unterminated quote, trailing pipeline, missing redirect operand | Both checker APIs must return parse errors under each policy; never executed. |

## Tool identity versus coverage

Tool inventory includes explicit Apple system paths and requested `xcrun`
resolutions, plus entries used only by setup/assertions/analysis-only strings.
Do not count every listed tool, every word in a script, or a successful `--find`
as a native execution witness. Native preflight records selected primary runtime
tool identities; functional assertions demonstrate only their authored behaviors.
The generated APFS probe is separate from installed utilities. A native report
is **not** an independent descendant-exec/syscall trace.

Missing required runtime tools/SDK/APFS are failures, not silently skipped
passing coverage. Full Xcode and matrix-only cases are explicit inventory
selections, not capability-detection fallbacks. Neither profile downloads tools,
Simulator runtimes or dependencies while executing.

## Verification limits

Linux can validate fixture identities, shell/parser expectations, policies,
report corruption boundaries, native refusal, shell launcher syntax and abstract
Lean invariants. It cannot establish Apple's runtime flags, APFS COW behavior,
Darwin-only Rust/FFI compilation, native tool exit/output formats, or successful
Xcode builds. Those remain the user's VM verification obligation; record the
exact native report/OS/SDK when available rather than replacing this caveat with
source-derived counts.

See [usage and VM isolation](README.md), [primary-source research](RESEARCH.md),
and [decision 0022](../../docs/decisions/0022-macos-userland-harness.md).
