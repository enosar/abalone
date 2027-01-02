# Apple userland research notes

Research snapshot: 2027-01-01. These sources guide authored fixtures; they are
**not evidence that a particular VM ships the same tool revision**. The VM's
recorded OS/build, developer directory, SDK and tool paths—and its actual local
manuals/behavior—remain the compatibility evidence. No macOS runtime result was
collected on the Linux development host.

## Primary sources

| Source | Pinned snapshot or Apple documentation | Harness implication |
| --- | --- | --- |
| Apple `file_cmds` | [`659a8a301e2acf0343f8b8673a154a2ca4d07084`](https://github.com/apple-oss-distributions/file_cmds/tree/659a8a301e2acf0343f8b8673a154a2ca4d07084) | Use Apple's BSD-derived command definitions, not upstream FreeBSD/GNU assumptions. |
| Apple `text_cmds` | [`592aaf8a50aa5810ee8183df20f0ba48bb23aa7e`](https://github.com/apple-oss-distributions/text_cmds/tree/592aaf8a50aa5810ee8183df20f0ba48bb23aa7e) | BSD-style sed editing/backup-extension and formatting differences. |
| Apple `copyfile` | [`9f91eb6ced021952278816cdc76ad68da8631ccb`](https://github.com/apple-oss-distributions/copyfile/tree/9f91eb6ced021952278816cdc76ad68da8631ccb) | Separate data, metadata, clone requests, and clone-required behavior. |
| Apple APFS overview | [About Apple File System](https://developer.apple.com/documentation/foundation/about-apple-file-system) | Clones/COW, sparse files, snapshots and shared container space are distinct features; do not infer all of them from one copy test. |
| Apple CLT guidance | [Command-line tools](https://developer.apple.com/documentation/xcode/command-line-tools), [TN2339](https://developer.apple.com/library/archive/technotes/tn2339/_index.html) | CLT includes the macOS SDK/compiler tools; `/usr/bin` shims and `xcrun` can select a different active developer installation. |
| Apple full-Xcode reference | [Xcode command-line tool reference](https://developer.apple.com/documentation/xcode/xcode-command-line-tool-reference) | `xcodebuild`, `simctl`, `devicectl` and several other tools require the full application; do not require them for the CLT-only profile. |

## Concrete differences represented by fixtures

### Copying is more than bytes

Apple's [`cp(1)`](https://github.com/apple-oss-distributions/file_cmds/blob/659a8a301e2acf0343f8b8673a154a2ca4d07084/cp/cp.1)
adds `-c` cloning requests and `-X` metadata suppression. Its documented `-p`
preservation includes file flags, ACLs and extended attributes/resource forks,
not only Unix mode/owner/timestamps. `-a` is documented as `-RpP`; recursive
`-H`/`-L`/`-P` distinguish command-line and interior symlink handling.

Crucially, `cp -c` may fall back to `copyfile` when cloning is unavailable. A
successful exit and equal file contents therefore do not prove clone use. The
suite separately invokes `clonefile(2)` and `copyfile(3)` with
`COPYFILE_CLONE_FORCE | COPYFILE_ACL`. Apple's
[`copyfile(3)`](https://github.com/apple-oss-distributions/copyfile/blob/9f91eb6ced021952278816cdc76ad68da8631ccb/copyfile.3)
explicitly distinguishes fallback-permitting `COPYFILE_CLONE` from error-on-
failure `COPYFILE_CLONE_FORCE`, and notes ACLs need the separate flag. Native
assertions check original/clone bytes after modification and distinct inodes;
they do not claim to measure shared physical extents.

The same source documents `COPYFILE_DATA_SPARSE`. The suite's direct sparse-file
probe tests a controlled hole, logical length, allocated-block bound and edge
bytes. APFS free-space sharing means neither `du` nor summed volume free-space
figures prove a copy-on-write saving; snapshots/volume administration are not
executed merely to enlarge coverage.

### Extended metadata is first-class

Apple's [`xattr(1)`](https://github.com/apple-oss-distributions/file_cmds/blob/659a8a301e2acf0343f8b8673a154a2ca4d07084/xattr/xattr.1)
distinguishes listing/printing from `-w`, `-d`, `-c`, hexadecimal `-x`, recursive
`-r` and symlink `-s` forms. Fixtures use a private `org.abalone.*` namespace and
a controlled `com.apple.ResourceFork`, not system quarantine or arbitrary user
metadata. Copy/ditto preservation and suppression are checked separately from
the data fork. The suite does not erase quarantine on installed applications.

Apple's [`chmod(1)`](https://github.com/apple-oss-distributions/file_cmds/blob/659a8a301e2acf0343f8b8673a154a2ca4d07084/chmod/chmod.1)
has ACL forms `+a`, `-a`, `=a`, `-E`, `-C`, and `-N` in addition to ordinary
mode bits. Native fixtures add/remove a controlled read ACE on a private file;
this is not a claim of exhaustive ACL inheritance/order coverage. Apple's
[`chflags(1)`](https://github.com/apple-oss-distributions/file_cmds/blob/659a8a301e2acf0343f8b8673a154a2ca4d07084/chflags/chflags.1)
and [`ls(1)`](https://github.com/apple-oss-distributions/file_cmds/blob/659a8a301e2acf0343f8b8673a154a2ca4d07084/ls/ls.1)
provide flag/ACL/EA visibility. Only reversible user flags such as hidden/nodump
are set; immutable/system flags and protected paths are not runtime targets.

### "BSD" is not a fixed macOS version

Apple's [`sed(1)`](https://github.com/apple-oss-distributions/text_cmds/blob/592aaf8a50aa5810ee8183df20f0ba48bb23aa7e/sed/sed.1)
takes an extension with `-i`/`-I`, including an explicitly empty extension; `-E`
selects extended regular expressions. The two in-place modes differ in whether
line-address state spans files. Fixtures use the explicit Apple/BSD form
`sed -i '' ...`, not GNU's optional-attached-suffix assumption.

The current Apple [`stat/readlink(1)`](https://github.com/apple-oss-distributions/file_cmds/blob/659a8a301e2acf0343f8b8673a154a2ca4d07084/stat/stat.1)
source documents `readlink -f`. The old blanket advice that macOS never supports
`-f` is not a safe specification. The canonicalization fixture exposes older-
version differences rather than silently substituting GNU `greadlink`.
`stat -f` selects a file-status format; `%T` must not be misused as Linux's
`stat -f -c %T` filesystem query. APFS preflight uses `statfs.f_fstypename` in
an SDK-compiled native helper instead.

System `/bin/bash`, `/bin/zsh`, Apple BSD tools, libarchive-derived tools, and
CLT's packaged development tools do not share one upstream version/flavor.
In particular, do not assume `/usr/bin/make` is FreeBSD make. The checker uses
its existing BSD catalog hint for these fixtures; that is an analysis hint,
not a new Darwin parser or proof of Apple option semantics. Unsupported opaque
interpreter bodies and uncatalogued Apple commands retain visible Unknown.

### Developer-tool selection matters

Apple documents that `xcrun` and `/usr/bin` shims locate tools in the selected
CLT/Xcode installation. The harness records the actual selection and macOS SDK
and resolves requested developer tools with `xcrun`, not Homebrew PATH search.
Native fixtures compile and execute their own C/Swift code, inspect Mach-O
objects/symbols, create/link a local archive, compare debug UUIDs, construct
arm64/x86_64 object slices without executing the foreign architecture, and build
one unsigned local Xcode command-line project. Query-only SDK/Xcode rows are
labeled as such, not presented as functional build coverage.

Full Xcode may require prior license/component setup. No fixture downloads
packages/runtimes, accesses a signing identity, installs an application, starts
a Simulator, or globally changes developer selection. APFS snapshot/volume,
keychain, authenticated-root and signing/install command forms are analysis-only
strings. The suite does not disable SIP or manufacture a DTrace fallback.

## Interpretation limits

All listed command coverage is partial. Linux compilation and static checks do
not validate Apple binaries, the Darwin-only Rust execution module, the native
APFS API calls, platform-specific exit/output formats, or Xcode project builds.
The user-supplied macOS VM must establish those results. A successful native
functional assertion is evidence about its tested behavior, not a syscall trace,
a complete effect inventory, or proof of VM isolation. Reports are trusted audit
artifacts with consistency checks, not signed or cryptographically attested logs.
