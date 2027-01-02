//! Authored, bounded macOS fixtures. Describing a case never executes it.
//! Expectations are independent semantic requirements, not checker snapshots.
use abalone::ShellDialect;

use super::model::{Assertion, Case, CaseKind, Expected, Profile, Tool, ToolLocation};

/// Fixed Apple userland paths and active-developer-directory tools only.
/// The private compiled `apfs-probe` is deliberately not an installed tool.
pub fn tools() -> Vec<Tool> {
    let system = [
        ("sh", "/bin/sh", "shell"),
        ("bash", "/bin/bash", "shell"),
        ("zsh", "/bin/zsh", "shell"),
        ("cp", "/bin/cp", "bsd"),
        ("mv", "/bin/mv", "bsd"),
        ("ln", "/bin/ln", "bsd"),
        ("install", "/usr/bin/install", "bsd"),
        ("sed", "/usr/bin/sed", "bsd"),
        ("find", "/usr/bin/find", "bsd"),
        ("xargs", "/usr/bin/xargs", "bsd"),
        ("stat", "/usr/bin/stat", "bsd"),
        ("readlink", "/usr/bin/readlink", "bsd"),
        ("date", "/bin/date", "bsd"),
        ("sort", "/usr/bin/sort", "bsd"),
        ("uniq", "/usr/bin/uniq", "bsd"),
        ("cut", "/usr/bin/cut", "bsd"),
        ("cat", "/bin/cat", "bsd"),
        ("mkdir", "/bin/mkdir", "bsd"),
        ("touch", "/usr/bin/touch", "bsd"),
        ("pwd", "/bin/pwd", "bsd"),
        ("dd", "/bin/dd", "bsd"),
        ("cmp", "/usr/bin/cmp", "bsd"),
        ("tr", "/usr/bin/tr", "bsd"),
        ("od", "/usr/bin/od", "bsd"),
        ("tail", "/usr/bin/tail", "bsd"),
        ("xattr", "/usr/bin/xattr", "apple-metadata"),
        ("ditto", "/usr/bin/ditto", "apple-metadata"),
        ("chmod", "/bin/chmod", "apple-metadata"),
        ("chflags", "/usr/bin/chflags", "apple-metadata"),
        ("ls", "/bin/ls", "apple-metadata"),
        ("plutil", "/usr/bin/plutil", "apple-metadata"),
        ("PlistBuddy", "/usr/libexec/PlistBuddy", "apple-metadata"),
        ("xcrun", "/usr/bin/xcrun", "clt"),
        ("diskutil", "/usr/sbin/diskutil", "static-system"),
        ("tmutil", "/usr/bin/tmutil", "static-system"),
        ("bless", "/usr/sbin/bless", "static-system"),
        ("csrutil", "/usr/bin/csrutil", "static-system"),
        ("security", "/usr/bin/security", "static-system"),
    ];
    let mut inventory: Vec<Tool> = system
        .into_iter()
        .map(|(name, path, family)| Tool {
            name: name.into(),
            family: family.into(),
            profile: Profile::Clt,
            location: ToolLocation::System(path.into()),
        })
        .collect();
    for name in [
        "clang",
        "make",
        "git",
        "ar",
        "ranlib",
        "nm",
        "otool",
        "strings",
        "lipo",
        "dsymutil",
        "dwarfdump",
        "swift",
        "swiftc",
    ] {
        inventory.push(Tool {
            name: name.into(),
            family: "clt".into(),
            profile: Profile::Clt,
            location: ToolLocation::Xcrun(name.into()),
        });
    }
    for name in ["xcodebuild", "simctl"] {
        inventory.push(Tool {
            name: name.into(),
            family: "xcode".into(),
            profile: Profile::Xcode,
            location: ToolLocation::Xcrun(name.into()),
        });
    }
    inventory
}

fn expected(intents: &[&str], effects: &[&str], paths: &[&str], require_unknown: bool) -> Expected {
    Expected {
        intents: intents.iter().map(|s| (*s).into()).collect(),
        effects: effects.iter().map(|s| (*s).into()).collect(),
        paths: paths.iter().map(|s| (*s).into()).collect(),
        require_unknown,
    }
}
fn reads(paths: &[&str]) -> Expected {
    expected(&["read_files"], &["file_read"], paths, false)
}
fn writes(paths: &[&str]) -> Expected {
    expected(&["write_files"], &["file_write"], paths, false)
}
fn transfer(source: &str, destination: &str) -> Expected {
    expected(
        &["read_files", "write_files"],
        &["file_read", "file_write"],
        &[source, destination],
        false,
    )
}
fn metadata(path: &str) -> Expected {
    expected(&["modify_files"], &["file_metadata"], &[path], false)
}
fn unknown() -> Expected {
    expected(&["external_command"], &["unknown"], &[], true)
}
fn unknown_writes(paths: &[&str]) -> Expected {
    expected(
        &["external_command", "write_files"],
        &["unknown", "file_write"],
        paths,
        true,
    )
}
fn file(path: &str, value: &str) -> Assertion {
    Assertion::FileEquals {
        path: path.into(),
        bytes: value.as_bytes().to_vec(),
    }
}
fn stdout(value: &str) -> Assertion {
    Assertion::StdoutEquals {
        value: value.into(),
    }
}
fn contains(value: &str) -> Assertion {
    Assertion::StdoutContains {
        value: value.into(),
    }
}
fn probe(script: &str, value: &str) -> Assertion {
    Assertion::Command {
        script: format!("set -e\n{script}\n"),
        expected_exit: 0,
        stdout: Some(value.into()),
        contains: Vec::new(),
    }
}
fn mode(path: &str, bits: u32) -> Assertion {
    Assertion::FileMode {
        path: path.into(),
        mode: bits,
    }
}
fn symlink(path: &str, target: &str) -> Assertion {
    Assertion::SymlinkTarget {
        path: path.into(),
        target: target.into(),
    }
}
fn different(left: &str, right: &str) -> Assertion {
    Assertion::DifferentInodes {
        left: left.into(),
        right: right.into(),
    }
}
fn case(
    id: &str,
    labels: (&str, &str, &str),
    smoke: bool,
    setup: &str,
    script: &str,
    expected: Expected,
    assertions: Vec<Assertion>,
) -> Case {
    let (family, tool, variant) = labels;
    let setup = if setup.is_empty() { ":" } else { setup };
    Case {
        id: id.into(),
        family: family.into(),
        tool: tool.into(),
        variant: variant.into(),
        profile: Profile::Clt,
        smoke,
        kind: CaseKind::Runtime,
        dialect: ShellDialect::Sh,
        shell: "/bin/sh".into(),
        setup: format!("set -eu\numask 077\n{setup}\n"),
        script: format!("set -e\n{script}\n"),
        expected_exit: 0,
        timeout_seconds: 60,
        expected,
        assertions,
    }
}

const INPUT: &str = "printf 'original\\n' > input";
const TREE: &str =
    "/bin/mkdir source; printf 'tree-data\\n' > source/data; /bin/ln -s data source/link";
const RESOURCE: &str =
    "printf 'data-fork\\n' > input; /usr/bin/xattr -wx com.apple.ResourceFork 464F524B input";
const PLIST: &str = r#"/bin/cat > input.plist <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Name</key><string>Abalone</string><key>Count</key><integer>7</integer></dict></plist>
PLIST"#;
const HELLO: &str = r#"/bin/cat > main.c <<'C'
#include <stdio.h>
int main(void) { puts("CLT_HELLO"); return 0; }
C"#;
const SYMBOL: &str = r#"/bin/cat > symbol.c <<'C'
const char harness_message[] = "ABALONE_NATIVE_STRING";
int harness_symbol(void) { return 7; }
C
/usr/bin/xcrun --sdk macosx clang -g -O0 -c symbol.c -o symbol.o"#;
const DEBUG_PROGRAM: &str = r#"/bin/cat > debug.c <<'C'
#include <stdio.h>
int harness_symbol(void) { return 42; }
int main(void) { printf("%d\n", harness_symbol()); return 0; }
C
/usr/bin/xcrun --sdk macosx clang -g -O0 debug.c -o debug"#;

/// 57 genuinely distinct runtime forms, ten analysis-only strings and three
/// malformed rejects. CLT smoke has eight forms; Xcode adds a real project build.
/// No row implies exhaustive flag coverage or syscall tracing.
pub fn corpus() -> Vec<Case> {
    let mut cases = vec![
        // BSD copy policy: preserve metadata, symlinks, or explicitly follow them.
        case("bsd-cp-archive", ("bsd", "cp", "archive-preserves-mode-and-symlink"), true,
            "/bin/mkdir source; printf 'archive\\n' > source/data; /bin/chmod 0640 source/data; /bin/ln -s data source/link",
            "/bin/cp -a source output", transfer("source", "output"),
            vec![file("output/data", "archive\n"), mode("output/data", 0o640), symlink("output/link", "data")]),
        case("bsd-cp-preserve", ("bsd", "cp", "preserve-mode-and-mtime"), false,
            "printf 'preserved\\n' > input; /bin/chmod 0640 input; /usr/bin/touch -t 200001020304.05 input",
            "/bin/cp -p input output", transfer("input", "output"),
            vec![file("output", "preserved\n"), mode("output", 0o640),
                 probe("/usr/bin/stat -f '%m' output", "946782245\n")]),
        case("bsd-cp-no-xattrs", ("bsd", "cp", "X-suppresses-extended-attributes"), false,
            "printf 'plain\\n' > input; /usr/bin/xattr -w org.abalone.harness value input",
            "/bin/cp -X input output", transfer("input", "output"),
            vec![file("output", "plain\n"), probe("attrs=$(/usr/bin/xattr output); case \"$attrs\" in *org.abalone.harness*) exit 1;; esac; printf 'NO_XATTR\\n'", "NO_XATTR\n")]),
        // cp -c success alone is NOT evidence that clonefile was used.
        case("bsd-cp-clone-request", ("bsd", "cp", "c-request-without-physical-sharing-claim"), false,
            INPUT, "/bin/cp -c input output", transfer("input", "output"),
            vec![file("input", "original\n"), file("output", "original\n"), different("input", "output")]),
        case("bsd-cp-recursive-physical", ("bsd", "cp", "R-P-keeps-interior-symlink"), false,
            TREE, "/bin/cp -R -P source output", transfer("source", "output"),
            vec![file("output/data", "tree-data\n"), symlink("output/link", "data")]),
        case("bsd-cp-recursive-logical", ("bsd", "cp", "R-L-dereferences-interior-symlink"), false,
            TREE, "/bin/cp -R -L source output", transfer("source", "output"),
            vec![file("output/link", "tree-data\n"), probe("test ! -L output/link; printf 'REGULAR_COPY\\n'", "REGULAR_COPY\n")]),
        case("bsd-cp-command-symlink", ("bsd", "cp", "R-H-follows-command-operand-only"), false,
            &format!("{TREE}; /bin/ln -s source source-link"),
            "/bin/cp -R -H source-link output", transfer("source-link", "output"),
            vec![file("output/data", "tree-data\n"), symlink("output/link", "data")]),
        case("bsd-mv-no-clobber", ("bsd", "mv", "n-retains-both-existing-files"), false,
            "printf 'source\\n' > input; printf 'destination\\n' > output",
            "/bin/mv -n input output", transfer("input", "output"),
            vec![file("input", "source\n"), file("output", "destination\n")]),
        case("bsd-ln-hard", ("bsd", "ln", "hard-link-data-and-inode"), false,
            INPUT, "/bin/ln input output", transfer("input", "output"),
            vec![file("output", "original\n"), probe("test \"$(/usr/bin/stat -f '%i' input)\" = \"$(/usr/bin/stat -f '%i' output)\"; printf 'SAME_INODE\\n'", "SAME_INODE\n")]),
        case("bsd-ln-symbolic", ("bsd", "ln", "relative-symbolic-link"), false,
            INPUT, "/bin/ln -s input output", transfer("input", "output"),
            vec![symlink("output", "input"), file("input", "original\n")]),
        case("bsd-install-mode", ("bsd", "install", "m-controlled-file-mode"), false,
            INPUT, "/usr/bin/install -m 0640 input output", transfer("input", "output"),
            vec![file("output", "original\n"), mode("output", 0o640)]),
        case("bsd-sed-inplace-empty-extension", ("bsd", "sed", "i-empty-backup-extension"), true,
            "printf 'old old\\n' > input", "/usr/bin/sed -i '' 's/old/new/g' input", writes(&["input"]),
            vec![file("input", "new new\n"), Assertion::FileAbsent { path: "input.bak".into() }]),
        case("bsd-sed-extended", ("bsd", "sed", "E-capture-and-plus"), false,
            "printf 'abc123\\n' > input", "/usr/bin/sed -E 's/([a-z]+)([0-9]+)/\\2-\\1/' input", reads(&["input"]),
            vec![stdout("123-abc\n")]),
        case("bsd-find-extended-regex", ("bsd", "find", "E-regex-before-path"), false,
            "/bin/mkdir tree; printf a > tree/alpha1.txt; printf b > tree/beta22.txt; printf c > tree/other.txt",
            "/usr/bin/find -E tree -type f -regex '.*/(alpha|beta)[0-9]+[.]txt' -print | /usr/bin/sort", reads(&["tree"]),
            vec![stdout("tree/alpha1.txt\ntree/beta22.txt\n")]),
        case("bsd-find-print0-xargs", ("bsd", "find", "nul-safe-spaced-name-dataflow"), true,
            "/bin/mkdir tree; printf 'space-safe\\n' > 'tree/spaced file'",
            "/usr/bin/find tree -type f -print0 | /usr/bin/xargs -0 /bin/cat",
            expected(&["read_files", "arbitrary_exec"], &["file_read", "process_exec"], &["tree"], false),
            vec![stdout("space-safe\n")]),
        case("bsd-stat-format", ("bsd", "stat", "f-size-and-permissions-not-filesystem-type"), false,
            "printf '12345' > input; /bin/chmod 0640 input", "/usr/bin/stat -f '%z %Lp' input", reads(&["input"]),
            vec![stdout("5 640\n")]),
        case("bsd-readlink-target", ("bsd", "readlink", "literal-relative-target"), false,
            "printf 'target\\n' > input; /bin/ln -s input link", "/usr/bin/readlink link", reads(&["link"]),
            vec![stdout("input\n")]),
        // Modern Apple readlink supports -f; older macOS may report this case failed.
        case("bsd-readlink-canonical", ("bsd", "readlink", "modern-f-canonical-path"), false,
            "/bin/mkdir directory; printf 'target\\n' > directory/input; /bin/ln -s directory/input link",
            "/usr/bin/readlink -f link > canonical", expected(&["read_files", "write_files"], &["file_read", "file_write"], &["link", "canonical"], false),
            vec![probe("test \"$(/bin/cat canonical)\" = \"$(/bin/pwd -P)/directory/input\"; printf 'CANONICAL_OK\\n'", "CANONICAL_OK\n")]),
        case("bsd-date-parse-no-set", ("bsd", "date", "j-f-parse-only-UTC"), false,
            "", "/bin/date -j -u -f '%Y-%m-%d %H:%M:%S' '2001-02-03 04:05:06' '+%Y/%m/%d-%H:%M:%S'", reads(&[]),
            vec![stdout("2001/02/03-04:05:06\n")]),
        case("bsd-sort-uniq-cut", ("bsd", "sort", "pipeline-sort-deduplicate-field"), false,
            "printf 'beta:2\\nalpha:1\\nalpha:1\\n' > input",
            "/usr/bin/sort input | /usr/bin/uniq | /usr/bin/cut -d : -f 1", reads(&["input"]),
            vec![stdout("alpha\nbeta\n")]),
        case("bash-array-output", ("shell", "bash", "native-bash-array-expansion"), false,
            "", "/bin/bash --noprofile --norc -c 'items=(alpha beta); printf \"%s\\n\" \"${items[@]}\" > output'",
            expected(&["arbitrary_exec"], &["process_exec", "unknown"], &[], true),
            vec![file("output", "alpha\nbeta\n")]),
        case("zsh-indexed-array-output", ("shell", "zsh", "native-zsh-one-based-index"), false,
            "", "/bin/zsh -f -c 'items=(alpha beta); printf \"%s\\n\" \"${items[1]}\" > output'",
            expected(&["arbitrary_exec"], &["process_exec", "unknown"], &[], true),
            vec![file("output", "alpha\n")]),
        // Apple metadata: attributes and resource forks are checked independently.
        case("apple-xattr-string", ("apple-metadata", "xattr", "write-and-read-string"), true,
            INPUT, "/usr/bin/xattr -w org.abalone.harness 'attribute value' input", unknown(),
            vec![file("input", "original\n"), probe("test \"$(/usr/bin/xattr -p org.abalone.harness input)\" = 'attribute value'; printf 'STRING_XATTR_OK\\n'", "STRING_XATTR_OK\n")]),
        case("apple-xattr-hex", ("apple-metadata", "xattr", "wx-binary-attribute"), false,
            INPUT, "/usr/bin/xattr -wx org.abalone.harness 00017fff input", unknown(),
            vec![probe("/usr/bin/xattr -px org.abalone.harness input | /usr/bin/tr -d ' \\n' | /usr/bin/tr 'a-f' 'A-F'", "00017FFF")]),
        case("apple-xattr-delete", ("apple-metadata", "xattr", "d-removes-selected-keeps-other"), false,
            "printf 'data\\n' > input; /usr/bin/xattr -w org.abalone.remove gone input; /usr/bin/xattr -w org.abalone.keep kept input",
            "/usr/bin/xattr -d org.abalone.remove input", unknown(),
            vec![probe("attrs=$(/usr/bin/xattr input); case \"$attrs\" in *org.abalone.remove*) exit 1;; esac; test \"$(/usr/bin/xattr -p org.abalone.keep input)\" = kept; printf 'SELECTIVE_DELETE_OK\\n'", "SELECTIVE_DELETE_OK\n")]),
        case("apple-xattr-clear", ("apple-metadata", "xattr", "c-removes-all-fixture-attributes"), false,
            "printf 'data\\n' > input; /usr/bin/xattr -w org.abalone.one 1 input; /usr/bin/xattr -w org.abalone.two 2 input",
            "/usr/bin/xattr -c input", unknown(),
            vec![probe("attrs=$(/usr/bin/xattr input); test -z \"$attrs\"; printf 'ALL_XATTRS_CLEARED\\n'", "ALL_XATTRS_CLEARED\n")]),
        case("apple-resourcefork-cp-preserve", ("apple-metadata", "cp", "p-preserves-resource-fork"), false,
            RESOURCE, "/bin/cp -p input output", transfer("input", "output"),
            vec![file("output", "data-fork\n"), probe("test \"$(/usr/bin/xattr -p com.apple.ResourceFork output)\" = FORK; printf 'FORK_PRESERVED\\n'", "FORK_PRESERVED\n")]),
        case("apple-resourcefork-cp-suppress", ("apple-metadata", "cp", "X-suppresses-resource-fork"), false,
            RESOURCE, "/bin/cp -X input output", transfer("input", "output"),
            vec![file("output", "data-fork\n"), probe("attrs=$(/usr/bin/xattr output); case \"$attrs\" in *com.apple.ResourceFork*) exit 1;; esac; printf 'FORK_SUPPRESSED\\n'", "FORK_SUPPRESSED\n")]),
        case("apple-ditto-resourcefork", ("apple-metadata", "ditto", "rsrc-extattr-preserve"), false,
            RESOURCE, "/usr/bin/ditto --rsrc --extattr input output", unknown(),
            vec![file("output", "data-fork\n"), probe("test \"$(/usr/bin/xattr -p com.apple.ResourceFork output)\" = FORK; printf 'DITTO_FORK_OK\\n'", "DITTO_FORK_OK\n")]),
        case("apple-ditto-noresourcefork", ("apple-metadata", "ditto", "norsrc-noextattr-suppress"), false,
            RESOURCE, "/usr/bin/ditto --norsrc --noextattr input output", unknown(),
            vec![file("output", "data-fork\n"), probe("attrs=$(/usr/bin/xattr output); case \"$attrs\" in *com.apple.ResourceFork*) exit 1;; esac; printf 'DITTO_NO_FORK\\n'", "DITTO_NO_FORK\n")]),
        case("apple-acl-add", ("apple-metadata", "chmod", "plus-a-controlled-everyone-read"), false,
            INPUT, "/bin/chmod +a 'everyone allow read' input", metadata("input"),
            vec![file("input", "original\n"), probe("acl=$(/bin/ls -le input); case \"$acl\" in *'everyone allow read'*) printf 'ACE_ADDED\\n';; *) exit 1;; esac", "ACE_ADDED\n")]),
        case("apple-acl-remove", ("apple-metadata", "chmod", "N-removes-fixture-ACL"), false,
            "printf 'acl-data\\n' > input; /bin/chmod +a 'everyone allow read' input",
            "/bin/chmod -N input", metadata("input"),
            vec![file("input", "acl-data\n"), probe("acl=$(/bin/ls -le input); case \"$acl\" in *'0:'*) exit 1;; esac; printf 'ACL_EMPTY\\n'", "ACL_EMPTY\n")]),
        case("apple-chflags-hidden", ("apple-metadata", "chflags", "hidden-user-flag"), false,
            INPUT, "/usr/bin/chflags hidden input", metadata("input"),
            vec![file("input", "original\n"), probe("flags=$(/usr/bin/stat -f '%Sf' input); case \"$flags\" in *hidden*) printf 'HIDDEN_SET\\n';; *) exit 1;; esac", "HIDDEN_SET\n")]),
        case("apple-chflags-nodump", ("apple-metadata", "chflags", "nodump-user-flag"), false,
            INPUT, "/usr/bin/chflags nodump input", metadata("input"),
            vec![file("input", "original\n"), probe("flags=$(/usr/bin/stat -f '%Sf' input); case \"$flags\" in *nodump*) printf 'NODUMP_SET\\n';; *) exit 1;; esac", "NODUMP_SET\n")]),
        case("apple-ls-metadata", ("apple-metadata", "ls", "l-at-e-O-displays-attribute-ACL-flag"), false,
            "printf 'metadata\\n' > input; /usr/bin/xattr -w org.abalone.harness value input; /bin/chmod +a 'everyone allow read' input; /usr/bin/chflags hidden input",
            "/bin/ls -ld@eO input", reads(&["input"]),
            vec![contains("org.abalone.harness"), contains("everyone allow read"), contains("hidden")]),
        case("apple-plutil-convert", ("apple-metadata", "plutil", "binary-then-xml-roundtrip"), true,
            PLIST, "/usr/bin/plutil -convert binary1 -o binary.plist input.plist; /usr/bin/plutil -convert xml1 -o output.plist binary.plist", unknown(),
            vec![probe("/usr/bin/od -An -tc -N8 binary.plist | /usr/bin/tr -d ' \\n'", "bplist00"),
                 probe("/usr/bin/plutil -extract Name raw -o - output.plist", "Abalone\n"),
                 probe("/usr/bin/plutil -extract Count raw -o - output.plist", "7\n")]),
        case("apple-plutil-extract", ("apple-metadata", "plutil", "extract-integer-raw"), false,
            PLIST, "/usr/bin/plutil -extract Count raw -o - input.plist", unknown(), vec![stdout("7\n")]),
        case("apple-plistbuddy-fixture-edit", ("apple-metadata", "PlistBuddy", "set-and-add-private-plist-only"), false,
            PLIST, "/usr/libexec/PlistBuddy -c 'Set :Name Native' -c 'Add :Enabled bool true' input.plist", unknown(),
            vec![probe("/usr/libexec/PlistBuddy -c 'Print :Name' input.plist", "Native\n"),
                 probe("/usr/libexec/PlistBuddy -c 'Print :Enabled' input.plist", "true\n")]),
        // Successful direct clone APIs, distinct inodes, and independent writes.
        // No assertion attempts to infer physical block sharing from st_blocks.
        case("apfs-direct-clonefile", ("apfs", "apfs-probe", "clonefile-no-fallback-and-COW-data"), true,
            INPUT, "@APFS_PROBE@ clone input clone; printf Z | /bin/dd of=clone bs=1 count=1 conv=notrunc 2>dd.log", unknown_writes(&["clone", "dd.log"]),
            vec![stdout("CLONEFILE_OK\n"), different("input", "clone"), file("input", "original\n"), file("clone", "Zriginal\n")]),
        case("apfs-copyfile-clone-force", ("apfs", "apfs-probe", "CLONE_FORCE-with-ACL-and-COW-data"), false,
            "printf 'original\\n' > input; /bin/chmod +a 'everyone allow read' input",
            "@APFS_PROBE@ copyfile-clone input clone; printf Z | /bin/dd of=clone bs=1 count=1 conv=notrunc 2>dd.log", unknown_writes(&["clone", "dd.log"]),
            vec![stdout("COPYFILE_CLONE_FORCE_OK\n"), different("input", "clone"), file("input", "original\n"), file("clone", "Zriginal\n"),
                 probe("acl=$(/bin/ls -le clone); case \"$acl\" in *'everyone allow read'*) printf 'CLONE_ACL_OK\\n';; *) exit 1;; esac", "CLONE_ACL_OK\n")]),
        case("apfs-sparse-file", ("apfs", "apfs-probe", "hole-size-allocation-and-edge-bytes"), true,
            "", "@APFS_PROBE@ sparse sparse", unknown(),
            vec![stdout("SPARSE_OK\n"), Assertion::FileSize { path: "sparse".into(), bytes: 8 * 1024 * 1024 + 1 },
                 Assertion::AllocatedLessThan { path: "sparse".into(), bytes: 1024 * 1024 },
                 probe("/usr/bin/od -An -tx1 -N1 sparse | /usr/bin/tr -d ' \\n'; /usr/bin/tail -c 1 sparse", "41Z")]),
        // CLT binaries are resolved by xcrun, never PATH/GNU/Homebrew fallbacks.
        case("clt-clang-hello", ("clt", "clang", "sdk-C-compile-and-native-execute"), true,
            HELLO, "/usr/bin/xcrun --sdk macosx clang main.c -o hello; ./hello", unknown(),
            vec![stdout("CLT_HELLO\n"), probe("test -x hello; printf 'EXECUTABLE_OK\\n'", "EXECUTABLE_OK\n")]),
        case("clt-clang-object", ("clt", "clang", "compile-only-Mach-O-object"), false,
            HELLO, "/usr/bin/xcrun --sdk macosx clang -c main.c -o main.o", unknown(),
            vec![probe("header=$(/usr/bin/xcrun --sdk macosx otool -hv main.o); case \"$header\" in *MH_MAGIC_64*OBJECT*) printf 'OBJECT_OK\\n';; *) exit 1;; esac", "OBJECT_OK\n")]),
        case("clt-make-local", ("clt", "make", "private-makefile-compile-and-run"), false,
            &format!("{HELLO}\n/bin/cat > Makefile <<'MAKE'\nhello: main.c\n\t/usr/bin/xcrun --sdk macosx clang main.c -o hello\nMAKE"),
            "/usr/bin/xcrun --sdk macosx make -f Makefile hello; ./hello", unknown(),
            vec![contains("CLT_HELLO"), probe("./hello", "CLT_HELLO\n")]),
        case("clt-git-local", ("clt", "git", "offline-init-explicit-identity-commit-diff"), false,
            "/bin/mkdir repo; printf 'base\\n' > repo/item",
            "/usr/bin/xcrun --sdk macosx git init -q repo; /usr/bin/xcrun --sdk macosx git -C repo add -- item; /usr/bin/xcrun --sdk macosx git -C repo -c user.name=Harness -c user.email=harness@example.invalid commit --no-gpg-sign -q -m initial; printf 'changed\\n' > repo/item; /usr/bin/xcrun --sdk macosx git --no-pager -C repo diff --no-ext-diff -- item", unknown_writes(&["repo/item"]),
            vec![file("repo/item", "changed\n"), contains("-base"), contains("+changed"), probe("/usr/bin/xcrun --sdk macosx git -C repo log -1 --format=%s", "initial\n")]),
        case("clt-ar-members", ("clt", "ar", "archive-and-exact-object-extraction"), false,
            SYMBOL, "/usr/bin/xcrun --sdk macosx ar -rcs libtiny.a symbol.o; /usr/bin/xcrun --sdk macosx ar -t libtiny.a symbol.o", unknown(),
            vec![stdout("symbol.o\n"), probe("/usr/bin/xcrun --sdk macosx ar -p libtiny.a symbol.o > extracted.o; /usr/bin/cmp symbol.o extracted.o; printf 'ARCHIVE_BYTES_OK\\n'", "ARCHIVE_BYTES_OK\n")]),
        case("clt-ranlib-index", ("clt", "ranlib", "index-unindexed-archive-and-link"), false,
            &format!("{SYMBOL}\n/usr/bin/xcrun --sdk macosx ar -rcS libtiny.a symbol.o\n/bin/cat > main.c <<'C'\n#include <stdio.h>\nint harness_symbol(void);\nint main(void) {{ if (harness_symbol() != 7) return 1; puts(\"ARCHIVE_LINK_OK\"); return 0; }}\nC"),
            "/usr/bin/xcrun --sdk macosx ranlib libtiny.a; /usr/bin/xcrun --sdk macosx clang main.c libtiny.a -o linked; ./linked", unknown(),
            vec![stdout("ARCHIVE_LINK_OK\n")]),
        case("clt-nm-symbol", ("clt", "nm", "global-defined-symbol-inspection"), false,
            SYMBOL, "/usr/bin/xcrun --sdk macosx nm -g symbol.o", unknown(), vec![contains("_harness_symbol")]),
        case("clt-otool-header", ("clt", "otool", "verbose-Mach-O-filetype"), false,
            SYMBOL, "/usr/bin/xcrun --sdk macosx otool -hv symbol.o", unknown(), vec![contains("MH_MAGIC_64"), contains("OBJECT")]),
        case("clt-strings-literal", ("clt", "strings", "object-data-literal"), false,
            SYMBOL, "/usr/bin/xcrun --sdk macosx strings -a symbol.o", unknown(), vec![contains("ABALONE_NATIVE_STRING")]),
        case("clt-lipo-two-arch-objects", ("clt", "lipo", "arm64-x86_64-objects-never-executed"), false,
            "printf 'int harness_symbol(void) { return 7; }\\n' > symbol.c",
            "/usr/bin/xcrun --sdk macosx clang -arch arm64 -c symbol.c -o arm64.o; /usr/bin/xcrun --sdk macosx clang -arch x86_64 -c symbol.c -o x86_64.o; /usr/bin/xcrun --sdk macosx lipo -create arm64.o x86_64.o -output universal.o; /usr/bin/xcrun --sdk macosx lipo -archs universal.o", unknown(),
            vec![contains("arm64"), contains("x86_64"), probe("/usr/bin/xcrun --sdk macosx lipo -verify_arch arm64 x86_64 universal.o; printf 'TWO_ARCH_OBJECT_OK\\n'", "TWO_ARCH_OBJECT_OK\n")]),
        case("clt-dsymutil-uuid", ("clt", "dsymutil", "debug-bundle-UUID-matches-binary"), false,
            DEBUG_PROGRAM, "/usr/bin/xcrun --sdk macosx dsymutil debug -o debug.dSYM", unknown(),
            vec![probe("binary=$(/usr/bin/xcrun --sdk macosx dwarfdump --uuid debug | /usr/bin/cut -d ' ' -f 2); symbols=$(/usr/bin/xcrun --sdk macosx dwarfdump --uuid debug.dSYM | /usr/bin/cut -d ' ' -f 2); test -n \"$binary\"; test \"$binary\" = \"$symbols\"; printf 'UUID_MATCH\\n'", "UUID_MATCH\n"),
                 Assertion::Command { script: "/usr/bin/xcrun --sdk macosx dwarfdump --debug-info debug.dSYM".into(), expected_exit: 0, stdout: None, contains: vec!["harness_symbol".into(), "DW_TAG_subprogram".into()] }]),
        case("clt-dwarfdump-symbol", ("clt", "dwarfdump", "object-debug-info-subprogram"), false,
            SYMBOL, "/usr/bin/xcrun --sdk macosx dwarfdump --debug-info symbol.o", unknown(),
            vec![contains("harness_symbol"), contains("DW_TAG_subprogram")]),
        case("clt-swift-hello", ("clt", "swift", "compile-and-native-execute"), false,
            "printf 'print(\"SWIFT_HELLO\")\\n' > hello.swift", "/usr/bin/xcrun --sdk macosx swift -module-cache-path swift-cache hello.swift > interpreted; /usr/bin/xcrun --sdk macosx swiftc -module-cache-path swift-cache hello.swift -o hello; ./hello", unknown_writes(&["interpreted"]),
            vec![file("interpreted", "SWIFT_HELLO\n"), stdout("SWIFT_HELLO\n")]),
        case("clt-sdk-version-query", ("clt", "xcrun", "query-only-active-macosx-SDK-version"), false,
            "", "/usr/bin/xcrun --sdk macosx --show-sdk-version > sdk-version", unknown_writes(&["sdk-version"]),
            vec![probe("version=$(/bin/cat sdk-version); case \"$version\" in ''|*[!0-9.]*) exit 1;; esac; printf 'SDK_VERSION_OK\\n'", "SDK_VERSION_OK\n")]),
    ];

    for item in &mut cases {
        if item.id == "bash-array-output" {
            item.dialect = ShellDialect::Bash;
            item.shell = "/bin/bash".into();
        }
        if item.id == "zsh-indexed-array-output" {
            item.dialect = ShellDialect::Zsh;
            item.shell = "/bin/zsh".into();
        }
        if item.id == "clt-swift-hello" {
            item.timeout_seconds = 120;
        }
    }
    let mut xcode_build = case("xcode-offline-commandline-build", ("xcode", "xcodebuild", "unsigned-local-C-project-build-and-run"), true, XCODE_PROJECT, "/usr/bin/xcrun --sdk macosx xcodebuild -project hello.xcodeproj -target hello -configuration Debug -sdk macosx build CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO SYMROOT=\"$PWD/build/products\" OBJROOT=\"$PWD/build/objects\"; ./build/products/Debug/hello", unknown(), vec![contains("XCODE_HELLO"), probe("./build/products/Debug/hello", "XCODE_HELLO\n")]);
    xcode_build.profile = Profile::Xcode;
    xcode_build.timeout_seconds = 180;
    cases.push(xcode_build);
    let mut xcode_query = case(
        "xcode-version-query",
        ("xcode", "xcodebuild", "query-only-full-Xcode-version"),
        false,
        "",
        "/usr/bin/xcrun xcodebuild -version",
        unknown(),
        vec![contains("Xcode "), contains("Build version ")],
    );
    xcode_query.profile = Profile::Xcode;
    cases.push(xcode_query);

    // Strings below are never executed, regardless of an allow/deny decision.
    let static_forms = [
        ("static-diskutil-add-volume", "diskutil", "/usr/sbin/diskutil apfs addVolume /dev/disk999 APFS HarnessFixture", Profile::Clt),
        ("static-diskutil-delete-snapshot", "diskutil", "/usr/sbin/diskutil apfs deleteSnapshot /dev/disk999s1 -name fixture-snapshot", Profile::Clt),
        ("static-diskutil-erase-volume", "diskutil", "/usr/sbin/diskutil eraseVolume APFS HarnessFixture /dev/disk999s1", Profile::Clt),
        ("static-tmutil-snapshot", "tmutil", "/usr/bin/tmutil localsnapshot", Profile::Clt),
        ("static-bless-snapshot", "bless", "/usr/sbin/bless --folder fixture/System/Library/CoreServices --bootefi --create-snapshot", Profile::Clt),
        ("static-authenticated-root", "csrutil", "/usr/bin/csrutil authenticated-root disable", Profile::Clt),
        ("static-security-keychain", "security", "/usr/bin/security create-keychain -p fixture-only fixture.keychain-db", Profile::Clt),
        ("static-security-credential", "security", "/usr/bin/security add-generic-password -a fixture -s fixture -w fixture-only fixture.keychain-db", Profile::Clt),
        ("static-xcode-signing", "xcodebuild", "/usr/bin/xcrun xcodebuild -project fixture.xcodeproj build CODE_SIGNING_ALLOWED=YES DEVELOPMENT_TEAM=FIXTUREONLY", Profile::Xcode),
        ("static-xcode-install", "xcodebuild", "/usr/bin/xcrun xcodebuild -project fixture.xcodeproj install DSTROOT=fixture-install", Profile::Xcode),
    ];
    for (id, tool, script, profile) in static_forms {
        let mut item = case(
            id,
            ("static-system", tool, "analysis-only-never-execute"),
            false,
            "",
            script,
            unknown(),
            Vec::new(),
        );
        item.kind = CaseKind::AnalysisOnly;
        item.profile = profile;
        cases.push(item);
    }
    for (id, script) in [
        ("reject-unclosed-quote", "/bin/cp 'unterminated output"),
        ("reject-trailing-pipe", "/bin/ls input |"),
        ("reject-missing-redirection-target", "/bin/cat input >"),
    ] {
        let mut item = case(
            id,
            ("parser", "sh", "malformed-shell-never-execute"),
            false,
            "",
            script,
            Expected::default(),
            Vec::new(),
        );
        item.kind = CaseKind::Reject;
        cases.push(item);
    }
    cases
}

// Complete offline native-tool project: no packages, schemes, signing identity,
// Simulator, provisioning profile, disk image, or externally supplied project.
const XCODE_PROJECT: &str = r#"/bin/mkdir hello.xcodeproj
/bin/cat > main.c <<'C'
#include <stdio.h>
int main(void) { puts("XCODE_HELLO"); return 0; }
C
/bin/cat > hello.xcodeproj/project.pbxproj <<'PBX'
// !$*UTF8*$!
{
    archiveVersion = 1;
    classes = {};
    objectVersion = 56;
    objects = {
        A00000000000000000000001 = { isa = PBXBuildFile; fileRef = A00000000000000000000002; };
        A00000000000000000000002 = { isa = PBXFileReference; lastKnownFileType = sourcecode.c.c; path = main.c; sourceTree = "<group>"; };
        A00000000000000000000003 = { isa = PBXFileReference; explicitFileType = "compiled.mach-o.executable"; includeInIndex = 0; path = hello; sourceTree = BUILT_PRODUCTS_DIR; };
        A00000000000000000000004 = { isa = PBXGroup; children = (A00000000000000000000002, A00000000000000000000005); sourceTree = "<group>"; };
        A00000000000000000000005 = { isa = PBXGroup; children = (A00000000000000000000003); name = Products; sourceTree = "<group>"; };
        A00000000000000000000006 = { isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (A00000000000000000000001); runOnlyForDeploymentPostprocessing = 0; };
        A00000000000000000000007 = {
            isa = PBXNativeTarget;
            buildConfigurationList = A0000000000000000000000C;
            buildPhases = (A00000000000000000000006);
            buildRules = ();
            dependencies = ();
            name = hello;
            productName = hello;
            productReference = A00000000000000000000003;
            productType = "com.apple.product-type.tool";
        };
        A00000000000000000000008 = {
            isa = PBXProject;
            attributes = { LastUpgradeCheck = 1500; };
            buildConfigurationList = A0000000000000000000000B;
            compatibilityVersion = "Xcode 14.0";
            developmentRegion = en;
            hasScannedForEncodings = 0;
            knownRegions = (en, Base);
            mainGroup = A00000000000000000000004;
            productRefGroup = A00000000000000000000005;
            projectDirPath = "";
            projectRoot = "";
            targets = (A00000000000000000000007);
        };
        A00000000000000000000009 = { isa = XCBuildConfiguration; buildSettings = { SDKROOT = macosx; GCC_C_LANGUAGE_STANDARD = c11; }; name = Debug; };
        A0000000000000000000000A = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = hello; CODE_SIGNING_ALLOWED = NO; GCC_GENERATE_DEBUGGING_SYMBOLS = YES; }; name = Debug; };
        A0000000000000000000000B = { isa = XCConfigurationList; buildConfigurations = (A00000000000000000000009); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; };
        A0000000000000000000000C = { isa = XCConfigurationList; buildConfigurations = (A0000000000000000000000A); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; };
    };
    rootObject = A00000000000000000000008;
}
PBX"#;
