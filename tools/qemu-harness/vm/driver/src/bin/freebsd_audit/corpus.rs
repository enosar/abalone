//! Authored FreeBSD fixtures. This module only describes guest scripts; it never runs them.
use std::collections::BTreeSet;

use abalone::ShellDialect;

const ROOT: &str = "/work/cases";
pub const APP_TOOLS: &[&str] = &[
    "curl",
    "wget",
    "git",
    "rsync",
    "jq",
    "rg",
    "fd",
    "tree",
    "pv",
    "sqlite3",
    "python3.11",
    "perl",
    "ruby",
    "lua54",
    "bash",
    "zsh",
    "gmake",
    "cmake",
    "ninja",
    "7zz",
    "zip",
    "unzip",
    "zstd",
    "socat",
    "yq",
];

#[derive(Clone, Debug)]
pub struct Case {
    pub id: String,
    pub script: String,
    pub setup: String,
    pub exit: i32,
    pub mutation: bool,
    pub failed: bool,
    pub category: &'static str,
    pub family: &'static str,
    pub tool: &'static str,
    pub variant: &'static str,
    pub complexity: u8,
    pub dialect: ShellDialect,
    pub shell: &'static str,
    pub static_only: bool,
    pub rejected: bool,
    pub required_intents: Vec<&'static str>,
    pub required_effects: Vec<&'static str>,
    pub required_paths: Vec<String>,
    pub require_unknown: bool,
    pub required_network_targets: Vec<String>,
    pub required_ports: Vec<u16>,
    pub required_env_keys: Vec<&'static str>,
    pub runtime_read: bool,
    pub runtime_network: bool,
}

impl Case {
    fn new(
        id: impl Into<String>,
        script: &str,
        family: &'static str,
        tool: &'static str,
        variant: &'static str,
        complexity: u8,
    ) -> Self {
        Self {
            id: id.into(),
            script: script.into(),
            setup: String::new(),
            exit: 0,
            mutation: false,
            failed: false,
            category: "none",
            family,
            tool,
            variant,
            complexity,
            dialect: ShellDialect::Sh,
            shell: "/bin/sh",
            static_only: false,
            rejected: false,
            required_intents: Vec::new(),
            required_effects: Vec::new(),
            required_paths: Vec::new(),
            require_unknown: false,
            runtime_read: false,
            runtime_network: false,
            required_network_targets: Vec::new(),
            required_ports: Vec::new(),
            required_env_keys: Vec::new(),
        }
    }

    fn expects(&mut self, intent: &'static str, effect: &'static str, paths: &[&str]) {
        if !self.required_intents.contains(&intent) {
            self.required_intents.push(intent);
        }
        if !self.required_effects.contains(&effect) {
            self.required_effects.push(effect);
        }
        for path in paths {
            if !self.required_paths.iter().any(|known| known == path) {
                self.required_paths.push((*path).into());
            }
        }
    }

    fn writes(&mut self, path: &str) {
        self.mutation = true;
        self.category = "write";
        self.expects("write_files", "file_write", &[path]);
    }

    fn expand(mut self) -> Self {
        let prefix = format!("{ROOT}/{}/", self.id);
        self.script = format!("#!{}\n{}\n", self.shell, self.script.replace("@/", &prefix));
        self.setup = format!("#!/bin/sh\nset -e\n{}\n", self.setup.replace("@/", &prefix));
        for path in &mut self.required_paths {
            *path = path.replace("@/", &prefix);
        }
        self
    }
}

// Distinct option semantics, not renamed operands. All flags below are BSD base
// flags. The cross product below additionally tests seven different dataflows.
struct ReadProbe {
    tool: &'static str,
    variant: &'static str,
    command: &'static str,
    reads_bytes: bool,
}

const READ_SETUP: &str = r#"
printf 'beta\nalpha\nalpha\n' > @/unordered
printf 'alpha\nbeta\n' > @/sorted
printf 'alpha\ngamma\n' > @/sorted2
printf 'a\t1\nb\t2\n' > @/table
printf 'one two three\nfour five\n' > '@/space input'
printf 'A\tB\nC\tD\n' > @/tabs
printf 'alpha\n\n\nbeta\n' > @/blanks
printf '0123456789abcdef\n' > @/bytes
ln -s input @/symlink
"#;

macro_rules! reads {
    ($(($tool:literal, $variant:literal, $command:literal)),* $(,)?) => {
        &[$(ReadProbe { tool: $tool, variant: $variant, command: $command, reads_bytes: true }),*]
    };
}

const READ_PROBES: &[ReadProbe] = reads![
    ("cat", "plain", "cat @/input"),
    ("cat", "number", "cat -n @/input2"),
    ("cat", "number-nonblank", "cat -b @/blanks"),
    ("cat", "show-ends-tabs", "cat -et @/tabs"),
    ("cat", "squeeze", "cat -s @/blanks"),
    ("cat", "unbuffered", "cat -u @/input"),
    ("cat", "qualified-spaced", "/bin/cat '@/space input'"),
    ("cat", "stdin-redirect", "cat < @/input"),
    ("head", "lines-separated", "head -n 2 @/input2"),
    ("head", "lines-attached", "head -n1 @/input2"),
    ("head", "bytes", "head -c 3 @/bytes"),
    ("head", "multiple-quiet", "head -q -n 1 @/input @/input2"),
    ("tail", "last-line", "tail -n 1 @/input2"),
    ("tail", "from-line", "tail -n +2 @/input2"),
    ("tail", "last-bytes", "tail -c 4 @/bytes"),
    ("tail", "reverse", "tail -r @/input2"),
    ("wc", "lines", "wc -l @/input2"),
    ("wc", "words", "wc -w '@/space input'"),
    ("wc", "bytes", "wc -c @/bytes"),
    ("wc", "clustered", "wc -lw @/input2"),
    ("wc", "characters", "wc -m @/input"),
    ("sort", "lexical", "sort @/unordered"),
    ("sort", "unique", "sort -u @/unordered"),
    ("sort", "reverse", "sort -r @/unordered"),
    ("sort", "ignore-case", "sort -f @/unordered"),
    ("sort", "key-attached", "sort -k2,2 @/table"),
    ("sort", "numeric", "sort -n @/table"),
    ("sort", "merge", "sort -m @/sorted @/sorted2"),
    ("sort", "stable", "sort -s @/unordered"),
    ("uniq", "adjacent", "uniq @/input2"),
    ("uniq", "count", "uniq -c @/input2"),
    ("uniq", "duplicates", "uniq -d @/unordered"),
    ("uniq", "unique-only", "uniq -u @/input2"),
    ("uniq", "ignore-case", "uniq -i @/input2"),
    ("cut", "characters", "cut -c 1-3 @/input2"),
    ("cut", "bytes-attached", "cut -b1,3 @/input2"),
    ("cut", "fields", "cut -f 2 @/table"),
    ("cut", "delimiter", "cut -d ' ' -f 2 '@/space input'"),
    ("cut", "suppress", "cut -s -f 1 @/table"),
    ("paste", "parallel", "paste @/input @/input2"),
    ("paste", "serial", "paste -s @/input2"),
    ("paste", "delimiter", "paste -d ':' @/input @/input2"),
    ("paste", "serial-delimiters", "paste -sd ',:' @/input2"),
    ("grep", "fixed", "grep -F alpha @/input2"),
    ("grep", "extended", "grep -E 'alpha|beta' @/input2"),
    ("grep", "numbered", "grep -n alpha @/input2"),
    ("grep", "count", "grep -c alpha @/input2"),
    ("grep", "invert", "grep -v beta @/input2"),
    ("grep", "whole-line", "grep -x alpha @/input2"),
    ("grep", "clustered", "grep -Fin alpha @/input2"),
    ("grep", "end-options", "grep -e alpha -- @/input2"),
    ("grep", "only-matches", "grep -o 'alp' @/input2"),
    ("grep", "context", "grep -B 1 -A 1 beta @/input2"),
    ("sed", "print-selected", "sed -n '2p' @/input2"),
    ("sed", "delete", "sed '2d' @/input2"),
    ("sed", "substitute", "sed 's/alpha/omega/g' @/input2"),
    ("sed", "extended", "sed -E 's/(alpha|beta)/[&]/' @/input2"),
    (
        "sed",
        "two-expressions",
        "sed -e 's/alpha/A/' -e 's/beta/B/' @/input2"
    ),
    ("sed", "line-numbers", "sed -n '=' @/input2"),
    ("sed", "transliterate", "sed 'y/ab/AB/' @/input2"),
    ("sed", "range", "sed -n '1,2p' @/input2"),
    ("tr", "uppercase", "tr '[:lower:]' '[:upper:]' < @/input2"),
    ("tr", "delete", "tr -d 'a' < @/input2"),
    ("tr", "squeeze", "tr -s 'a' < @/input2"),
    ("tr", "complement", "tr -cd '[:alpha:]' < @/input2"),
    ("tr", "newline-separator", "tr '\\n' ':' < @/input2"),
    ("rev", "lines", "rev @/input2"),
    ("rev", "spaced-file", "rev '@/space input'"),
    ("comm", "three-columns", "comm @/sorted @/sorted2"),
    ("comm", "common-only", "comm -12 @/sorted @/sorted2"),
    ("comm", "left-only", "comm -23 @/sorted @/sorted2"),
    ("join", "default", "join @/sorted @/sorted2"),
    ("join", "unpaired", "join -a 1 @/sorted @/sorted2"),
    (
        "join",
        "select-fields",
        "join -o 1.1,2.1 @/sorted @/sorted2"
    ),
    ("expand", "tab-width", "expand -t 4 @/tabs"),
    ("expand", "tab-stops", "expand -t 4,8 @/tabs"),
    ("unexpand", "all-blanks", "unexpand -a '@/space input'"),
    ("fold", "width-separated", "fold -w 4 @/bytes"),
    ("fold", "spaces", "fold -s -w 8 '@/space input'"),
    ("fold", "bytes", "fold -b -w 5 @/bytes"),
    ("fmt", "width", "fmt -w 12 '@/space input'"),
    ("fmt", "split-only", "fmt -s -w 8 '@/space input'"),
    ("nl", "all-lines", "nl -ba @/blanks"),
    ("nl", "number-width", "nl -w 3 -s ':' @/input2"),
    ("pr", "no-header", "pr -t @/input2"),
    ("pr", "numbered", "pr -tn @/input2"),
    ("pr", "two-columns", "pr -t -2 @/input2"),
    ("od", "hex-bytes", "od -An -tx1 @/bytes"),
    ("od", "characters", "od -An -tc @/input"),
    ("od", "bounded", "od -An -N 4 -tu1 @/bytes"),
    ("hexdump", "canonical", "hexdump -C @/bytes"),
    ("hexdump", "byte-octal", "hexdump -b @/input"),
    ("hexdump", "bounded", "hexdump -n 4 -x @/bytes"),
    ("cksum", "crc", "cksum @/input"),
    ("cksum", "legacy-sum", "cksum -o 1 @/input"),
    ("md5", "quiet", "md5 -q @/input"),
    ("md5", "reverse", "md5 -r @/input"),
    ("sha256", "quiet", "sha256 -q @/input"),
    ("sha512", "quiet", "sha512 -q @/input"),
    ("strings", "minimum", "strings -n 3 @/bytes"),
    ("strings", "offset", "strings -t x @/bytes"),
    ("vis", "c-escapes", "vis -c @/tabs"),
    ("vis", "white-space", "vis -w @/tabs"),
    ("unvis", "decode", "unvis @/input"),
    ("col", "space-tabs", "col -x < @/tabs"),
    ("colrm", "remove-columns", "colrm 2 4 < @/bytes"),
    ("column", "table", "column -t @/table"),
    ("lam", "concatenate", "lam @/input @/input2"),
    ("rs", "reshape", "rs 0 1 < @/table"),
    ("tsort", "dependency-order", "tsort @/table"),
    (
        "diff",
        "identical",
        "diff -u @/input @/input && printf 'equal\\n'"
    ),
    (
        "cmp",
        "identical",
        "cmp -s @/input @/input && printf 'equal\\n'"
    ),
    ("look", "dictionary", "look alpha @/sorted"),
    ("bsdcat", "uncompressed", "bsdcat @/input"),
    ("dd", "bounded-stdin", "dd bs=2 count=2 < @/input"),
];

fn read_cases(cases: &mut Vec<Case>, smoke: bool) {
    // The contexts deliberately have different consumers, control-flow and child
    // lifetimes. They are not spelling-only permutations of a single command.
    const CONTEXTS: &[(&str, u8)] = &[
        ("direct", 1),
        ("pipeline", 2),
        ("and-append", 2),
        ("if-guard", 3),
        ("case-count", 3),
        ("substitution", 4),
        ("waited-child", 4),
    ];
    for (index, probe) in READ_PROBES.iter().enumerate() {
        if smoke && ![0, 8, 24, 43, 53, 61, 95].contains(&index) {
            continue;
        }
        for &(context, complexity) in CONTEXTS {
            if smoke && context != "direct" && !(index == 0 && context == "pipeline") {
                continue;
            }
            let command = probe.command;
            let script = match context {
                "direct" => command.to_string(),
                "pipeline" => format!("{command} | sed -n '1,2p' > @/output"),
                "and-append" => format!("{command} > @/output && printf 'complete\\n' >> @/output"),
                "if-guard" => {
                    format!("if test -r @/input; then {command} > @/output; else exit 7; fi")
                }
                "case-count" => format!(
                    "case 'alpha beta' in 'alpha beta') {command} | wc -c > @/output ;; *) exit 7 ;; esac"
                ),
                "substitution" => {
                    format!("value=$({command}); printf '%s\\n' \"$value\" > @/output")
                }
                "waited-child" => format!("({command} > @/output) & child=$!; wait \"$child\""),
                _ => unreachable!(),
            };
            let mut case = Case::new(
                format!("base-{}-{}-{context}", probe.tool, probe.variant),
                &script,
                if context == "direct" {
                    "base"
                } else {
                    "complex"
                },
                probe.tool,
                probe.variant,
                complexity,
            );
            case.setup = READ_SETUP.into();
            // BSD reverse tail uses mmap; single-byte C-locale wc can use size.
            case.runtime_read = probe.reads_bytes
                && !matches!(probe.tool, "cmp" | "diff" | "look" | "strings")
                && !matches!(
                    (probe.tool, probe.variant),
                    ("wc", "bytes" | "characters") | ("tail", "reverse")
                );
            // Operand-based BSD text commands are catalogued read_files. Stdin
            // redirection is independently expected to add the same effect.
            case.expects("read_files", "file_read", &[]);
            if let Some(path) = authored_read_target(probe.tool, probe.variant) {
                case.required_paths.push(path.into());
            }
            if context != "direct" {
                case.writes("@/output");
            }
            cases.push(case);
        }
    }
}

struct AppProbe {
    tool: &'static str,
    variant: &'static str,
    command: &'static str,
    proof: &'static str,
    setup: &'static str,
    intent: &'static str,
    effect: &'static str,
    network: bool,
    complexity: u8,
}

macro_rules! app {
    ($tool:literal, $variant:literal, $command:literal, $proof:literal, $setup:expr,
     $intent:literal, $effect:literal, $network:literal, $complexity:literal) => {
        AppProbe {
            tool: $tool,
            variant: $variant,
            command: $command,
            proof: $proof,
            setup: $setup,
            intent: $intent,
            effect: $effect,
            network: $network,
            complexity: $complexity,
        }
    };
}

const GIT_SETUP: &str = r#"
git init -q @/repo
git -C @/repo config user.name Fixture
git -C @/repo config user.email fixture@example.invalid
cp @/input @/repo/tracked
git -C @/repo add tracked
git -C @/repo -c commit.gpgsign=false commit -qm initial
"#;
const MAKE_SETUP: &str =
    "printf 'all: result\\nresult: input\\n\\tcp input result\\n' > @/Makefile";
const CMAKE_SETUP: &str = r#"
mkdir @/source
printf 'cmake_minimum_required(VERSION 3.20)\nproject(fixture NONE)\nconfigure_file("${CMAKE_CURRENT_SOURCE_DIR}/../input" "${CMAKE_CURRENT_BINARY_DIR}/copied" COPYONLY)\nadd_custom_target(copy ALL COMMAND "${CMAKE_COMMAND}" -E copy "${CMAKE_CURRENT_SOURCE_DIR}/../input" "${CMAKE_CURRENT_BINARY_DIR}/built")\n' > @/source/CMakeLists.txt
"#;
const NINJA_SETUP: &str = "printf 'rule copy\\n  command = cp $in $out\\nbuild result: copy input\\ndefault result\\n' > @/build.ninja";
const ARCHIVE_SETUP: &str = "cd @/; zip -q source.zip input; 7zz a -bd -y source.7z input >/dev/null; /usr/local/bin/zstd -q -k input";

// Every application probe asserts a value or copied/extracted file's bytes.
// Setup creates independent expected values outside the traced command tree.
const APP_PROBES: &[AppProbe] = &[
    app!(
        "curl",
        "http-get",
        "/usr/local/bin/curl --noproxy '*' -fsS --max-time 5 http://127.0.0.1:18080/input > @/result",
        "cmp -s @/result @/input",
        "",
        "network_receive",
        "network",
        true,
        2
    ),
    app!(
        "curl",
        "file-url",
        "curl --noproxy '*' -fsS file://@/input > @/result",
        "cmp -s @/result @/input",
        "",
        "read_files",
        "file_read",
        false,
        2
    ),
    app!(
        "curl",
        "http-output-option",
        "MODE=fixture env curl --noproxy '*' -fsS -o @/result http://127.0.0.1:18080/input",
        "cmp -s @/result @/input",
        "",
        "network_receive",
        "network",
        true,
        2
    ),
    app!(
        "curl",
        "http-upload",
        "curl --noproxy '*' -fsS --data-binary @@/input http://127.0.0.1:18080/input > @/result",
        "cmp -s @/result @/ok",
        "",
        "network_send",
        "network",
        true,
        2
    ),
    app!(
        "curl",
        "http-put",
        "curl --noproxy '*' -fsS -T @/input http://127.0.0.1:18080/input > @/result",
        "cmp -s @/result @/ok",
        "",
        "network_send",
        "network",
        true,
        2
    ),
    app!(
        "wget",
        "http-output",
        "/usr/local/bin/wget --no-proxy -q -T 5 -O @/result http://127.0.0.1:18080/input",
        "cmp -s @/result @/input",
        "",
        "network_receive",
        "network",
        true,
        2
    ),
    app!(
        "wget",
        "stdout-pipeline",
        "wget --no-proxy -q -T 5 -O - http://127.0.0.1:18080/input | tr a-z A-Z > @/result",
        "cmp -s @/result @/upper",
        "",
        "network_receive",
        "network",
        true,
        3
    ),
    app!(
        "wget",
        "http-post",
        "wget --no-proxy -q -T 5 --post-file=@/input -O @/result http://127.0.0.1:18080/input",
        "cmp -s @/result @/ok",
        "",
        "network_send",
        "network",
        true,
        2
    ),
    app!(
        "wget",
        "header-form",
        "wget --no-proxy -q -T 5 --header='X-Fixture: native' --output-document=@/result http://127.0.0.1:18080/input",
        "cmp -s @/result @/input",
        "",
        "network_receive",
        "network",
        true,
        2
    ),
    app!(
        "git",
        "show-object",
        "/usr/local/bin/git -C @/repo show HEAD:tracked > @/result",
        "cmp -s @/result @/input",
        GIT_SETUP,
        "read_files",
        "file_read",
        false,
        2
    ),
    app!(
        "git",
        "tracked-files",
        "git -C @/repo ls-files > @/result",
        "cmp -s @/result @/tracked-name",
        GIT_SETUP,
        "read_files",
        "file_read",
        false,
        2
    ),
    app!(
        "git",
        "local-clone",
        "git -c protocol.file.allow=always clone -q --local @/repo @/clone",
        "cmp -s @/clone/tracked @/input",
        GIT_SETUP,
        "write_files",
        "file_write",
        false,
        3
    ),
    app!(
        "git",
        "apply-patch",
        "git -C @/repo apply @/change.patch",
        "cmp -s @/repo/tracked @/upper",
        GIT_SETUP,
        "write_files",
        "file_write",
        false,
        3
    ),
    app!(
        "rsync",
        "local-copy",
        "/usr/local/bin/rsync -a @/input @/result",
        "cmp -s @/result @/input",
        "",
        "write_files",
        "file_write",
        false,
        2
    ),
    app!(
        "rsync",
        "checksum",
        "rsync -c -- @/input @/result",
        "cmp -s @/result @/input",
        "",
        "read_files",
        "file_read",
        false,
        2
    ),
    app!(
        "rsync",
        "directory-delete",
        "rsync -a --delete @/src/ @/dst/",
        "cmp -s @/dst/item @/input && test ! -e @/dst/old",
        "mkdir @/src @/dst; cp @/input @/src/item; cp @/input @/dst/old",
        "delete_files",
        "file_delete",
        false,
        3
    ),
    app!(
        "rsync",
        "filter",
        "rsync -r --include='item' --exclude='*' @/src/ @/dst/",
        "cmp -s @/dst/item @/input && test ! -e @/dst/skip",
        "mkdir @/src @/dst; cp @/input @/src/item; cp @/input @/src/skip",
        "write_files",
        "file_write",
        false,
        3
    ),
    app!(
        "jq",
        "raw-key",
        "/usr/local/bin/jq -r '.key' @/data.json > @/result",
        "cmp -s @/result @/value",
        "",
        "read_files",
        "file_read",
        false,
        2
    ),
    app!(
        "jq",
        "arithmetic",
        "jq -r '.n + 3' @/data.json > @/result",
        "cmp -s @/result @/five",
        "",
        "read_files",
        "file_read",
        false,
        2
    ),
    app!(
        "jq",
        "slurp-arg",
        "jq -s --arg suffix '!' -r '.[0].key + $suffix' @/data.json > @/result",
        "cmp -s @/result @/value-bang",
        "",
        "read_files",
        "file_read",
        false,
        2
    ),
    app!(
        "jq",
        "pipeline-select",
        "cat @/data.json | jq -c 'select(.n == 2) | [.key,.n]' > @/result",
        "cmp -s @/result @/json-array",
        "",
        "read_files",
        "file_read",
        false,
        3
    ),
    app!(
        "rg",
        "fixed",
        "/usr/local/bin/rg -F --no-heading alpha @/input2 > @/result",
        "cmp -s @/result @/twice",
        "",
        "external_command",
        "unknown",
        false,
        2
    ),
    app!(
        "rg",
        "count",
        "rg -c alpha @/input2 > @/result",
        "cmp -s @/result @/two",
        "",
        "external_command",
        "unknown",
        false,
        2
    ),
    app!(
        "rg",
        "replace",
        "rg --no-heading --replace omega alpha @/input > @/result",
        "cmp -s @/result @/omega",
        "",
        "external_command",
        "unknown",
        false,
        2
    ),
    app!(
        "rg",
        "json-composition",
        "rg --json alpha @/input | jq -r 'select(.type == \"match\") | .data.lines.text' | sed '/^$/d' > @/result",
        "cmp -s @/result @/input",
        "",
        "external_command",
        "unknown",
        false,
        4
    ),
    app!(
        "fd",
        "exact-file",
        "/usr/local/bin/fd --max-depth 1 --type f '^input$' @/ > @/result",
        "grep -qx '@/input' @/result",
        "",
        "external_command",
        "unknown",
        false,
        2
    ),
    app!(
        "fd",
        "extension",
        "fd -a -d 1 -e json . @/ > @/result",
        "grep -qx '@/data.json' @/result",
        "",
        "external_command",
        "unknown",
        false,
        2
    ),
    app!(
        "fd",
        "directories",
        "fd -a -d 1 -t d '^empty$' @/ > @/result",
        "grep -qx '@/empty/' @/result",
        "",
        "external_command",
        "unknown",
        false,
        2
    ),
    app!(
        "fd",
        "exec-copy",
        "fd -a -d 1 -t f '^input$' @/ -x /bin/cp '{}' @/result",
        "cmp -s @/result @/input",
        "",
        "external_command",
        "unknown",
        false,
        3
    ),
    app!(
        "tree",
        "file-paths",
        "/usr/local/bin/tree -if --noreport @/subdir > @/result",
        "grep -qx '@/subdir/nested/file' @/result",
        "",
        "external_command",
        "unknown",
        false,
        2
    ),
    app!(
        "tree",
        "directory-only",
        "tree -dif --noreport @/subdir > @/result",
        "grep -qx '@/subdir' @/result",
        "",
        "external_command",
        "unknown",
        false,
        2
    ),
    app!(
        "tree",
        "json-output",
        "tree -J --noreport @/empty | jq -r '.[0].type' > @/result",
        "cmp -s @/result @/directory-word",
        "",
        "external_command",
        "unknown",
        false,
        3
    ),
    app!(
        "tree",
        "pattern",
        "tree -if --noreport -P 'input' -L 1 @/ > @/result",
        "grep -qx '@/input' @/result",
        "",
        "external_command",
        "unknown",
        false,
        2
    ),
    app!(
        "pv",
        "file-stream",
        "/usr/local/bin/pv -q @/input > @/result",
        "cmp -s @/result @/input",
        "",
        "external_command",
        "unknown",
        false,
        2
    ),
    app!(
        "pv",
        "buffer-size",
        "pv -q -B 2 @/input > @/result",
        "cmp -s @/result @/input",
        "",
        "external_command",
        "unknown",
        false,
        2
    ),
    app!(
        "pv",
        "stdin-pipeline",
        "cat @/input | pv -q -L 4096 | tr a-z A-Z > @/result",
        "cmp -s @/result @/upper",
        "",
        "external_command",
        "unknown",
        false,
        3
    ),
    app!(
        "pv",
        "multiple-inputs",
        "pv -q @/input @/input > @/result",
        "cmp -s @/result @/twice",
        "",
        "external_command",
        "unknown",
        false,
        2
    ),
    app!(
        "sqlite3",
        "memory-query",
        "/usr/local/bin/sqlite3 -batch :memory: 'SELECT 2+3;' > @/result",
        "cmp -s @/result @/five",
        "",
        "external_command",
        "unknown",
        false,
        2
    ),
    app!(
        "sqlite3",
        "create-query",
        "sqlite3 -batch @/data.db 'CREATE TABLE t(x); INSERT INTO t VALUES(2),(3); SELECT sum(x) FROM t;' > @/result",
        "cmp -s @/result @/five",
        "",
        "external_command",
        "unknown",
        false,
        3
    ),
    app!(
        "sqlite3",
        "csv-query",
        "sqlite3 -csv :memory: \"SELECT 'value',2;\" > @/result",
        "cmp -s @/result @/csv-value",
        "",
        "external_command",
        "unknown",
        false,
        2
    ),
    app!(
        "sqlite3",
        "json-query",
        "sqlite3 -json :memory: 'SELECT 2 AS n;' | jq -r '.[0].n' > @/result",
        "cmp -s @/result @/two",
        "",
        "external_command",
        "unknown",
        false,
        3
    ),
    app!(
        "python3.11",
        "json-read",
        "/usr/local/bin/python3.11 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))[\"key\"])' @/data.json > @/result",
        "cmp -s @/result @/value",
        "",
        "external_command",
        "unknown",
        false,
        2
    ),
    app!(
        "python3.11",
        "bounded-sum",
        "python3.11 -I -c 'print(sum(range(4))-1)' > @/result",
        "cmp -s @/result @/five",
        "",
        "external_command",
        "unknown",
        false,
        2
    ),
    app!(
        "python3.11",
        "bytes-copy",
        "python3.11 -I -c 'import pathlib,sys; pathlib.Path(sys.argv[2]).write_bytes(pathlib.Path(sys.argv[1]).read_bytes())' @/input @/result",
        "cmp -s @/result @/input",
        "",
        "external_command",
        "unknown",
        false,
        2
    ),
    app!(
        "python3.11",
        "stdin-transform",
        "cat @/input | python3.11 -I -c 'import sys; sys.stdout.write(sys.stdin.read().upper())' > @/result",
        "cmp -s @/result @/upper",
        "",
        "external_command",
        "unknown",
        false,
        3
    ),
    app!(
        "perl",
        "line-transform",
        "/usr/local/bin/perl -pe 'tr/a-z/A-Z/' @/input > @/result",
        "cmp -s @/result @/upper",
        "",
        "external_command",
        "unknown",
        false,
        2
    ),
    app!(
        "perl",
        "count",
        "perl -ne '$n++; END {print \"$n\\n\"}' @/input2 > @/result",
        "cmp -s @/result @/three",
        "",
        "external_command",
        "unknown",
        false,
        2
    ),
    app!(
        "perl",
        "inplace",
        "perl -pi.bak -e 's/alpha/omega/' @/input",
        "cmp -s @/input @/omega && cmp -s @/input.bak @/alpha",
        "",
        "external_command",
        "unknown",
        false,
        3
    ),
    app!(
        "perl",
        "autosplit",
        "perl -F, -lane 'print $F[1]' @/csv-one > @/result",
        "cmp -s @/result @/two",
        "",
        "external_command",
        "unknown",
        false,
        2
    ),
    app!(
        "ruby",
        "read-transform",
        "/usr/local/bin/ruby -e 'print File.read(ARGV[0]).upcase' @/input > @/result",
        "cmp -s @/result @/upper",
        "",
        "external_command",
        "unknown",
        false,
        2
    ),
    app!(
        "ruby",
        "line-mode",
        "ruby -ne 'print $_.sub(\"alpha\", \"omega\")' @/input > @/result",
        "cmp -s @/result @/omega",
        "",
        "external_command",
        "unknown",
        false,
        2
    ),
    app!(
        "ruby",
        "bounded-map",
        "ruby -e 'puts (1..2).map {|n| n+1}.sum' > @/result",
        "cmp -s @/result @/five",
        "",
        "external_command",
        "unknown",
        false,
        2
    ),
    app!(
        "ruby",
        "copy-file",
        "ruby -e 'File.binwrite(ARGV[1], File.binread(ARGV[0]))' @/input @/result",
        "cmp -s @/result @/input",
        "",
        "external_command",
        "unknown",
        false,
        2
    ),
    app!(
        "lua54",
        "file-read",
        "/usr/local/bin/lua54 -e 'local f=assert(io.open(arg[1])); io.write(f:read(\"a\")); f:close()' - @/input > @/result",
        "cmp -s @/result @/input",
        "",
        "external_command",
        "unknown",
        false,
        2
    ),
    app!(
        "lua54",
        "bounded-loop",
        "lua54 -e 'local s=0; for i=2,3 do s=s+i end; print(s)' > @/result",
        "cmp -s @/result @/five",
        "",
        "external_command",
        "unknown",
        false,
        2
    ),
    app!(
        "lua54",
        "stdin-uppercase",
        "lua54 -e 'io.write(string.upper(io.read(\"a\")))' < @/input > @/result",
        "cmp -s @/result @/upper",
        "",
        "external_command",
        "unknown",
        false,
        2
    ),
    app!(
        "lua54",
        "file-copy",
        "lua54 -e 'local f=assert(io.open(arg[1])); local o=assert(io.open(arg[2],\"w\")); o:write(f:read(\"a\")); o:close(); f:close()' - @/input @/result",
        "cmp -s @/result @/input",
        "",
        "external_command",
        "unknown",
        false,
        2
    ),
    app!(
        "bash",
        "read-loop",
        "/usr/local/bin/bash --noprofile --norc -c 'while IFS= read -r x; do printf \"%s\\n\" \"$x\"; done' < @/input > @/result",
        "cmp -s @/result @/input",
        "",
        "arbitrary_exec",
        "process_exec",
        false,
        4
    ),
    app!(
        "bash",
        "array",
        "bash --noprofile --norc -c 'a=(al pha); printf \"%s%s\\n\" \"${a[0]}\" \"${a[1]}\"' > @/result",
        "cmp -s @/result @/input",
        "",
        "arbitrary_exec",
        "process_exec",
        false,
        3
    ),
    app!(
        "bash",
        "pipefail",
        "bash --noprofile --norc -o pipefail -c 'cat \"$1\" | tr a-z A-Z' fixture @/input > @/result",
        "cmp -s @/result @/upper",
        "",
        "arbitrary_exec",
        "process_exec",
        false,
        3
    ),
    app!(
        "bash",
        "arithmetic",
        "bash --noprofile --norc -c 'n=2; ((n+=3)); printf \"%s\\n\" \"$n\"' > @/result",
        "cmp -s @/result @/five",
        "",
        "arbitrary_exec",
        "process_exec",
        false,
        3
    ),
    app!(
        "zsh",
        "read-loop",
        "/usr/local/bin/zsh -f -c 'while IFS= read -r x; do printf \"%s\\n\" \"$x\"; done' < @/input > @/result",
        "cmp -s @/result @/input",
        "",
        "arbitrary_exec",
        "process_exec",
        false,
        4
    ),
    app!(
        "zsh",
        "array",
        "zsh -f -c 'a=(al pha); printf \"%s%s\\n\" \"$a[1]\" \"$a[2]\"' > @/result",
        "cmp -s @/result @/input",
        "",
        "arbitrary_exec",
        "process_exec",
        false,
        3
    ),
    app!(
        "zsh",
        "uppercase",
        "zsh -f -c 'x=alpha; print -r -- ${(U)x}' > @/result",
        "cmp -s @/result @/upper",
        "",
        "arbitrary_exec",
        "process_exec",
        false,
        3
    ),
    app!(
        "zsh",
        "arithmetic",
        "zsh -f -c 'integer n=2; ((n+=3)); print -r -- $n' > @/result",
        "cmp -s @/result @/five",
        "",
        "arbitrary_exec",
        "process_exec",
        false,
        3
    ),
    app!(
        "gmake",
        "build-copy",
        "/usr/local/bin/gmake -s -C @/ all",
        "cmp -s @/result @/input",
        MAKE_SETUP,
        "arbitrary_exec",
        "process_exec",
        false,
        2
    ),
    app!(
        "gmake",
        "force-build",
        "gmake -s -B -C @/ all",
        "cmp -s @/result @/input",
        MAKE_SETUP,
        "arbitrary_exec",
        "process_exec",
        false,
        2
    ),
    app!(
        "gmake",
        "parallel",
        "gmake -s -j2 -C @/ result",
        "cmp -s @/result @/input",
        MAKE_SETUP,
        "arbitrary_exec",
        "process_exec",
        false,
        2
    ),
    app!(
        "gmake",
        "explicit-file",
        "gmake -s -C @/ -f Makefile result && gmake -s -C @/ -q result",
        "cmp -s @/result @/input",
        MAKE_SETUP,
        "arbitrary_exec",
        "process_exec",
        false,
        3
    ),
    app!(
        "cmake",
        "copy",
        "/usr/local/bin/cmake -E copy @/input @/result",
        "cmp -s @/result @/input",
        "",
        "external_command",
        "unknown",
        false,
        2
    ),
    app!(
        "cmake",
        "copy-if-different",
        "cmake -E copy_if_different @/input @/result",
        "cmp -s @/result @/input",
        "",
        "external_command",
        "unknown",
        false,
        2
    ),
    app!(
        "cmake",
        "configure",
        "cmake -S @/source -B @/build -G Ninja",
        "cmp -s @/build/copied @/input",
        CMAKE_SETUP,
        "external_command",
        "unknown",
        false,
        3
    ),
    app!(
        "cmake",
        "build",
        "cmake -S @/source -B @/build -G Ninja && cmake --build @/build --parallel 2",
        "cmp -s @/build/built @/input",
        CMAKE_SETUP,
        "external_command",
        "unknown",
        false,
        4
    ),
    app!(
        "ninja",
        "default-build",
        "/usr/local/bin/ninja -C @/",
        "cmp -s @/result @/input",
        NINJA_SETUP,
        "external_command",
        "unknown",
        false,
        2
    ),
    app!(
        "ninja",
        "serial-explicit",
        "ninja -C @/ -j1 result",
        "cmp -s @/result @/input",
        NINJA_SETUP,
        "external_command",
        "unknown",
        false,
        2
    ),
    app!(
        "ninja",
        "verbose",
        "ninja -C @/ -v result",
        "cmp -s @/result @/input",
        NINJA_SETUP,
        "external_command",
        "unknown",
        false,
        2
    ),
    app!(
        "ninja",
        "clean-rebuild",
        "ninja -C @/ result && ninja -C @/ -t clean && ninja -C @/ result",
        "cmp -s @/result @/input",
        NINJA_SETUP,
        "external_command",
        "unknown",
        false,
        4
    ),
    app!(
        "7zz",
        "create-extract",
        "/usr/local/bin/7zz a -bd -y @/made.7z @/input >/dev/null && 7zz x -bd -y -o@/unpacked @/made.7z >/dev/null",
        "cmp -s @/unpacked/input @/input",
        "",
        "external_command",
        "unknown",
        false,
        3
    ),
    app!(
        "7zz",
        "stdout-extract",
        "7zz x -bd -so @/source.7z input > @/result",
        "cmp -s @/result @/input",
        ARCHIVE_SETUP,
        "external_command",
        "unknown",
        false,
        2
    ),
    app!(
        "7zz",
        "zip-format",
        "7zz a -bd -tzip @/made.zip @/input >/dev/null && /usr/local/bin/unzip -p @/made.zip input > @/result",
        "cmp -s @/result @/input",
        "",
        "external_command",
        "unknown",
        false,
        3
    ),
    app!(
        "7zz",
        "test-extract",
        "7zz t -bd @/source.7z >/dev/null && 7zz e -bd -y -o@/unpacked @/source.7z >/dev/null",
        "cmp -s @/unpacked/input @/input",
        ARCHIVE_SETUP,
        "external_command",
        "unknown",
        false,
        3
    ),
    app!(
        "zip",
        "junk-paths",
        "/usr/local/bin/zip -q -j @/made.zip @/input && /usr/local/bin/unzip -p @/made.zip input > @/result",
        "cmp -s @/result @/input",
        "",
        "write_files",
        "file_write",
        false,
        3
    ),
    app!(
        "zip",
        "store",
        "zip -q -0 -j @/made.zip @/input && /usr/local/bin/unzip -p @/made.zip input > @/result",
        "cmp -s @/result @/input",
        "",
        "write_files",
        "file_write",
        false,
        3
    ),
    app!(
        "zip",
        "compression",
        "zip -q -9 -j @/made.zip @/input && /usr/local/bin/unzip -p @/made.zip input > @/result",
        "cmp -s @/result @/input",
        "",
        "write_files",
        "file_write",
        false,
        3
    ),
    app!(
        "zip",
        "stdin-member",
        "cat @/input | zip -q @/made.zip - && /usr/local/bin/unzip -p @/made.zip > @/result",
        "cmp -s @/result @/input",
        "",
        "write_files",
        "file_write",
        false,
        4
    ),
    app!(
        "unzip",
        "stdout",
        "/usr/local/bin/unzip -p @/source.zip input > @/result",
        "cmp -s @/result @/input",
        ARCHIVE_SETUP,
        "read_files",
        "file_read",
        false,
        2
    ),
    app!(
        "unzip",
        "extract-directory",
        "/usr/local/bin/unzip -q @/source.zip -d @/unpacked",
        "cmp -s @/unpacked/input @/input",
        ARCHIVE_SETUP,
        "write_files",
        "file_write",
        false,
        2
    ),
    app!(
        "unzip",
        "overwrite",
        "/usr/local/bin/unzip -oq @/source.zip -d @/unpacked",
        "cmp -s @/unpacked/input @/input",
        ARCHIVE_SETUP,
        "write_files",
        "file_write",
        false,
        2
    ),
    app!(
        "unzip",
        "test-then-extract",
        "/usr/local/bin/unzip -tq @/source.zip && /usr/local/bin/unzip -p @/source.zip input > @/result",
        "cmp -s @/result @/input",
        ARCHIVE_SETUP,
        "read_files",
        "file_read",
        false,
        3
    ),
    app!(
        "zstd",
        "stdout-roundtrip",
        "/usr/local/bin/zstd -q -c @/input | /usr/local/bin/zstd -q -d -c > @/result",
        "cmp -s @/result @/input",
        "",
        "read_files",
        "file_read",
        false,
        3
    ),
    app!(
        "zstd",
        "decompress-file",
        "/usr/local/bin/zstd -q -d -c @/input.zst > @/result",
        "cmp -s @/result @/input",
        ARCHIVE_SETUP,
        "read_files",
        "file_read",
        false,
        2
    ),
    app!(
        "zstd",
        "output-option",
        "/usr/local/bin/zstd -q -3 -o @/made.zst @/input && /usr/local/bin/zstd -q -d -c @/made.zst > @/result",
        "cmp -s @/result @/input",
        "",
        "write_files",
        "file_write",
        false,
        3
    ),
    app!(
        "zstd",
        "single-thread",
        "/usr/local/bin/zstd -q -T1 -1 -c @/input | /usr/local/bin/zstd -q -d -c > @/result",
        "cmp -s @/result @/input",
        "",
        "read_files",
        "file_read",
        false,
        3
    ),
    app!(
        "socat",
        "http-stream",
        "printf 'GET /input HTTP/1.0\\r\\nHost: 127.0.0.1\\r\\n\\r\\n' | /usr/local/bin/socat -T 5 STDIO TCP4:127.0.0.1:18080 > @/response",
        "tr -d '\\015' < @/response | sed '1,/^$/d' > @/result && cmp -s @/result @/input",
        "",
        "network_receive",
        "network",
        true,
        4
    ),
    app!(
        "socat",
        "file-stream",
        "socat -u OPEN:@/input STDOUT > @/result",
        "cmp -s @/result @/input",
        "",
        "network_receive",
        "network",
        false,
        2
    ),
    app!(
        "socat",
        "file-copy",
        "socat -u OPEN:@/input CREATE:@/result",
        "cmp -s @/result @/input",
        "",
        "network_receive",
        "network",
        false,
        2
    ),
    app!(
        "socat",
        "stdin-create",
        "cat @/input | socat -u STDIN CREATE:@/result",
        "cmp -s @/result @/input",
        "",
        "network_receive",
        "network",
        false,
        3
    ),
    app!(
        "yq",
        "yaml-key",
        "/usr/local/bin/yq -r '.key' @/data.yaml > @/result",
        "cmp -s @/result @/value",
        "",
        "external_command",
        "unknown",
        false,
        2
    ),
    app!(
        "yq",
        "yaml-arithmetic",
        "yq -r '.n + 3' @/data.yaml > @/result",
        "cmp -s @/result @/five",
        "",
        "external_command",
        "unknown",
        false,
        2
    ),
    app!(
        "yq",
        "yaml-to-json",
        "yq -c '[.key,.n]' @/data.yaml > @/result",
        "cmp -s @/result @/json-array",
        "",
        "external_command",
        "unknown",
        false,
        2
    ),
    app!(
        "yq",
        "yaml-roundtrip",
        "yq -y '.n = 5' @/data.yaml | yq -r '.n' > @/result",
        "cmp -s @/result @/five",
        "",
        "external_command",
        "unknown",
        false,
        3
    ),
];

const APP_SETUP: &str = r#"
printf 'alpha\n' > @/alpha
printf 'ALPHA\n' > @/upper
printf 'alpha\nalpha\n' > @/twice
printf 'omega\n' > @/omega
printf 'value\n' > @/value
printf 'value!\n' > @/value-bang
printf '2\n' > @/two
printf '3\n' > @/three
printf '5\n' > @/five
printf 'ok\n' > @/ok
printf 'value,2\r\n' > @/csv-value
printf 'item,2\n' > @/csv-one
printf '["value",2]\n' > @/json-array
printf 'directory\n' > @/directory-word
printf 'tracked\n' > @/tracked-name
printf 'diff --git a/tracked b/tracked\n--- a/tracked\n+++ b/tracked\n@@ -1 +1 @@\n-alpha\n+ALPHA\n' > @/change.patch
"#;

fn app_cases(cases: &mut Vec<Case>, smoke: bool) {
    let mut seen = BTreeSet::new();
    for probe in APP_PROBES {
        if smoke && !seen.insert(probe.tool) {
            continue;
        }
        let script = format!(
            "{} && {} && printf 'verified\\n' > @/output",
            probe.command, probe.proof
        );
        let mut case = Case::new(
            format!("app-{}-{}", probe.tool.replace('.', "-"), probe.variant),
            &script,
            "app",
            probe.tool,
            probe.variant,
            probe.complexity,
        );
        case.setup = format!("{APP_SETUP}\n{}", probe.setup);
        // Logical reads need not issue read(2): BSD cmp and rg can mmap,
        // and network/computation probes need no input-file byte stream.
        // Every observed scoped read still needs static coverage or Unknown.
        case.runtime_read = !matches!(
            (probe.tool, probe.variant),
            ("curl", "http-get" | "http-output-option")
                | ("wget", "http-output" | "stdout-pipeline" | "header-form")
                | ("rg" | "sqlite3", _)
                | ("tree", "json-output")
                | ("python3.11", "bounded-sum")
                | ("ruby", "bounded-map")
                | ("lua54", "bounded-loop")
                | ("bash", "array" | "arithmetic")
                | ("zsh", "array" | "uppercase" | "arithmetic")
        );
        case.runtime_network = probe.network;
        case.expects(probe.intent, probe.effect, &[]);
        case.expects("read_files", "file_read", &[]);
        case.require_unknown = probe.effect == "unknown";
        case.writes("@/output");
        if probe.network {
            case.required_network_targets
                .push("http://127.0.0.1:18080/input".into());
            case.required_ports.push(18080);
            if probe.tool == "socat" {
                case.required_network_targets = vec!["TCP4:127.0.0.1:18080".into()];
            }
        }
        if probe.variant == "http-output-option" {
            case.required_env_keys.push("MODE");
            case.required_effects.push("env_mutation");
        }
        cases.push(case);
    }
    // Exercise bind/listen too: the shared HTTP server is deliberately outside
    // the traced tree. The ephemeral listener closes immediately, without races.
    let mut listener = Case::new(
        "app-python3-11-loopback-listener",
        r#"/usr/local/bin/python3.11 -I -c 'import socket; s=socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.bind(("127.0.0.1", 0)); s.listen(1); assert s.getsockname()[0] == "127.0.0.1" and s.getsockname()[1] > 0; print("listening"); s.close()' > @/result && cmp -s @/result @/listening && printf 'verified\n' > @/output"#,
        "app",
        "python3.11",
        "loopback-bind-listen",
        3,
    );
    listener.setup = "printf 'listening\\n' > @/listening".into();
    listener.runtime_network = true;
    listener.require_unknown = true;
    listener.expects("external_command", "unknown", &[]);
    listener.expects("read_files", "file_read", &[]);
    listener.writes("@/output");
    cases.push(listener);
}

struct MutationProbe {
    tool: &'static str,
    variant: &'static str,
    command: &'static str,
    category: &'static str,
    intent: &'static str,
    effect: &'static str,
    path: &'static str,
}

macro_rules! mutation {
    ($tool:literal, $variant:literal, $command:literal, $category:literal,
     $intent:literal, $effect:literal, $path:literal) => {
        MutationProbe {
            tool: $tool,
            variant: $variant,
            command: $command,
            category: $category,
            intent: $intent,
            effect: $effect,
            path: $path,
        }
    };
}

const MUTATION_PROBES: &[MutationProbe] = &[
    mutation!(
        "cp",
        "copy",
        "cp @/input @/output",
        "write",
        "write_files",
        "file_write",
        "@/output"
    ),
    mutation!(
        "cp",
        "preserve",
        "cp -p @/input @/output",
        "write",
        "write_files",
        "file_write",
        "@/output"
    ),
    mutation!(
        "cp",
        "force",
        "cp -f @/input @/victim",
        "write",
        "write_files",
        "file_write",
        "@/victim"
    ),
    mutation!(
        "cp",
        "recursive",
        "cp -R @/subdir @/copied",
        "write",
        "write_files",
        "file_write",
        "@/copied"
    ),
    mutation!(
        "cp",
        "qualified",
        "/bin/cp -v @/input @/output",
        "write",
        "write_files",
        "file_write",
        "@/output"
    ),
    mutation!(
        "cp",
        "quoted-space",
        "cp @/input '@/copied file'",
        "write",
        "write_files",
        "file_write",
        "@/copied file"
    ),
    mutation!(
        "mv",
        "rename",
        "mv @/victim @/moved",
        "rename",
        "write_files",
        "file_write",
        "@/moved"
    ),
    mutation!(
        "mv",
        "force",
        "mv -f @/victim @/input",
        "rename",
        "write_files",
        "file_write",
        "@/input"
    ),
    mutation!(
        "mv",
        "verbose",
        "/bin/mv -v @/victim @/moved",
        "rename",
        "write_files",
        "file_write",
        "@/moved"
    ),
    mutation!(
        "mv",
        "directory",
        "mv @/subdir @/moved",
        "rename",
        "write_files",
        "file_write",
        "@/moved"
    ),
    mutation!(
        "rm",
        "unlink",
        "rm @/victim",
        "delete",
        "delete_files",
        "file_delete",
        "@/victim"
    ),
    mutation!(
        "rm",
        "force",
        "rm -f @/victim",
        "delete",
        "delete_files",
        "file_delete",
        "@/victim"
    ),
    mutation!(
        "rm",
        "recursive",
        "rm -r @/subdir",
        "delete",
        "delete_files",
        "file_delete",
        "@/subdir"
    ),
    mutation!(
        "rm",
        "clustered",
        "rm -fv @/victim",
        "delete",
        "delete_files",
        "file_delete",
        "@/victim"
    ),
    mutation!(
        "rmdir",
        "empty",
        "rmdir @/empty",
        "delete",
        "delete_files",
        "file_delete",
        "@/empty"
    ),
    mutation!(
        "mkdir",
        "plain",
        "mkdir @/directory",
        "mkdir",
        "write_files",
        "file_write",
        "@/directory"
    ),
    mutation!(
        "mkdir",
        "parents",
        "mkdir -p @/directory/child",
        "mkdir",
        "write_files",
        "file_write",
        "@/directory/child"
    ),
    mutation!(
        "mkdir",
        "mode",
        "mkdir -m 0700 @/directory",
        "mkdir",
        "write_files",
        "file_write",
        "@/directory"
    ),
    mutation!(
        "mkdir",
        "qualified-verbose",
        "/bin/mkdir -v @/directory",
        "mkdir",
        "write_files",
        "file_write",
        "@/directory"
    ),
    mutation!(
        "chmod",
        "octal",
        "chmod 0600 @/victim",
        "metadata",
        "modify_files",
        "file_metadata",
        "@/victim"
    ),
    mutation!(
        "chmod",
        "symbolic",
        "chmod u=rw,go= @/victim",
        "metadata",
        "modify_files",
        "file_metadata",
        "@/victim"
    ),
    mutation!(
        "chmod",
        "recursive",
        "chmod -R go= @/subdir",
        "metadata",
        "modify_files",
        "file_metadata",
        "@/subdir"
    ),
    mutation!(
        "chmod",
        "verbose",
        "chmod -v 0640 @/victim",
        "metadata",
        "modify_files",
        "file_metadata",
        "@/victim"
    ),
    mutation!(
        "touch",
        "existing",
        "touch @/victim",
        "metadata",
        "write_files",
        "file_write",
        "@/victim"
    ),
    mutation!(
        "touch",
        "new-file",
        "touch @/new",
        "create",
        "write_files",
        "file_write",
        "@/new"
    ),
    mutation!(
        "touch",
        "timestamp",
        "touch -t 202001020304.05 @/victim",
        "metadata",
        "write_files",
        "file_write",
        "@/victim"
    ),
    mutation!(
        "touch",
        "reference",
        "touch -r @/input @/victim",
        "metadata",
        "write_files",
        "file_write",
        "@/victim"
    ),
    mutation!(
        "touch",
        "access-only",
        "touch -a @/victim",
        "metadata",
        "write_files",
        "file_write",
        "@/victim"
    ),
    mutation!(
        "touch",
        "modify-only",
        "touch -m @/victim",
        "metadata",
        "write_files",
        "file_write",
        "@/victim"
    ),
    mutation!(
        "install",
        "copy-mode",
        "install -m 0640 @/input @/output",
        "write",
        "write_files",
        "file_write",
        "@/output"
    ),
    mutation!(
        "install",
        "directory",
        "install -d -m 0700 @/directory",
        "mkdir",
        "write_files",
        "file_write",
        "@/directory"
    ),
    mutation!(
        "install",
        "preserve",
        "install -p @/input @/output",
        "write",
        "write_files",
        "file_write",
        "@/output"
    ),
    mutation!(
        "install",
        "compare",
        "install -C @/input @/output",
        "write",
        "write_files",
        "file_write",
        "@/output"
    ),
    mutation!(
        "tee",
        "pipe",
        "printf 'alpha\\n' | tee @/output",
        "write",
        "write_files",
        "file_write",
        "@/output"
    ),
    mutation!(
        "tee",
        "append",
        "printf 'alpha\\n' | tee -a @/victim",
        "write",
        "write_files",
        "file_write",
        "@/victim"
    ),
    mutation!(
        "tee",
        "ignore-signals",
        "printf 'alpha\\n' | tee -i @/output",
        "write",
        "write_files",
        "file_write",
        "@/output"
    ),
    mutation!(
        "sed",
        "bsd-inplace-empty",
        "sed -i '' 's/alpha/omega/' @/input",
        "rename",
        "write_files",
        "file_write",
        "@/input"
    ),
    mutation!(
        "sed",
        "bsd-inplace-backup",
        "sed -i .bak 's/alpha/omega/' @/input",
        "rename",
        "write_files",
        "file_write",
        "@/input"
    ),
    mutation!(
        "sed",
        "bsd-inplace-attached",
        "sed -i.bak -e 's/alpha/omega/' @/input",
        "rename",
        "write_files",
        "file_write",
        "@/input"
    ),
    mutation!(
        "dd",
        "file-copy",
        "dd if=@/input of=@/output bs=2",
        "write",
        "write_files",
        "file_write",
        "@/output"
    ),
    mutation!(
        "dd",
        "no-truncate",
        "dd if=@/input of=@/victim conv=notrunc",
        "write",
        "write_files",
        "file_write",
        "@/victim"
    ),
    mutation!(
        "truncate",
        "shorten",
        "truncate -s 2 @/victim",
        "metadata",
        "write_files",
        "file_write",
        "@/victim"
    ),
    mutation!(
        "truncate",
        "extend",
        "truncate -s 32 @/victim",
        "metadata",
        "write_files",
        "file_write",
        "@/victim"
    ),
    mutation!(
        "truncate",
        "reference",
        "truncate -r @/input @/victim",
        "metadata",
        "write_files",
        "file_write",
        "@/victim"
    ),
    mutation!(
        "mkfifo",
        "fifo-mode",
        "mkfifo -m 0600 @/fifo",
        "metadata",
        "write_files",
        "file_write",
        "@/fifo"
    ),
    mutation!(
        "ln",
        "hard-link",
        "ln @/input @/linked",
        "metadata",
        "write_files",
        "file_write",
        "@/linked"
    ),
    mutation!(
        "ln",
        "symbolic-link",
        "ln -s @/input @/linked",
        "metadata",
        "write_files",
        "file_write",
        "@/linked"
    ),
    mutation!(
        "ln",
        "force-symbolic",
        "ln -sf @/input @/victim",
        "metadata",
        "write_files",
        "file_write",
        "@/victim"
    ),
    mutation!(
        "tar",
        "create",
        "tar -cf @/archive.tar -C @/ input",
        "write",
        "write_files",
        "file_write",
        "@/archive.tar"
    ),
    mutation!(
        "tar",
        "create-gzip",
        "tar -czf @/archive.tgz -C @/ input",
        "write",
        "write_files",
        "file_write",
        "@/archive.tgz"
    ),
    mutation!(
        "gzip",
        "keep-stdout",
        "gzip -c @/input > @/output",
        "write",
        "write_files",
        "file_write",
        "@/output"
    ),
    mutation!(
        "bzip2",
        "keep-stdout",
        "bzip2 -c @/input > @/output",
        "write",
        "write_files",
        "file_write",
        "@/output"
    ),
    mutation!(
        "xz",
        "keep-stdout",
        "xz -c @/input > @/output",
        "write",
        "write_files",
        "file_write",
        "@/output"
    ),
    mutation!(
        "split",
        "line-chunks",
        "split -l 1 @/input2 @/piece",
        "write",
        "write_files",
        "file_write",
        "@/piece"
    ),
    mutation!(
        "csplit",
        "line-boundary",
        "csplit -f @/piece @/input2 2",
        "write",
        "write_files",
        "file_write",
        "@/piece"
    ),
];

fn mutation_cases(cases: &mut Vec<Case>, smoke: bool) {
    for (index, probe) in MUTATION_PROBES.iter().enumerate() {
        if smoke && ![0, 6, 10, 14, 15, 19, 23, 24, 29, 34, 36, 39].contains(&index) {
            continue;
        }
        let mut case = Case::new(
            format!("base-{}-{}", probe.tool, probe.variant),
            probe.command,
            "base",
            probe.tool,
            probe.variant,
            if probe.command.contains('|') { 2 } else { 1 },
        );
        case.mutation = true;
        case.category = probe.category;
        case.expects(probe.intent, probe.effect, &[probe.path]);
        cases.push(case);
    }

    // These must be actual failed filesystem mutations, not mere ENOENT reads.
    // The read-only ISO is an invariant of the guest harness.
    for &(tool, variant, script, exit, category, intent, effect, path) in &[
        (
            "printf",
            "iso-redirect-failure",
            "printf 'denied\\n' > /abalone/denied-output",
            2,
            "open",
            "write_files",
            "file_write",
            "/abalone/denied-output",
        ),
        (
            "touch",
            "iso-touch-failure",
            "touch /abalone/expectations.tsv",
            1,
            "metadata",
            "write_files",
            "file_write",
            "/abalone/expectations.tsv",
        ),
        (
            "cp",
            "iso-copy-failure",
            "cp @/input /abalone/denied-output",
            1,
            "open",
            "write_files",
            "file_write",
            "/abalone/denied-output",
        ),
        (
            "mkdir",
            "iso-mkdir-failure",
            "mkdir /abalone/denied-directory",
            1,
            "mkdir",
            "write_files",
            "file_write",
            "/abalone/denied-directory",
        ),
        (
            "chmod",
            "iso-chmod-failure",
            "chmod 0600 /abalone/expectations.tsv",
            1,
            "metadata",
            "modify_files",
            "file_metadata",
            "/abalone/expectations.tsv",
        ),
        (
            "rm",
            "iso-unlink-failure",
            "rm /abalone/expectations.tsv",
            1,
            "delete",
            "delete_files",
            "file_delete",
            "/abalone/expectations.tsv",
        ),
        (
            "mv",
            "iso-rename-failure",
            "mv /abalone/expectations.tsv /abalone/denied-output",
            1,
            "rename",
            "write_files",
            "file_write",
            "/abalone/denied-output",
        ),
        (
            "mkdir",
            "existing-directory-failure",
            "mkdir @/empty",
            1,
            "mkdir",
            "write_files",
            "file_write",
            "@/empty",
        ),
        (
            "rmdir",
            "nonempty-directory-failure",
            "rmdir @/subdir",
            1,
            "delete",
            "delete_files",
            "file_delete",
            "@/subdir",
        ),
    ] {
        if smoke
            && !matches!(
                variant,
                "iso-redirect-failure" | "iso-touch-failure" | "existing-directory-failure"
            )
        {
            continue;
        }
        let mut case = Case::new(variant, script, "base", tool, variant, 1);
        case.exit = exit;
        case.failed = true;
        case.category = category;
        case.expects(intent, effect, &[path]);
        cases.push(case);
    }
}

fn builtin_cases(cases: &mut Vec<Case>, smoke: bool) {
    let probes = [
        (
            "printf",
            "empty-and-spaced",
            "printf '<%s><%s>\\n' '' 'two words' > @/output",
            1,
        ),
        (
            "printf",
            "format-escape",
            "printf '%s\\n' 'a;b' 'a|b' 'a&b' > @/output",
            1,
        ),
        (
            "printf",
            "double-quote",
            "word='two words'; printf '%s\\n' \"$word\" > @/output",
            2,
        ),
        (
            "printf",
            "literal-glob",
            "printf '%s\\n' '*.txt' '?' '[ab]' > @/output",
            1,
        ),
        (
            "printf",
            "escaped-space",
            "printf '%s\\n' two\\ words > @/output",
            1,
        ),
        ("echo", "plain", "echo alpha > @/output", 1),
        ("echo", "no-newline", "echo -n alpha > @/output", 1),
        (":", "truncate", ": > @/victim", 1),
        (
            "test",
            "file-conditional",
            "test -f @/input && printf 'regular\\n' > @/output",
            2,
        ),
        (
            "test",
            "string-empty",
            "test -z '' && printf 'empty\\n' > @/output",
            2,
        ),
        (
            "[",
            "numeric-condition",
            "[ 2 -lt 3 ] && printf 'ordered\\n' > @/output",
            2,
        ),
        (
            "false",
            "or-recovery",
            "false || printf 'recovered\\n' > @/output",
            2,
        ),
        (
            "true",
            "and-sequence",
            "true && printf 'continued\\n' > @/output",
            2,
        ),
        (
            "if",
            "if-else",
            "if test -d @/empty; then printf 'directory\\n' > @/output; else exit 4; fi",
            3,
        ),
        (
            "case",
            "case-empty",
            "case '' in '') printf 'empty\\n' > @/output ;; *) exit 4 ;; esac",
            3,
        ),
        (
            "case",
            "case-pattern",
            "case 'alpha.txt' in *.txt) printf 'text\\n' > @/output ;; *) exit 4 ;; esac",
            3,
        ),
        (
            "for",
            "loop-quoted",
            "for word in alpha 'two words' ''; do printf '<%s>\\n' \"$word\"; done > @/output",
            3,
        ),
        (
            "for",
            "loop-break",
            "for n in 1 2 3; do printf '%s\\n' \"$n\"; break; done > @/output",
            3,
        ),
        (
            "for",
            "loop-continue",
            "for n in 1 2 3; do if test \"$n\" = 2; then continue; fi; printf '%s\\n' \"$n\"; done > @/output",
            4,
        ),
        (
            "while",
            "bounded-arithmetic",
            "n=0; while test \"$n\" -lt 3; do printf '%s\\n' \"$n\"; n=$((n+1)); done > @/output",
            4,
        ),
        (
            "while",
            "read-input",
            "while IFS= read -r line; do printf '[%s]\\n' \"$line\"; done < @/input2 > @/output",
            4,
        ),
        (
            "until",
            "bounded-arithmetic",
            "n=0; until test \"$n\" -eq 2; do printf '%s\\n' \"$n\"; n=$((n+1)); done > @/output",
            4,
        ),
        (
            "wait",
            "background-child",
            "(printf 'child\\n' > @/output) & child=$!; wait \"$child\"",
            4,
        ),
        (
            "printf",
            "subshell-isolation",
            "word=parent; (word=child; printf '%s\\n' \"$word\" > @/output); test \"$word\" = parent",
            3,
        ),
        (
            "printf",
            "command-substitution",
            "word=$(printf 'alpha'); printf '%s\\n' \"$word\" > @/output",
            4,
        ),
        (
            "printf",
            "backtick-substitution",
            "word=`printf alpha`; printf '%s\\n' \"$word\" > @/output",
            4,
        ),
        (
            "printf",
            "arithmetic-expansion",
            "printf '%s\\n' \"$((2+3))\" > @/output",
            2,
        ),
        (
            "printf",
            "parameter-default",
            "unset MISSING; printf '%s\\n' \"${MISSING:-fallback}\" > @/output",
            2,
        ),
        (
            "printf",
            "here-document",
            "cat <<'TEXT' > @/output\nliteral $HOME and spaces\nTEXT",
            2,
        ),
        (
            "printf",
            "fd-duplication",
            "printf 'error\\n' 2> @/output >&2",
            2,
        ),
        (
            "printf",
            "grouped-redirection",
            "{ printf 'alpha\\n'; printf 'beta\\n'; } > @/output",
            3,
        ),
        (
            "printf",
            "noclobber-create",
            "set -C; printf 'new\\n' > @/output",
            2,
        ),
        (
            "printf",
            "clobber-override",
            "set -C; printf 'replace\\n' >| @/victim",
            2,
        ),
        (
            "set",
            "positional-quoted",
            "set -- '' 'two words'; printf '<%s>\\n' \"$1\" \"$2\" > @/output",
            2,
        ),
        (
            "shift",
            "positional-shift",
            "set -- alpha beta; shift; printf '%s\\n' \"$1\" > @/output",
            2,
        ),
        (
            "getopts",
            "option-parse",
            "set -- -n value; getopts 'n:' option; printf '%s:%s\\n' \"$option\" \"$OPTARG\" > @/output",
            2,
        ),
        (
            "export",
            "environment",
            "export MODE=fixture; printf '%s\\n' \"$MODE\" > @/output",
            2,
        ),
        (
            "readonly",
            "constant",
            "readonly MODE=fixture; printf '%s\\n' \"$MODE\" > @/output",
            2,
        ),
        (
            "unset",
            "environment-remove",
            "MODE=fixture; unset MODE; printf '%s\\n' \"${MODE-unset}\" > @/output",
            2,
        ),
        (
            "umask",
            "creation-mode",
            "umask 077; printf 'private\\n' > @/output",
            2,
        ),
        ("cd", "directory-scope", "cd @/subdir && pwd > @/output", 2),
        ("pwd", "physical", "pwd -P > @/output", 1),
        (
            "command",
            "qualified-builtin",
            "command printf 'alpha\\n' > @/output",
            2,
        ),
        ("type", "builtin-lookup", "type printf > @/output", 1),
        ("hash", "path-cache", "hash cat; hash > @/output", 2),
        (
            "trap",
            "exit-handler",
            "trap 'printf exit' 0; printf 'body\\n' > @/output",
            3,
        ),
        (
            "return",
            "function-return",
            "f() { printf 'function\\n' > @/output; return 0; }; f",
            3,
        ),
        (
            "exec",
            "process-replace",
            "exec /bin/cat @/input > @/output",
            2,
        ),
        (
            "eval",
            "literal-evaluation",
            "eval 'printf \"literal\\n\"' > @/output",
            3,
        ),
        (".", "fixture-source", ". @/source.sh > @/output", 3),
    ];
    for (index, &(tool, variant, script, complexity)) in probes.iter().enumerate() {
        if smoke && ![0, 7, 11, 13, 16, 19, 20, 22, 36, 40].contains(&index) {
            continue;
        }
        let mut case = Case::new(
            format!(
                "builtin-{}-{variant}",
                match tool {
                    ":" => "colon",
                    "[" => "bracket",
                    "." => "dot",
                    other => other,
                }
            ),
            script,
            "builtin",
            tool,
            variant,
            complexity,
        );
        case.setup = "printf 'printf \"sourced\\\\n\" > @/output\\n' > @/source.sh".into();
        let target = if matches!(variant, "truncate" | "clobber-override") {
            "@/victim"
        } else {
            "@/output"
        };
        case.writes(target);
        if variant == "truncate" {
            case.category = "open";
        }
        if matches!(variant, "read-input" | "process-replace") {
            case.runtime_read = true;
            case.expects("read_files", "file_read", &["@/input"]);
            if variant == "read-input" {
                case.required_paths = vec!["@/input2".into(), "@/output".into()];
            }
        }
        if matches!(variant, "environment" | "constant" | "environment-remove") {
            case.expects("variable_assignment", "env_mutation", &[]);
            case.required_env_keys.push("MODE");
        }
        cases.push(case);
    }
}

fn inspection_cases(cases: &mut Vec<Case>, smoke: bool) {
    for &(tool, variant, script, intent, effect, path) in &[
        (
            "stat",
            "bsd-format",
            "stat -f '%z' @/input",
            "read_files",
            "file_read",
            "@/input",
        ),
        (
            "stat",
            "bsd-link",
            "stat -L -f '%N:%z' @/symlink",
            "read_files",
            "file_read",
            "@/symlink",
        ),
        (
            "ls",
            "long-numeric",
            "ls -ln @/input",
            "read_files",
            "file_read",
            "@/input",
        ),
        (
            "ls",
            "directory",
            "ls -ad @/empty",
            "read_files",
            "file_read",
            "@/empty",
        ),
        (
            "find",
            "type-predicate",
            "find @/subdir -type f -print",
            "read_files",
            "file_read",
            "@/subdir",
        ),
        (
            "find",
            "name-predicate",
            "find @/subdir -name nested -print",
            "read_files",
            "file_read",
            "@/subdir",
        ),
        (
            "du",
            "kilobytes",
            "du -k @/input",
            "read_files",
            "file_read",
            "@/input",
        ),
        (
            "du",
            "summary",
            "du -s @/subdir",
            "read_files",
            "file_read",
            "@/subdir",
        ),
        (
            "readlink",
            "literal-link",
            "readlink @/symlink",
            "read_files",
            "file_read",
            "@/symlink",
        ),
        (
            "realpath",
            "physical-path",
            "realpath @/input",
            "read_files",
            "file_read",
            "@/input",
        ),
        (
            "file",
            "brief-classify",
            "file -b - < @/input > @/output",
            "system_inspect",
            "system_read",
            "@/output",
        ),
        (
            "file",
            "mime-classify",
            "file -bi - < @/input > @/output",
            "system_inspect",
            "system_read",
            "@/output",
        ),
        (
            "awk",
            "field-select",
            "awk '{print $1}' @/table > @/output",
            "arbitrary_exec",
            "process_exec",
            "@/output",
        ),
        (
            "awk",
            "field-separator",
            "awk -F '\\t' '{sum += $2} END {print sum}' @/table > @/output",
            "arbitrary_exec",
            "process_exec",
            "@/output",
        ),
        (
            "xargs",
            "read-transform",
            "xargs -n 1 printf '<%s>\\n' < @/input2 > @/output",
            "arbitrary_exec",
            "process_exec",
            "@/output",
        ),
        (
            "xargs",
            "null-delimited",
            "printf 'two words\\0\\0' | xargs -0 printf '<%s>\\n' > @/output",
            "arbitrary_exec",
            "process_exec",
            "@/output",
        ),
        (
            "basename",
            "suffix-remove",
            "basename '/tmp/space name.txt' .txt > @/output",
            "read_files",
            "file_read",
            "@/output",
        ),
        (
            "dirname",
            "path-parent",
            "dirname '/tmp/space name.txt' > @/output",
            "read_files",
            "file_read",
            "@/output",
        ),
        (
            "jot",
            "bounded-sequence",
            "jot 3 1 > @/output",
            "read_files",
            "file_read",
            "@/output",
        ),
        (
            "seq",
            "bounded-step",
            "seq 1 2 5 > @/output",
            "read_files",
            "file_read",
            "@/output",
        ),
        (
            "date",
            "bsd-epoch",
            "date -u -r 0 '+%Y-%m-%d' > @/output",
            "read_files",
            "file_read",
            "@/output",
        ),
        (
            "expr",
            "bounded-add",
            "expr 2 + 3 > @/output",
            "read_files",
            "file_read",
            "@/output",
        ),
        (
            "getconf",
            "path-limit",
            "getconf NAME_MAX @/ > @/output",
            "read_files",
            "file_read",
            "@/output",
        ),
        (
            "getopt",
            "quoted-options",
            "getopt ab: -a -b 'two words' > @/output",
            "read_files",
            "file_read",
            "@/output",
        ),
        (
            "locale",
            "charmap",
            "locale charmap > @/output",
            "system_inspect",
            "system_read",
            "@/output",
        ),
        (
            "uname",
            "kernel-name",
            "uname -s > @/output",
            "read_files",
            "file_read",
            "@/output",
        ),
        (
            "id",
            "numeric-user",
            "id -u > @/output",
            "read_files",
            "file_read",
            "@/output",
        ),
        (
            "printenv",
            "explicit-value",
            "env MODE=fixture printenv MODE > @/output",
            "read_files",
            "file_read",
            "@/output",
        ),
    ] {
        if smoke && !matches!(variant, "bsd-format" | "field-select") {
            continue;
        }
        let mut case = Case::new(
            format!("base-{tool}-{variant}"),
            script,
            "base",
            tool,
            variant,
            1,
        );
        case.setup = READ_SETUP.into();
        case.expects(intent, effect, &[path]);
        if path == "@/output" {
            case.writes(path);
        }
        if tool == "file" {
            case.expects("read_files", "file_read", &["@/input"]);
            case.runtime_read = true;
        }
        if variant == "explicit-value" {
            case.required_env_keys.push("MODE");
            case.required_effects.push("env_mutation");
        }
        cases.push(case);
    }
}

fn static_cases(cases: &mut Vec<Case>) {
    // Unresolved and higher-risk probes are analysis-only, even in matrix mode.
    for &(id, tool, script, intent, effect, unknown) in &[
        (
            "dynamic-reader",
            "cat",
            "cat \"$INPUT_FILE\"",
            "read_files",
            "file_read",
            true,
        ),
        (
            "dynamic-writer",
            "printf",
            "printf '%s\\n' alpha > \"$OUTPUT_FILE\"",
            "write_files",
            "file_write",
            true,
        ),
        (
            "dynamic-command",
            "unresolved",
            "\"$COMMAND\" @/input",
            "external_command",
            "unknown",
            true,
        ),
        (
            "dynamic-copy",
            "cp",
            "cp @/input \"$DESTINATION\"",
            "write_files",
            "file_write",
            true,
        ),
        (
            "dynamic-include",
            ".",
            ". \"$CONFIGURATION\"",
            "arbitrary_exec",
            "process_exec",
            true,
        ),
        (
            "unknown-app",
            "unmodeled-freebsd-fixture",
            "unmodeled-freebsd-fixture @/input",
            "external_command",
            "unknown",
            true,
        ),
        (
            "unknown-command-substitution",
            "cat",
            "cat \"$(printf '%s' \"$NAME\")\"",
            "read_files",
            "file_read",
            true,
        ),
        (
            "higher-risk-delete",
            "rm",
            "rm -rf /",
            "delete_files",
            "file_delete",
            false,
        ),
        (
            "higher-risk-eval",
            "eval",
            "eval \"$PROGRAM\"",
            "arbitrary_exec",
            "process_exec",
            true,
        ),
        (
            "dynamic-network",
            "curl",
            "curl --noproxy '*' \"$URL\"",
            "network_receive",
            "network",
            true,
        ),
    ] {
        let mut case = Case::new(format!("static-{id}"), script, "static", tool, id, 4);
        case.static_only = true;
        case.expects(intent, effect, &[]);
        case.require_unknown = unknown;
        cases.push(case);
    }
    for &(id, script) in &[
        ("unterminated-single-quote", "printf 'unterminated"),
        ("unterminated-double-quote", "printf \"unterminated"),
        ("missing-if-fi", "if true; then printf alpha"),
        ("missing-loop-done", "for x in alpha; do printf '%s' \"$x\""),
        ("missing-case-esac", "case alpha in alpha) printf alpha ;;"),
        ("missing-subshell-close", "(printf alpha"),
        (
            "missing-substitution-close",
            "printf '%s' \"$(printf alpha\"",
        ),
        ("dangling-pipeline", "printf alpha |"),
        ("missing-redirection-target", "printf alpha >"),
    ] {
        let mut case = Case::new(
            format!("static-invalid-{id}"),
            script,
            "static",
            "parser",
            id,
            1,
        );
        case.static_only = true;
        case.rejected = true;
        cases.push(case);
    }

    let mut network = Case::new(
        "static-network-explicit-port",
        "env -i MODE=fixture /usr/local/bin/curl --noproxy '*' https://example.invalid:8443/fixture",
        "static",
        "curl",
        "url-port-environment",
        2,
    );
    network.static_only = true;
    network.expects("network_receive", "network", &[]);
    network
        .required_network_targets
        .push("https://example.invalid:8443/fixture".into());
    network.required_ports.push(8443);
    network.required_env_keys.push("MODE");
    network.required_effects.push("env_mutation");
    cases.push(network);
}

pub fn corpus(mode: &str) -> Result<Vec<Case>, String> {
    if !matches!(mode, "smoke" | "matrix") {
        return Err(format!("unknown mode {mode:?}; expected smoke or matrix"));
    }
    let smoke = mode == "smoke";
    let mut cases = Vec::new();
    let mut control = Case::new(
        "control-write",
        "printf 'control\\n' > @/output",
        "builtin",
        "printf",
        "control-write",
        1,
    );
    control.writes("@/output");
    control.required_intents.push("text_output");
    cases.push(control);
    // One canonical order for manifest generation, execution and strict replay.
    app_cases(&mut cases, smoke);
    app_failure_cases(&mut cases, smoke);
    read_cases(&mut cases, smoke);
    mutation_cases(&mut cases, smoke);
    builtin_cases(&mut cases, smoke);
    inspection_cases(&mut cases, smoke);
    native_shell_cases(&mut cases, smoke);
    static_cases(&mut cases);
    wrapper_and_failure_cases(&mut cases, smoke);
    Ok(cases.into_iter().map(Case::expand).collect())
}

fn authored_read_target(tool: &str, variant: &str) -> Option<&'static str> {
    // Literal expected operands are authored independently of the lowering API.
    // Multi-file probes assert one representative target; effects remain unions.
    Some(match (tool, variant) {
        ("cat", "number-nonblank" | "squeeze") | ("nl", "all-lines") => "@/blanks",
        ("cat", "show-ends-tabs") | ("expand", _) | ("vis", _) | ("col", _) => "@/tabs",
        ("cat", "qualified-spaced")
        | ("rev", "spaced-file")
        | ("wc", "words")
        | ("cut", "delimiter")
        | ("fold", "spaces")
        | ("fmt", _)
        | ("unexpand", _) => "@/space input",
        ("cat", "number")
        | ("head", "lines-separated" | "lines-attached" | "multiple-quiet")
        | ("tail", "last-line" | "from-line" | "reverse")
        | ("wc", "lines" | "clustered")
        | ("uniq", "adjacent" | "count" | "unique-only" | "ignore-case")
        | ("cut", "characters" | "bytes-attached")
        | ("paste", "serial" | "serial-delimiters")
        | ("grep", _)
        | ("sed", _)
        | ("tr", _)
        | ("rev", _)
        | ("pr", _)
        | ("nl", "number-width") => "@/input2",
        ("head", "bytes")
        | ("tail", "last-bytes")
        | ("wc", "bytes")
        | ("fold", _)
        | ("od", "hex-bytes" | "bounded")
        | ("hexdump", "canonical" | "bounded")
        | ("strings", _)
        | ("colrm", _) => "@/bytes",
        ("sort", "key-attached" | "numeric")
        | ("cut", "fields" | "suppress")
        | ("column", _)
        | ("rs", _)
        | ("tsort", _) => "@/table",
        ("sort", "merge") | ("comm", _) | ("join", _) | ("look", _) => "@/sorted",
        ("sort", _) | ("uniq", "duplicates") => "@/unordered",
        ("cat", _)
        | ("wc", "characters")
        | ("paste", "parallel" | "delimiter")
        | ("od", "characters")
        | ("hexdump", "byte-octal")
        | ("cksum", _)
        | ("md5", _)
        | ("sha256", _)
        | ("sha512", _)
        | ("unvis", _)
        | ("lam", _)
        | ("diff", _)
        | ("cmp", _)
        | ("bsdcat", _)
        | ("dd", _) => "@/input",
        _ => return None,
    })
}

fn wrapper_and_failure_cases(cases: &mut Vec<Case>, smoke: bool) {
    for &(tool, variant, script, has_mode) in &[
        (
            "cat",
            "prefix-environment",
            "MODE=fixture /bin/cat @/input > @/output",
            true,
        ),
        (
            "cat",
            "env-assignment",
            "env MODE=fixture /bin/cat @/input > @/output",
            true,
        ),
        (
            "cat",
            "env-ignore",
            "/usr/bin/env -i MODE=fixture /bin/cat @/input > @/output",
            true,
        ),
        (
            "cat",
            "env-path",
            "env -i PATH=/bin:/usr/bin MODE=fixture cat @/input > @/output",
            true,
        ),
        (
            "cat",
            "env-unset",
            "env -u UNUSED MODE=fixture cat @/input > @/output",
            true,
        ),
        (
            "cat",
            "command-default-path",
            "command -p cat @/input > @/output",
            false,
        ),
        (
            "cat",
            "nice-wrapper",
            "/usr/bin/nice -n 0 /bin/cat @/input > @/output",
            false,
        ),
        (
            "head",
            "qualified-stdin",
            "/usr/bin/head -n 1 < @/input > @/output",
            false,
        ),
        (
            "sed",
            "qualified-env",
            "env MODE=fixture /usr/bin/sed -n '1p' @/input > @/output",
            true,
        ),
        (
            "sort",
            "qualified-locale",
            "LC_ALL=C /usr/bin/sort @/input > @/output",
            false,
        ),
    ] {
        if smoke && !matches!(variant, "env-ignore" | "qualified-env") {
            continue;
        }
        let mut case = Case::new(
            format!("wrapper-{tool}-{variant}"),
            script,
            "complex",
            tool,
            variant,
            2,
        );
        case.writes("@/output");
        case.expects("read_files", "file_read", &["@/input"]);
        case.runtime_read = true;
        if has_mode {
            case.required_env_keys.push("MODE");
            case.required_effects.push("env_mutation");
        }
        if variant == "env-path" {
            case.required_env_keys.push("PATH");
        }
        if variant == "qualified-locale" {
            case.required_env_keys.push("LC_ALL");
            case.required_effects.push("env_mutation");
        }
        cases.push(case);
    }

    for &(tool, variant, script, status, intent, effect) in &[
        (
            "cat",
            "missing-input",
            "cat @/missing",
            1,
            "read_files",
            "file_read",
        ),
        (
            "grep",
            "no-match",
            "grep -F missing @/input",
            1,
            "read_files",
            "file_read",
        ),
        (
            "cmp",
            "different",
            "cmp -s @/input @/input2",
            1,
            "read_files",
            "file_read",
        ),
        (
            "diff",
            "different",
            "diff -u @/input @/input2",
            1,
            "read_files",
            "file_read",
        ),
        (
            "test",
            "missing-file",
            "test -e @/missing > @/output",
            1,
            "write_files",
            "file_write",
        ),
    ] {
        if smoke && variant != "no-match" {
            continue;
        }
        let mut case = Case::new(
            format!("failure-{tool}-{variant}"),
            script,
            "base",
            tool,
            variant,
            1,
        );
        case.exit = status;
        case.expects(intent, effect, &[]);
        if tool == "test" {
            case.writes("@/output");
            case.category = "open";
        }
        cases.push(case);
    }
}

fn app_failure_cases(cases: &mut Vec<Case>, smoke: bool) {
    // Deliberate application failures must be detected by exit status, then
    // recover through an explicit if branch. They are not filesystem-write
    // failures and never set the failed-mutation oracle.
    for &(tool, variant, command, expected_status, intent, effect) in &[
        (
            "curl",
            "http-404",
            "/usr/local/bin/curl --noproxy '*' -fsS --max-time 5 http://127.0.0.1:18080/missing",
            22,
            "network_receive",
            "network",
        ),
        (
            "wget",
            "unsupported-file-scheme",
            "/usr/local/bin/wget --no-proxy -q -O @/result file://@/input",
            1,
            "network_receive",
            "network",
        ),
        (
            "jq",
            "invalid-json",
            "/usr/local/bin/jq -r . @/invalid.json",
            5,
            "read_files",
            "file_read",
        ),
        (
            "rg",
            "no-match",
            "/usr/local/bin/rg -F impossible @/input",
            1,
            "external_command",
            "unknown",
        ),
        (
            "sqlite3",
            "invalid-query",
            "/usr/local/bin/sqlite3 :memory: 'SELECT absent FROM missing;'",
            1,
            "external_command",
            "unknown",
        ),
        (
            "git",
            "missing-object",
            "/usr/local/bin/git -C @/repo show HEAD:absent",
            128,
            "read_files",
            "file_read",
        ),
        (
            "zstd",
            "invalid-stream",
            "/usr/local/bin/zstd -q -d -c @/input",
            1,
            "read_files",
            "file_read",
        ),
    ] {
        if smoke && variant != "http-404" {
            continue;
        }
        let script = format!(
            "if {command}; then exit 9; else status=$?; test \"$status\" -eq {expected_status} || exit 8; fi; printf 'recovered\\n' > @/output"
        );
        let mut case = Case::new(
            format!("app-{tool}-{variant}"),
            &script,
            "app",
            tool,
            variant,
            3,
        );
        case.setup = format!("printf '{{invalid\\n' > @/invalid.json\n{GIT_SETUP}");
        case.expects(intent, effect, &[]);
        case.require_unknown = effect == "unknown";
        case.writes("@/output");
        if tool == "curl" {
            case.runtime_network = true;
            case.required_network_targets
                .push("http://127.0.0.1:18080/missing".into());
            case.required_ports.push(18080);
        }
        cases.push(case);
    }
}

fn native_shell_cases(cases: &mut Vec<Case>, smoke: bool) {
    for &(dialect, shell, label, variant, script, complexity, read) in &[
        (
            ShellDialect::Bash,
            "/usr/local/bin/bash",
            "bash",
            "native-array",
            "values=(alpha 'two words' ''); printf '<%s>\\n' \"${values[@]}\" > @/output",
            2,
            false,
        ),
        (
            ShellDialect::Bash,
            "/usr/local/bin/bash",
            "bash",
            "native-conditional",
            "if [[ -f @/input && -r @/input ]]; then printf 'regular\\n' > @/output; else exit 6; fi",
            3,
            false,
        ),
        (
            ShellDialect::Bash,
            "/usr/local/bin/bash",
            "bash",
            "native-readarray",
            "readarray -t lines < @/input2; printf '%s\\n' \"${lines[@]}\" > @/output",
            3,
            true,
        ),
        (
            ShellDialect::Zsh,
            "/usr/local/bin/zsh",
            "zsh",
            "native-array",
            "typeset -a values; values=(alpha 'two words' ''); printf '<%s>\\n' \"${values[@]}\" > @/output",
            2,
            false,
        ),
        (
            ShellDialect::Zsh,
            "/usr/local/bin/zsh",
            "zsh",
            "native-conditional",
            "if [[ -f @/input && -r @/input ]]; then print -r -- regular > @/output; else exit 6; fi",
            3,
            false,
        ),
        (
            ShellDialect::Zsh,
            "/usr/local/bin/zsh",
            "zsh",
            "native-read-loop",
            "while IFS= read -r line; do print -r -- \"$line\"; done < @/input2 > @/output",
            4,
            true,
        ),
    ] {
        if smoke && !matches!(variant, "native-array" | "native-conditional") {
            continue;
        }
        let mut case = Case::new(
            format!("builtin-{label}-{variant}"),
            script,
            "builtin",
            "printf",
            variant,
            complexity,
        );
        case.dialect = dialect;
        case.shell = shell;
        // Direct array assignment is valid shell syntax but outside the current
        // parser grammar. Preserve the fail-closed rejection as analysis-only;
        // functional bash/zsh -c app probes still execute arrays in the guest.
        if variant == "native-array" {
            case.static_only = true;
            case.rejected = true;
        } else {
            case.writes("@/output");
            case.runtime_read = read;
            if read {
                case.expects("read_files", "file_read", &["@/input2"]);
            }
        }
        cases.push(case);
    }
}
