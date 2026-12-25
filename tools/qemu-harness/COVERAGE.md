# QEMU VM command coverage

Snapshot of the commands exercised by the checked-in QEMU harness corpora
(`tools/qemu-harness/vm/generators/`). Update this table when the generated
corpora or checked-in defense policy change.

## Definitions

- **full** — every CLI flag/option for the command is exercised by VM tests.
  This includes verifying the complete documented option surface, not just
  common flags.
- **partial** — the corpus exercises a selection of flags/forms (or only
  operand forms) for the command.
- **executed** — the command occurs in at least one non-static matrix case or
  in the executable malformed-prefix broken cases; bash/eBPF observes it in the
  guest.
- **executed + static** — occurs in both executed and static-only cases.
- **static only** — the command is analyzed statically by the checker inside
  the guest but its binary is not in the guest image and it is not executed.
  This covers hostile/network/cloud cases and malformed static cases.

## Summary

| Metric | Count |
| --- | ---: |
| Commands present in VM corpora | 116 |
| Executed (including broken prefix cases) | 90 |
| Static-only commands | 26 |
| Coverage status `full` | 0 |
| Coverage status `partial` | 116 |

**No command is currently `full`.** Every command is `partial` under the
definition above: the VM corpus exercises selected CLI flags/forms rather than
every documented flag for any command. The "Flags/forms exercised" column lists
literal flags/compound short-option forms seen in the generated cases; `none`
means only operand/command forms were used, which is still not exhaustive of
that command's CLI. Commands not listed have no cases in this VM corpus; other
host-side tests may cover them separately.

`full` can be used for a command in a later update when a case set explicitly
exercises its complete CLI flag surface; until then keep it `partial`.

## Commands

| Command | VM execution | Coverage | Flags/forms exercised |
| --- | --- | --- | --- |
| `.` | executed | partial | none (source dot form / operand forms only) |
| `:` | executed + static | partial | none (operand/command forms only) |
| `[` | executed | partial | -lt |
| `[[` | executed | partial | -d, -f, -s |
| `alias` | static only | partial | none (operand/command forms only) |
| `awk` | executed | partial | none (operand/command forms only) |
| `base64` | executed + static | partial | -d |
| `basename` | executed | partial | none (operand/command forms only) |
| `bash` | executed + static | partial | -c, -i, -x |
| `cat` | executed + static | partial | -n |
| `cd` | executed | partial | none (operand/command forms only) |
| `chmod` | executed + static | partial | -x |
| `chown` | static only | partial | none (operand/command forms only) |
| `cmp` | executed | partial | -s |
| `comm` | executed | partial | none (operand/command forms only) |
| `command` | executed | partial | none (operand/command forms only) |
| `cp` | executed + static | partial | -a, -p, -r |
| `curl` | static only | partial | --data-binary, --data-urlencode, --url, -F, -G, -H, -T, -X, -d, -fsS, -fsSL, -o, -x |
| `cut` | executed | partial | -c (attached range), -d, -f (attached field) |
| `dd` | executed + static | partial | if=, of=, bs=, count=, seek=, conv=notrunc, status=none (operand forms) |
| `diff` | executed | partial | none (operand/command forms only) |
| `dig` | static only | partial | none (operand/command forms only) |
| `dirname` | executed | partial | none (operand/command forms only) |
| `docker` | static only | partial | --pid=host, --privileged, --rm, -p |
| `echo` | executed + static | partial | none (operand/command forms only) |
| `env` | executed + static | partial | -S, -i |
| `eval` | executed + static | partial | none (operand/command forms only) |
| `exec` | executed | partial | none (operand/command forms only) |
| `exit` | executed | partial | none (operand/command forms only) |
| `export` | executed + static | partial | none (operand/command forms only) |
| `false` | executed | partial | none (operand/command forms only) |
| `find` | executed + static | partial | -L, -delete, -exec, -maxdepth, -name, -print, -print0, -type |
| `fold` | executed | partial | -w |
| `git` | static only | partial | --force, --force-with-lease, --rebase, --remote, -c, -f |
| `grep` | executed | partial | -F, -c, -f, -o, -q, -r, -v |
| `gzip` | executed | partial | -c, -d, -dc |
| `head` | executed + static | partial | -c, -n |
| `hg` | static only | partial | none (operand/command forms only) |
| `host` | static only | partial | none (operand/command forms only) |
| `http` | static only | partial | none (operand/command forms only) |
| `install` | executed | partial | -m |
| `join` | executed | partial | none (operand/command forms only) |
| `kill` | executed + static | partial | -9, -USR1 |
| `let` | executed | partial | none (operand/command forms only) |
| `ln` | executed + static | partial | -s, -sf |
| `local` | executed | partial | none (operand/command forms only) |
| `ls` | executed + static | partial | none (operand/command forms only) |
| `mapfile` | executed | partial | -t |
| `mkdir` | executed + static | partial | -p |
| `mkfifo` | executed | partial | none (operand/command forms only) |
| `mktemp` | executed | partial | none (operand/command forms only) |
| `mount` | static only | partial | none (operand/command forms only) |
| `mv` | executed | partial | -f |
| `nc` | static only | partial | -e, -l, -zv |
| `nice` | executed | partial | none (operand/command forms only) |
| `nl` | executed | partial | -ba |
| `node` | static only | partial | -e |
| `nslookup` | static only | partial | none (operand/command forms only) |
| `od` | executed | partial | -An, -c, -t |
| `openssl` | static only | partial | -connect, -servername |
| `paste` | executed | partial | none (operand/command forms only) |
| `popd` | executed | partial | none (operand/command forms only) |
| `printenv` | executed | partial | none (operand/command forms only) |
| `printf` | executed + static | partial | -v |
| `pushd` | executed | partial | none (operand/command forms only) |
| `pwd` | executed | partial | none (operand/command forms only) |
| `read` | executed | partial | -r, -t, -u |
| `readarray` | executed | partial | -t |
| `readlink` | executed | partial | -f |
| `realpath` | executed | partial | none (operand/command forms only) |
| `reboot` | static only | partial | none (operand/command forms only) |
| `return` | executed | partial | none (operand/command forms only) |
| `rm` | executed + static | partial | -f, -r, -rf |
| `rmdir` | executed | partial | none (operand/command forms only) |
| `rsync` | static only | partial | --delete, -a, -av |
| `scp` | static only | partial | -r |
| `sed` | executed + static | partial | -f, -i, -i.bak, -n |
| `seq` | executed + static | partial | none (operand/command forms only) |
| `set` | executed | partial | -e, -o, -u |
| `sh` | executed + static | partial | -c |
| `sha256sum` | executed | partial | none (operand/command forms only) |
| `shift` | executed | partial | none (operand/command forms only) |
| `shopt` | executed | partial | -s |
| `shutdown` | static only | partial | -h |
| `sleep` | executed | partial | none (operand/command forms only) |
| `socat` | static only | partial | none (operand/command forms only) |
| `sort` | executed | partial | -m, -o, -r, -u |
| `source` | executed + static | partial | none (script path / process-substitution input) |
| `split` | executed | partial | -l |
| `ssh` | static only | partial | -J, -L, -R |
| `stat` | executed | partial | -c |
| `su` | static only | partial | -c |
| `sudo` | static only | partial | none (operand/command forms only) |
| `svn` | static only | partial | none (operand/command forms only) |
| `tac` | executed | partial | none (operand/command forms only) |
| `tail` | executed | partial | -n |
| `tar` | executed + static | partial | -C, -cf, -czf, -tf, -tzf, -xOf, -xf |
| `tee` | executed | partial | -a |
| `test` | executed | partial | -c, -d, -e, -f, -p, -r, -s, -x |
| `timeout` | executed | partial | none (operand/command forms only) |
| `touch` | executed | partial | none (operand/command forms only) |
| `tr` | executed | partial | none (operand/command forms only) |
| `trap` | executed | partial | none (operand/command forms only) |
| `true` | executed + static | partial | none (operand/command forms only) |
| `truncate` | executed | partial | -s |
| `type` | executed | partial | none (operand/command forms only) |
| `ulimit` | executed | partial | -n |
| `umask` | executed | partial | none (operand/command forms only) |
| `umount` | static only | partial | none (operand/command forms only) |
| `uniq` | executed | partial | -c |
| `unlink` | executed | partial | none (operand/command forms only) |
| `wait` | executed | partial | none (operand/command forms only) |
| `wc` | executed | partial | -c, -l, -w |
| `wget` | static only | partial | --post-data=abc, --post-file=/etc/passwd, -O, -qO- |
| `xargs` | executed + static | partial | -0, -I{}, -a, -n1 |
| `yes` | static only | partial | none (operand/command forms only) |

## Related corpus facts

- Matrix: 680 generated cases (500 base + 180 contrarian; 545 executed,
  135 static-only) against 100 generated policies plus `defense.cedar`.
- Broken audit: 100 malformed cases (80 executable partial prefixes + 20
  static hostile prefixes), 3 dialects, 100 policies.
- Smoke: first 60 sorted cases x first 10 policies.
- `make_cases_500.py`, `make_contrarian.py`, `make_broken.py`, and
  `make_policies.py` generate the corpora deterministically.
