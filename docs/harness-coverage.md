# Native command coverage by userland

Only real commands exercised by **runtime test cases inside the VMs** belong in
this comparison. Parser/catalog-only cases, the static builtin dialect matrix,
fixture shims/mocks and names appearing only in an unexecuted script branch do
not count. Boot/setup/launcher tools and incidental dependencies are not counted
as independently tested commands.

- **Partial**: selected native binary or real shell-builtin runtime probes, not
  every flag, operand, version or implementation. Help/version and deliberate
  error-path probes count only as that limited coverage of the real program.
- **Full**: the complete documented CLI surface of the pinned implementation is
  exercised. **No command currently qualifies.**
- **—**: no qualifying native command-subject coverage in that harness. Static
  analysis or merely installing a package does not change this status.

Linux entries describe the real runtime probes in the checked-in corpus and
pinned guest image, not a new retained-run attestation from this documentation
update. The separate PATH-hijack probes that manufacture `bin/ls`, `bin/cat` and
`bin/echo` are excluded; genuine native probes of those names still count.
FreeBSD external targets are additionally matched to successful native exec
paths in their own recorded cases; dedicated builtin subjects have matching
recorded case outcomes. Neither list is derived from static builtin names or
all executables appearing in a trace.

The columns identify each guest's base userland, not every program's ancestry:
GNU `gmake` or `wget` installed in FreeBSD is still the same upstream application,
not a BSD reimplementation. A command-name row does not imply that every
external/builtin variant was exercised.

Sources: [Linux runtime corpus and probe definitions](../tools/qemu-harness/vm/generators/),
[Linux guest tool/image construction](../tools/qemu-harness/nix/package.nix),
[FreeBSD case targets](../tools/qemu-harness/vm/driver/src/bin/freebsd_audit/corpus.rs)
and [recorded FreeBSD native verification](../tools/freebsd-harness/README.md#implementation-and-verification).
The per-harness coverage pages also document analysis-only inventories; those
inventories are not native execution coverage for this table.

| Command | Linux / GNU-based userland | FreeBSD / BSD-based userland |
| --- | --- | --- |
| `.` | Partial | Partial |
| `7zz` | — | Partial |
| `:` | Partial | Partial |
| `[` | Partial | Partial |
| `argocd` | Partial | — |
| `awk` | Partial | Partial |
| `base64` | Partial | — |
| `basename` | Partial | Partial |
| `bash` | Partial | Partial |
| `bfg` | Partial | — |
| `break` | — | Partial |
| `bsdcat` | — | Partial |
| `buildah` | Partial | — |
| `bzip2` | — | Partial |
| `caddy` | Partial | — |
| `cat` | Partial | Partial |
| `cd` | Partial | Partial |
| `chmod` | Partial | Partial |
| `cksum` | — | Partial |
| `cmake` | — | Partial |
| `cmp` | Partial | Partial |
| `col` | — | Partial |
| `colrm` | — | Partial |
| `column` | — | Partial |
| `comm` | Partial | Partial |
| `command` | Partial | Partial |
| `continue` | — | Partial |
| `cp` | Partial | Partial |
| `crictl` | Partial | — |
| `crun` | Partial | — |
| `csplit` | — | Partial |
| `ctr` | Partial | — |
| `curl` | — | Partial |
| `cut` | Partial | Partial |
| `date` | — | Partial |
| `dd` | Partial | Partial |
| `diff` | Partial | Partial |
| `dirname` | Partial | Partial |
| `docker` | Partial | — |
| `docker-compose` | Partial | — |
| `du` | — | Partial |
| `echo` | Partial | Partial |
| `eksctl` | Partial | — |
| `env` | Partial | — |
| `eval` | Partial | Partial |
| `exec` | Partial | Partial |
| `exit` | Partial | — |
| `expand` | — | Partial |
| `export` | Partial | Partial |
| `expr` | — | Partial |
| `fail2ban-client` | Partial | — |
| `false` | Partial | Partial |
| `fd` | — | Partial |
| `file` | — | Partial |
| `find` | Partial | Partial |
| `firewall-cmd` | Partial | — |
| `flux` | Partial | — |
| `fmt` | — | Partial |
| `fold` | Partial | Partial |
| `getconf` | — | Partial |
| `getopt` | — | Partial |
| `getopts` | — | Partial |
| `git` | — | Partial |
| `git-filter-repo` | Partial | — |
| `gmake` | — | Partial |
| `grep` | Partial | Partial |
| `gzip` | Partial | Partial |
| `haproxy` | Partial | — |
| `hash` | — | Partial |
| `head` | Partial | Partial |
| `helm` | Partial | — |
| `helmfile` | Partial | — |
| `hexdump` | — | Partial |
| `id` | — | Partial |
| `install` | Partial | Partial |
| `ip6tables` | Partial | — |
| `iptables` | Partial | — |
| `istioctl` | Partial | — |
| `join` | Partial | Partial |
| `jot` | — | Partial |
| `jq` | — | Partial |
| `k3d` | Partial | — |
| `k3s` | Partial | — |
| `k9s` | Partial | — |
| `kill` | Partial | — |
| `kind` | Partial | — |
| `ko` | Partial | — |
| `kubectl` | Partial | — |
| `kubectx` | Partial | — |
| `kubens` | Partial | — |
| `kubeseal` | Partial | — |
| `kustomize` | Partial | — |
| `lam` | — | Partial |
| `let` | Partial | — |
| `linkerd` | Partial | — |
| `ln` | Partial | Partial |
| `local` | Partial | — |
| `locale` | — | Partial |
| `look` | — | Partial |
| `ls` | Partial | Partial |
| `lua54` | — | Partial |
| `mapfile` | Partial | — |
| `masscan` | Partial | — |
| `md5` | — | Partial |
| `minikube` | Partial | — |
| `mkdir` | Partial | Partial |
| `mkfifo` | Partial | Partial |
| `mktemp` | Partial | — |
| `mosh` | Partial | — |
| `mv` | Partial | Partial |
| `nc` | Partial | — |
| `ncat` | Partial | — |
| `nerdctl` | Partial | — |
| `netcat` | Partial | — |
| `nft` | Partial | — |
| `nginx` | Partial | — |
| `nice` | Partial | — |
| `ninja` | — | Partial |
| `nl` | Partial | Partial |
| `nmap` | Partial | — |
| `od` | Partial | Partial |
| `paste` | Partial | Partial |
| `perl` | — | Partial |
| `podman` | Partial | — |
| `podman-compose` | Partial | — |
| `popd` | Partial | — |
| `pr` | — | Partial |
| `printenv` | Partial | Partial |
| `printf` | Partial | Partial |
| `pushd` | Partial | — |
| `pv` | — | Partial |
| `pwd` | Partial | Partial |
| `python3.11` | — | Partial |
| `qemu-img` | Partial | — |
| `rclone` | Partial | — |
| `read` | Partial | Partial |
| `readarray` | Partial | — |
| `readlink` | Partial | Partial |
| `readonly` | — | Partial |
| `realpath` | Partial | Partial |
| `return` | Partial | Partial |
| `rev` | — | Partial |
| `rg` | — | Partial |
| `rm` | Partial | Partial |
| `rmdir` | Partial | Partial |
| `rs` | — | Partial |
| `rsync` | Partial | Partial |
| `ruby` | — | Partial |
| `runc` | Partial | — |
| `rustscan` | Partial | — |
| `scp` | Partial | — |
| `sed` | Partial | Partial |
| `seq` | Partial | Partial |
| `set` | Partial | Partial |
| `sftp` | Partial | — |
| `sh` | Partial | — |
| `sha256` | — | Partial |
| `sha256sum` | Partial | — |
| `sha512` | — | Partial |
| `shift` | Partial | Partial |
| `shopt` | Partial | — |
| `skaffold` | Partial | — |
| `skopeo` | Partial | — |
| `sleep` | Partial | — |
| `socat` | Partial | Partial |
| `sort` | Partial | Partial |
| `source` | Partial | — |
| `split` | Partial | Partial |
| `sqlite3` | — | Partial |
| `ssh` | Partial | — |
| `ssh-copy-id` | Partial | — |
| `ssh-keyscan` | Partial | — |
| `stat` | Partial | Partial |
| `stern` | Partial | — |
| `strings` | — | Partial |
| `tac` | Partial | — |
| `tail` | Partial | Partial |
| `tar` | Partial | Partial |
| `tee` | Partial | Partial |
| `test` | Partial | Partial |
| `tilt` | Partial | — |
| `timeout` | Partial | — |
| `touch` | Partial | Partial |
| `tr` | Partial | Partial |
| `traefik` | Partial | — |
| `trap` | Partial | Partial |
| `tree` | — | Partial |
| `true` | Partial | Partial |
| `truncate` | Partial | Partial |
| `tsort` | — | Partial |
| `type` | Partial | Partial |
| `ufw` | Partial | — |
| `ulimit` | Partial | — |
| `umask` | Partial | Partial |
| `uname` | — | Partial |
| `unexpand` | — | Partial |
| `uniq` | Partial | Partial |
| `unlink` | Partial | — |
| `unset` | — | Partial |
| `unvis` | — | Partial |
| `unzip` | — | Partial |
| `velero` | Partial | — |
| `virsh` | Partial | — |
| `virt-install` | Partial | — |
| `vis` | — | Partial |
| `wait` | Partial | Partial |
| `wc` | Partial | Partial |
| `wget` | — | Partial |
| `xargs` | Partial | Partial |
| `xz` | — | Partial |
| `yq` | — | Partial |
| `zip` | — | Partial |
| `zsh` | — | Partial |
| `zstd` | — | Partial |

## macOS coverage disclaimer

**Abalone can run on macOS.** What is missing here is native macOS/Darwin
userland validation, not the ability to run the checker.

**[INFERENCE] We assume many of Apple's BSD-derived base utilities are similar
to FreeBSD's and generally closer to them than to GNU counterparts.** However,
macOS-specific differences are not accounted for by these harnesses, so we
cannot guarantee that FreeBSD-tested command behavior or analysis matches macOS.

Apple-specific versions, patches, flags, shells, filesystem behavior and Darwin
syscalls still need native validation. Homebrew/MacPorts or PATH overrides may
select GNU or other implementations instead. Neither a passing FreeBSD probe
nor selecting Abalone's BSD environment hint provides a macOS guarantee; the
FreeBSD DTrace program is not a macOS tracing implementation.
