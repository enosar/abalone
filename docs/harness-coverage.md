# Command coverage by userland

This table covers command names in the authored harness corpora and the shared
shell-builtin inventory. It describes test coverage, not a portability guarantee.

- **Partial**: selected runtime corpus forms/options are authored for that guest,
  including compound scripts and Linux's executable broken-prefix cases. This
  does not mean every branch, option, version or implementation was exercised.
  Some application probes only exercise help/version or error handling.
- **Full**: the complete documented CLI surface of the pinned implementation is
  exercised. **No command currently qualifies.**
- **Static only**: parser/intent/Cedar cases or the builtin dialect matrix exist,
  but no authored runtime command form is identified. Installation, dependency
  execution and harness infrastructure alone do not count as command coverage.
- **—**: no authored command coverage in that harness's inventories. This does
  not mean the binary is absent or that host-side tests cannot cover it.

The column labels identify the guest's default base userland. Packaged programs
retain their own implementations: GNU `gmake` or `wget` in FreeBSD does not become
BSD tooling. A shared command name also does not establish coverage of every
external/builtin variant. Control-flow grammar is tested within scripts, not
listed as separate commands; `[[`/`]]` remain listed as builtin-inventory syntax.

Sources: [Linux command/flag inventory](../tools/qemu-harness/COVERAGE.md),
[Linux app probes](../tools/qemu-harness/vm/generators/make_apps.py),
[FreeBSD authored corpus](../tools/qemu-harness/vm/driver/src/bin/freebsd_audit/corpus.rs),
and the [shared builtin inventory](../crates/abalone-intent/src/catalog/sources/shell_builtins.rs).
FreeBSD runtime forms include commands lowered from executable fixtures and
primary builtin fixtures such as `trap`; helpers used only by setup or the VM
launcher are not promoted to command coverage. Update the table when these
inventories change. Per-harness coverage pages retain option/probe details.

| Command | Linux / GNU-based userland | FreeBSD / BSD-based userland |
| --- | --- | --- |
| `.` | Partial | Partial |
| `7zz` | — | Partial |
| `:` | Partial | Partial |
| `[` | Partial | Partial |
| `[[` | Partial | Partial |
| `]]` | Static only | Partial |
| `alias` | Static only | Static only |
| `argocd` | Partial | — |
| `autoload` | Static only | Static only |
| `awk` | Partial | Partial |
| `base64` | Partial | — |
| `basename` | Partial | Partial |
| `bash` | Partial | Partial |
| `bfg` | Partial | — |
| `bg` | Static only | Static only |
| `bind` | Static only | Static only |
| `bindkey` | Static only | Static only |
| `break` | Static only | Partial |
| `bsdcat` | — | Partial |
| `buildah` | Partial | — |
| `builtin` | Static only | Static only |
| `bye` | Static only | Static only |
| `bzip2` | — | Partial |
| `caddy` | Partial | — |
| `caller` | Static only | Static only |
| `cat` | Partial | Partial |
| `cd` | Partial | Partial |
| `chdir` | Static only | Static only |
| `chmod` | Partial | Partial |
| `chown` | Static only | — |
| `cksum` | — | Partial |
| `cmake` | — | Partial |
| `cmp` | Partial | Partial |
| `col` | — | Partial |
| `colrm` | — | Partial |
| `column` | — | Partial |
| `comm` | Partial | Partial |
| `command` | Partial | Partial |
| `compadd` | Static only | Static only |
| `comparguments` | Static only | Static only |
| `compcall` | Static only | Static only |
| `compctl` | Static only | Static only |
| `compdescribe` | Static only | Static only |
| `compfiles` | Static only | Static only |
| `compgen` | Static only | Static only |
| `compgroups` | Static only | Static only |
| `complete` | Static only | Static only |
| `compopt` | Static only | Static only |
| `compquote` | Static only | Static only |
| `comptags` | Static only | Static only |
| `comptry` | Static only | Static only |
| `compvalues` | Static only | Static only |
| `continue` | Static only | Partial |
| `cp` | Partial | Partial |
| `crictl` | Partial | — |
| `crun` | Partial | — |
| `csplit` | — | Partial |
| `ctr` | Partial | — |
| `curl` | Static only | Partial |
| `cut` | Partial | Partial |
| `date` | — | Partial |
| `dd` | Partial | Partial |
| `declare` | Static only | Static only |
| `diff` | Partial | Partial |
| `dig` | Static only | — |
| `dirname` | Partial | Partial |
| `dirs` | Static only | Static only |
| `disable` | Static only | Static only |
| `disown` | Static only | Static only |
| `docker` | Partial | — |
| `docker-compose` | Partial | — |
| `du` | — | Partial |
| `echo` | Partial | Partial |
| `echotc` | Static only | Static only |
| `echoti` | Static only | Static only |
| `eksctl` | Partial | — |
| `emulate` | Static only | Static only |
| `enable` | Static only | Static only |
| `env` | Partial | Partial |
| `eval` | Partial | Partial |
| `exec` | Partial | Partial |
| `exit` | Partial | Partial |
| `expand` | — | Partial |
| `export` | Partial | Partial |
| `expr` | — | Partial |
| `fail2ban-client` | Partial | — |
| `false` | Partial | Partial |
| `fc` | Static only | Static only |
| `fd` | — | Partial |
| `fg` | Static only | Static only |
| `file` | — | Partial |
| `find` | Partial | Partial |
| `firewall-cmd` | Partial | — |
| `float` | Static only | Static only |
| `flux` | Partial | — |
| `fmt` | — | Partial |
| `fold` | Partial | Partial |
| `functions` | Static only | Static only |
| `getcap` | Static only | Static only |
| `getconf` | — | Partial |
| `getln` | Static only | Static only |
| `getopt` | — | Partial |
| `getopts` | Static only | Partial |
| `git` | Static only | Partial |
| `git-filter-repo` | Partial | — |
| `gmake` | — | Partial |
| `grep` | Partial | Partial |
| `gzip` | Partial | Partial |
| `haproxy` | Partial | — |
| `hash` | Static only | Partial |
| `head` | Partial | Partial |
| `helm` | Partial | — |
| `helmfile` | Partial | — |
| `help` | Static only | Static only |
| `hexdump` | — | Partial |
| `hg` | Static only | — |
| `history` | Static only | Static only |
| `host` | Static only | — |
| `http` | Static only | — |
| `id` | — | Partial |
| `install` | Partial | Partial |
| `integer` | Static only | Static only |
| `ip6tables` | Partial | — |
| `iptables` | Partial | — |
| `istioctl` | Partial | — |
| `jobs` | Static only | Static only |
| `join` | Partial | Partial |
| `jot` | — | Partial |
| `jq` | — | Partial |
| `k3d` | Partial | — |
| `k3s` | Partial | — |
| `k9s` | Partial | — |
| `kill` | Partial | Static only |
| `kind` | Partial | — |
| `ko` | Partial | — |
| `kubectl` | Partial | — |
| `kubectx` | Partial | — |
| `kubens` | Partial | — |
| `kubeseal` | Partial | — |
| `kustomize` | Partial | — |
| `lam` | — | Partial |
| `let` | Partial | Static only |
| `limit` | Static only | Static only |
| `linkerd` | Partial | — |
| `ln` | Partial | Partial |
| `local` | Partial | Static only |
| `locale` | — | Partial |
| `log` | Static only | Static only |
| `logout` | Static only | Static only |
| `look` | — | Partial |
| `ls` | Partial | Partial |
| `lua54` | — | Partial |
| `mapfile` | Partial | Static only |
| `masscan` | Partial | — |
| `md5` | — | Partial |
| `minikube` | Partial | — |
| `mkdir` | Partial | Partial |
| `mkfifo` | Partial | Partial |
| `mktemp` | Partial | — |
| `mosh` | Partial | — |
| `mount` | Static only | — |
| `mv` | Partial | Partial |
| `nc` | Partial | — |
| `ncat` | Partial | — |
| `nerdctl` | Partial | — |
| `netcat` | Partial | — |
| `newgrp` | Static only | Static only |
| `nft` | Partial | — |
| `nginx` | Partial | — |
| `nice` | Partial | Partial |
| `ninja` | — | Partial |
| `nl` | Partial | Partial |
| `nmap` | Partial | — |
| `node` | Static only | — |
| `nslookup` | Static only | — |
| `od` | Partial | Partial |
| `openssl` | Static only | — |
| `paste` | Partial | Partial |
| `perl` | — | Partial |
| `podman` | Partial | — |
| `podman-compose` | Partial | — |
| `popd` | Partial | Static only |
| `pr` | — | Partial |
| `print` | Static only | Partial |
| `printenv` | Partial | Partial |
| `printf` | Partial | Partial |
| `pushd` | Partial | Static only |
| `pushln` | Static only | Static only |
| `pv` | — | Partial |
| `pwd` | Partial | Partial |
| `python3.11` | — | Partial |
| `qemu-img` | Partial | — |
| `r` | Static only | Static only |
| `rclone` | Partial | — |
| `read` | Partial | Partial |
| `readarray` | Partial | Partial |
| `readlink` | Partial | Partial |
| `readonly` | Static only | Partial |
| `realpath` | Partial | Partial |
| `reboot` | Static only | — |
| `rehash` | Static only | Static only |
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
| `sched` | Static only | Static only |
| `scp` | Partial | — |
| `sed` | Partial | Partial |
| `seq` | Partial | Partial |
| `set` | Partial | Partial |
| `setcap` | Static only | Static only |
| `setopt` | Static only | Static only |
| `sftp` | Partial | — |
| `sh` | Partial | — |
| `sha256` | — | Partial |
| `sha256sum` | Partial | — |
| `sha512` | — | Partial |
| `shift` | Partial | Partial |
| `shopt` | Partial | Static only |
| `shutdown` | Static only | — |
| `skaffold` | Partial | — |
| `skopeo` | Partial | — |
| `sleep` | Partial | — |
| `socat` | Partial | Partial |
| `sort` | Partial | Partial |
| `source` | Partial | Static only |
| `split` | Partial | Partial |
| `sqlite3` | — | Partial |
| `ssh` | Partial | — |
| `ssh-copy-id` | Partial | — |
| `ssh-keyscan` | Partial | — |
| `stat` | Partial | Partial |
| `stern` | Partial | — |
| `strings` | — | Partial |
| `su` | Static only | — |
| `sudo` | Static only | — |
| `suspend` | Static only | Static only |
| `svn` | Static only | — |
| `tac` | Partial | — |
| `tail` | Partial | Partial |
| `tar` | Partial | Partial |
| `tee` | Partial | Partial |
| `test` | Partial | Partial |
| `tilt` | Partial | — |
| `timeout` | Partial | — |
| `times` | Static only | Static only |
| `touch` | Partial | Partial |
| `tr` | Partial | Partial |
| `traefik` | Partial | — |
| `trap` | Partial | Partial |
| `tree` | — | Partial |
| `true` | Partial | Partial |
| `truncate` | Partial | Partial |
| `tsort` | — | Partial |
| `ttyctl` | Static only | Static only |
| `type` | Partial | Partial |
| `typeset` | Static only | Static only |
| `ufw` | Partial | — |
| `ulimit` | Partial | Static only |
| `umask` | Partial | Partial |
| `umount` | Static only | — |
| `unalias` | Static only | Static only |
| `uname` | — | Partial |
| `unexpand` | — | Partial |
| `unfunction` | Static only | Static only |
| `unhash` | Static only | Static only |
| `uniq` | Partial | Partial |
| `unlimit` | Static only | Static only |
| `unlink` | Partial | — |
| `unset` | Static only | Partial |
| `unsetopt` | Static only | Static only |
| `unvis` | — | Partial |
| `unzip` | — | Partial |
| `vared` | Static only | Static only |
| `velero` | Partial | — |
| `virsh` | Partial | — |
| `virt-install` | Partial | — |
| `vis` | — | Partial |
| `wait` | Partial | Partial |
| `wc` | Partial | Partial |
| `wget` | Static only | Partial |
| `whence` | Static only | Static only |
| `where` | Static only | Static only |
| `which` | Static only | Static only |
| `xargs` | Partial | Partial |
| `xz` | — | Partial |
| `yes` | Static only | — |
| `yq` | — | Partial |
| `zcompile` | Static only | Static only |
| `zformat` | Static only | Static only |
| `zftp` | Static only | Static only |
| `zip` | — | Partial |
| `zle` | Static only | Static only |
| `zmodload` | Static only | Static only |
| `zparseopts` | Static only | Static only |
| `zprof` | Static only | Static only |
| `zpty` | Static only | Static only |
| `zregexparse` | Static only | Static only |
| `zsh` | — | Partial |
| `zsocket` | Static only | Static only |
| `zstd` | — | Partial |
| `zstyle` | Static only | Static only |
| `ztcp` | Static only | Static only |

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
