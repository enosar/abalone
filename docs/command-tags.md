# Command Tags

`abalone` attaches a bounded set of primary-purpose **command tags** to
cataloged commands. Tags bundle tools by role so Cedar policies can allow or
deny whole classes of tools without listing every command name.

Tags are exposed in four places:

- `CatalogEntry.tags` (`abalone::catalog::CommandTagSet`) for catalog lookups.
- `CommandIntent::tags()` / `tag_names()` for lowered Intent IR.
- `CommandEvaluation.tags` from `Abalone::evaluate`.
- `context.tags` (Cedar string set) in `Action::"execute"` checks.

Tags describe what kind of tool a command is; they do not replace operational
evidence. Use `context.intents`, `context.effects`, paths, domains, IP
addresses, and ports to restrict specific behavior (for example network
operations even on an untagged tool).

## Classification rules

- The vocabulary has **31 stable tags** (`CommandTag::ALL`). Each cataloged
  command carries one to three primary-purpose tags; overlapping multi-purpose
  tools may carry up to three curated tags plus any tags reserved by an outer
  wrapper.
- Curated primary-purpose tags are assigned first. Operational tags derived from
  the command's catalog intents (`file_operations`, `network`, `dns`,
  `process_management`) and `shell_builtins` fill remaining slots.
- Programming-language shells (`sh`, `bash`, `zsh`, `ash`, `dash`, `ksh`, `csh`,
  `tcsh`, `hush`) use the single `programming_language_shells` tag.
- Shell built-ins carry `shell_builtins`. Uncataloged coreutils/BusyBox/shared
  commands with no more specific tag fall back to `utilities`.
- Every external command with an explicit catalog specification has curated
  primary-purpose tags; this is enforced by catalog tests.

### Wrappers and uncataloged commands

- `CommandIntent::tags()` returns the union of the wrapper chain and
  `delegated_program` tags (for example `busybox uuencode`,
  `busybox busybox base64`, `env busybox uuencode`, and `env openssl`), so
  recognized wrappers cannot bypass a tag denylist for the delegated tool.
- Unrecognized BusyBox applets are treated as unmodeled external commands
  (`ExternalCommand` + `Unknown`, no delegated catalog tags).
- `busybox --install ...` (including `env busybox --install ...`) preserves its
  installer flags/destination while recording a write for the destination
  directory (`.` when omitted):
  - `env busybox --install` and `env busybox <unknown>` retain
    `delegated_program = busybox`.
  - Installer mode makes `WriteFiles` primary and consumes only optional `-s`
    before the literal destination (including dash-prefixed directories).
  - A delegated applet argument named `--install` is not installer mode.
- Unresolved `env -S`/ambiguous wrapper forms conservatively lower to
  `ArbitraryExec` and may not carry delegated tags; deny
  unknown/arbitrary-exec usage separately.
- Commands outside the catalog have no tags and also emit `Effect::Unknown`
  (`context.has_unknown`). Deny unknown analysis separately when needed.

## Tag vocabulary

| Tag (`context.tags` string) | Primary purpose | Examples |
| --- | --- | --- |
| `file_operations` | Read/write/modify/delete files | `cp`, `mv`, `rm`, `cat`, `ls`, `find`, `chmod`, `sed` |
| `filesystem` | Filesystems, disks, mounts, and paths | `mount`, `df`, `mkfs`, `fsck`, `fdisk`, `mkdir`, `stat` |
| `text_processing` | Inspect, transform, compare, or edit text | `grep`, `sed`, `awk`, `sort`, `uniq`, `diff`, `head`, `vi` |
| `archives_compression` | Archives and compression codecs | `tar`, `gzip`, `zip`, `unzip`, `xz`, `cpio`, `zstd` |
| `encoding` | Encoding/decoding and character conversion | `base64`, `base32`, `basenc`, `uuencode`, `uudecode`, `iconv`, `openssl`, `gpg`, `age` |
| `cryptography` | Encryption, signing, certificates, and keys | `openssl`, `gpg`, `age`, `ssh-keygen`, `mkcert`, `certbot`, `sops` |
| `hashing` | Checksums and cryptographic digests | `sha256sum`, `md5sum`, `sha1sum`, `b2sum`, `cksum`, `rmd160` |
| `parsers` | Interpret or parse structured languages/text | `awk`, `sed`, `grep`, `lex`, `yacc`, `m4`, `dtc`, `indent` |
| `development` | Developer tooling, build/test/package workflows | `git`, `make`, `cargo`, `npm`, `pytest`, `eslint`, `rustup` |
| `programming_languages` | Language runtimes, compilers, and REPLs | `gcc`, `clang`, `rustc`, `node`, `python`, `deno`, `bun`, `tsc` |
| `programming_language_shells` | Shell languages/interpreters | `sh`, `bash`, `zsh`, `ash`, `dash`, `ksh`, `csh`, `tcsh`, `hush` |
| `build_tools` | Build systems, bundlers, compilers, and caches | `make`, `gmake`, `bmake`, `cargo`, `esbuild`, `vite`, `webpack`, `maturin` |
| `package_management` | Package/dependency managers and version managers | `apt`, `dpkg`, `rpm`, `pip`, `uv`, `poetry`, `npm`, `pnpm`, `cargo` |
| `version_control` | Version control and code hosting tools | `git`, `gh`, `glab`, `hg`, `svn`, `jj`, `fossil`, `pre-commit` |
| `utilities` | General-purpose shell/core utilities | `ls`, `cat`, `echo`, `cp`, `rm`, `date`, `sleep`, `seq`, `xargs`, `timeout` |
| `shell_builtins` | Shell built-in commands | `cd`, `echo`, `exit`, `export`, `read`, `set`, `trap`, `test`, `mapfile` |
| `network` | Network-capable tools and clients | `curl`, `wget`, `ssh`, `nc`, `ping`, `dig`, `nmap` |
| `dns` | Name resolution and DNS tools | `dig`, `host`, `nslookup`, `dog`, `drill`, `whois`, `getent` |
| `remote_access` | Remote login, tunnels, and remote file access | `ssh`, `scp`, `sftp`, `mosh`, `telnet`, `ssh-agent`, `openvpn` |
| `transfers` | File/URL transfer and synchronization | `curl`, `wget`, `http`, `https`, `aria2c`, `rsync`, `rclone`, `tftp` |
| `http` | HTTP clients and servers | `curl`, `wget`, `http`, `https`, `xh`, `fetch`, `caddy`, `nginx` |
| `security` | Security scanners, firewalls, and auditing tools | `nmap`, `gitleaks`, `bandit`, `checkov`, `tfsec`, `iptables`, `ufw` |
| `secrets` | Secret stores and secret handling | `vault`, `ansible-vault`, `sops`, `age`, `aws-vault`, `gitleaks` |
| `containers` | Container runtimes, images, and engines | `docker`, `podman`, `buildah`, `skopeo`, `nerdctl`, `runc`, `k3s` |
| `orchestration` | Cluster and workload orchestration | `kubectl`, `helm`, `kustomize`, `argocd`, `flux`, `kind`, `minikube` |
| `cloud_iac` | Cloud CLIs and infrastructure as code | `aws`, `gcloud`, `az`, `terraform`, `tofu`, `pulumi`, `sam`, `cdk`, `vercel` |
| `deployment` | Deployment and configuration automation | `ansible`, `ansible-playbook`, `chef`, `puppet`, `packer`, `argocd`, `flux` |
| `virtualization` | Virtual machines and hypervisors | `qemu-img`, `qemu-system-x86_64`, `vagrant`, `vboxmanage`, `virsh`, `lxc` |
| `process_management` | Process control, jobs, signals, and schedulers | `kill`, `pkill`, `nohup`, `nice`, `cron`, `at`, `setsid` |
| `system_administration` | System, user, permission, and service administration | `sudo`, `su`, `passwd`, `chmod`, `sysctl`, `init`, `reboot` |
| `monitoring` | Monitoring, diagnostics, packet capture, and logs | `ps`, `top`, `free`, `vmstat`, `lsof`, `ss`, `tcpdump`, `dmesg`, `watch` |

## Cedar tag denylists

`context.tags` is a Cedar string set containing the canonical tag names above
(for wrappers, the union of wrapper and delegated-program tags). Cedar `forbid`
policies override permits, so denying tags rejects matching tools even under a
broad `permit`:

```cedar
permit(principal, action == Abalone::Action::"execute", resource);

forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.tags.contains("cryptography") ||
    context.tags.contains("encoding")
};
```

`openssl` carries both `cryptography` and `encoding`, so either check denies it;
`base64` carries `encoding`; `bash` carries `programming_language_shells`;
`busybox uuencode` and `env openssl` retain the delegated tool's tags. A
separate `forbid` on `context.has_unknown` remains recommended for uncataloged
tools.
