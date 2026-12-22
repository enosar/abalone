# Top 250 External Commands & Utilities

Catalog of **250** additional external CLI tools for `abalone` Layer 2 intent lowering, risk scoring, and primary-purpose command tags (`context.tags`; see [Command Tags](command-tags.md)). This list is **in addition to** the GNU coreutils (107), BSD coreutils (321), BusyBox applets (309), and shell built-ins (119 unique across `sh`/`bash`/`zsh`/`ash`) catalogs. It contains the first 250 entries of the former top-500 list: the complete Version Control, Networking, Containers, and Cloud Providers & Infrastructure as Code groups, plus the first 61 entries of the language toolchain group.

## Version Control & Code Hosting (19)

`git`, `gh`, `glab`, `hg`, `svn`, `cvs`, `jj`, `tig`, `git-lfs`, `lazygit`, `delta`, `diff-so-fancy`, `pre-commit`, `gitleaks`, `bfg`, `git-filter-repo`, `hub`, `tea`, `fossil`

## Networking, Remote Access & Security (83)

`ssh`, `scp`, `sftp`, `ssh-keygen`, `ssh-agent`, `ssh-add`, `ssh-copy-id`, `ssh-keyscan`, `mosh`, `rsync`, `rclone`, `curl`, `wget`, `http`, `https`, `xh`, `aria2c`, `nc`, `ncat`, `netcat`, `socat`, `telnet`, `ftp`, `lftp`, `ping`, `ping6`, `fping`, `traceroute`, `tracepath`, `mtr`, `dig`, `nslookup`, `host`, `whois`, `drill`, `dog`, `ip`, `ifconfig`, `netstat`, `ss`, `route`, `arp`, `arping`, `nmap`, `masscan`, `rustscan`, `tcpdump`, `tshark`, `iperf`, `iperf3`, `ethtool`, `iw`, `nmcli`, `wg`, `wg-quick`, `tailscale`, `openvpn`, `stunnel`, `mitmproxy`, `proxychains`, `torsocks`, `openssl`, `cfssl`, `certbot`, `mkcert`, `step`, `gpg`, `gpg2`, `age`, `sops`, `sshuttle`, `ngrok`, `cloudflared`, `caddy`, `nginx`, `haproxy`, `traefik`, `iptables`, `ip6tables`, `nft`, `ufw`, `firewall-cmd`, `fail2ban-client`

## Containers, Orchestration & Virtualization (47)

`docker`, `docker-compose`, `podman`, `podman-compose`, `buildah`, `skopeo`, `nerdctl`, `crictl`, `ctr`, `runc`, `crun`, `kubectl`, `helm`, `helmfile`, `k9s`, `kubectx`, `kubens`, `kustomize`, `minikube`, `kind`, `k3s`, `k3d`, `eksctl`, `istioctl`, `linkerd`, `argocd`, `flux`, `velero`, `stern`, `kubeseal`, `skaffold`, `tilt`, `ko`, `virsh`, `virt-install`, `qemu-img`, `qemu-system-x86_64`, `vagrant`, `multipass`, `lima`, `limactl`, `colima`, `orbctl`, `lxc`, `incus`, `packer`, `vboxmanage`

## Cloud Providers & Infrastructure as Code (40)

`aws`, `aws-vault`, `sam`, `cdk`, `gcloud`, `gsutil`, `bq`, `az`, `azd`, `oci`, `doctl`, `hcloud`, `flyctl`, `vercel`, `netlify`, `heroku`, `railway`, `wrangler`, `supabase`, `firebase`, `terraform`, `tofu`, `terragrunt`, `tflint`, `tfsec`, `checkov`, `infracost`, `pulumi`, `ansible`, `ansible-playbook`, `ansible-galaxy`, `ansible-vault`, `ansible-lint`, `chef`, `puppet`, `salt`, `nomad`, `consul`, `vault`, `etcdctl`

## Rust, JS/TS, Python & Toolchains (61)

`rustc`, `cargo`, `rustup`, `rustfmt`, `cargo-nextest`, `cargo-watch`, `cargo-audit`, `cargo-deny`, `sccache`, `wasm-pack`, `trunk`, `maturin`, `node`, `npm`, `npx`, `yarn`, `pnpm`, `pnpx`, `bun`, `bunx`, `deno`, `nvm`, `fnm`, `volta`, `tsc`, `tsx`, `esbuild`, `vite`, `webpack`, `turbo`, `nx`, `eslint`, `prettier`, `biome`, `jest`, `vitest`, `playwright`, `cypress`, `python`, `python3`, `pip`, `pip3`, `pipx`, `uv`, `poetry`, `pdm`, `conda`, `mamba`, `virtualenv`, `pyenv`, `pytest`, `tox`, `ruff`, `black`, `isort`, `flake8`, `pylint`, `mypy`, `pyright`, `bandit`, `jupyter`

## Standardized Intent Categories for New Entries (100)

The 100 commands added beyond the prior curated subset have explicit `CatalogIntent` specifications in `crates/abalone-intent/src/catalog/specs/tools.rs`:

| Group | Count | Standardized catalog intents |
| --- | --- | --- |
| Cloud providers, deployment & automation (includes `aws-vault`) | 32 | `ArbitraryExec`, `NetworkSend`, `NetworkReceive` |
| IaC scanners | 5 | `ReadFiles`, `NetworkSend`, `NetworkReceive`; ansible-lint `--fix` (bare/option-only uses `.`, option values including format/skip-list/tags/warn-list/enable-list/exclude and short aliases excluded), `--generate-ignore` writes `.ansible-lint-ignore`/`--sarif-file`, bandit clustered `-qo`/`-o=` (short arity respected), and infracost `--out-file` emit `WriteFiles` |
| Secret manager (`ansible-vault`) | 1 | `ReadFiles`, `WriteFiles`; `encrypt_string`/subcommands preserve `--vault-password-file`/`--output` file targets including dash-prefixed names; `encrypt_string` filters plaintext and network operands |
| Vault CLI (`vault`) | 1 | `NetworkSend`, `NetworkReceive` |
| Language runtimes, package managers, builders & test tools | 41 | `ArbitraryExec`, `ReadFiles`, `WriteFiles`, `ModifyFiles`, `NetworkSend`, `NetworkReceive`; checkov/npm secrets filtered (npm token keys structurally consume values; unrelated URLs preserved); `poetry config`/`publish` credentials filtered (global `-C`/`-P`/`--directory`/`--project`, `-p`/`--password`, `--token`) and sensitive network operands suppressed; `uv publish`/`auth` credentials filtered (global/clustered flags) while publish endpoints (separated/inline/dynamic Unknown, preserving static authority) and `uv pip install -t` paths retained; vault data assignments stay out of network candidates; cargo/pnpm credentials filtered (cargo login options, clustered `-Z`/`-C`, subcommand-aware) |
| Version managers | 5 | `ArbitraryExec`, `ModifyFiles`, `NetworkSend`, `NetworkReceive` |
| Formatters | 7 | `ReadFiles`, `ModifyFiles`, `WriteFiles` |
| Dependency/security audit tools | 2 | `ReadFiles`, `NetworkSend`, `NetworkReceive` |
| Compiler cache (`sccache`) | 1 | `ArbitraryExec`, `ReadFiles`, `WriteFiles` |
| Linters & type checkers | 5 | `ReadFiles` plus `WriteFiles` for explicit report destinations (`--output-file`, `--output`, `--cache-dir`, `--junit-xml`/mypy reports, `--out`, bandit `-o`; mypy/flake8/pylint `-` is a literal filename; pylint `--output-format`/`-f` reporter destinations (including literal `-`) and `--init-h` hook execution recognized); `pylint --init-hook` adds `ArbitraryExec`; checkov `-o` format is non-file |
