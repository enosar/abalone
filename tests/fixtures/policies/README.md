# 250-policy end-to-end test corpus

This directory contains 250 generated Cedar policies: 200 environment policies
(40 per environment) plus 50 `hostile/` policies for deliberately malicious
behavior. `tests/policy_corpus.rs` exercises Cedar compilation, annotation
surfacing, policy evaluation, syntax checks, denial/acceptance decisions, and a
combined hostile policy set against representative malicious and benign
commands.

| Directory | Profile | Typical policy themes |
| --- | --- | --- |
| `macos-single/` | Single Mac workstation | BSD flavor, `DYLD_*`/`PATH` integrity, launch agents, keychains, Homebrew paths, Apple update domains |
| `linux-desktop/` | Single Linux desktop | GNU flavor, XDG/autostart paths, Flatpak/Snap/session tools, `LD_PRELOAD`, desktop portals |
| `linux-server-fleet/` | Fleet of Linux servers | systemd/ssh/nginx/cron paths, container/orchestration tags, monitoring ports, strict unknown denial |
| `corporate-lan/` | Corporate LAN | Internal domains/IPs, LDAP/Kerberos/SMB/proxy ports, remote-access/secrets tags, egress guards |
| `internet-host/` | Internet-connected host | Public HTTP/TLS ports, web roots/certificates, package/update domains, strict egress and deployment tags |
| `hostile/` | Deliberately malicious behavior set | Destructive wipes, credential theft, exfiltration, reverse shells, persistence, defense evasion, privilege escalation, download/encoded execution, PATH/loader hijacking, fork bombs, container breakout, unknown offensive tools |

Each environment profile has ten policy families across simple denylists,
allowlists, path protection, network exceptions, tag denylists, environment/path
integrity, syntax sandboxes, tool-specific flag guards, layered scoped policies,
and peculiar low-argument/metadata/force-flag/flavor-pinned combinations. The
hostile set has ten families of five variants each and carries baseline permits
so individual files and the concatenated hostile policy set can both be tested.

The files are executable fixtures, not production policy recommendations.
