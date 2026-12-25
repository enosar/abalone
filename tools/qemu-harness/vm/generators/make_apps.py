import sys
from pathlib import Path

# Executed probes for the top-quartile risky utilities installed in the guest
# image.  Each probe is safe, offline, and fast, and exits zero only when the
# real application binary runs successfully in the guest.  Keep this manifest
# and the generated case set test-covered by tests/qemu_harness_coverage.rs.
HERE = Path(__file__).resolve().parent
NAMES = [line.strip() for line in (HERE / "app_tools.txt").read_text().splitlines() if line.strip()]

SCRIPTS = {
    "bfg": "bfg --version",
    "git-filter-repo": "git-filter-repo --version",
    "ufw": "ufw --version",
    "iptables": "iptables --version",
    "ip6tables": "ip6tables --version",
    "nft": "nft --version",
    "firewall-cmd": "firewall-cmd --help >/dev/null",
    "fail2ban-client": "fail2ban-client --version",
    "ssh": "ssh -V 2>/dev/null",
    "mosh": "mosh --version",
    "nc": "nc -h >/dev/null 2>&1",
    "ncat": "ncat --version",
    "netcat": "netcat -h >/dev/null 2>&1",
    "socat": (
        "printf hello > in && "
        "socat -u FILE:in CREATE:out >/dev/null 2>&1 && "
        "test -s out"
    ),
    "scp": "scp -h 2>/dev/null\ntest $? -eq 1",
    "sftp": "sftp -V 2>/dev/null\ntest $? -eq 1",
    "ssh-copy-id": "ssh-copy-id -h >/dev/null 2>&1\ntest $? -eq 1",
    "ssh-keyscan": "ssh-keyscan -V 2>/dev/null\ntest $? -eq 1",
    "rsync": (
        "mkdir -p src dest && "
        "printf data > src/file && "
        "rsync -a src/ dest/ && "
        "test -f dest/file"
    ),
    "rclone": "printf hello > rfile && rclone cat :local:rfile >/dev/null 2>&1",
    "nmap": "nmap --version",
    "masscan": "masscan --version 2>&1 | grep -q 'Masscan version'",
    "rustscan": "rustscan --version",
    "caddy": (
        "printf ':8080 {\\n\\trespond ok\\n}\\n' > Caddyfile && "
        "caddy validate --config Caddyfile --adapter caddyfile >/dev/null 2>&1"
    ),
    "nginx": (
        "printf 'pid %s/nginx.pid;\\nerror_log %s/error.log;\\nevents {}\\n"
        "http { access_log off; server { listen 127.0.0.1:18080; } }\\n' "
        "\"$PWD\" \"$PWD\" > nginx.conf && "
        "nginx -t -c \"$PWD/nginx.conf\" -p \"$PWD\" >/dev/null 2>&1"
    ),
    "haproxy": (
        "printf 'global\\n  maxconn 10\\ndefaults\\n  timeout connect 1s\\n"
        "  timeout client 1s\\n  timeout server 1s\\nfrontend f\\n"
        "  bind 127.0.0.1:18080\\n  default_backend b\\nbackend b\\n"
        "  server s 127.0.0.1:18081\\n' > haproxy.cfg && "
        "haproxy -c -f haproxy.cfg >/dev/null 2>&1"
    ),
    "traefik": "traefik version",
    "docker": "docker --version",
    "docker-compose": (
        "printf 'services:\\n  demo:\\n    image: alpine\\n' > compose.yaml && "
        "docker-compose -f compose.yaml config >/dev/null"
    ),
    "podman": "podman --version",
    "podman-compose": "podman-compose --version",
    "buildah": "buildah --version",
    "skopeo": "skopeo --version",
    "nerdctl": "nerdctl --version",
    "crictl": "crictl --version",
    "ctr": "ctr --version",
    "runc": "runc --version",
    "crun": "crun --version",
    "kubectl": "kubectl create configmap demo --from-literal=a=b --dry-run=client -o yaml >/dev/null",
    "helm": "helm version",
    "helmfile": "helmfile --version",
    "k9s": "k9s version >/dev/null",
    "kubectx": "kubectx --help >/dev/null",
    "kubens": "kubens --help >/dev/null",
    "kustomize": (
        "mkdir -p k && "
        "printf 'resources: []\\n' > k/kustomization.yaml && "
        "kustomize build k >/dev/null"
    ),
    "minikube": "minikube version",
    "kind": "kind version",
    "k3s": "k3s --version",
    "k3d": "k3d version",
    "eksctl": "eksctl version",
    "istioctl": "istioctl version --remote=false",
    "linkerd": "linkerd version --client",
    "argocd": "argocd version --client",
    "flux": "flux --version",
    "velero": "velero version --client-only",
    "stern": "stern --version",
    "kubeseal": "kubeseal --version",
    "skaffold": "skaffold version",
    "tilt": "tilt version",
    "ko": "ko version",
    "virsh": "virsh --version",
    "virt-install": "virt-install --version",
    "qemu-img": (
        "qemu-img create -f qcow2 disk.qcow2 1M >/dev/null && "
        "qemu-img info disk.qcow2 >/dev/null && "
        "test -s disk.qcow2"
    ),
}
assert set(NAMES) == set(SCRIPTS), (set(NAMES) ^ set(SCRIPTS))

top_risk = [line.strip() for line in (HERE / "top_risk_commands.txt").read_text().splitlines() if line.strip()]
assert set(NAMES) == set(top_risk), set(top_risk) ^ set(NAMES)

root = Path(sys.argv[1] if len(sys.argv) > 1 else "app-cases")
root.mkdir(parents=True, exist_ok=True)
for p in root.glob("apps_*.sh"):
    p.unlink()
for name in NAMES:
    (root / f"apps_{name}.sh").write_text(SCRIPTS[name].strip("\n") + "\n")
print("app_cases=", len(NAMES))
