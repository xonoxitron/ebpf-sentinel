# Deployment examples

## systemd (bare metal / VM)

Build the release binaries first, then install only the binaries, rules, and config:

```bash
make build
sudo mkdir -p /opt/ebpf-sentinel/bin /etc/ebpf-sentinel
sudo install -m 0755 target/release/sentinel target/release/grpc-ingest /opt/ebpf-sentinel/bin/
sudo cp -r rules sigma /opt/ebpf-sentinel/
sudo install -m 0640 config/sentinel.yaml /etc/ebpf-sentinel/sentinel.yaml
sudo install -m 0644 examples/deploy/sentinel.service /etc/systemd/system/sentinel.service
sudo systemctl daemon-reload
sudo systemctl enable --now sentinel
sudo journalctl -u sentinel -f
```

Optional environment file `/etc/ebpf-sentinel/env` (`chmod 0600`):

```bash
ANTHROPIC_API_KEY=sk-ant-...
RUST_LOG=info
```

## Kubernetes

1. Build and push a container image containing `sentinel` (not included — use your registry).
2. Apply the reference manifest:

```bash
kubectl apply -f examples/deploy/daemonset.yaml
```

3. Customize the ConfigMap with your rules or mount rules from a volume.

See also [`docs/K8S.md`](../../docs/K8S.md) and [`examples/config/k8s-node.yaml`](../config/k8s-node.yaml).
