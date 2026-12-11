# Kubernetes deployment

ebpf-sentinel can enrich events with pod metadata by combining **cgroup container ID** parsing with **CRI RuntimeService** lookups.

## Requirements

- Linux node with containerd or CRI-O
- CRI socket mounted into the sentinel pod (default: `/run/containerd/containerd.sock`)
- `/sys/kernel/btf` and `/sys/kernel/tracing` mounted read-only for BTF verification and tracepoint attachment
- `hostPID: true` recommended so `/proc/<pid>/cgroup` reflects node cgroups

## Configuration

```yaml
k8s:
  enabled: true
  cri_socket: /run/containerd/containerd.sock
  cache_ttl_secs: 30
```

CRI-O nodes typically use `/var/run/crio/crio.sock`.

## DaemonSet notes

```yaml
spec:
  hostPID: true
  containers:
    - name: sentinel
      securityContext:
        privileged: true
      volumeMounts:
        - name: btf
          mountPath: /sys/kernel/btf
          readOnly: true
        - name: tracing
          mountPath: /sys/kernel/tracing
          readOnly: true
        - name: cri-sock
          mountPath: /run/containerd/containerd.sock
  volumes:
    - name: btf
      hostPath:
        path: /sys/kernel/btf
        type: Directory
    - name: tracing
      hostPath:
        path: /sys/kernel/tracing
        type: Directory
    - name: cri-sock
      hostPath:
        path: /run/containerd/containerd.sock
        type: Socket
```

See [`examples/deploy/daemonset.yaml`](../examples/deploy/daemonset.yaml) for the complete reference manifest including ConfigMaps, liveness/readiness probes (`/healthz`, `/readyz`), and resource limits.

## Enriched fields

| Field | Source |
|-------|--------|
| `container_id` | `/proc/<pid>/cgroup` (cached per PID, evicted on fork/exec/exit) |
| `pod_name` | CRI `ListPodSandbox` |
| `pod_namespace` | CRI `ListPodSandbox` |
| `pod_image` | CRI `ListContainers` |

Rules can match on `pod_name`, `pod_namespace` (alias: `namespace`), `container_id`, and `pod_image`.
