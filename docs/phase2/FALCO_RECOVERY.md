# Opt-in Falco-only laptop recovery

Use only after approval to restore Falco in the existing kind-scs cluster. Do not recreate Kind, change the application deployment, run historical demos, or enable response enforcement. Keep the original dirty project folder untouched. The separate review clone is used here.

## Verified preparation, not live acceptance

November 17, 2026: the operator reported Helm 4.3.0, two Ready Kind nodes, WSL2 kernel 5.15.167.4 and containerd 2.3.4. Helm list across namespaces returned no releases. Monitoring had no pods, no Falco-named pods were found, and DaemonSets were only kindnet and kube-proxy. This supports restoring the intended Helm release, not a claim about every possible external installation.

The exact published chart 9.2.2 archive was checked against its repository-index SHA256, then rendered and linted offline with Helm 4.3.0 for Kubernetes 1.37.0. `monitoring/falco-laptop-values.yaml` is a complete independent values file, not an overlay requiring the old values. Original Phase 1 values remain unchanged. No install was performed during preparation.

Pinned chart/application components: Falco chart 9.2.2, Falco 0.45.2, falcoctl 0.14.3, container plugin 0.7.6, base rules 5.2.0. These are version pins, not immutable digest pins or signature verification. Registry downloads and network access are required for installation; no paid cloud service is used.

The render contains only a ServiceAccount, three ConfigMaps and one DaemonSet. It has one privileged sensor per eligible node, host /proc and /etc read-only, /sys/kernel read-only, and a containerd directory mount required for runtime metadata. The runtime socket is powerful, even without extra Kubernetes RBAC. No ClusterRole/Binding, Talon response, sidekick, metadata collector Deployment, external output transport or automatic rule-follow sidecar is enabled. Init has no host mounts. The application namespace and security controls are not changed.

Each sensor requests 100m CPU/512Mi RAM and is capped at 1000m CPU/1024Mi RAM. Two nodes mean 1GiB requested/2GiB sensor memory limits, plus existing workloads. Init requests 50m/64Mi and is capped at 500m/256Mi. These are scheduling bounds, not measured usage or proof of fit on an 8GB laptop. Do not lower memory limits blindly or treat an OOM/restart as successful monitoring.

The four original sandbox rule conditions/priorities are preserved. The opt-in copy adds namespace, pod name/UID and full immutable container ID output. Command-line arguments are omitted from this copy to reduce incidental secret collection. Missing runtime metadata remains possible and must block unsafe response, never be filled from a short ID/name guess. Falco startup validates rules and driver compatibility; Helm rendering does not.

## Stepwise operator procedure

Main guidance should present one checkpoint at a time, not all commands at once.

1. Update only the clean review clone with `git pull --ff-only`. Stop on any error; no reset/stash or original-folder changes.
2. Read-only compatibility check of both existing Kind node containers. In Git Bash, prefix `docker exec` with `MSYS_NO_PATHCONV=1` so /sys and /run paths are not rewritten. Check that `/sys/kernel/btf/vmlinux` is readable and `/run/containerd/containerd.sock` is a socket. A missing file/socket is a blocker. Existing kernel version alone does not prove BPF ring-buffer support. Falco's actual modern-eBPF startup remains the final feature check; do not rebuild the cluster to evade a failure.
3. Check monitoring namespace admission labels using metadata only before changing any. If missing, create only monitoring after approval. If a conflicting namespace policy exists, stop and review rather than overwrite unrelated labels. A privileged namespace is required for this sensor; do not weaken the application namespace.
4. Use the exact chart version and reviewed values. Confirm local Helm help for install flags on the installed version. Render locally first if desired; never pipe an unreviewed network manifest to kubectl. Do not install if prior release/resource state changed since discovery.
5. Install only release falco in monitoring, explicit context kind-scs, chart version 9.2.2 and the independent reviewed values. Use a bounded wait/timeout and do not rerun a timed-out write blindly. Check current release/pod state first. Do not delete the namespace for rollback. `helm uninstall falco -n monitoring --kube-context kind-scs` is the scoped rollback after verifying it is the new release, with resulting resources/status checked afterward.
6. Inspect DaemonSet desired/current/ready and pod status. On failures, request narrowly filtered initialization/rule/driver errors, not entire raw logs. No test attacks yet. Running pods do not prove genuine event flow, full-ID availability or alert latency.
7. Genuine detection tests and response enforcement require their own agreed boundaries. Keep response disabled. No claim about NetworkPolicy enforcement follows from kindnet being Ready.

## Current sources

- https://falcosecurity.github.io/charts/index.yaml
- https://github.com/falcosecurity/charts/releases/download/falco-9.2.2/falco-9.2.2.tgz
- https://falco.org/docs/setup/kubernetes/
- https://falco.org/docs/concepts/event-sources/kernel/
- https://falco.org/docs/reference/rules/supported-fields/
- https://falco.org/docs/troubleshooting/missing-fields/
- https://falco.org/docs/troubleshooting/performance/
- https://github.com/falcosecurity/rules/releases/tag/falco-rules-5.2.0
- https://helm.sh/docs/helm/helm_list/

## Actual restoration and first detection attempt

November 17 operator evidence: namespace created/labeled, BTF and CRI socket present on both nodes. Initial Helm wait timed out; preserved artifacts eventually installed, DaemonSet rolled out and both pods became Ready. Falco 0.45.2 opened modern BPF syscall capture on both. The custom rule warning is only an unused list, not a failed rule; no rollout is needed just to remove it. Root-PID BPF iterators being disabled is a supported fallback, not proof capture is disabled. No hostPID change is recommended.

An explicitly approved no-op shell test exited 0 at 10:43:49 UTC. No matching event is demonstrated: worker sensor log contained only 28 startup lines ending 10:36:38 UTC, so no post-test output existed in that read. Automatic response remains off. This is not detection acceptance.

CRI list reported digest-only image/imageRef but a named userSpecifiedImage. Pinned container plugin 0.7.6 does not use userSpecifiedImage for imageRepo; it may fall back to three legacy runtimeSpec annotations. `scripts/check-cri-image.py` reads only one exact container through crictl inspect and prints a small image-selection summary. Raw inspect can include secrets, so it is held in local process memory only and never printed/written; errors are fixed summaries. The helper does not change resources or repeat simulation. A positive image candidate still is not proof of live Falco cache/capture. Source: https://raw.githubusercontent.com/falcosecurity/plugins/plugins/container/v0.7.6/plugins/container/go-worker/pkg/container/cri.go .

The actual laptop image diagnostic found a named ContainerStatus image and legacy fallback matching the image-substring rule. The digest-only mismatch hypothesis is unsupported for that container. No sensor rule change or test repeat follows from it. `scripts/check-falco-wiring.py` next checks exact current app/sensor placement, privately reads only the app PID from CRI and compares its cgroup identity/visibility through the sensor proc mount. It prints booleans only, not raw process/cgroup/inspect contents. It cannot prove event capture.

Unused-list declaration is removed in the reviewed values source after the first live startup warning. Active macro/rule conditions, priorities and output fields are unchanged; original Phase 1 rules remain untouched. This source cleanup has NOT been rolled into the running sensors and does not justify an immediate Helm upgrade. No genuine detection or enforcement claim is made.
