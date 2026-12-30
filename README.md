# OpsIQ

OpsIQ is a vendor-neutral command-line tool that runs your Helm or `kubectl` deployment command and records
what happens in the cluster while it runs: workload status, Kubernetes events and application logs. It then says
whether the workloads are healthy and what may have gone wrong, keeping the logs of pods that a failed, rolled-back
release has already removed. The evidence stays where you ran it.

```sh
opsiq observe -- helm upgrade --install myapp ./chart --namespace qa --rollback-on-failure
opsiq observe -- kubectl apply -f deployment.yaml
```

Your command runs as written, and `opsiq` ends with its exit status. The report, with the log lines that matter, is
in the run directory that `opsiq` names. Log lines are not printed to the terminal or CI output unless you pass
`--show-excerpts`.

| To | Use |
|---|---|
| collect no application logs | `--no-logs` or `OPSIQ_NO_LOGS=1` |
| collect no logs and no free-text messages | `--facts-only` |
| also print log lines in the terminal | `--show-excerpts` or `OPSIQ_SHOW_EXCERPTS=1` |

## Status

Pre-release, under active development. Not published to any package index.

**It does today**

- Wraps `helm install` / `helm upgrade` (Helm 3 and 4) and `kubectl apply` (files, directories, kustomize).
- Takes cluster and namespace from the command and observes nothing if it cannot be sure of the target.
- Collects application logs, and stops keeping a container's log when redaction context is lost.
- Links resources and logs to the run, and says how sure it is.
- Judges health of the attempted and current revision, and notices rollbacks.
- Reports possible causes in the terminal, and with matching events and log lines in Markdown and JSON.
- Optionally exits 3 when a successful command leaves workloads unhealthy (`--fail-on-unhealthy`).
- Uses read-only Kubernetes API access and redacts recognised secrets before writing evidence.

**It does not**

- Confirm a root cause. Findings are deterministic rules applied to timing and status codes.
- Use AI or any language model.
- Change the cluster, or send data to any external service. It talks only to your cluster's API server.

## Install

Needs Python 3.10 or newer, and `helm` or `kubectl` for the commands you wrap. From a clone:

```sh
python3 -m venv .venv
.venv/bin/pip install .
.venv/bin/opsiq --version
```

Evidence is written to `~/.opsiq/runs` unless you pass `--output-dir`. A minimal read-only Role is in
[deploy/rbac/observer-role.yaml](deploy/rbac/observer-role.yaml).

## Documentation

- [Command reference and behaviour](docs/cli.md)
- [Security behaviour and its limits](docs/security.md)
- [Kubernetes SDK compatibility](docs/sdk-compatibility.md)

## Limitations

- **Secret redaction is best-effort.** Treat evidence as sensitive and review it before sharing it. It has
  not yet passed an independent security review.
- Output of the wrapped command is passed through unmodified.
- **Logs may be incomplete, and OpsIQ cannot always tell.** A log rotated before it was first read looks\n  complete; a secret whose beginning was in the rotated part can then be stored. Use `--no-logs` where that\n  is not acceptable.
- Healthy means stable for a short period; a later crash is not seen.
- Attribution is a heuristic. Two runs applying identical pod templates at once cannot be told apart, and no
  confidence level means a confirmed root cause.
- Not verified: repository and OCI charts, multi-namespace Helm charts, Helm 4 hooks and rendering failures,
  piped or URL manifests, CronJobs, generated names, and admission webhooks that change pod templates.
- Tested on macOS and in Linux containers with Python 3.10 to 3.14, and against one local single-node
  Kubernetes 1.35 cluster (Docker runtime, arm64). Managed clusters have not been tested.

## Development

Uses [uv](https://docs.astral.sh/uv/).

```sh
uv sync
uv run pytest
uv run ruff check .
uv run mypy
```

Cluster tests are skipped by default. They create and delete namespaces, so they only run against a local
minikube profile named `opsiq-dev`, with its kubeconfig at `.dev/kubeconfig`. They expect Helm 4 as `helm` and
a Helm 3 binary given by `OPSIQ_HELM`:

```sh
export KUBECONFIG="$PWD/.dev/kubeconfig"
minikube start -p opsiq-dev --keep-context
OPSIQ_E2E=1 OPSIQ_HELM=/path/to/helm3 uv run pytest tests/e2e
```

## License

No license has been chosen yet, so no rights to use, modify or distribute this code are granted.
