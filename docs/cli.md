# `opsiq observe`

```sh
opsiq observe -- helm upgrade --install myapp ./chart --namespace qa --atomic
opsiq observe -- kubectl apply -f deployment.yaml
```

**Status:** pre-release, under development. OpsIQ works out what the command
deploys, records what happens to it, judges workload health and reports possible
causes of failure. It never confirms a root cause.

Everything after `--` is run as given: no shell, same arguments, same standard
input, output and error, same working directory and open file descriptors.
OpsIQ writes only to standard error, each line prefixed `[opsiq]`.

| Option | Meaning |
|---|---|
| `--fail-on-unhealthy` | Exit 3 if the command returns 0 **and** workloads are conclusively unhealthy |
| `--no-logs` | Collect no application logs (also `OPSIQ_NO_LOGS=1`) |
| `--facts-only` | Collect no application logs or free-text messages |
| `--show-excerpts` | Also print log lines and probe output to the terminal (also `OPSIQ_SHOW_EXCERPTS=1`) |
| `--observe-timeout` | Longest time to keep observing after a successful command (default 180) |
| `-n`, `--namespace` | Override the namespaces observed; repeatable, at most five |
| `-l`, `--selector` | Override: also observe what matches this label selector |
| `--kubeconfig`, `--kube-context` | Credentials and context OpsIQ reads with (default: the command's) |
| `--no-preflight` | Never run `helm template` or `kubectl kustomize` (also `OPSIQ_NO_PREFLIGHT=1`) |
| `--preflight-remote` | Also render remote sources; not yet validated (also `OPSIQ_PREFLIGHT_REMOTE=1`) |
| `--output-dir` | Where evidence is written (default `~/.opsiq/runs`) |

These options change what OpsIQ reads and prints; they are never passed to the command.

Logs are collected unless `--no-logs`, `--facts-only` or `OPSIQ_NO_LOGS` says otherwise. Any one of them is
enough, and nothing turns logs back on: `OPSIQ_NO_LOGS=0` does not cancel `--no-logs`. The variables take
`1`/`true`/`yes`/`on` or `0`/`false`/`no`/`off`; empty counts as unset. Any other value is a usage error: exit 2,
and the command is **not** run.

## Supported commands

Recognised by executable name, with or without a path:

| Command | Forms |
|---|---|
| `helm`, `helm3`, `helm4` | `install`, `upgrade`, `upgrade --install` |
| `kubectl` | `apply -f` (files, directories, `-R`), `apply -k`, `apply -f -` |

Anything else, including shell scripts, `sh -c '…'`, dry runs, `--generate-name`
and arguments OpsIQ does not know, runs unchanged and is not observed; the reason
is printed. To observe it anyway give **both** `--namespace` and `--selector`.
Matching workloads are then reported as `probable`.

## Which cluster and namespace

In order: the command's flags (`-n`, `--namespace`, `--context`,
`--kube-context`, `--kubeconfig`), Helm's `HELM_NAMESPACE` and
`HELM_KUBECONTEXT`, then the kubeconfig's current context and its namespace,
then `default`. Manifests and rendered charts may name other namespaces.

OpsIQ observes nothing rather than guess. It always compares the API endpoint it
would read (server, proxy and TLS server name) with the command's, including
`--server`, `--cluster`, `--kube-apiserver` and `HELM_KUBEAPISERVER`. If they
differ, nothing is observed; `--kubeconfig` and `--kube-context` only choose how
to reach the **same** endpoint. A TLS server name override cannot be verified, so
it disables observation. Nothing is observed either if the kubeconfig cannot be
resolved or `-n` names none of the command's namespaces. Credentials passed on
the command line (`--token` and similar) are not copied; OpsIQ reads with the
kubeconfig's.

For a `helm` or `kubectl` command OpsIQ does not otherwise support, `-n` with `-l`
is subject to the same check. For scripts and other programs it cannot be: you
are then responsible for pointing OpsIQ at the right cluster.

## How OpsIQ learns what is deployed

- **kubectl -f:** it reads the same files. Standard input is read only when it is
  a regular file (`< app.yaml`), without moving the command's read position. A
  pipe is never touched, and URLs are not fetched.
- **kubectl -k:** it runs `kubectl kustomize` beside the command, for local
  kustomizations only.
- **Helm:** it runs `helm template` beside the command for **local** charts, with
  the value options only. It is skipped with `--post-renderer`,
  `--dependency-update`, values that can only be read once, or a `--set` that
  looks as if it carries a secret. A failure or a 10 s timeout never affects the
  command; attribution then rests on Helm's release annotations.
- **Remote sources** (repository and OCI charts, chart or values URLs, remote
  Kustomize bases) are rendered only with `--preflight-remote`. This contacts them
  a second time and has not been validated. Credentials given on the command line
  are never repeated; if the command has any, rendering is skipped.

## Attribution

| Level | Meaning |
|---|---|
| `matched` | named by this run, changed during it, and its pod template agrees |
| `probable` | named by this run or carrying its release annotations, without that proof |
| `ambiguous` | something contradicts this run: another template was seen, or the command failed and no change of its own was seen |
| `unattributed` | no link; nothing about it is stored |

Names, labels and namespaces alone never attribute anything. Logs are collected
for the first three; treat `ambiguous` ones as possibly another run's.

Each `Attribution` record keeps four questions apart:

| Field | Question |
|---|---|
| `identity` | How was the resource recognised: manifest, release annotation, hook, your selector? |
| `revision` | Is the live pod template the one this run asked for? |
| `confidence` | Is the change this run's? |
| `causal` | Does the evidence explain this run's failure? Empty unless the command failed |

`causal` is never `matched`. It is `probable` when a pod or Job of the run's
revision failed, restarted or stayed unready for 15 s, else `ambiguous`. After a
failed command, `confidence` stays `matched` only if there is such a failure or
the change was seen being rolled back. **Neither `probable` nor `ambiguous` is a
confirmed root cause.**

Attribution is a heuristic and OpsIQ takes no locks:

- Two runs that render **identical pod templates** cannot be told apart. If both
  see the same failure, both report it.
- With `--reuse-values`, or an `upgrade` without any values, the chart's values
  are not known and nothing is better than `probable`.
- Charts using `lookup`, random values or cluster capabilities, and admission
  webhooks that change pod templates, can turn a correct run into `ambiguous`.
- A run whose observation ended before another one changed the workload cannot
  know about that change.

## Health

Each attributed workload gets one of three verdicts when observation ends.

| Verdict | Meaning |
|---|---|
| `healthy` | every replica is the current revision, ready, and has stayed ready for 10 s |
| `unhealthy` | positive evidence of a failure that is still in effect |
| `unknown` | anything else, including a rollout that is only unfinished |

A container that is briefly ready before crashing is not healthy, and neither is
a rollout in which only the old pods are serving.

Evidence that counts as a failure: image pull back-off; container creation errors
lasting 10 s; crash loop or two restarts; a Failed pod; unschedulable for 30 s;
repeated mount failures; a failed Job; the Deployment progress deadline; and
three or more probe failures with the pod unready for 30 s (15 s if the command
failed or the pod was taken away).

The **attempted** revision is the one your command asked for; **current** is what
the workload runs now. After a rollback they differ, for example attempted
`unhealthy`, current `healthy`.

The overall `workload health` is that of the attempted revision, over `matched`
and `probable` workloads. It is `healthy` only if every one of them is, nothing
the manifests name is missing, nothing is `ambiguous` and no read was refused.

## When observation ends

After a successful command, as soon as every workload is healthy or has
conclusively failed (about 10 s after it last became ready), and at the latest
after `--observe-timeout`. Probe failures may still clear, so they are only
judged at the end. A timeout shorter than the 10 s stability period gives
`unknown`. After a failed command, once rollback evidence has settled.

## Reports

A summary is printed, and `report.md` and `report.json` are written beside the
evidence, with the same file permissions. Each finding names the workload, pods,
container and times, states how sure the link to this run is, and keeps what was
**observed** apart from what is **inferred**. Findings are possible causes.

| Code | Recognised from |
|---|---|
| `ImagePull` | waiting reason |
| `ContainerConfig` | waiting reason |
| `Unschedulable` | pod condition, `FailedScheduling` events |
| `VolumeMount` | `FailedMount`, `FailedAttachVolume` events |
| `InitFailure` | init container exit |
| `OOMKilled` | termination reason |
| `CrashLoop`, `ContainerExit` | exit codes and restarts |
| `JobFailed` | Job condition, including release hooks |
| `ProbeFailure` | `Unhealthy` events |
| `PodFailed` | pod phase |
| `ProgressDeadline` | Deployment condition |

Log lines are attached by looking for error words in the named containers and
keeping the stack lines that follow. This is a heuristic: it can miss the line
that matters or show one that does not. Each excerpt names the container instance
(restart count) it came from.

### Application logs

Redaction depends on what came before a line. When OpsIQ notices that this context is lost, it keeps nothing more
from that container instance (see [security](security.md)). It cannot notice everything: a node serves only the
newest log file after rotating it, so a log rotated before the first read looks complete, and a secret whose
beginning was rotated away can be stored and quoted.

For a pod that was already running, only lines stamped since observation began are kept. They are marked
`time_verified: false`, because the stamps come from the node's clock; lines a clock out of step would misplace
are counted in an `OutsideTimeWindow` gap.

With `--no-logs` no log is requested. A `LogsDisabled` gap names each container that had one, and findings rest
on status, exit codes and events.

### Terminal output

The terminal summary names each workload, its health, the possible causes and, for a failure with log lines, how
often the top error was logged. The lines themselves and the output of failed probes are **not** printed: in CI,
`stderr` is the job log, which is often readable by more people than the machine that ran the job. Other cluster
messages, such as why an image could not be pulled, are printed unless `--facts-only` is given.
`--show-excerpts` prints the top log line and probe messages too.

### Sharing a report

`report.md` and `report.json` quote application log lines and cluster messages. They are built only from
sanitised evidence, but redaction is best-effort: a password, token or personal detail in a form it does not
recognise appears as it was written. OpsIQ sends them nowhere. If your pipeline uploads the output directory,
for example as a build artifact, that copy is yours to protect.

- Read a report before attaching it to a ticket, chat or pull request.
- For output without free text, run with `--facts-only`. No logs are
  requested and no event messages are kept, so terminal, Markdown and JSON hold
  codes, counts, names and times only. Findings are then less specific.
- `--facts-only` is chosen before the run. There is no way to strip an existing
  report; delete its run directory if it should not be kept.
- Resource names, namespaces, the release name and image names are never redacted.

## What is collected

Attributed Pods, Deployments, ReplicaSets, StatefulSets, DaemonSets and Jobs:
status counters and condition codes, never their specs. Events about those
objects. Logs of every container in attributed pods, including init and sidecar
containers, without filtering by content. For pods that existed before
the command, only lines written after it started.

Evidence also records each workload's health verdict (schema 1.1).

Only `get`, `list` and `watch` requests are made, plus the server's `/version`
for rendering; see `deploy/rbac/`. CronJobs and custom resources are not watched.

## Evidence

```
<output-dir>/run-<time>-<id>/
  records.jsonl   states, workload status, events, resource changes
  logs/           one head file and two rotating tail files per container instance
  gaps.jsonl      interruptions, written as they happen
  manifest.json   final gap list and file checksums (absent if OpsIQ was killed)
  report.md       the report for people
  report.json     the same content for tools
```

Order log lines by their `at` field: the tail files form a ring. **Logs are never
claimed to be complete**, and may not even start at the first line. Interruptions, limits and deletions that OpsIQ notices
are listed as gaps, but a node can rotate or discard lines without any sign.

A running container with no log lines is not by itself a problem. When
observation ends OpsIQ asks the node once: if there is nothing, the application
was quiet; if there are lines the stream never sent, they are collected and
marked `StreamDeliveredNothing`; if the node does not answer, the status is
`unknown` (`LogAvailabilityUnknown`).

| Limit | Value |
|---|---|
| Concurrent log streams | 50; failing containers take priority |
| Stored per container instance | 512 KiB or 2000 lines: the first quarter and the newest |
| Stored per run | 50 MiB |
| Longest log line | 64 KiB; longer lines are dropped and counted |

## Exit status

The command's own status. If it dies by a signal, `opsiq` ends by the same signal.
With `--fail-on-unhealthy`, a command that returned 0 gives `3` if health is
`unhealthy`. It never does for `unknown`, and never replaces a non-zero status.
`127` means the command was not found and `126` that it could not be executed.
`2` is an OpsIQ usage error; nothing was run. `3` only as described above.

A script with no `#!` line returns `126`; a shell would have interpreted it.

## Time limits

| Stage | Limit |
|---|---|
| Waiting for the observer before the command starts | 3 s (design limit for all start-up delay: 4 s) |
| Observer not responding after the command | 5 s |
| Observer never became ready, or a signal was received | 5 s |
| Command failed | 40 s; usually about 8 s, longer while pods are terminating |
| Command succeeded | `--observe-timeout` plus 10 s; ends about 10 s after workloads become ready |

A further signal after the command has finished stops observation at once.

## Signals

`SIGINT`, `SIGTERM`, `SIGHUP` and `SIGQUIT` are passed to the command.

- When `opsiq` is the foreground job of a terminal, `SIGINT` and `SIGQUIT` are
  **not** passed on, because the terminal already sent them to the command.
  A `kill -INT` aimed at only the `opsiq` process is then not delivered.
- With no terminal (CI), a signal sent to the whole process group reaches the
  command twice: directly and forwarded.
- Other signals are not forwarded.
- If `opsiq` is killed with `SIGKILL`, the observer exits but the command keeps running.

## Differences the command can see

- Its parent process is `opsiq`.
- If the caller ignored `SIGPIPE` or `SIGCHLD`, the command gets the default.
- With macOS framework Python, `__CF_USER_TEXT_ENCODING` may be added.

Run the installed `opsiq` command. `python -m opsiq`, or a `PYTHONPATH` containing
`.`, lets Python import modules from the current directory.
