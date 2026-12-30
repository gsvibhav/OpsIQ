# Security behaviour

## What is protected

Text OpsIQ generates (evidence, reports and terminal summaries) passes through
one pipeline: control sequences are stripped, secrets redacted, CI logging
commands broken, then the line is capped. The evidence store accepts only the
result of that pipeline. If redaction fails, the content is dropped and the rest
of that stream is discarded.

## Where application data goes

Logs are collected by default. They are read from your cluster's API server, sanitised, and written to the run
directory with owner-only permissions. OpsIQ sends them nowhere else: it has no telemetry and no upload, and uses
no AI service. Log lines and probe output are not printed to the terminal unless `--show-excerpts` is given. Other
cluster event messages are printed. Anything that copies the run directory or the job log is outside OpsIQ.

`--no-logs` or `OPSIQ_NO_LOGS=1` stops every log request. `--facts-only` also keeps no event messages.

## Residual risks of collecting logs

- **A rotation before the first read cannot be detected.** The API serves the newest file only and does not say
  that there were others. If a secret's beginning (a `password:` line, a key block opener) was in the rotated
  part, the rest can be stored and quoted in a report. The same applies to lines a node discards silently.
- **Secret detection is imperfect**, even with full context; known misses are listed below.
- Personal data is not redacted.

Where either matters, use `--no-logs`.

## Lost context is fail-closed

These are two different things. A line over 64 KiB, a reconnect that cannot be joined to the last line read, or a
partial line that never arrives is a **detected** loss. OpsIQ then keeps nothing more from that container
instance and records a `ContextLost` gap. There is no recovery. **Secret detection** applies to the text that is
kept, and is best-effort.

Reads start at the first line of the log file the node holds, including those of previous instances and the last
check of a silent stream. For a pod that was already running, older lines are read for redaction context and
discarded. Past 16 MiB of them for one container, or 64 MiB in a run, the read is abandoned with a `BacklogLimit`
gap. A line is kept if the node stamped it after observation began, by the API server's clock. That clock is
reported to the second and is read on the late side, so lines from the first second may be left out and counted.
The report marks the lines kept unverified. For pods and restarts that appeared during the run, every line is
kept.

## Unresolved findings and boundaries

- **Output of the wrapped command** (`helm`, `kubectl`) is not altered. OpsIQ does
  not sanitise it and makes no security guarantee about it.
- **Redaction is best-effort.** It recognises known token formats and sensitive
  field names. These are known to get through:
  - unquoted secrets in prose: `password is …`, `the value was …` (a quoted value after
    "password is" is removed)
  - short options and space-aligned tables: `-p…`, `password    …`
  - generic names such as `key=…`
  - encoded forms: URL-encoded values (other than `password%3D…`), base64 of a secret
    without a recognised prefix
  - `user/password@host`
  - words after the first in an unquoted value: `Password: first second`
  - a secret split over two log lines by the application (private key blocks are handled)
- Personal data (names, email addresses) is not redacted.
- Resource names, namespaces and image references are stored as they are.
- Secrets are held in process memory while being processed.

Passing the test corpus shows that the corpus is covered, not that every secret is found.

## Reports

Reports are built only from the stored, sanitised evidence. `report.md` and
`report.json` quote application log lines and cluster messages, so **read a report before sharing
it**: anything redaction misses appears there prominently. In Markdown that
untrusted text is always inside indented code blocks, so it cannot become links,
images or HTML; facts outside them are built from codes, names and counts.

## Limits on YAML

Manifests, rendered output, kustomization files and kubeconfigs are measured
before they are parsed: at most 100 levels of nesting, 100 aliases, 10,000 nodes
or 256 KiB added by aliases, and 2 million nodes in all. Anything over, or
circular, is not analysed; OpsIQ says so and reports health as unknown. A
kubeconfig over these limits means nothing is observed. Your command runs as
usual, because `helm` and `kubectl` read their files themselves.

## Manifests, values and rendering

To identify workloads OpsIQ reads the manifests or renders the chart in memory.
Documents other than workloads, including Secrets and ConfigMaps, are dropped
without being examined. Pod templates are reduced to hashes, which include
environment values but are never written out or printed. Rendered manifests and
values are never stored.

`helm template` and `kubectl kustomize` are the only commands OpsIQ runs besides
yours, by default for local sources only; `--no-preflight` disables them. Their
standard input is closed, error output discarded, and output held in memory.

`helm template` receives the release, chart, namespace and value options, never
repository or cluster credentials. It is skipped when a `--set` argument looks
sensitive, so as not to repeat it in the process list. **That check is a
heuristic**: a secret under an innocent name (`--set x=…`) is repeated. Prefer
values files for secrets, or use `--no-preflight`. The child inherits your
environment, as your command does.

## Processes

- The observer is a separate process in its own session, with no terminal and no
  access to the command's input or output. It is **not** a sandbox: it runs with
  your user's permissions.
- The command line is sent to the observer over a pipe, never placed on the
  observer's own command line, and is not logged.
- Lifecycle messages are fixed text plus an exception type or the command name.
- The observer watches its own memory: at 280 MiB it stops collecting logs, at
  450 MiB it exits. This is checked every 0.2 s by the process itself; the kernel
  does not enforce it, so a sudden allocation can overshoot. On macOS only the
  peak size can be read. The command's result is unaffected either way.
- A helper process that starts its own session can outlive the observer.

## Network and cluster access

OpsIQ connects only to the API server named in your kubeconfig, using `get`,
`list` and `watch` (the rendering commands above aside). It never writes the kubeconfig. It does not request Secrets
or ConfigMaps, and copies no environment values, volumes, annotations or
condition messages out of the objects it reads. An application can still print
such values into its own log, where only redaction protects them.

Credential plug-ins named in the kubeconfig are run as `kubectl` runs them, with
a 20 s limit. Their output is never logged. A renewed client *certificate* is not
picked up during a run; renewed tokens are.

With `--no-logs`, no log request is made. With `--facts-only`, event
messages are not kept either. Event messages are sanitised like other text and
can contain the output of a failed probe.

### A separate read-only identity

By default OpsIQ reads with the same credentials as your command. To give it less,
apply `deploy/rbac/observer-role.yaml` in each target namespace and pass that
account's kubeconfig with `--kubeconfig` and `--kube-context`. The command keeps
its own identity; OpsIQ takes the target cluster and namespace from the command
and only changes who reads. The Role grants `get`, `list` and `watch` on the
resources OpsIQ reads and nothing on Secrets or ConfigMaps. A missing permission
is reported as incomplete evidence and does not change the command's result.

Grant the Role in every namespace the command targets, including a Helm
release's own. `kubectl apply -k` without `-n` also looks in the context's
default namespace until rendering shows where the objects go; a refusal there is
recorded as a gap and, if nothing belongs there, does not affect health.

This limits what OpsIQ asks the API server, not what the process could do: it
runs as your user and can read any file you can, including other kubeconfigs.

## Over-redaction

Sensitive-looking fields are removed even when harmless, for example
`Secret: db-creds`. Lines that look like base64 key material are dropped.

## Files

Memory limits are checked by the observer itself; on macOS against the physical
footprint, which includes compressed and swapped pages.

Run directories are mode `0700` and files `0600`. A newly created output
directory contains a `.gitignore` that excludes everything. `total_bytes` bounds
the `.jsonl` files; `manifest.json` is bounded separately by the gap limit.
Nothing is deleted automatically yet.

`SafeText` prevents accidents, not deliberate bypass: Python cannot make a type unforgeable.
