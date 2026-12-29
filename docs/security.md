# Security behaviour

## What is protected

Text OpsIQ generates (evidence, and later reports and diagnostics) passes through
one pipeline: control sequences are stripped, secrets redacted, CI logging
commands broken, then the line is capped. The evidence store accepts only the
result of that pipeline. If redaction fails, the content is dropped and the rest
of that stream is discarded.

## Unresolved findings and boundaries

- **Output of the wrapped command** (`helm`, `kubectl`) is not altered. OpsIQ does
  not sanitise it and makes no security guarantee about it.
- **Redaction is best-effort.** It recognises known token formats and sensitive
  field names. These are known to get through:
  - secrets in prose: `password is …`, `the value was …`
  - short options and space-aligned tables: `-p…`, `password    …`
  - generic names such as `key=…`
  - encoded forms: URL-encoded, base64 of a secret without a recognised prefix
  - `user/password@host`
  - words after the first in an unquoted value: `Password: first second`
  - a secret split over two log lines by the application (private key blocks are handled)
- Personal data (names, email addresses) is not redacted.
- Resource names, namespaces and image references are stored as they are.
- Secrets are held in process memory while being processed.

Passing the test corpus shows that the corpus is covered, not that every secret is found.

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

With `--facts-only`, no log request is made and event messages are not kept.

## Over-redaction

Sensitive-looking fields are removed even when harmless, for example
`Secret: db-creds`. Lines that look like base64 key material are dropped.

## Files

Run directories are mode `0700` and files `0600`. A newly created output
directory contains a `.gitignore` that excludes everything. `total_bytes` bounds
the `.jsonl` files; `manifest.json` is bounded separately by the gap limit.
Nothing is deleted automatically yet.

`SafeText` prevents accidents, not deliberate bypass: Python cannot make a type unforgeable.
