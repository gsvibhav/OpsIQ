# Kubernetes SDK compatibility

OpsIQ requires `kubernetes_asyncio>=37,<38`. It relies on internals that are not
part of the library's public interface, so a new major version may break them
without notice.

| Internal | Used for | If it changes |
|---|---|---|
| `KubeConfigLoader._user` | tell whether the user is an exec plug-in, to renew its token before it expires | renewal stops; requests fail with 401 until a full reload |
| `KubeConfigLoader.provider`, `.token`, `.load_from_exec_plugin()`, `.load_gcp_token()` | the renewal itself | as above |
| `ApiClient.rest_client.pool_manager` | reach the HTTP session used for log streams | log client cannot be configured |
| `aiohttp.ClientSession._read_bufsize` | shrink the read buffer from 2 MiB to 16 KiB per log stream | **silent**: the assignment still succeeds and memory use grows |

The last one belongs to `aiohttp`, which OpsIQ does not pin.

Before changing either library version, run `tests/replay/test_sdk_compat.py`,
which checks each of these, then the whole suite including the cluster tests.
OpsIQ also reads the Kubernetes objects as plain JSON and runs its own watch loop,
so it does not depend on the library's models or `Watch` class.
