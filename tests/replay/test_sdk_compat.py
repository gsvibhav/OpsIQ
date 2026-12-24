"""Private attributes OpsIQ relies on (docs/sdk-compatibility.md). Run these before any SDK upgrade."""

import asyncio

from kubernetes_asyncio.config.kube_config import KubeConfigLoader

from opsiq.k8s.client import LOG_READ_BUFFER, Api

from .fake_api import FakeApi


def test_log_streams_really_use_the_small_read_buffer(tmp_path):
    async def main():
        async with FakeApi() as server:
            server.logs[("p", "c", "read")] = [(["x\n"], "eof")]
            api = Api(server.kubeconfig(tmp_path), None)
            await api.connect()
            try:
                response = await api.open(api.logs.read_namespaced_pod_log, "p", "ns", container="c")
                high_water = response.content._high_water
                response.close()
                return high_water
            finally:
                await api.close()

    # if this fails, the buffer is no longer being reduced and memory per stream has grown
    assert asyncio.run(main()) == LOG_READ_BUFFER * 2


def test_credential_loader_has_what_token_refresh_uses(tmp_path):
    async def main():
        async with FakeApi() as server:
            api = Api(server.kubeconfig(tmp_path), None)
            await api.connect()
            try:
                return api._loader, dict(api._config.api_key)
            finally:
                await api.close()

    loader, key = asyncio.run(main())
    assert isinstance(loader, KubeConfigLoader)
    assert loader._user["token"] == "synthetic-token" and loader.provider is None
    assert key == {"BearerToken": "Bearer synthetic-token"}
    assert callable(loader.load_from_exec_plugin) and callable(loader.load_gcp_token)
