"""Ollama admin API: version, tags, ps, show, pull, create, delete.

``create`` from a local safetensors directory goes through the ``ollama`` CLI, which uploads the
weights as blobs; everything else is plain HTTP. The subprocess runner is injectable for tests.
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Sequence

import httpx

from jarvis_oss.rag.llm import LLMError, LocalOnlyError, is_local_url, ollama_root

Runner = Callable[[Sequence[str]], "subprocess.CompletedProcess[str]"]


def default_runner(cmd: Sequence[str], **kwargs: Any) -> "subprocess.CompletedProcess[str]":
    return subprocess.run(list(cmd), capture_output=True, text=True, check=False, **kwargs)


class OllamaAdminError(LLMError):
    """An admin call (show, pull, create, delete) failed."""


@dataclass
class ModelInfo:
    name: str
    family: str | None = None
    families: list[str] = field(default_factory=list)
    architecture: str | None = None
    parameter_size: str | None = None
    quantization: str | None = None
    context_length: int | None = None
    template: str | None = None
    parameters: str | None = None
    capabilities: list[str] = field(default_factory=list)

    @property
    def params_b(self) -> float | None:
        m = re.match(r"([\d.]+)\s*([BM])", self.parameter_size or "", re.I)
        if not m:
            return None
        value = float(m.group(1))
        return value / 1000 if m.group(2).upper() == "M" else value

    def to_json(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "family": self.family,
            "families": list(self.families),
            "architecture": self.architecture,
            "parameter_size": self.parameter_size,
            "quantization": self.quantization,
            "context_length": self.context_length,
            "capabilities": list(self.capabilities),
        }


def parse_show(name: str, payload: dict[str, Any]) -> ModelInfo:
    details = payload.get("details") or {}
    model_info = payload.get("model_info") or {}
    arch = model_info.get("general.architecture")
    ctx = model_info.get(f"{arch}.context_length") if arch else None
    if ctx is None:
        ctx = next((v for k, v in model_info.items() if k.endswith(".context_length")), None)
    return ModelInfo(
        name=name,
        family=details.get("family"),
        families=list(details.get("families") or []),
        architecture=arch,
        parameter_size=details.get("parameter_size"),
        quantization=details.get("quantization_level"),
        context_length=int(ctx) if ctx else None,
        template=payload.get("template"),
        parameters=payload.get("parameters"),
        capabilities=list(payload.get("capabilities") or []),
    )


class OllamaAdmin:
    def __init__(
        self,
        base_url: str = "http://localhost:11434",
        *,
        timeout: float = 30.0,
        allow_remote: bool = False,
        transport: httpx.BaseTransport | None = None,
        runner: Runner | None = None,
        pull_timeout: float = 3600.0,
    ) -> None:
        base_url = ollama_root(base_url)
        if not allow_remote and not is_local_url(base_url):
            raise LocalOnlyError(f"{base_url} is not a local or private-network endpoint")
        self.base_url = base_url
        self._client = httpx.Client(timeout=timeout, transport=transport)
        self._transport = transport
        self.pull_timeout = pull_timeout
        self.runner = runner or default_runner
        self._show_cache: dict[str, ModelInfo] = {}

    def close(self) -> None:
        self._client.close()

    def _get(self, path: str) -> Any:
        try:
            resp = self._client.get(f"{self.base_url}{path}")
            resp.raise_for_status()
            return resp.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise OllamaAdminError(f"GET {path} on {self.base_url} failed: {exc}") from exc

    def _post(self, path: str, body: dict[str, Any], *, timeout: float | None = None) -> Any:
        try:
            resp = self._client.post(f"{self.base_url}{path}", json=body, timeout=timeout or self._client.timeout)
            resp.raise_for_status()
            return resp.json() if resp.content else {}
        except (httpx.HTTPError, ValueError) as exc:
            raise OllamaAdminError(f"POST {path} on {self.base_url} failed: {exc}") from exc

    def version(self) -> str:
        return str(self._get("/api/version").get("version") or "")

    def reachable(self) -> bool:
        try:
            self.version()
        except OllamaAdminError:
            return False
        return True

    def tags(self) -> list[dict[str, Any]]:
        return list(self._get("/api/tags").get("models") or [])

    def ps(self) -> list[dict[str, Any]]:
        return list(self._get("/api/ps").get("models") or [])

    def installed(self) -> set[str]:
        return {m.get("name") or m.get("model") for m in self.tags()}

    def show(self, model: str, *, refresh: bool = False) -> ModelInfo:
        if refresh or model not in self._show_cache:
            self._show_cache[model] = parse_show(model, self._post("/api/show", {"model": model}))
        return self._show_cache[model]

    def pull(self, model: str) -> dict[str, Any]:
        return self._post("/api/pull", {"model": model, "stream": False}, timeout=self.pull_timeout)

    def delete(self, model: str) -> None:
        try:
            resp = self._client.request("DELETE", f"{self.base_url}/api/delete", json={"model": model})
            resp.raise_for_status()
        except httpx.HTTPError as exc:
            raise OllamaAdminError(f"delete {model} failed: {exc}") from exc
        self._show_cache.pop(model, None)

    def create(self, name: str, modelfile: Path, *, quantize: str | None = None) -> None:
        cmd = ["ollama", "create", name, "-f", str(modelfile)]
        if quantize:
            cmd += ["--quantize", quantize]
        proc = self.runner(cmd)
        if proc.returncode != 0:
            raise OllamaAdminError(f"ollama create {name} failed: {(proc.stderr or proc.stdout or '').strip()[-500:]}")
        self._show_cache.pop(name, None)


def parse_version(text: str) -> tuple[int, int, int]:
    nums = [int(n) for n in re.findall(r"\d+", text or "")[:3]]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])
