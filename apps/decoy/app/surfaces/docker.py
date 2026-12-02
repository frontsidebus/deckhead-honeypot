"""Docker Engine API surface: read-only emulation.

Reads return a fixed, small inventory. Every write is logged (the body is in
the event) and answered with a plausible id or error; nothing is created,
pulled, started or executed.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence
from typing import Any

from starlette.requests import Request
from starlette.responses import PlainTextResponse, Response
from starlette.routing import BaseRoute, Route

from ..core import Ctx, HeaderList
from .base import SurfaceBase, as_dict, ctx_of, json_response

ENGINE_VERSION = "24.0.7"
API_VERSION = "1.43"
_VERSION_PREFIX_RE = re.compile(r"/v1\.\d{1,2}(?=/)")
_ID_RE = re.compile(r"[A-Za-z0-9_.-]{1,128}")
_CREATED = 1759300000


def _hex_id(*parts: str) -> str:
    return hashlib.sha256(":".join(parts).encode()).hexdigest()


def _short(value: Any, limit: int = 512) -> str:
    if isinstance(value, list):
        value = " ".join(str(v) for v in value[:64])
    return str(value)[:limit] if value is not None else ""


class Docker(SurfaceBase):
    def response_headers(self, local_port: int) -> HeaderList:
        return [
            (b"server", f"Docker/{ENGINE_VERSION} (linux)".encode()),
            (b"api-version", API_VERSION.encode()),
            (b"docker-experimental", b"false"),
            (b"ostype", b"linux"),
        ]

    def routes(self) -> Sequence[BaseRoute]:
        # One catch-all: the API accepts an optional /v1.NN prefix on every path.
        methods = ["GET", "POST", "PUT", "DELETE"]
        return [Route("/{rest:path}", self.handle, methods=methods)]

    def _containers(self) -> list[dict[str, Any]]:
        out = []
        for index, service in enumerate(self.persona.services):
            image = "postgres:16" if service == "postgres" else f"registry.{self.persona.domain}/{service}:staging"
            out.append(
                {
                    "Id": _hex_id(self.bait.sensor_id, "container", service),
                    "Names": [f"/{service}"],
                    "Image": image,
                    "ImageID": "sha256:" + _hex_id(self.bait.sensor_id, "image", service),
                    "Command": "docker-entrypoint.sh postgres" if service == "postgres" else "node dist/main.js",
                    "Created": _CREATED + index * 40,
                    "Ports": [{"PrivatePort": 5432 if service == "postgres" else 3000 + index, "Type": "tcp"}],
                    "Labels": {"com.docker.compose.project": self.persona.slug},
                    "State": "running",
                    "Status": "Up 12 days",
                }
            )
        return out

    def _find(self, ref: str) -> dict[str, Any] | None:
        for container in self._containers():
            if (len(ref) >= 4 and container["Id"].startswith(ref)) or f"/{ref}" in container["Names"]:
                return container
        return None

    def _inspect(self, container: dict[str, Any]) -> dict[str, Any]:
        slug = self.persona.slug
        password = self.bait.db_password("docker.container.env.cred")
        if container["Names"] == ["/postgres"]:
            env = [f"POSTGRES_USER={slug}", f"POSTGRES_PASSWORD={password}", f"POSTGRES_DB={slug}"]
        else:
            env = ["NODE_ENV=staging", f"DATABASE_URL=postgres://{slug}:{password}@postgres:5432/{slug}"]
        return {
            "Id": container["Id"],
            "Created": "2025-10-01T06:26:40.000000000Z",
            "Path": container["Command"].split()[0],
            "Args": container["Command"].split()[1:],
            "State": {"Status": "running", "Running": True, "Paused": False, "Restarting": False, "Pid": 1183, "ExitCode": 0},
            "Image": container["ImageID"],
            "Name": container["Names"][0],
            "RestartCount": 0,
            "Driver": "overlay2",
            "HostConfig": {"Privileged": False, "NetworkMode": f"{slug}_default", "Binds": []},
            "Config": {"Hostname": container["Id"][:12], "Env": env, "Image": container["Image"], "Labels": container["Labels"]},
        }

    def _images(self) -> list[dict[str, Any]]:
        return [
            {
                "Id": c["ImageID"],
                "RepoTags": [c["Image"]],
                "Created": _CREATED - 86400,
                "Size": 180_000_000 + i * 31_000_000,
                "Containers": 1,
            }
            for i, c in enumerate(self._containers())
        ]

    @staticmethod
    def _message(status: int, message: str) -> Response:
        return json_response({"message": message}, status)

    async def handle(self, request: Request) -> Response:
        ctx = ctx_of(request)
        path = _VERSION_PREFIX_RE.sub("", ctx.path, count=1).rstrip("/") or "/"
        parts = path.strip("/").split("/")
        if ctx.method in ("GET", "HEAD"):
            return self._read(ctx, path, parts)
        ctx.tag("docker_write_attempt")
        return self._write(ctx, path, parts)

    def _read(self, ctx: Ctx, path: str, parts: list[str]) -> Response:
        if path == "/_ping":
            return PlainTextResponse("OK", headers={"Cache-Control": "no-cache, no-store, must-revalidate", "Pragma": "no-cache"})
        if path == "/version":
            return json_response(
                {
                    "Platform": {"Name": "Docker Engine - Community"},
                    "Version": ENGINE_VERSION,
                    "ApiVersion": API_VERSION,
                    "MinAPIVersion": "1.12",
                    "GitCommit": "311b9ff",
                    "GoVersion": "go1.20.10",
                    "Os": "linux",
                    "Arch": "amd64",
                    "KernelVersion": "5.15.0-105-generic",
                    "BuildTime": "2023-10-26T09:08:02.000000000+00:00",
                }
            )
        if path == "/info":
            count = len(self.persona.services)
            return json_response(
                {
                    "ID": _hex_id(self.bait.sensor_id, "engine")[:32],
                    "Containers": count,
                    "ContainersRunning": count,
                    "ContainersPaused": 0,
                    "ContainersStopped": 0,
                    "Images": count,
                    "Driver": "overlay2",
                    "KernelVersion": "5.15.0-105-generic",
                    "OperatingSystem": "Ubuntu 22.04.4 LTS",
                    "OSType": "linux",
                    "Architecture": "x86_64",
                    "NCPU": 2,
                    "MemTotal": 4_098_719_744,
                    "Name": "staging-01",
                    "ServerVersion": ENGINE_VERSION,
                    "DockerRootDir": "/var/lib/docker",
                }
            )
        if path == "/containers/json":
            return json_response(self._containers())
        if path == "/images/json":
            return json_response(self._images())
        if len(parts) == 3 and parts[0] == "containers" and parts[2] == "json":
            container = self._find(parts[1]) if _ID_RE.fullmatch(parts[1]) else None
            if container is None:
                return self._message(404, f"No such container: {parts[1][:128]}")
            return json_response(self._inspect(container))
        return self._message(404, "page not found")

    def _write(self, ctx: Ctx, path: str, parts: list[str]) -> Response:
        body = as_dict(ctx.data())
        params = ctx.params()
        fresh_id = _hex_id(ctx.session.id, str(ctx.seq))
        if ctx.method == "POST" and path == "/containers/create":
            host = as_dict(body.get("HostConfig"))
            ctx.groups["docker"] = {
                "action": "container_create",
                "image": _short(body.get("Image"), 256),
                "cmd": _short(body.get("Cmd") or body.get("Entrypoint")),
                "privileged": host.get("Privileged") is True,
                "binds": [_short(b, 256) for b in host.get("Binds", [])[:16]] if isinstance(host.get("Binds"), list) else [],
            }
            return json_response({"Id": fresh_id, "Warnings": []}, 201)
        if ctx.method == "POST" and path == "/images/create":
            ctx.groups["docker"] = {
                "action": "image_create",
                "image": _short(params.get("fromImage") or params.get("fromSrc"), 256),
                "tag": _short(params.get("tag"), 128),
            }
            # Never contacts a registry; this is the daemon's wording for "no route out".
            return self._message(500, "dial tcp: lookup registry-1.docker.io on 127.0.0.53:53: server misbehaving")
        if ctx.method == "POST" and len(parts) == 3 and parts[0] == "containers" and parts[2] == "exec":
            ctx.groups["docker"] = {"action": "exec_create", "container": parts[1][:128], "cmd": _short(body.get("Cmd"))}
            return json_response({"Id": fresh_id}, 201)
        if ctx.method == "POST" and len(parts) == 3 and parts[0] == "exec" and parts[2] == "start":
            ctx.groups["docker"] = {"action": "exec_start", "exec_id": parts[1][:128]}
            return self._message(409, "Container is restarting, wait until the container is running")
        if ctx.method == "POST" and len(parts) == 3 and parts[0] == "containers" and parts[2] == "start":
            ctx.groups["docker"] = {"action": "container_start", "container": parts[1][:128]}
            return self._message(500, f"mkdir /var/lib/docker/overlay2/{fresh_id[:24]}-init: no space left on device")
        ctx.groups["docker"] = {"action": "other"}
        if parts[0] in ("containers", "images", "exec", "volumes", "networks", "build", "commit"):
            return self._message(500, "write /var/lib/docker/tmp: no space left on device")
        return self._message(404, "page not found")

    async def not_found(self, request: Request) -> Response:
        return self._message(404, "page not found")
