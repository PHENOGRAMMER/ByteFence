import asyncio
import json
import os
import struct
import uuid
from typing import Any


PROTOCOL_VERSION = 1
MAX_FRAME_BYTES = 1 << 20
FRAME_HEADER_SIZE = 4

DEFAULT_SOCKET_PATH = "/tmp/bytefence-supervisor.sock"


class SupervisorUnavailableError(Exception):
    """Raised when the supervisor cannot be reached."""


class SupervisorProtocolError(Exception):
    """Raised when the supervisor returns an invalid response."""


class SupervisorClient:
    """Async client for communicating with the Go supervisor."""

    def __init__(
        self,
        socket_path: str | None = None,
        timeout_seconds: float = 5.0,
    ) -> None:
        self.socket_path = (
            socket_path
            or os.getenv("BYTEFENCE_SUPERVISOR_SOCKET")
            or DEFAULT_SOCKET_PATH
        )

        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")

        self.timeout_seconds = timeout_seconds

    async def request(
        self,
        operation: str,
        payload: dict[str, Any] | None = None,
        request_timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        """Send one framed JSON request and receive one response."""

        if (
            request_timeout_seconds is not None
            and request_timeout_seconds <= 0
        ):
            raise ValueError("request_timeout_seconds must be positive")

        request_timeout = (
            self.timeout_seconds
            if request_timeout_seconds is None
            else request_timeout_seconds
        )

        if operation not in {"health", "execute"}:
            raise ValueError(f"Unsupported supervisor operation: {operation}")

        if operation == "health" and payload is not None:
            raise ValueError("Health requests cannot contain a payload")

        if operation == "execute" and not isinstance(payload, dict):
            raise ValueError("Execution requests require a JSON object payload")

        request_id = uuid.uuid4().hex

        message: dict[str, Any] = {
            "version": PROTOCOL_VERSION,
            "request_id": request_id,
            "operation": operation,
        }

        if payload is not None:
            message["payload"] = payload

        try:
            encoded = json.dumps(
                message,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode("utf-8")
        except (TypeError, ValueError, UnicodeEncodeError) as exc:
            raise SupervisorProtocolError(
                "Unable to encode supervisor request"
            ) from exc

        if not 0 < len(encoded) <= MAX_FRAME_BYTES:
            raise SupervisorProtocolError(
                "Outgoing supervisor request exceeds the frame size limit"
            )

        frame = struct.pack("!I", len(encoded)) + encoded

        try:
            async with asyncio.timeout(request_timeout):
                reader, writer = await asyncio.open_unix_connection(
                    self.socket_path
                )

                try:
                    writer.write(frame)
                    await writer.drain()

                    header = await reader.readexactly(FRAME_HEADER_SIZE)
                    response_size = struct.unpack("!I", header)[0]

                    if not 0 < response_size <= MAX_FRAME_BYTES:
                        raise SupervisorProtocolError(
                            f"Invalid response frame size: {response_size}"
                        )

                    response_data = await reader.readexactly(response_size)

                finally:
                    writer.close()

                    try:
                        await writer.wait_closed()
                    except (ConnectionError, OSError):
                        pass

        except (OSError, asyncio.IncompleteReadError, TimeoutError) as exc:
            raise SupervisorUnavailableError(
                "The ByteFence supervisor is unavailable"
            ) from exc

        try:
            response = json.loads(response_data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SupervisorProtocolError(
                "Supervisor returned invalid JSON"
            ) from exc

        self._validate_response(response, request_id)

        return response

    @staticmethod
    def _validate_response(
        response: Any,
        expected_request_id: str,
    ) -> None:
        if not isinstance(response, dict):
            raise SupervisorProtocolError(
                "Supervisor response must be a JSON object"
            )

        allowed_fields = {
            "version",
            "request_id",
            "ok",
            "result",
            "error",
        }

        if set(response) - allowed_fields:
            raise SupervisorProtocolError(
                "Supervisor response contains unknown fields"
            )

        if (
            type(response.get("version")) is not int
            or response["version"] != PROTOCOL_VERSION
        ):
            raise SupervisorProtocolError(
                "Unsupported supervisor response version"
            )

        if response.get("request_id") != expected_request_id:
            raise SupervisorProtocolError(
                "Supervisor response request ID does not match"
            )

        if type(response.get("ok")) is not bool:
            raise SupervisorProtocolError(
                "Supervisor response has an invalid status"
            )

        if response["ok"]:
            if "error" in response:
                raise SupervisorProtocolError(
                    "Successful response cannot contain an error"
                )

            if not isinstance(response.get("result"), dict):
                raise SupervisorProtocolError(
                    "Successful response must contain an object result"
                )

        else:
            error = response.get("error")

            if not isinstance(error, dict):
                raise SupervisorProtocolError(
                    "Failed response must contain an error object"
                )

            if (
                not isinstance(error.get("code"), str)
                or not isinstance(error.get("message"), str)
            ):
                raise SupervisorProtocolError(
                    "Supervisor returned a malformed error"
                )

            if "result" in response:
                raise SupervisorProtocolError(
                    "Failed response cannot contain a result"
                )

    async def health(self) -> dict[str, Any]:
        """Check whether the supervisor is responding."""

        response = await self.request("health")

        if not response["ok"]:
            raise SupervisorProtocolError(
                "Supervisor health operation failed"
            )

        result = response["result"]

        if result.get("status") != "healthy":
            raise SupervisorProtocolError(
                "Supervisor reported an unhealthy status"
            )

        return result