from fastapi import FastAPI, HTTPException

from app.schemas import ExecutionRequest
from app.supervisor_client import (
    SupervisorClient,
    SupervisorProtocolError,
    SupervisorUnavailableError,
)


app = FastAPI(
    title="ByteFence API",
    description=(
        "A secure, isolated code execution service "
        "designed for AI agents."
    ),
    version="0.1.0",
)

supervisor_client = SupervisorClient()


@app.get("/health", tags=["System"])
async def health_check():
    """Check whether the API process is running."""

    return {
        "status": "healthy",
        "service": "bytefence-api",
        "execution_enabled": False,
    }


@app.get("/ready", tags=["System"])
async def readiness_check():
    """Check whether the API can communicate with its supervisor."""

    try:
        supervisor_health = await supervisor_client.health()

    except SupervisorUnavailableError:
        raise HTTPException(
            status_code=503,
            detail={
                "code": "SUPERVISOR_UNAVAILABLE",
                "message": "The ByteFence supervisor is unavailable.",
            },
        )

    except SupervisorProtocolError:
        raise HTTPException(
            status_code=502,
            detail={
                "code": "SUPERVISOR_PROTOCOL_ERROR",
                "message": "The supervisor returned an invalid response.",
            },
        )

    return {
        "status": "ready",
        "service": "bytefence-api",
        "supervisor": supervisor_health["status"],
        "execution_enabled": False,
    }


@app.post(
    "/v1/execute",
    tags=["Execution"],
    responses={
        502: {"description": "Invalid supervisor response."},
        503: {"description": "Supervisor or sandbox unavailable."},
    },
)
async def execute_code(request: ExecutionRequest):
    """Forward a validated execution request to the Go supervisor."""

    payload = {
        "language": request.language,
        "code": request.code,
        "timeout_seconds": request.timeout_seconds,
        "memory_limit_mb": request.memory_limit_mb,
    }

    try:
        response = await supervisor_client.request(
            operation="execute",
            payload=payload,
        )

    except SupervisorUnavailableError:
        raise HTTPException(
            status_code=503,
            detail={
                "code": "SUPERVISOR_UNAVAILABLE",
                "message": "The ByteFence supervisor is unavailable.",
            },
        )

    except SupervisorProtocolError:
        raise HTTPException(
            status_code=502,
            detail={
                "code": "SUPERVISOR_PROTOCOL_ERROR",
                "message": "The supervisor returned an invalid response.",
            },
        )

    if response["ok"]:
        # A successful execution response is not expected until
        # the isolated execution backend has been implemented.
        raise HTTPException(
            status_code=502,
            detail={
                "code": "UNEXPECTED_SUPERVISOR_RESPONSE",
                "message": (
                    "The supervisor reported an execution result "
                    "while execution is not enabled."
                ),
            },
        )

    error = response["error"]

    if error["code"] == "SANDBOX_BACKEND_NOT_READY":
        raise HTTPException(
            status_code=503,
            detail=error,
        )

    raise HTTPException(
        status_code=502,
        detail={
            "code": "SUPERVISOR_REQUEST_REJECTED",
            "message": error["message"],
        },
    )