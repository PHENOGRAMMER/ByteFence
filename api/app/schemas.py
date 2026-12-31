from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class ExecutionRequest(BaseModel):
    """Validated request for executing code inside ByteFence."""

    model_config = ConfigDict(extra="forbid")

    language: Literal["python"]

    code: str = Field(
        min_length=1,
        max_length=100_000,
        description="Source code to execute.",
    )

    timeout_seconds: int = Field(
        default=5,
        ge=1,
        le=30,
        description="Maximum execution time in seconds.",
    )

    memory_limit_mb: int = Field(
        default=256,
        ge=32,
        le=1024,
        description="Maximum memory allocation in megabytes.",
    )

    @field_validator("code")
    @classmethod
    def validate_code(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Code cannot be empty or whitespace.")

        return value