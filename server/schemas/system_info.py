from pydantic import BaseModel, Field


class SystemInfoRequest(BaseModel):
    """
    System information sent by an authenticated AI SOC Agent.
    """

    hostname: str = Field(
        ...,
        max_length=100,
    )

    username: str | None = Field(
        default=None,
        max_length=100,
    )

    os_name: str | None = Field(
        default=None,
        max_length=100,
    )

    os_version: str | None = Field(
        default=None,
        max_length=100,
    )

    os_release: str | None = Field(
        default=None,
        max_length=100,
    )

    architecture: str | None = Field(
        default=None,
        max_length=100,
    )

    ip_address: str | None = Field(
        default=None,
        max_length=100,
    )

    mac_address: str | None = Field(
        default=None,
        max_length=100,
    )

    cpu_count: int | None = Field(
        default=None,
        ge=1,
    )


class SystemInfoResponse(BaseModel):
    """
    Response returned by the SOC server after
    system information is processed.
    """

    success: bool

    message: str

    agent_id: str

    hostname: str

    updated: bool