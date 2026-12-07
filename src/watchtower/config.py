from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_env: str = "development"
    database_url: str
    test_database_url: str | None = None
    jwt_secret_key: str
    access_token_expire_minutes: int = 60
    cron_secret: str
    allow_local_webhooks: bool = False
    max_response_bytes: int = 5_242_880
    worker_poll_interval_seconds: int = 10


settings = Settings()  # pyright: ignore[reportCallIssue]
