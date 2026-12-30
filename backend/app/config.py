from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    github_client_id: str
    github_client_secret: str
    github_redirect_uri: str
    cookie_secure: bool = True

    google_client_id: str
    google_client_secret: str
    google_redirect_uri: str

    database_url: str

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
