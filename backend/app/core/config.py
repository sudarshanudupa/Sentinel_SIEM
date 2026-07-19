from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    app_name: str = "Enterprise SIEM API"
    elasticsearch_url: str = "http://localhost:9200"
    kafka_bootstrap_servers: str = "localhost:9092"
    alerts_topic: str = "alerts.created"


settings = Settings()
