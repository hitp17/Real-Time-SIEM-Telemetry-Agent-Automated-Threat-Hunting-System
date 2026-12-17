import os

from dotenv import load_dotenv

# Load .env file
load_dotenv()


class Settings:
    """
    Central configuration class.

    Reads all environment variables once and makes them
    available throughout the application.
    """

    # ======================
    # Server
    # ======================
    HOST: str = os.getenv("HOST", "127.0.0.1")
    PORT: int = int(os.getenv("PORT", 8000))

    # ======================
    # Security
    # ======================
    SECRET_KEY: str = os.getenv("SECRET_KEY", "")

    # ======================
   # ======================
# PostgreSQL
# ======================

    POSTGRES_DB: str = os.getenv("POSTGRES_DB", "aisoc")

    POSTGRES_USER: str = os.getenv("POSTGRES_USER", "postgres")

    POSTGRES_PASSWORD: str = os.getenv("POSTGRES_PASSWORD", "postgres123")

    POSTGRES_HOST: str = os.getenv("POSTGRES_HOST", "postgres")

    POSTGRES_PORT: int = int(os.getenv("POSTGRES_PORT", 5432))

    # ======================
    # Redis
    # ======================
    REDIS_HOST: str = os.getenv("REDIS_HOST", "localhost")
    REDIS_PORT: int = int(os.getenv("REDIS_PORT", 6379))

    # ======================
    # Elasticsearch
    # ======================
    ELASTICSEARCH_HOST: str = os.getenv("ELASTICSEARCH_HOST", "localhost")
    ELASTICSEARCH_PORT: int = int(os.getenv("ELASTICSEARCH_PORT", 9200))

    # ======================
    # RabbitMQ
    # ======================
    RABBITMQ_HOST: str = os.getenv("RABBITMQ_HOST", "localhost")
    RABBITMQ_PORT: int = int(os.getenv("RABBITMQ_PORT", 5672))

    # ======================
    # AI
    # ======================
    OLLAMA_HOST: str = os.getenv("OLLAMA_HOST", "http://localhost:11434")


settings = Settings()