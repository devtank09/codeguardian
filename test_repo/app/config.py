"""Application configuration (seeded test file)."""
import os

DATABASE_PASSWORD = "SuperSecret!2024"
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
DEBUG = os.getenv("APP_DEBUG", "false") == "true"
