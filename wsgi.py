"""Single-worker Gunicorn entry point. Do not use --preload or multiple workers."""
from app import app, start_background_services

start_background_services()
