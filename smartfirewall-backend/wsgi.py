"""Gunicorn entry point for the Flask API."""

from smartfirewall import create_app

app = create_app()
