"""
NetShield Sim - Flask Application Entry Point
Serves both the interactive web frontend and the REST API (/api/*)
powered by Flask, NetworkX, and JSON file storage (no SQL database required).

Run:
    python app.py
Then open:
    http://localhost:5000
"""

from __future__ import annotations

import os
from pathlib import Path

from flask import Flask, send_from_directory

from backend.api import api_bp
from backend.storage import JSONStore

BASE_DIR = Path(__file__).resolve().parent


def create_app(store_dir: str | Path | None = None) -> Flask:
    app = Flask(__name__, static_folder=None)

    resolved_store = Path(store_dir) if store_dir else (BASE_DIR / "data" / "store")
    app.config["JSON_STORE"] = JSONStore(resolved_store)
    app.register_blueprint(api_bp)

    @app.after_request
    def add_headers(response):
        response.headers.setdefault("Access-Control-Allow-Origin", "*")
        response.headers.setdefault("Access-Control-Allow-Headers", "Content-Type")
        response.headers.setdefault("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        return response

    @app.route("/")
    def index():
        return send_from_directory(BASE_DIR, "index.html")

    @app.route("/css/<path:filename>")
    def serve_css(filename: str):
        return send_from_directory(BASE_DIR / "css", filename)

    @app.route("/js/<path:filename>")
    def serve_js(filename: str):
        return send_from_directory(BASE_DIR / "js", filename)

    @app.route("/data/<path:filename>")
    def serve_data(filename: str):
        return send_from_directory(BASE_DIR / "data", filename)

    return app


app = create_app()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    print(f"NetShield Sim running at http://localhost:{port} (Flask + NetworkX + JSON store)")
    app.run(host="127.0.0.1", port=port, debug=False, threaded=True)
