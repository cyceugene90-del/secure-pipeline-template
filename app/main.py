"""A tiny Flask service used as the clean target for the secure pipeline.

It has two small endpoints that do something mildly useful for a blue team
(hash a string, classify an IP address) and nothing else. It holds no
secrets, writes nothing to disk and talks to no other service.
"""

import hashlib
import ipaddress

from flask import Flask, jsonify, request

MAX_BODY_BYTES = 16 * 1024
ALLOWED_ALGORITHMS = ("sha256", "sha512", "sha3_256")


def create_app():
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = MAX_BODY_BYTES

    @app.after_request
    def security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = "default-src 'none'"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/health")
    def health():
        return jsonify(status="ok")

    @app.post("/api/v1/hash")
    def hash_text():
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return jsonify(error="expected a JSON object"), 400
        text = body.get("text")
        algorithm = body.get("algorithm", "sha256")
        if not isinstance(text, str):
            return jsonify(error="'text' must be a string"), 400
        if algorithm not in ALLOWED_ALGORITHMS:
            return jsonify(error="unsupported algorithm", allowed=list(ALLOWED_ALGORITHMS)), 400
        digest = hashlib.new(algorithm, text.encode("utf-8")).hexdigest()
        return jsonify(algorithm=algorithm, digest=digest)

    @app.get("/api/v1/ip")
    def classify_ip():
        raw = request.args.get("address", "")
        if not raw or len(raw) > 64:
            return jsonify(error="'address' is required and must be short"), 400
        try:
            address = ipaddress.ip_address(raw)
        except ValueError:
            return jsonify(error="not a valid IP address"), 400
        return jsonify(
            address=str(address),
            version=address.version,
            private=address.is_private,
            loopback=address.is_loopback,
            documentation=_is_documentation(address),
            globally_routable=address.is_global,
        )

    return app


DOCUMENTATION_NETWORKS = tuple(
    ipaddress.ip_network(n)
    for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)


def _is_documentation(address):
    return any(address in net for net in DOCUMENTATION_NETWORKS if net.version == address.version)


app = create_app()
