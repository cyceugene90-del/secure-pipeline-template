import pytest

from main import create_app


@pytest.fixture()
def client():
    return create_app().test_client()


def test_health(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.get_json() == {"status": "ok"}


def test_security_headers_are_set(client):
    response = client.get("/health")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Content-Security-Policy"] == "default-src 'none'"


def test_hash_default_is_sha256(client):
    response = client.post("/api/v1/hash", json={"text": "abc"})
    assert response.status_code == 200
    assert response.get_json()["digest"] == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )


def test_hash_rejects_unknown_algorithm(client):
    response = client.post("/api/v1/hash", json={"text": "abc", "algorithm": "md5"})
    assert response.status_code == 400


@pytest.mark.parametrize("body", [None, [], "text", {"text": 5}, {}])
def test_hash_rejects_bad_bodies(client, body):
    response = client.post("/api/v1/hash", json=body)
    assert response.status_code == 400


def test_hash_rejects_oversized_body(client):
    response = client.post("/api/v1/hash", json={"text": "a" * 20000})
    assert response.status_code == 413


@pytest.mark.parametrize(
    "address,documentation,private",
    [
        ("192.0.2.10", True, True),
        ("198.51.100.7", True, True),
        ("203.0.113.200", True, True),
        ("2001:db8::1", True, True),
        ("10.1.2.3", False, True),
    ],
)
def test_ip_classification(client, address, documentation, private):
    data = client.get("/api/v1/ip", query_string={"address": address}).get_json()
    assert data["documentation"] is documentation
    assert data["private"] is private


@pytest.mark.parametrize("address", ["", "not-an-ip", "999.1.1.1", "1" * 100])
def test_ip_rejects_bad_input(client, address):
    response = client.get("/api/v1/ip", query_string={"address": address})
    assert response.status_code == 400
