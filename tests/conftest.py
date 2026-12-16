import logging
import os
import socket

import boto3
import pytest
import yaml
from moto.server import ThreadedMotoServer

from lumbung.config import load


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture(scope="session")
def s3_endpoint():
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    port = _free_port()
    server = ThreadedMotoServer(ip_address="127.0.0.1", port=port)
    server.start()
    os.environ.update(AWS_ACCESS_KEY_ID="test", AWS_SECRET_ACCESS_KEY="test", AWS_DEFAULT_REGION="us-east-1")
    yield f"http://127.0.0.1:{port}"
    server.stop()


@pytest.fixture
def bucket(s3_endpoint, request):
    name = "lumbung-" + request.node.name.lower().replace("_", "-")[:40]
    s3 = boto3.client("s3", endpoint_url=s3_endpoint, region_name="us-east-1")
    s3.create_bucket(Bucket=name, ObjectLockEnabledForBucket=True)
    return name


@pytest.fixture
def source(tmp_path):
    src = tmp_path / "src"
    (src / "docs").mkdir(parents=True)
    (src / "docs" / "report.txt").write_text("laporan triwulan\n" * 100)
    (src / "db.dump").write_bytes(os.urandom(5 * 1024 * 1024 + 123))  # spans two chunks
    (src / "empty.txt").write_text("")
    (src / "cache.tmp").write_text("excluded")
    (src / "link").symlink_to("docs/report.txt")
    os.chmod(src / "docs" / "report.txt", 0o640)
    return src


@pytest.fixture
def make_config(tmp_path, source, s3_endpoint, bucket, monkeypatch):
    monkeypatch.setenv("LUMBUNG_PASSPHRASE", "correct horse battery staple")

    def build(**overrides):
        media = tmp_path / "usb-media"
        media.mkdir(exist_ok=True)
        mount = tmp_path / "usb-mount"
        cfg = {
            "production": {"site": "surabaya-dc1", "media": "ssd"},
            "sources": [str(source)],
            "exclude": ["*.tmp"],
            "state_dir": str(tmp_path / "state"),
            "kdf_n": 2**12,
            "targets": [
                {"name": "nas", "type": "local", "path": str(tmp_path / "nas"), "media": "nas",
                 "site": "surabaya-dc1"},
                {"name": "cloud", "type": "s3", "bucket": bucket, "endpoint_url": s3_endpoint,
                 "region": "us-east-1", "media": "cloud", "site": "jakarta-region",
                 "object_lock": {"mode": "COMPLIANCE", "days": 30}},
                {"name": "usb", "type": "local", "path": str(mount), "media": "usb-hdd",
                 "site": "surabaya-vault",
                 "offline": {"connect_cmd": f"ln -sfn {media} {mount}", "disconnect_cmd": f"rm -f {mount}"}},
            ],
        }
        for k, v in overrides.items():
            cfg[k] = v
        path = tmp_path / "lumbung.yaml"
        path.write_text(yaml.safe_dump(cfg))
        return load(path)

    return build
