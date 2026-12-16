import io
import zipfile

import pytest

from src import download


def make_zip(files):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def test_sha256_known_value():
    assert download.sha256(b"abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_verify_accepts_matching_checksum():
    download.verify(b"abc", download.sha256(b"abc"), "abc")


def test_verify_rejects_wrong_checksum():
    with pytest.raises(ValueError):
        download.verify(b"abc", "0" * 64, "abc")


def test_extract_single_csv_returns_content():
    data = make_zip({"top-1m.csv": "1,google.com\n"})

    assert download.extract_single_csv(data) == b"1,google.com\n"


def test_extract_single_csv_rejects_multiple_files():
    data = make_zip({"a.csv": "x", "b.csv": "y"})

    with pytest.raises(ValueError):
        download.extract_single_csv(data)


def test_download_snapshot_writes_verified_files(tmp_path, monkeypatch):
    content = {"dataset.csv": b"hostname,label\n", "model.joblib": b"model"}
    snapshot = {
        tmp_path / "data" / "dataset.csv": ("dataset.csv", download.sha256(content["dataset.csv"])),
        tmp_path / "models" / "model.joblib": ("model.joblib", download.sha256(content["model.joblib"])),
    }
    monkeypatch.setattr(download, "SNAPSHOT", snapshot)
    monkeypatch.setattr(download, "BASE_DIR", tmp_path)
    monkeypatch.setattr(download, "fetch", lambda url: content[url.rsplit("/", 1)[1]])

    download.download_snapshot()

    assert (tmp_path / "data" / "dataset.csv").read_bytes() == content["dataset.csv"]
    assert (tmp_path / "models" / "model.joblib").read_bytes() == content["model.joblib"]


def test_download_snapshot_refuses_tampered_file(tmp_path, monkeypatch):
    target = tmp_path / "models" / "model.joblib"
    monkeypatch.setattr(download, "SNAPSHOT", {target: ("model.joblib", "0" * 64)})
    monkeypatch.setattr(download, "BASE_DIR", tmp_path)
    monkeypatch.setattr(download, "fetch", lambda url: b"tampered")

    with pytest.raises(ValueError):
        download.download_snapshot()

    assert not target.exists()
