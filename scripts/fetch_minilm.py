"""Fetch the pinned MiniLM ONNX encoder and tokenizer."""
import hashlib
import shutil
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.request import Request, urlopen

REPO = "sentence-transformers/all-MiniLM-L6-v2"
REVISION = "1110a243fdf4706b3f48f1d95db1a4f5529b4d41"
DESTINATION = Path(__file__).resolve().parents[1] / "artifacts/minilm"
FILES = {
    "onnx/model.onnx": ("sha256", "6fd5d72fe4589f189f8ebc006442dbb529bb7ce38f8082112682524616046452"),
    "tokenizer.json": ("git-blob-sha1", "cb202bfe2e3c98645018a6d12f182a434c9d3e02"),
}


def verify_file(path, algorithm, expected):
    if algorithm == "git-blob-sha1":
        content = path.read_bytes()
        digest = hashlib.sha1(f"blob {len(content)}\0".encode() + content).hexdigest()
    else:
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, algorithm).hexdigest()
    if digest != expected:
        raise ValueError(f"Checksum mismatch for {path.name}")


def download(relative_path):
    target = DESTINATION / Path(relative_path).name
    algorithm, expected = FILES[relative_path]
    if target.exists():
        verify_file(target, algorithm, expected)
        print(f"Verified cached {target.name}", flush=True)
        return
    temporary = target.with_suffix(".part")
    for host in ("https://huggingface.co", "https://hf-mirror.com"):
        url = f"{host}/{REPO}/resolve/{REVISION}/{relative_path}?download=true"
        try:
            print(f"Downloading {target.name} from {host}", flush=True)
            with urlopen(Request(url, headers={"User-Agent": "PermissionWatch/0.1"}), timeout=25) as response:
                with temporary.open("wb") as output:
                    shutil.copyfileobj(response, output, length=1024 * 1024)
            verify_file(temporary, algorithm, expected)
            temporary.replace(target)
            print(f"Verified {target.name}", flush=True)
            return
        except (OSError, ValueError) as error:
            print(f"{target.name}: {error}", flush=True)
            temporary.unlink(missing_ok=True)
    raise RuntimeError(f"Could not fetch {relative_path} at the pinned revision")


def main():
    DESTINATION.mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(download, FILES))


if __name__ == "__main__":
    main()

