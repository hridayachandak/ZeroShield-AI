import hashlib
import os


def collect(directories, known_hashes=None):
    known_hashes = set((known_hashes or []))
    changes = []
    for directory in directories:
        if not os.path.isdir(directory):
            continue
        for root, _, files in os.walk(directory):
            for name in files[:250]:
                path = os.path.join(root, name)
                try:
                    digest = hashlib.sha256()
                    with open(path, "rb") as handle:
                        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                            digest.update(chunk)
                            if handle.tell() > 16 * 1024 * 1024:
                                break
                    hash_value = digest.hexdigest()
                    if hash_value in known_hashes:
                        changes.append({"action": "hash-match", "path": path, "hash": hash_value})
                except (OSError, PermissionError):
                    continue
    return {"changeCount": len(changes), "protectedDirectory": bool(directories), "changes": changes}
