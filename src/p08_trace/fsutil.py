import json
import os
import shutil
import tempfile
from pathlib import Path


class OutputError(Exception):
    pass


def resolve(path):
    return Path(os.path.abspath(os.fspath(path)))


class FreshDir:
    """Write into a temp sibling and rename it into place only when everything succeeded."""

    def __init__(self, target):
        self.target = resolve(target)
        if self.target.exists() or self.target.is_symlink():
            raise OutputError(f"output {self.target} already exists, choose a new directory")
        if not self.target.parent.is_dir():
            raise OutputError(f"parent directory {self.target.parent} does not exist")
        self.tmp = None

    def __enter__(self):
        self.tmp = Path(tempfile.mkdtemp(prefix=f".{self.target.name}.", dir=self.target.parent))
        return self.tmp

    def __exit__(self, exc_type, exc, tb):
        if exc_type is None:
            try:
                os.rename(self.tmp, self.target)
                return False
            except OSError as err:
                shutil.rmtree(self.tmp, ignore_errors=True)
                raise OutputError(f"could not publish {self.target}: {err}") from None
        shutil.rmtree(self.tmp, ignore_errors=True)
        return False


def write_json(path, value, compact=False):
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        if compact:
            json.dump(value, fh, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        else:
            json.dump(value, fh, sort_keys=True, indent=1, ensure_ascii=False)
        fh.write("\n")


def write_new_file(path, text):
    target = resolve(path)
    if target.exists() or target.is_symlink():
        raise OutputError(f"output {target} already exists")
    if not target.parent.is_dir():
        raise OutputError(f"parent directory {target.parent} does not exist")
    fd, tmp = tempfile.mkstemp(prefix=f".{target.name}.", dir=target.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        os.link(tmp, target)
    except FileExistsError:
        raise OutputError(f"output {target} already exists") from None
    finally:
        os.unlink(tmp)
    return target
