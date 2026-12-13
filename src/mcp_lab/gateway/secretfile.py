"""Read the gateway's own trust files only when other users can't change them (#59).

The HMAC key (or forward-secure key state) lets whoever reads it forge the log, and
whoever can *write* it, or the sessions file, can make the gateway trust their own key
or token. Like sshd's StrictModes, the gateway refuses such files instead of using them:

- a file that isn't regular (a FIFO, a device) is refused;
- a file group or others can write is always refused;
- a secret (key, upstream token) group or others can read is refused unless the
  operator passes ``allow_shared`` (``--allow-shared-key``), for container bind mounts
  where the file must be readable by another UID.

The checks use ``fstat`` on the open descriptor, so they judge the file actually read.
Symlinks are followed on purpose: Kubernetes mounts Secrets through them. Mode bits
mean nothing on Windows, where only the regular-file check applies.
"""

import os
import stat
from pathlib import Path

SHARED_FLAG = "--allow-shared-key"


class InsecureFile(ValueError):
    """A trust file the gateway won't use; the message says how to fix it."""


def _check(path: Path, st: os.stat_result, *, secret: bool, allow_shared: bool) -> None:
    if not stat.S_ISREG(st.st_mode):
        raise InsecureFile(f"{path}: not a regular file")
    if os.name == "nt":
        return
    mode = stat.S_IMODE(st.st_mode)
    if mode & 0o022:
        raise InsecureFile(
            f"{path} is writable by group or others (mode {mode:04o}); run: chmod go-w {path}"
        )
    if secret and mode & 0o044 and not allow_shared:
        raise InsecureFile(
            f"{path} is readable by group or others (mode {mode:04o}); run: chmod 600 {path}, "
            f"or pass {SHARED_FLAG} if another UID must read it (a container bind mount)"
        )


def read_checked(path: str | os.PathLike[str], *, secret: bool, allow_shared: bool = False) -> str:
    """The file's text, after refusing modes that let other users change (or read) it."""
    p = Path(path)
    fd = os.open(p, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    try:
        _check(p, os.fstat(fd), secret=secret, allow_shared=allow_shared)
        f = os.fdopen(fd, encoding="utf-8")
    except BaseException:
        os.close(fd)
        raise
    with f:
        return f.read()
