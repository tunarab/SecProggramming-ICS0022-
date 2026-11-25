"""
secure_memory.py

Python strings and bytes are immutable, so a password stored in a normal
`str` stays in memory until the garbage collector reuses that memory, and
there is no way to overwrite it. To keep that window as small as possible,
secrets in this project (master key, decrypted passwords, decrypted vault
JSON) live in SecretBytes: a bytearray that we own and can zero.

What this does:
  * wipe() overwrites the buffer with zeros (ctypes.memset)
  * best-effort mlock/VirtualLock so the page is not written to swap
  * repr()/str() never show the contents, pickling is refused
  * works as a context manager, so `with` blocks wipe on exit, even on errors

What it cannot do (documented limitation): the master password typed at
the getpass prompt arrives as a Python str, and that copy cannot be wiped.
We convert it straight away and drop the reference.
"""

from __future__ import annotations

import ctypes
import hmac
import sys


def _zero(buf: bytearray) -> None:
    n = len(buf)
    if n:
        ctypes.memset((ctypes.c_char * n).from_buffer(buf), 0, n)


# ---------------------------------------------------------------------------
# Best-effort memory locking (keeps secret pages out of swap)
# ---------------------------------------------------------------------------

def _load_lockers():
    try:
        if sys.platform == "win32":
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            lock, unlock = k32.VirtualLock, k32.VirtualUnlock
            for f in (lock, unlock):
                f.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
                f.restype = ctypes.c_int
            return (lambda a, n: lock(a, n) != 0), (lambda a, n: unlock(a, n) != 0)
        import ctypes.util
        libc = ctypes.CDLL(ctypes.util.find_library("c") or None, use_errno=True)
        lock, unlock = libc.mlock, libc.munlock
        for f in (lock, unlock):
            f.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
            f.restype = ctypes.c_int
        return (lambda a, n: lock(a, n) == 0), (lambda a, n: unlock(a, n) == 0)
    except Exception:
        return None, None


_MLOCK, _MUNLOCK = _load_lockers()


def _address(buf: bytearray) -> int:
    return ctypes.addressof((ctypes.c_char * len(buf)).from_buffer(buf))


class SecretBytes:
    """A wipeable container for secret bytes."""

    __slots__ = ("_buf", "_wiped", "_locked")

    def __init__(self, size: int = 0):
        self._buf = bytearray(size)
        self._wiped = False
        self._locked = False
        if size and _MLOCK is not None:
            try:
                self._locked = _MLOCK(_address(self._buf), size)
            except Exception:
                self._locked = False

    # -- constructors -------------------------------------------------------

    @classmethod
    def copy_of(cls, data) -> "SecretBytes":
        """Copy any bytes-like object into a new wipeable buffer.
        The caller stays responsible for its own copy."""
        view = memoryview(data)
        sb = cls(view.nbytes)
        sb._buf[:] = view.cast("B")
        return sb

    @classmethod
    def from_str(cls, text: str) -> "SecretBytes":
        """Encode a str into a wipeable buffer. The str itself cannot be
        wiped (Python limitation), so callers should drop it right after."""
        encoded = bytearray(text.encode("utf-8"))
        try:
            return cls.copy_of(encoded)
        finally:
            _zero(encoded)

    # -- access -------------------------------------------------------------

    @property
    def buffer(self) -> bytearray:
        if self._wiped:
            raise ValueError("secret has been wiped")
        return self._buf

    @property
    def wiped(self) -> bool:
        return self._wiped

    def __len__(self) -> int:
        return len(self._buf)

    def equals(self, other: "SecretBytes") -> bool:
        """Constant-time comparison."""
        return hmac.compare_digest(bytes(self.buffer), bytes(other.buffer))

    # -- cleanup ------------------------------------------------------------

    def wipe(self) -> None:
        if self._wiped:
            return
        _zero(self._buf)
        if self._locked and _MUNLOCK is not None and len(self._buf):
            try:
                _MUNLOCK(_address(self._buf), len(self._buf))
            except Exception:
                pass
            self._locked = False
        self._wiped = True

    def __enter__(self) -> "SecretBytes":
        return self

    def __exit__(self, *exc) -> None:
        self.wipe()

    def __del__(self) -> None:
        try:
            self.wipe()
        except Exception:
            pass

    # -- never leak by accident ---------------------------------------------

    def __repr__(self) -> str:
        state = "wiped" if self._wiped else f"{len(self._buf)} bytes"
        return f"<SecretBytes [REDACTED] {state}>"

    __str__ = __repr__

    def __reduce__(self):
        raise TypeError("SecretBytes cannot be pickled")

    def __bool__(self) -> bool:
        return not self._wiped and len(self._buf) > 0


def harden_process() -> None:
    """Turn off core dumps on Linux/macOS, so a crash cannot write the
    decrypted vault or the key to a core file on disk."""
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except Exception:
        pass  # not available on Windows
