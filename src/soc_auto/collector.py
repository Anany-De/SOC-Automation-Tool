"""Read complete log records in bounded batches from local files."""

from __future__ import annotations

from pathlib import Path
import os
import stat
from typing import BinaryIO


class LogTail:
    def __init__(self, path: Path, *, from_start: bool = False) -> None:
        self.path = path
        self.from_start = from_start
        self.file: BinaryIO | None = None
        self.initialized = False
        self.discard_partial = False

    def close(self) -> None:
        if self.file is not None:
            self.file.close()
            self.file = None

    def read(self) -> str:
        try:
            current = self.path.stat()
        except FileNotFoundError:
            current = None
        if self.file is None:
            if current is None:
                self.initialized = True
                return ""
            if not stat.S_ISREG(current.st_mode):
                raise OSError(f"Log source must be a regular file: {self.path}")
            self.file = self.path.open("rb")
            if not self.initialized and not self.from_start:
                if self.file.seek(0, os.SEEK_END):
                    self.file.seek(-1, os.SEEK_END)
                    self.discard_partial = self.file.read(1) != b"\n"
            self.initialized = True

        opened = os.fstat(self.file.fileno())
        rotated = current is not None and (
            current.st_dev, current.st_ino
        ) != (opened.st_dev, opened.st_ino)
        if opened.st_size < self.file.tell():
            self.file.seek(0)
            self.discard_partial = False

        chunk = self.file.read(256 * 1024)
        end = chunk.rfind(b"\n") + 1
        if end:
            self.file.seek(end - len(chunk), os.SEEK_CUR)
            records = chunk[:end]
            if self.discard_partial:
                records = records.split(b"\n", 1)[1]
                self.discard_partial = False
            return records.decode("utf-8", errors="replace")
        if len(chunk) == 256 * 1024:
            # Drop overlong records without interpreting their suffix as a new event.
            self.discard_partial = True
        elif rotated:
            self.close()
            self.discard_partial = False
        else:
            self.file.seek(-len(chunk), os.SEEK_CUR)
        return ""
