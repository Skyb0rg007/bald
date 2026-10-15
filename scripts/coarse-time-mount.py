#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
# /// script
# requires-python = ">=3.13"
# dependencies = ["mfusepy==3.1.1"]
# ///
"""Mount a directory through FUSE with coarse timestamps, without root.

Every time the mount reports is rounded down to a whole second (or, with
--tick 2, an even second, as FAT stores them), which is how HFS+, ext4 with
128-byte inodes and many FUSE filesystems look to the relink cache; --tick 0
passes nanosecond times through unchanged, a plain FUSE mount. Writes,
renames and time changes pass through to SOURCE unchanged, so a rewrite at
the same size within one second leaves every reported time where it was.

    scripts/coarse-time-mount.py SOURCE MOUNTPOINT [--tick 0|2] [--readdir-delay S]

--readdir-delay makes every directory listing take S seconds longer, as a
slow network server's can. A forked link lists the output's directory for
leftovers after releasing the build and before recording the output in its
cache, so the delay holds that window open for a test to edit the output in.

It runs in the foreground until the mount is unmounted
(`fusermount3 -u MOUNTPOINT`) or it is interrupted. It needs a FUSE device
the user may open and fusermount3, but no root; it exits with status 77
when FUSE is unavailable, so callers can skip.
"""

import argparse
import errno
import os
import sys
import time

STAT_FIELDS = ("st_mode", "st_nlink", "st_uid", "st_gid", "st_size", "st_ino", "st_blocks")
STATVFS_FIELDS = (
    "f_bavail", "f_bfree", "f_blocks", "f_bsize", "f_favail",
    "f_ffree", "f_files", "f_flag", "f_frsize", "f_namemax",
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("source")
    parser.add_argument("mountpoint")
    parser.add_argument("--tick", type=int, default=1, choices=(0, 1, 2))
    parser.add_argument("--readdir-delay", type=float, default=0.0)
    args = parser.parse_args()
    if not os.access("/dev/fuse", os.R_OK | os.W_OK):
        print("coarse-time-mount: /dev/fuse is unavailable", file=sys.stderr)
        return 77
    try:
        from mfusepy import FUSE, FuseOSError, Operations
    except (ImportError, OSError) as error:
        print(f"coarse-time-mount: no FUSE library: {error}", file=sys.stderr)
        return 77

    tick_ns = args.tick * 1_000_000_000
    root = os.path.realpath(args.source)

    def real(path: str) -> str:
        """The source path behind a mount path (always absolute, "/...")."""
        return os.path.join(root, path.lstrip("/"))

    class Coarse(Operations):
        # Times cross the interface as integer nanoseconds.
        use_ns = True

        def getattr(self, path, fh=None):
            st = os.fstat(fh) if fh is not None else os.lstat(real(path))
            attrs = {key: getattr(st, key) for key in STAT_FIELDS}
            for key in ("st_atime", "st_mtime", "st_ctime"):
                ns = getattr(st, key + "_ns")
                attrs[key] = ns // tick_ns * tick_ns if tick_ns else ns
            return attrs

        def access(self, path, amode):
            if not os.access(real(path), amode):
                raise FuseOSError(errno.EACCES)

        def readdir(self, path, fh):
            if args.readdir_delay:
                time.sleep(args.readdir_delay)
            return [".", "..", *os.listdir(real(path))]

        def readlink(self, path):
            return os.readlink(real(path))

        def statfs(self, path):
            st = os.statvfs(real(path))
            return {key: getattr(st, key) for key in STATVFS_FIELDS}

        def chmod(self, path, mode):
            os.chmod(real(path), mode)

        def chown(self, path, uid, gid):
            os.chown(real(path), uid, gid)

        def utimens(self, path, times=None):
            os.utime(real(path), ns=times, follow_symlinks=False)

        def mknod(self, path, mode, dev):
            os.mknod(real(path), mode, dev)

        def mkdir(self, path, mode):
            os.mkdir(real(path), mode)

        def rmdir(self, path):
            os.rmdir(real(path))

        def unlink(self, path):
            os.unlink(real(path))

        def symlink(self, target, source):
            # `target` is the new name, `source` the text it holds.
            os.symlink(source, real(target))

        def link(self, target, source):
            # `target` is the new name of the existing `source`.
            os.link(real(source), real(target))

        def rename(self, old, new):
            os.replace(real(old), real(new))

        def open(self, path, flags):
            return os.open(real(path), flags)

        def create(self, path, mode, fi=None):
            return os.open(real(path), os.O_RDWR | os.O_CREAT | os.O_TRUNC, mode)

        def read(self, path, size, offset, fh):
            return os.pread(fh, size, offset)

        def write(self, path, data, offset, fh):
            return os.pwrite(fh, data, offset)

        def truncate(self, path, length, fh=None):
            if fh is None:
                os.truncate(real(path), length)
            else:
                os.ftruncate(fh, length)

        def fallocate(self, path, mode, offset, length, fh):
            if mode != 0:
                raise FuseOSError(errno.EOPNOTSUPP)
            os.posix_fallocate(fh, offset, length)

        def flush(self, path, fh):
            pass

        def fsync(self, path, datasync, fh):
            if datasync:
                os.fdatasync(fh)
            else:
                os.fsync(fh)

        def release(self, path, fh):
            os.close(fh)

    try:
        # hard_remove: unlink a file still open rather than hide it as
        # .fuse_hidden*, which would keep its directory from being removed.
        FUSE(Coarse(), args.mountpoint, foreground=True, nothreads=False, hard_remove=True)
    except RuntimeError as error:
        print(f"coarse-time-mount: cannot mount: {error}", file=sys.stderr)
        return 77
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
