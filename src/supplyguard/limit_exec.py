"""POSIX launcher for trusted scanner executables."""
import os
import resource
import sys

if __name__ == "__main__":
    for kind, size in [(resource.RLIMIT_CPU, 25), (resource.RLIMIT_FSIZE, 4 << 20),
                       (resource.RLIMIT_AS, 2 << 30), (resource.RLIMIT_NOFILE, 128)]:
        resource.setrlimit(kind, (size, size))
    os.execv(sys.argv[1], sys.argv[1:])
