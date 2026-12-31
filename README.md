# The source of gala micro's BusyBox

gala micro (<https://github.com/bjorn-ali-goransson/gala-os>, `docs/GALA_MICRO.md`)
runs `vi` and a few other commands from BusyBox 1.36.1, which is under the
GNU General Public License, version 2 (`LICENSE`). This branch holds the
complete source of that binary. It shares no history with gala's own code.

| File | What it is |
|---|---|
| `busybox_1.36.1.orig.tar.bz2` | BusyBox's source, unmodified, as Ubuntu's archive has it (`SHA256SUMS`) |
| `busybox.sh` | the script that configures and builds it, the same as `micro/busybox.sh` |
| `LICENSE` | the GNU General Public License, version 2, from the tarball |
| `musl-copyright.txt` | the notices of musl (MIT), the C library linked into it |

To build it on Ubuntu for x86-64, with `gcc`, `make`, `linux-libc-dev`,
`musl-tools`, `binutils`, `curl` and `bzip2` installed:

    sh busybox.sh ./busybox

The script fetches the same tarball from Ubuntu's archive and checks its
SHA-256. If the address is gone, point `url` in the script at the file here
(`url=file:///full/path/busybox_1.36.1.orig.tar.bz2`).
