#!/bin/sh
# Install packages, and name the cause when the runner's apt cannot see the
# Ubuntu archive.
#
# `apt-get update` exits 0 when a source yields nothing at all. On a runner
# whose Ubuntu sources are configured through a mirror list that comes out
# empty, the update therefore "succeeds" with an index holding only the
# other sources, and the failure surfaces one command later, as
# `apt-get install` saying "Unable to locate package gdb" -- which reads
# like the package is gone from the archive rather than like the archive is
# missing from the index. Measured on two attempts of one job, minutes
# apart and on the same commit: image 20261129.15.1 fetched 82 source
# lines, the first of them `file:/etc/apt/apt-mirrors.txt Mirrorlist`,
# and installed; image 20261207.23.1 fetched 4, all from
# packages.microsoft.com, with no Ubuntu line and no error, and then could
# locate none of gdb, ovmf, xorriso, mtools, msitools or musl-tools.
#
# So the archive is checked here, before the install, and the step fails
# naming it, with the image version and the runner's own mirror
# configuration printed: the next occurrence says what happened instead of
# reading as a package that stopped existing. The update also asks apt to
# fail on any source it could not fetch (--error-on=any, which a plain
# update does not) and to retry a fetch that fails transiently, which is
# apt's own mechanism for an unreliable mirror and not a loop around a
# command that keeps failing.
#
# The runner's image also lists Microsoft's package server, which has
# nothing these workflows install. It is taken off the list first: with
# --error-on=any its "429 Too Many Requests" failed a job that had no use
# for it.
#
# Usage: .github/apt-install.sh <package>...
set -e

if [ $# -eq 0 ]; then
    echo "usage: $0 <package>..." >&2
    exit 2
fi

grep -rls 'packages\.microsoft\.com' /etc/apt/sources.list.d/ | while read -r list; do
    echo "not asked, nothing here comes from it: $list"
    sudo rm -f "$list"
done

sudo apt-get -o Acquire::Retries=3 update --error-on=any

# `o=Ubuntu` is the archive's own origin in apt's policy, whatever mirror
# or host serves it, so this does not depend on the runner's cloud.
if ! apt-cache policy | grep -q 'o=Ubuntu'; then
    echo "apt's index holds no Ubuntu archive. What the runner has:"
    echo "  image: ${ImageVersion:-unknown} (ImageOS ${ImageOS:-unknown})"
    echo "  apt-cache policy:"
    apt-cache policy | sed 's/^/    /'
    echo "  sources:"
    grep -rsn '' /etc/apt/sources.list /etc/apt/sources.list.d/ | sed 's/^/    /'
    for m in /etc/apt/apt-mirrors.txt; do
        if [ -e "$m" ]; then
            echo "  $m ($(wc -c < "$m") bytes):"
            sed 's/^/    /' "$m"
        else
            echo "  $m: not present"
        fi
    done
    echo "::error::apt's index holds no Ubuntu archive (origin o=Ubuntu), so the packages this step installs cannot be found; the runner's image version and mirror configuration are above. This is the runner image's configuration, not a package that stopped existing."
    exit 1
fi

sudo apt-get install -y "$@"
