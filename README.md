# Arch Linux ARM kernel for Xiaomi Pad 5 (nabu)

The initial 7.3.11 series comes from [Kumar-Jy/linux at 1c53f74a46](https://github.com/Kumar-Jy/linux/commit/1c53f74a462f62ed7d115905fb85aa2f67aaf6e0)
on `nabu/7.3.y`. Its 84 kernel commits were replayed on
[linux-rolling-stable at 47a79cccc9](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/commit/?id=47a79cccc934bdca1a0f2162e204074a86c83335).
That merge has the same tree as `v7.3.11`, the release used by the package.

The series starts with the fork's combined Nabu support commit. It includes
the driver, device tree and binding changes, including the charge threshold
change from a merged branch. The fork's package scripts, CI, status document,
Git ignore rules and defconfigs are excluded. The package uses its own
`config`, generated from the fork's `nabu_defconfig` with the Arch release
suffix, debug info disabled and the ksmbd module enabled.

## Updating the kernel

Run **rebase-patches** on the desired branch in GitHub Actions. It applies
the numbered patches to the previous release tag, rebases those commits
onto `linux-rolling-stable`, and regenerates the series. It builds the ARM64
kernel, device trees and modules before updating the package checksums and
pushing to the selected branch. A conflict stops the run before the push.
The workflow follows rolling stable across minor releases, even when the
package branch is named `v7.3.x`.

This updates the Linux base. Later Nabu changes in Kumar-Jy's fork need a
separate import. To inspect the current series locally, run the following
from the package root with a clean checkout of the matching Linux release.

```bash
source PKGBUILD
git clone --depth=1 --branch "v${pkgver%.0}" \
  https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git linux
git -C linux am --whitespace=nowarn "$PWD"/*.patch
```

**Build Test Package** runs on pushes and can also be started manually.
It uses makepkg to build `linux-nabu`, `linux-nabu-headers` and
`linux-nabu-uki`. The test UKI uses a temporary self-signed key.
