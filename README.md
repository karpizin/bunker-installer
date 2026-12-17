# Bunker AI installer

**Bunker AI 1.0.0 is released.** Use the signed assets and known-limitations
notes in the [v1.0.0 release](https://github.com/karpizin/bunker-installer/releases/tag/v1.0.0).
The GA assets are byte-identical to the accepted RC22 candidate; the signed
manifest still references pinned files on earlier RC tags. Those releases
must remain publicly available. A source branch or component tag alone is
not a product release.

For producing and accepting new AMD offline candidates, see the
[AMD release runbook](docs/amd-release-runbook.md). It is separate from the
released 1.0 installer commands below.

For the separately prepared Apple Silicon 1.2 installer, see
[macOS 1.2 installation](docs/install-macos-1.2.md). This is not the Ubuntu
installer below and does not imply the 1.2 assets are already published.

The installer targets AMD Ryzen AI Max+ 395, verifies the signed disk budget,
Vulkan, and Ubuntu 20.04, 22.04, 24.04, or 26.04. Full hardware acceptance was
performed on the AMD target, not on every listed Ubuntu version. It provides separate
stages for signed preparation, base-platform activation, initial n8n owner
setup, and physical module activation. Customer keys, Coder workspace ACL,
and real hardware sources remain explicit readiness gates.

Download `install.sh` and `product-bootstrap.py` from the same v1.0.0 release
into one directory. The bundled helper has SHA-256
`dfd1b974a809cd2489af417c5056379e9e3c19d0d764eafb9d856b69c59e5267`.
The shell script copies the helper into a private root-owned temporary directory,
checks the copy's digest, executes that copy, and removes it afterward; changing
the bundle after the copy cannot change the executed bytes. The shell entry
point itself does not execute downloaded code before the trust check. The
helper pins the product signing key, verifies the signed
manifest, downloads the Ops source by its signed size and SHA-256, and only
then runs the staged Ops installer. A missing or invalid signature fails closed.

Run these stages in order on the target Ubuntu host:

```sh
sudo sh install.sh --prepare
sudo sh install.sh --install-platform
sudo sh install.sh --initialize-n8n
sudo sh install.sh --activate-modules
```

Each command revalidates trust. Preparation does not activate services;
subsequent stages are separate so owner credentials, Coder ACL and physical
sources can be supplied and checked before module activation. Do not pipe
`install.sh` alone into a shell: its bundled helper is required. On an already
installed appliance with a completed Wikipedia index, a same-release
`--install-platform` rerun can fail; see the [known limitation](https://github.com/karpizin/bunker-ops/issues/178)
before using it as a repair step. Clean-host installation from removable media
is not part of this release's validated scope.

For an explicitly selected 1.0.0 prerelease acceptance run, an operator may
set `BUNKER_RELEASE_TAG` to a `v1.0.0-rcN` tag (for example,
`sudo env BUNKER_RELEASE_TAG=v1.0.0-rc2 sh install.sh --prepare`). This changes
only the fixed GitHub Release path; signature and pinned bootstrap checks are
unchanged. Without this variable the installer always targets `v1.0.0`.
Prerelease installation must be isolated from an existing appliance and must
not be represented as a completed public release.

For that acceptance run, set `BUNKER_ACCEPTANCE_ID` to a short safe name such
as `release-100-rc3`. The installer places its cache, staged sources, program
files and platform state under `/var/lib/bunker-acceptance/<id>/` instead of
the normal paths. This separates files, **not host-level services, Docker or
GPU ownership**. Do not activate the candidate concurrently with a working
installation: first preserve its recovery evidence, stop it in a controlled
maintenance window, and verify rollback. A successful `--prepare` alone is
not acceptance of activation.
