# Bunker AI 1.2 for Apple Silicon

Status: the installer can use an existing signed local medium. Downloading
requires a signed public release. Private RC19 media and the transport draft
are not public release assets.

Use `download-macos-1.2.py`, `install-macos-1.2.py` and `macos-media-transport.py` from the same
trusted installer revision. Run as the logged-in user on native Apple Silicon
with Python 3.9 or newer. Docker Desktop remains an external requirement
for the actual Basic or Full installation.

## Download with progress and resume

The public download directory contains the signed 1.2 controls and 471
payload parts (about 113 GB total). The models and native payload remain
the signed RC19 bytes. The separately supplied owner files are not included.

~~~sh
python3 -I -B download-macos-1.2.py \
  --assets "$HOME/bunker-1.2-downloads" --jobs 4
~~~

The default is four parallel transfers; choose one to eight with `--jobs`.
The progress display reports bytes received, verified parts and average
download speed. If interrupted, repeat the same command with the same
directory. The downloader rechecks completed parts without downloading them
again and resumes incomplete parts with HTTPS byte-range requests. It
automatically retries transient network errors. A digest or range mismatch
is a refusal, not a successful download. Use an owned private directory on
a filesystem supporting normal macOS permissions and hardlinks (e.g. APFS).

To also assemble the offline medium without starting services:

~~~sh
python3 -I -B download-macos-1.2.py \
  --assets "$HOME/bunker-1.2-downloads" --jobs 4 \
  --medium "$HOME/bunker-1.2-media" \
  --owner-media /path/to/owner-media
~~~

Keep the download cache and assembled medium separate. This mode needs
space for both (about 226 GB altogether, plus filesystem overhead); the
actual installation needs additional space. The signed owner media list is
in `macos-1.2-release.json`. All 22 separately supplied files must match the
signed media index before complete assembly. Downloading the public files
alone is possible without them.

After assembly, use the existing signed local medium command below.

## Use an existing signed local medium

~~~sh
python3 -I -B install-macos-1.2.py basic \
  --signed-medium /path/to/verified/candidate \
  --state-root "$HOME/bunker-1.2-basic-check" --verify-only
~~~

Use `full` with a different new state directory for the Full profile. This
route authenticates the stock installer and runs it in place. It does not
download or duplicate the medium. `--verify-only` runs the stock profile
checks without starting services; omit it for a fresh installation. The
private medium may be used for a local rehearsal, not for distribution.

## Prepare without starting services

~~~sh
python3 -I -B install-macos-1.2.py basic \
  --medium "$HOME/bunker-1.2-media" --prepare-only
~~~

The default asset origin is `https://download.aigrid.cc/v1.2.0/`.
For a disconnected preparation, add `--assets /path/to/downloaded-assets`.
To use another HTTPS release mirror, add `--assets-url https://example.com/v1.2.0/`.
The mirror must serve the same signed files under their original names. All
signature, size, and SHA-256 checks still apply.
If the signed manifest separately lists owner media, also supply
`--owner-media /path/to/owner-media`, preserving the relative paths from
the signed media index. The installer verifies every such file by size and
SHA-256; it does not substitute an available but different file.

The first version stages the entire indexed medium, then the stock installer
selects the requested profile and model. Budget for the complete medium and
scratch space. A failed or interrupted run keeps already verified files in
its private staging directory. Repeating the same command reuses those files
after rechecking them. It does not repair a corrupt existing file or accept a
directory from another release. Use a new staging directory if either check
fails.

## Install

~~~sh
python3 -I -B install-macos-1.2.py full \
  --medium "$HOME/bunker-1.2-media" \
  --state-root "$HOME/bunker-1.2-full" \
  --content-variant qwen-en
~~~

Use a new state directory outside the medium. Add the same offline and owner
media flags as for preparation, if needed. The wrapper performs preparation
and then hands Basic or Full to the installer from the verified control kit.
That installer still verifies its own signatures and compatibility gates.
This wrapper performs new installations only; it does not migrate or resume
an existing product installation.

## Publication contract

Publish the independently verified X06/public media composition before using
the product tag. Keep the native installer, models and binaries byte-exact
where the approved composition permits it. The public delivery adds:

- `macos-1.2-release.json`, `.sig`, and the pinned product public key as
  `bunker-product-release-2026.pem`. The signed JSON uses
  `bunker.macos-public-install/v1`, `release: v1.2.0`, `target: darwin/arm64`,
  `signed_carrier_version: v1.2.0-rc19`, and `distribution: public`.
- `macos-1.2-control.tar.gz` with the complete `kit/`, the signed
  `subjects/` and `signatures/`, and `media/media-index.json`. Use regular
  archive entries with their explicit relative paths, no leading `./`, links
  or alternate top-level roots.
- `macos-media-transport.json`, `.sig`, and the parts referenced in that
  signed transport envelope. The outer manifest pins the control archive,
  transport and transport signature with `size_bytes` and `sha256`.
  `owner_media` maps exact relative media paths to executable flags. Together
  the transport and owner list must cover the signed media index exactly.
  If all media files are owner-supplied, use a signed transport envelope with
  an empty `files` map and list every media file in `owner_media`. This mode
  does not distribute the third-party payloads or satisfy any terms that
  apply to their acquisition or use by the recipient.

Temporary chunks are verified before assembly completes. The public envelope
must be authorized and signed after public X06 approval; a transport signature
alone does not replace the product signatures or independent K08.
