# Bunker AI 1.2 for Apple Silicon

The installer uses the published signed 1.2-apple release based on RC19. It
does not rebuild or change the RC19 product, models, or signed media index.

Use `download-macos-1.2.py`, `install-macos-1.2.py`, `macos-media-transport.py`, and
`owner-bootstrap-macos-1.2.tar.gz` from the same signed installer archive. Run as the logged-in user on native Apple Silicon
with Python 3.9 or newer. Docker Desktop remains an external requirement
for the actual Basic or Full installation.

## Hugging Face access for Full media

The five pyannote model files require your own Hugging Face access. Sign in at
[the model page](https://huggingface.co/pyannote/speaker-diarization-community-1)
and accept its access conditions, then create a read token at
[Access Tokens](https://huggingface.co/settings/tokens). A fine-grained read
token must allow gated-model reads for this model. When the installer asks,
paste the token into the hidden prompt and press Enter; nothing will appear
while typing. The installer does not save the token to disk. For an unattended run, supply it in the `HF_TOKEN`
environment variable. Never put it in a command-line argument, log, or
shared file. n8n is downloaded anonymously from Docker Hub.

## Download with progress and resume

The public download directory contains the signed 1.2 controls and 471
payload parts. Another 11 exact n8n layers are fetched from Docker Hub and
five pyannote files from the pinned Hugging Face revision. Six small RC19
owner files are inside the signed installer archive. All 22 owner files are
checked against the unchanged signed media index. The total network budget
is about 113.19 GB from an empty cache.

~~~sh
python3 -I -B download-macos-1.2.py \
  --assets "$HOME/bunker-1.2-downloads" --jobs 4
~~~

The default is four parallel transfers; choose one to eight with `--jobs`.
Before transfer, the downloader prints total and remaining bytes. Separate
progress displays report bytes received, verified parts and average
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
  --medium "$HOME/bunker-1.2-media"
~~~

Keep the download cache and assembled medium separate. This mode needs
space for both (about 226.4 GB altogether, plus filesystem overhead); the
actual installation needs additional space. To fetch only the public parts,
add `--public-only`. To use owner files already obtained separately or from
offline storage, supply `--owner-media /path/to/owner-media` when assembling.

The installer can perform the same download, with the size warning and
progress display, before a fresh Basic or Full installation:

~~~sh
python3 -I -B install-macos-1.2.py full \
  --download-cache "$HOME/bunker-1.2-downloads" \
  --medium "$HOME/bunker-1.2-media" \
  --state-root "$HOME/bunker-1.2-full" \
  --content-variant qwen-en
~~~

Replace `full` with `basic` and use a separate new state directory for Basic.
The complete signed medium is assembled before either profile starts.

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
