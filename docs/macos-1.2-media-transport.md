# macOS 1.2 media transport

The GitHub Release can carry large media files as independently checksummed
parts of at most 1 GiB. The signed transport envelope maps asset names, sizes
and SHA-256 values to the original relative media paths and file digests.
These parts are a transport encoding, not new binaries or model weights.
Receivers do not extract a multipart archive into the installation tree.

Obtain the verifier from the trusted installer source. Fetch the release
envelope, detached signature, public key, media index and the parts listed for
each required file. Place the parts in a local directory, keeping their names.
Then assemble the file into an existing directory in the media staging tree:

~~~sh
python3 macos-media-transport.py \
  --manifest macos-media-transport.json \
  --signature macos-media-transport.sig \
  --public-key bunker-product-release-2026.pem \
  --media-index media-index.json \
  --parts ./downloaded-parts \
  --media-path models/example/model.gguf \
  --destination ./staging/media/models/example/model.gguf
~~~

The verifier authenticates the envelope against the pinned product key, checks
the media index and each part, verifies the resulting file, and only then
creates the destination. It will not overwrite an existing file. A transport
signature does not replace the signed installer descriptor, graph, or the
installer's verification of the reconstructed medium.

The private RC19 inventory used for the transport rehearsal is not a public
asset list. Do not generate or upload the public envelope from it. The final
envelope must be derived from the independently approved public file set and
its new signed media index. Use the same author-approved release URL for
transport files and verify downloads anonymously before marking delivery
successful.
