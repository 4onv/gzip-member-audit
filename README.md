# Gzip Member Audit

**Check whether a decoder reads every member of a gzip stream.** Get the offset, size, and decoded SHA-256 for each member. Compare a decoder's output with the complete payload and identify when it matches only a prefix.

Download [gzip_member_audit.py](https://github.com/4onv/gzip-member-audit/releases/latest/download/gzip_member_audit.py) and use Python 3.11 or newer.

```sh
python gzip_member_audit.py demo
```

The synthetic demo has two members. It compares the full decoded stream with output containing only the first member.

```sh
python gzip_member_audit.py inspect captured.gz
python gzip_member_audit.py inspect captured.gz --decoded decoder-output.bin --json
```

Supply the raw gzip bytes and, optionally, a file containing the decoder's result. Offsets are zero-based compressed byte positions. JSON includes per-member and cumulative decoded hashes, total decoded size, and the output comparison. Matching uses byte count and SHA-256. When several leading members have the same cumulative output due to empty members, the comparison reports the longest matching prefix.

Exit **0** means the input was read successfully and the supplied output, if any, matched. Exit **1** means the decoder output differed or a requested repeat check failed. Exit **2** means a malformed or truncated stream, unreadable file, or limit failure. The synthetic demo exits 0 while showing its illustrative mismatch.

The CLI streams through the file with the standard library and writes no decompressed payload. zlib validates each member's gzip trailer. Final zero padding is counted. Other trailing bytes are rejected. The default total decoded limit is 256 MiB, adjustable with `--max-output BYTES`. The member limit is 10,000. HTTP transfer encoding, live capture, and non-gzip streams are outside this release's scope.

Run `python -m unittest discover -s tests -v`. [Gzip format](https://www.rfc-editor.org/rfc/rfc1952) · [December 4 research](docs/research-2026-12-04.md)

## Detect a batch appended twice

Run `python gzip_member_audit.py inspect samples.csv.gz --fail-repeated --json` to group identical nonempty decoded members by size and SHA-256, even when compressed differently or separated by other batches. Each repeated group lists one-based member numbers and extra decoded bytes beyond the first copy. Exit 1 flags a repeat or a decoder mismatch. Empty members are ignored. Legitimate identical batches also match, so review the groups before drawing conclusions. This compares complete members only.
