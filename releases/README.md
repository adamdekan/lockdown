# Releases

To publish a version, push a file `vX.Y.Z.md` to `main`. Its first line names the commit, the rest is the text of the release:

```
<!-- commit: 0123456789abcdef0123456789abcdef01234567 -->
**Pre-release.** ...
```

The workflow [Release](../.github/workflows/release.yml) then builds the installers from that commit, runs the unit tests,
installs and removes the packages in Debian and Fedora, and publishes tag, files, `SHA256SUMS` and a signed statement about where the files were built.
It never changes a tag or a release that exists. If a run fails, nothing is published; fix the cause and run the failed jobs again.

- The end-to-end test isn't part of it, it needs a lab. Run it on the commit first, see "Prove it" in the [README](../README.md).
- To make each release wait for a person, add a required reviewer to the environment `release` in the settings of the repository.
- Check a download: `gh attestation verify FILE --repo adamdekan/lockdown`. This proves that this repository's workflow built the file.
  It doesn't replace a code signature: Windows and macOS don't look at it.
