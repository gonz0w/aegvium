# Aegvium package signing

The maintainer selected an offline production signing key on 2026-12-13.
Cam owns key custody and release approval. Keep this key separate from Git
commit and tag keys, OpenBSD stock keys, lab signers and per-instance TLS.
No production public key is currently enrolled. The existing lab packages
and media remain test inputs only.

## Enrollment

Use the designated disconnected OpenBSD signing machine and a new private
directory on protected offline storage. Confirm the destination and backup
custody with the owner first. Never generate the key on a build host,
in a test VM or on installer media. From the offline directory, the owner
runs [signify(1)](https://man.openbsd.org/signify.1) at a private console.

```sh
umask 077
test ! -e aegvium-01-pkg.sec && test ! -e aegvium-01-pkg.pub || exit 1
signify -G -p aegvium-01-pkg.pub -s aegvium-01-pkg.sec || exit 1
sha256 -q aegvium-01-pkg.pub
```

Use the interactive passphrase prompt. Keep the secret key and its protected
backup offline under owner control. Record the public filename and SHA-256
independently. Transfer only the public file to the verifier. Confirm its
fingerprint against the owner's independent record before accepting a pin
in a reviewed change. Test backup restoration and verification on the offline
system before the first release. No passphrases, secret files, private paths
or recovery details belong in Git, logs or issue comments.

## Signing and verification

1. Start from an independently reviewed source commit. Verify two fresh native
   builds, all notices, dependency provenance and [both archive hashes](README.md#check-each-regular-archive).
   Record the exact unsigned hash the owner selects. An equal staged digest
   cannot identify the selected archive.
2. Transfer only the selected regular package and reviewed hashes to the offline
   signer. Check the unsigned hash there. Use the native
   [pkg_sign(1)](https://man.openbsd.org/pkg_sign.1) tool with the dedicated
   key and separate input and output directories. Preserve the original.
3. On the verifier, compare the signing output with the selected unsigned
   archive. Check the public key against the independently enrolled pin.
   Verify the signature using the explicitly selected public key.

   ```sh
   test "$(sha256 -q aegvium-01-pkg.pub)" = "${ENROLLED_SHA256:?}" || exit 1
   signify -Vz -p aegvium-01-pkg.pub -x "${SIGNED_PACKAGE:?}" -m /dev/null || exit 1
   sha256 -q "$SIGNED_PACKAGE"
   ```

4. Supply the enrolled public filename, bytes and pin through BootWeave's
   existing consumer key tuple. Preserve the distinct OpenBSD stock trust
   domain. Authenticate the companion manifest independently as required by
   the installer contract. Repeat clean installation and installed readback
   on the exact signed artifact. Keep the normal package signature checks on.

Stop on any unexplained difference. An approved key does not approve an
artifact or a deployment. For key loss or suspected compromise, stop signing
and distribution, identify affected hashes, retire the pin, enroll a new
numbered identity and rebuild and retest affected media. Never fall back to
a lab key or trust a replacement delivered only by the affected package.
