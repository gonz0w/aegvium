# SPDX-License-Identifier: BSD-3-Clause
"""Compose one private amd64 site set from inputs admitted by the build owner."""

import gzip
import io
import re
import tarfile

PRODUCT = "aegvium-0.0.0.tgz"
OFFLINE_PRODUCT = "aegvium-offline-0.0.0.tgz"
COMMISSION = "/usr/local/libexec/aegvium/commission"
PREFIX = "aegvium.install"
DIRECTORIES = (PREFIX, PREFIX + "/roles", PREFIX + "/frontend")
# Existing bundled commissioning file names and byte limits. Native placement
# additionally checks descriptor binding, complete route coverage and ownership.
FIXED = {
    "pair.snapshot": 8192, "frontend-mode": 9,
    "roles/backend.conf": 8192, "roles/cert.pem": 65536, "roles/key.pem": 16384,
    "roles/server.der": 16384, "roles/backend-client-root.der": 16384,
    "roles/backend-cert.pem": 65536, "roles/backend-key.pem": 16384,
    "frontend/frontend-role": 253, "frontend/frontend-listen": 21,
    "frontend/public.pem": 81920, "frontend/frontend.pem": 81920,
    "frontend/inspector-root.pem": 32768, "frontend/server.der": 16384,
    "frontend/client.der": 16384,
}


def bundled_inputs(instance):
    if instance.get("frontend-mode") != b"bundled\n" or not FIXED.keys() <= instance.keys():
        raise ValueError("incomplete bundled inputs")
    for role in ("client", "backend"):
        if not 1 <= sum(bool(re.fullmatch(r"roles/" + role + r"-[0-9a-f]{64}\.der", name))
                        for name in instance) <= 8:
            raise ValueError("incomplete bundled anchors")
    for name, data in instance.items():
        limit = FIXED.get(name)
        if limit is None:
            if not re.fullmatch(r"roles/(?:client|backend)-[0-9a-f]{64}\.der", name):
                raise ValueError("unexpected bundled input")
            limit = 16384
        if not isinstance(data, bytes) or not 0 < len(data) <= limit:
            raise ValueError("invalid bundled input size")


def bundled_site(packages, expected, *, consumer_key, commission_sha256, instance, offline33=False):
    """Return private site80.tgz bytes. The caller authenticates and signs media.

    Supply the merged BootWeave source on the build host's Python import path.
    expected binds the admitted stock and Aegvium archives. consumer_key is
    BootWeave's public-key tuple. instance contains protected file bytes under
    aegvium.install, read by its owner. No instance data enters the public report.
    """
    from tools.stock_site import site_set

    instance = dict(instance)
    bundled_inputs(instance)
    if consumer_key is None:
        raise ValueError("consumer package trust required")
    product = OFFLINE_PRODUCT if offline33 else PRODUCT
    if product not in packages or {PRODUCT, OFFLINE_PRODUCT} <= packages.keys():
        raise ValueError("ambiguous or missing product")
    authority = {name: "consumer" if name == product else "openbsd" for name in packages}
    setup = {"package": product, "path": COMMISSION, "arguments": [], "sha256": commission_sha256}
    generic, _ = site_set(packages, expected, authority, architecture="amd64",
                          root_package=product, setup=setup, consumer_key=consumer_key)
    output = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(generic), mode="r:gz") as base, \
            gzip.GzipFile(fileobj=output, mode="wb", mtime=0, filename="") as compressed, \
            tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for member in base:
            if member.name == PREFIX or member.name.startswith(PREFIX + "/"):
                raise ValueError("product input namespace already present")
            archive.addfile(member, base.extractfile(member) if member.isfile() else None)
        for name in DIRECTORIES:
            member = tarfile.TarInfo(name)
            member.type, member.mode = tarfile.DIRTYPE, 0o700
            archive.addfile(member)
        for name, data in sorted(instance.items()):
            member = tarfile.TarInfo(PREFIX + "/" + name)
            member.size, member.mode = len(data), 0o400
            archive.addfile(member, io.BytesIO(data))
    return output.getvalue()
