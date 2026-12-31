"""Offline Classic TAP bundle. Only read and verify the two upstream installers.

Populate .tools/tmp/legacy-tap-verification with the pinned inputs below.
The packager invokes Windows signature verification, never the installers.
"""
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import tarfile
from typing import NamedTuple

HERE = Path(__file__).resolve().parent
CACHE = HERE.parent / ".tools/tmp/legacy-tap-verification"
ARCHIVE = "https://build.openvpn.net/downloads/releases/"
PUBLISHER = "OpenVPN Technologies, Inc."


class Driver(NamedTuple):
    release: str
    size: int
    digest: str
    signer: str
    project: str
    commit: str
    source_file: str
    source_digest: str


DRIVERS = (
    Driver("9.9.2_3", 240536,
           "02e1013ee8d548edc3fbafab672977ea8c677cf1f0b57018652fcf2a2411cbfb",
           "669c56db590c0308ea25c4508375bb88611b06b1ae689a895dc6b19f4df5619c",
           "tap-windows", "5342f32f75b1b3544d55f5db9cd6715576ce2842",
           "tap-windows-9.9.2_3.tar.gz",
           "5d5fe79f0b4ad63d1f092b07936c206e15bca11785a3e12308f7687cc9260201"),
    Driver("9.21.2", 256240,
           "645bee92ba4e9f32ddfdd9f8519dc1b9f9ff0b0a8e87e342f08d39da77e499a9",
           "5ea48986cbb2b014628d8d1fd47754f496f425054baa726bb59a9fda0a1e4d8a",
           "tap-windows6", "ca0247030861b78f8de75898bcb6c0a86a842659",
           "tap-windows6-ca0247030861b78f8de75898bcb6c0a86a842659.tar.gz",
           "9916528e9a95cb07f30fe8307d0182920cd1a5049e8a7df2a9cb2e4e23ad340f"),
)


def _read(name, digest):
    data = (CACHE / name).read_bytes()
    if sha256(data).hexdigest() != digest:
        raise ValueError("Unexpected TAP file SHA-256: " + name)
    return data


def _signature(name, expected):
    powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    # Use a constant command and literal path. Require a trusted, timestamped
    # Authenticode signature as well as the exact upstream signing certificate.
    command = r"""
    $ErrorActionPreference = "Stop"
    Import-Module "$PSHOME\Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1"
    $s = Get-AuthenticodeSignature -LiteralPath $env:HAHASCALE_TAP_INPUT
    if ($s.Status -ne 'Valid' -or !$s.SignerCertificate -or !$s.TimeStamperCertificate) {exit 1}
    if ($s.SignerCertificate.GetNameInfo('SimpleName',$false) -cne $env:HAHASCALE_TAP_PUBLISHER) {exit 2}
    $sha = [Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($sha.ComputeHash($s.SignerCertificate.RawData)).Replace('-','') }
    finally { $sha.Dispose() }
    """
    result = subprocess.run(
        [powershell, "-NoProfile", "-NonInteractive", "-Command", command],
        cwd=powershell.parent, timeout=40, stdout=subprocess.PIPE, check=True,
        creationflags=subprocess.CREATE_NO_WINDOW,
        env={**os.environ, "HAHASCALE_TAP_INPUT": str(CACHE / name), "HAHASCALE_TAP_PUBLISHER": PUBLISHER},
    )
    if result.stdout.strip().decode("ascii").lower() != expected:
        raise ValueError("Unexpected TAP signing certificate: " + name)


def driver_files() -> dict[str, bytes]:
    guide = (HERE / "DRIVERS.md").read_text(encoding="utf-8-sig")
    files = {"Drivers/README.txt": guide.replace("\n", "\r\n").encode("utf-8-sig")}
    records = []
    for d in DRIVERS:
        installer = f"tap-windows-{d.release}.exe"
        data = _read(installer, d.digest)
        if len(data) != d.size:
            raise ValueError("Unexpected TAP installer size: " + installer)
        _signature(installer, d.signer)
        files["Drivers/" + installer] = data

        source = _read(d.source_file, d.source_digest)
        root = f"{d.project}-{d.commit}"
        version = d.release.split("_")[0]
        with tarfile.open(fileobj=BytesIO(source), mode="r:gz") as archive:
            if archive.pax_headers.get("comment") != d.commit:
                raise ValueError("Unexpected TAP source revision: " + d.source_file)
            spec = archive.extractfile(root + "/version.m4").read()
            if f"define([PRODUCT_VERSION], [{version}])".encode("ascii") not in spec.splitlines():
                raise ValueError("Unexpected TAP source version: " + d.source_file)
            for filename in ("COPYING", "COPYRIGHT.GPL"):
                license_data = archive.extractfile(root + "/" + filename).read()
                files[f"Drivers/Licenses/{d.release}/{filename}.txt"] = license_data
        files[f"Drivers/Source/{root}.tar.gz"] = source
        records.append({
            "installer": installer, "installerUrl": ARCHIVE + installer,
            "signatureUrl": ARCHIVE + installer + ".asc",
            "bytes": d.size, "sha256": d.digest,
            "publisher": PUBLISHER, "signingCertificateSha256": d.signer,
            "sourceProject": "OpenVPN/" + d.project, "sourceCommit": d.commit,
            "sourceVersion": version, "sourceSha256": d.source_digest,
            "sourceUrl": f"https://codeload.github.com/OpenVPN/{d.project}/tar.gz/{d.commit}",
        })
    files["Drivers/Source/versions.json"] = (json.dumps(records, indent=2) + "\n").encode("ascii")
    files["Drivers/SHA256SUMS.txt"] = "".join(
        f"{sha256(data).hexdigest()}  {name.removeprefix('Drivers/')}\r\n"
        for name, data in sorted(files.items())
    ).encode("ascii")
    return files
