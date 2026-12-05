"""Create a browser NSS trust database without ``certutil`` (image has none).

Runs inside the digest-pinned Playwright image, which already ships NSS
(``libnss3.so``, ``libsoftokn3.so``). Through NSS's own API it creates an empty
``sql:`` database, imports only the project's **public** CA certificate, and sets
its trust to ``C,,`` (trusted CA for TLS servers). This is the equivalent of the
README's ``certutil -N`` / ``certutil -A -t 'C,,'`` commands. No private key is
read or stored. The result is mounted read-only into the browser HOME.

Usage (inside the container only): ``functional_nssdb.py CA_PEM OUT_DIR``.
Prints JSON with the created files, their SHA-256, and a read-back of the trust.
"""

import ctypes
import hashlib
import json
import ssl
import sys
from pathlib import Path

NICKNAME = b"is542-local-testbed-root"


class SECItem(ctypes.Structure):
    _fields_ = [
        ("type", ctypes.c_int),
        ("data", ctypes.POINTER(ctypes.c_ubyte)),
        ("len", ctypes.c_uint),
    ]


class CERTCertTrust(ctypes.Structure):
    _fields_ = [
        ("sslFlags", ctypes.c_uint),
        ("emailFlags", ctypes.c_uint),
        ("objectSigningFlags", ctypes.c_uint),
    ]


def build(ca_pem, out_dir):
    out = Path(out_dir)
    if any(out.iterdir()):
        raise SystemExit("output directory must be empty")
    der = ssl.PEM_cert_to_DER_cert(Path(ca_pem).read_text())
    nss = ctypes.CDLL("libnss3.so")
    nss.CERT_GetDefaultCertDB.restype = ctypes.c_void_p
    nss.CERT_NewTempCertificate.restype = ctypes.c_void_p
    nss.CERT_NewTempCertificate.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(SECItem),
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_int,
    ]
    nss.PK11_GetInternalKeySlot.restype = ctypes.c_void_p
    nss.PK11_ImportCert.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.c_char_p,
        ctypes.c_int,
    ]
    nss.CERT_ChangeCertTrust.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(CERTCertTrust),
    ]
    nss.CERT_GetCertTrust.argtypes = [ctypes.c_void_p, ctypes.POINTER(CERTCertTrust)]
    nss.CERT_FindCertByNickname.restype = ctypes.c_void_p
    nss.CERT_FindCertByNickname.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    nss.CERT_DestroyCertificate.argtypes = [ctypes.c_void_p]
    nss.PK11_FreeSlot.argtypes = [ctypes.c_void_p]
    nss.PK11_NeedUserInit.argtypes = [ctypes.c_void_p]
    nss.PK11_InitPin.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]

    if nss.NSS_InitReadWrite(f"sql:{out}".encode()) != 0:
        raise SystemExit("NSS_InitReadWrite failed")
    buffer = (ctypes.c_ubyte * len(der)).from_buffer_copy(der)
    item = SECItem(0, buffer, len(der))
    certdb = nss.CERT_GetDefaultCertDB()
    cert = nss.CERT_NewTempCertificate(certdb, ctypes.byref(item), None, 0, 1)
    slot = nss.PK11_GetInternalKeySlot()
    # Same as certutil -N --empty-password: initialise the new token, no password.
    if nss.PK11_NeedUserInit(slot) and nss.PK11_InitPin(slot, None, b"") != 0:
        raise SystemExit("PK11_InitPin failed")
    if not cert or nss.PK11_ImportCert(slot, cert, 0, NICKNAME, 0) != 0:
        raise SystemExit("PK11_ImportCert failed")
    trust = CERTCertTrust()
    if nss.CERT_DecodeTrustString(ctypes.byref(trust), b"C,,") != 0:
        raise SystemExit("CERT_DecodeTrustString failed")
    nss.CERT_DestroyCertificate(cert)
    found = nss.CERT_FindCertByNickname(certdb, NICKNAME)
    if not found or nss.CERT_ChangeCertTrust(certdb, found, ctypes.byref(trust)) != 0:
        raise SystemExit("CERT_ChangeCertTrust failed")
    readback = CERTCertTrust()
    if not found or nss.CERT_GetCertTrust(found, ctypes.byref(readback)) != 0:
        raise SystemExit("trust read-back failed")
    nss.CERT_DestroyCertificate(found)
    nss.PK11_FreeSlot(slot)
    if nss.NSS_Shutdown() != 0:
        raise SystemExit("NSS_Shutdown failed")
    files = {
        p.name: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(out.iterdir())
        if p.is_file()
    }
    return {
        "nickname": NICKNAME.decode(),
        "trust_requested": "C,,",
        "ssl_flags": readback.sslFlags,
        "expected_ssl_flags_include": trust.sslFlags,
        "ok": (readback.sslFlags & trust.sslFlags) == trust.sslFlags,
        "ca_der_sha256": hashlib.sha256(der).hexdigest(),
        "files": files,
    }


if __name__ == "__main__":
    print(json.dumps(build(sys.argv[1], sys.argv[2])))
