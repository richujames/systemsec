"""Windows Authenticode signature verification (embedded + catalog signatures) via ctypes."""

from __future__ import annotations

import ctypes
import sys
from ctypes import wintypes
from pathlib import Path

from file_inspector.core.models import SignatureStatus

# Error / status constants from WinError.h / WinTrust.h
ERROR_SUCCESS = 0
TRUST_E_NOSIGNATURE = 0x800B0100
TRUST_E_EXPLICIT_DISTRUST = 0x800B0111
TRUST_E_SUBJECT_NOT_TRUSTED = 0x800B0004
CRYPT_E_SECURITY_SETTINGS = 0x80092026

WTD_UI_NONE = 2
WTD_REVOKE_NONE = 0
WTD_CHOICE_FILE = 1
WTD_CHOICE_CATALOG = 2
WTD_STATEACTION_VERIFY = 0x00000001
WTD_STATEACTION_CLOSE = 0x00000002
WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00001000

CERT_QUERY_OBJECT_FILE = 0x00000001
CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED = 1 << 10
CERT_QUERY_FORMAT_FLAG_BINARY = 1 << 1
CERT_NAME_SIMPLE_DISPLAY_TYPE = 4

GENERIC_READ = 0x80000000
FILE_SHARE_READ = 0x00000001
OPEN_EXISTING = 3
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


# {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
WINTRUST_ACTION_GENERIC_VERIFY_V2 = GUID(
    0x00AAC56B,
    0xCD44,
    0x11D0,
    (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE),
)

# {F750E6C3-38EE-11D1-85E5-00C04FC295EE} (Driver / Windows catalog verification)
DRIVER_ACTION_VERIFY = GUID(
    0xF750E6C3,
    0x38EE,
    0x11D1,
    (ctypes.c_ubyte * 8)(0x85, 0xE5, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE),
)


class WINTRUST_FILE_INFO(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("pcwszFilePath", wintypes.LPCWSTR),
        ("hFile", wintypes.HANDLE),
        ("pgKnownSubject", ctypes.POINTER(GUID)),
    ]


class WINTRUST_CATALOG_INFO(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("dwCatalogVersion", wintypes.DWORD),
        ("pcwszCatalogFilePath", wintypes.LPCWSTR),
        ("pcwszMemberTag", wintypes.LPCWSTR),
        ("pcwszMemberFilePath", wintypes.LPCWSTR),
        ("hMemberFile", wintypes.HANDLE),
        ("pbCalculatedFileHash", ctypes.POINTER(ctypes.c_ubyte)),
        ("cbCalculatedFileHash", wintypes.DWORD),
        ("pcCatalogContext", ctypes.c_void_p),
        ("hCatAdmin", ctypes.c_void_p),
    ]


class _WINTRUST_DATA_UNION(ctypes.Union):
    _fields_ = [
        ("pFile", ctypes.POINTER(WINTRUST_FILE_INFO)),
        ("pCatalog", ctypes.POINTER(WINTRUST_CATALOG_INFO)),
    ]


class WINTRUST_DATA(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("pPolicyCallbackData", ctypes.c_void_p),
        ("pSIPClientData", ctypes.c_void_p),
        ("dwUIChoice", wintypes.DWORD),
        ("fdwRevocationChecks", wintypes.DWORD),
        ("dwUnionChoice", wintypes.DWORD),
        ("u", _WINTRUST_DATA_UNION),
        ("dwStateAction", wintypes.DWORD),
        ("hWVTStateData", wintypes.HANDLE),
        ("pwszURLReference", wintypes.LPCWSTR),
        ("dwProvFlags", wintypes.DWORD),
        ("dwUIContext", wintypes.DWORD),
        ("pSignatureSettings", ctypes.c_void_p),
    ]


class CATALOG_INFO(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("wszCatalogFile", wintypes.WCHAR * 260),
    ]


class CERT_INFO_MIN(ctypes.Structure):
    pass


class CERT_CONTEXT(ctypes.Structure):
    _fields_ = [
        ("dwCertEncodingType", wintypes.DWORD),
        ("pbCertEncoded", ctypes.POINTER(ctypes.c_ubyte)),
        ("cbCertEncoded", wintypes.DWORD),
        ("pCertInfo", ctypes.c_void_p),
        ("hCertStore", ctypes.c_void_p),
    ]


def verify_signature(path: Path) -> tuple[SignatureStatus, str | None]:
    """Verify embedded Authenticode or Windows Catalog signature for `path`."""
    if sys.platform != "win32":
        return SignatureStatus.NOT_APPLICABLE, None

    try:
        wintrust = ctypes.WinDLL("wintrust", use_last_error=True)
    except OSError:
        return SignatureStatus.ERROR, None

    status = _verify_embedded(wintrust, path)
    if status == SignatureStatus.VALID:
        signer = _extract_embedded_signer(path)
        return SignatureStatus.VALID, signer

    if status == SignatureStatus.INVALID:
        signer = _extract_embedded_signer(path)
        return SignatureStatus.INVALID, signer

    # Embedded signature absent -> check Windows Catalog store (used by many OS binaries)
    cat_status, cat_file = _verify_catalog(wintrust, path)
    if cat_status == SignatureStatus.VALID:
        signer = _extract_embedded_signer(Path(cat_file)) if cat_file else "Windows Catalog"
        return SignatureStatus.VALID, signer or "Windows Catalog"
    if cat_status == SignatureStatus.INVALID:
        return SignatureStatus.INVALID, None

    return status, None


def _verify_embedded(wintrust: ctypes.WinDLL, path: Path) -> SignatureStatus:
    file_info = WINTRUST_FILE_INFO(
        cbStruct=ctypes.sizeof(WINTRUST_FILE_INFO),
        pcwszFilePath=str(path),
        hFile=None,
        pgKnownSubject=None,
    )
    wtd = WINTRUST_DATA(
        cbStruct=ctypes.sizeof(WINTRUST_DATA),
        dwUIChoice=WTD_UI_NONE,
        fdwRevocationChecks=WTD_REVOKE_NONE,
        dwUnionChoice=WTD_CHOICE_FILE,
        u=_WINTRUST_DATA_UNION(pFile=ctypes.pointer(file_info)),
        dwStateAction=WTD_STATEACTION_VERIFY,
        dwProvFlags=WTD_CACHE_ONLY_URL_RETRIEVAL,
    )

    win_verify_trust = wintrust.WinVerifyTrust
    win_verify_trust.argtypes = [wintypes.HWND, ctypes.POINTER(GUID), ctypes.POINTER(WINTRUST_DATA)]
    win_verify_trust.restype = wintypes.LONG

    action = WINTRUST_ACTION_GENERIC_VERIFY_V2
    result = win_verify_trust(None, ctypes.byref(action), ctypes.byref(wtd)) & 0xFFFFFFFF

    wtd.dwStateAction = WTD_STATEACTION_CLOSE
    win_verify_trust(None, ctypes.byref(action), ctypes.byref(wtd))

    if result == ERROR_SUCCESS:
        return SignatureStatus.VALID
    if result == TRUST_E_NOSIGNATURE:
        return SignatureStatus.UNSIGNED
    if result in (TRUST_E_EXPLICIT_DISTRUST, TRUST_E_SUBJECT_NOT_TRUSTED, CRYPT_E_SECURITY_SETTINGS):
        return SignatureStatus.INVALID
    # Other non-zero codes (e.g. bad digest / revoked / untrusted root)
    return SignatureStatus.INVALID


def _verify_catalog(wintrust: ctypes.WinDLL, path: Path) -> tuple[SignatureStatus, str | None]:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    create_file = kernel32.CreateFileW
    create_file.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    create_file.restype = wintypes.HANDLE

    close_handle = kernel32.CloseHandle
    close_handle.argtypes = [wintypes.HANDLE]
    close_handle.restype = wintypes.BOOL

    file_handle = create_file(str(path), GENERIC_READ, FILE_SHARE_READ, None, OPEN_EXISTING, 0, None)
    if file_handle == INVALID_HANDLE_VALUE or not file_handle:
        return SignatureStatus.UNSIGNED, None

    cat_admin = ctypes.c_void_p()
    cat_info_handle = ctypes.c_void_p()
    try:
        acquire = wintrust.CryptCATAdminAcquireContext2
        acquire.argtypes = [
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(GUID),
            wintypes.LPCWSTR,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        acquire.restype = wintypes.BOOL

        driver_guid = DRIVER_ACTION_VERIFY
        if not acquire(ctypes.byref(cat_admin), ctypes.byref(driver_guid), "SHA256", None, 0):
            return SignatureStatus.UNSIGNED, None

        calc_hash = wintrust.CryptCATAdminCalcHashFromFileHandle2
        calc_hash.argtypes = [
            ctypes.c_void_p,
            wintypes.HANDLE,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(ctypes.c_ubyte),
            wintypes.DWORD,
        ]
        calc_hash.restype = wintypes.BOOL

        hash_size = wintypes.DWORD(0)
        calc_hash(cat_admin, file_handle, ctypes.byref(hash_size), None, 0)
        if hash_size.value == 0:
            return SignatureStatus.UNSIGNED, None

        hash_buf = (ctypes.c_ubyte * hash_size.value)()
        if not calc_hash(cat_admin, file_handle, ctypes.byref(hash_size), hash_buf, 0):
            return SignatureStatus.UNSIGNED, None

        enum_cat = wintrust.CryptCATAdminEnumCatalogFromHash
        enum_cat.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_ubyte),
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        enum_cat.restype = ctypes.c_void_p

        cat_info_handle = enum_cat(cat_admin, hash_buf, hash_size.value, 0, None)
        if not cat_info_handle:
            return SignatureStatus.UNSIGNED, None

        cat_struct = CATALOG_INFO(cbStruct=ctypes.sizeof(CATALOG_INFO))
        get_cat_info = wintrust.CryptCATCatalogInfoFromContext
        get_cat_info.argtypes = [ctypes.c_void_p, ctypes.POINTER(CATALOG_INFO), wintypes.DWORD]
        get_cat_info.restype = wintypes.BOOL

        if not get_cat_info(cat_info_handle, ctypes.byref(cat_struct), 0):
            return SignatureStatus.UNSIGNED, None

        member_tag = "".join(f"{b:02X}" for b in hash_buf)
        wci = WINTRUST_CATALOG_INFO(
            cbStruct=ctypes.sizeof(WINTRUST_CATALOG_INFO),
            dwCatalogVersion=2,
            pcwszCatalogFilePath=cat_struct.wszCatalogFile,
            pcwszMemberTag=member_tag,
            pcwszMemberFilePath=str(path),
            hMemberFile=file_handle,
            pbCalculatedFileHash=hash_buf,
            cbCalculatedFileHash=hash_size.value,
            hCatAdmin=cat_admin,
        )
        wtd = WINTRUST_DATA(
            cbStruct=ctypes.sizeof(WINTRUST_DATA),
            dwUIChoice=WTD_UI_NONE,
            fdwRevocationChecks=WTD_REVOKE_NONE,
            dwUnionChoice=WTD_CHOICE_CATALOG,
            u=_WINTRUST_DATA_UNION(pCatalog=ctypes.pointer(wci)),
            dwStateAction=WTD_STATEACTION_VERIFY,
            dwProvFlags=WTD_CACHE_ONLY_URL_RETRIEVAL,
        )

        win_verify_trust = wintrust.WinVerifyTrust
        win_verify_trust.argtypes = [wintypes.HWND, ctypes.POINTER(GUID), ctypes.POINTER(WINTRUST_DATA)]
        win_verify_trust.restype = wintypes.LONG

        action = WINTRUST_ACTION_GENERIC_VERIFY_V2
        result = win_verify_trust(None, ctypes.byref(action), ctypes.byref(wtd)) & 0xFFFFFFFF

        wtd.dwStateAction = WTD_STATEACTION_CLOSE
        win_verify_trust(None, ctypes.byref(action), ctypes.byref(wtd))

        if result == ERROR_SUCCESS:
            return SignatureStatus.VALID, cat_struct.wszCatalogFile
        return SignatureStatus.INVALID, cat_struct.wszCatalogFile
    except OSError:
        return SignatureStatus.ERROR, None
    finally:
        if cat_info_handle and cat_admin:
            release_cat = wintrust.CryptCATAdminReleaseCatalogContext
            release_cat.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD]
            release_cat(cat_admin, cat_info_handle, 0)
        if cat_admin:
            release_ctx = wintrust.CryptCATAdminReleaseContext
            release_ctx.argtypes = [ctypes.c_void_p, wintypes.DWORD]
            release_ctx(cat_admin, 0)
        close_handle(file_handle)


def _extract_embedded_signer(path: Path) -> str | None:
    """Extract the simple display name of the embedded Authenticode signer if present."""
    try:
        crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    except OSError:
        return None

    cert_store = ctypes.c_void_p()
    crypt_msg = ctypes.c_void_p()
    encoding = wintypes.DWORD()
    content_type = wintypes.DWORD()
    format_type = wintypes.DWORD()

    query_obj = crypt32.CryptQueryObject
    query_obj.argtypes = [
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_void_p,
    ]
    query_obj.restype = wintypes.BOOL

    ok = query_obj(
        CERT_QUERY_OBJECT_FILE,
        ctypes.c_wchar_p(str(path)),
        CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
        CERT_QUERY_FORMAT_FLAG_BINARY,
        0,
        ctypes.byref(encoding),
        ctypes.byref(content_type),
        ctypes.byref(format_type),
        ctypes.byref(cert_store),
        ctypes.byref(crypt_msg),
        None,
    )
    if not ok or not cert_store:
        return None

    enum_certs = crypt32.CertEnumCertificatesInStore
    enum_certs.argtypes = [ctypes.c_void_p, ctypes.POINTER(CERT_CONTEXT)]
    enum_certs.restype = ctypes.POINTER(CERT_CONTEXT)

    get_name = crypt32.CertGetNameStringW
    get_name.argtypes = [
        ctypes.POINTER(CERT_CONTEXT),
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.LPWSTR,
        wintypes.DWORD,
    ]
    get_name.restype = wintypes.DWORD

    free_cert = crypt32.CertFreeCertificateContext
    free_cert.argtypes = [ctypes.POINTER(CERT_CONTEXT)]

    close_store = crypt32.CertCloseStore
    close_store.argtypes = [ctypes.c_void_p, wintypes.DWORD]

    close_msg = crypt32.CryptMsgClose
    close_msg.argtypes = [ctypes.c_void_p]

    signer_name: str | None = None
    ctx = None
    try:
        # Pick the leaf (end-entity) certificate: in PKCS7 stores, the first non-CA
        # or last cert may vary; prefer first cert whose name isn't a root CA if possible.
        candidates: list[str] = []
        while True:
            ctx = enum_certs(cert_store, ctx)
            if not ctx:
                break
            buf = ctypes.create_unicode_buffer(256)
            length = get_name(ctx, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, buf, 256)
            if length > 1:
                candidates.append(buf.value)
        if candidates:
            # Prefer a non-authority leaf name when multiple certs are bundled
            for name in candidates:
                lower = name.lower()
                if "root" not in lower and "authority" not in lower and "pca" not in lower:
                    signer_name = name
                    break
            if signer_name is None:
                signer_name = candidates[0]
    finally:
        if ctx:
            free_cert(ctx)
        if cert_store:
            close_store(cert_store, 0)
        if crypt_msg:
            close_msg(crypt_msg)

    return signer_name
