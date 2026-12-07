"""Resolve new framework XML labels from the candidate's real file contexts."""
import ctypes
import os
from pathlib import Path
import stat
import tempfile


class SelinuxOpt(ctypes.Structure):
    _fields_ = [('type', ctypes.c_int), ('value', ctypes.c_char_p)]


def lookup(contexts, path):
    # Use the native SELinux matcher, not Python regex approximation. No host
    # policy validation: these are Android types, not the runner's host types.
    if not path.startswith('/') or '\x00' in path:
        raise ValueError('invalid Android path')
    lib = ctypes.CDLL('libselinux.so.1', use_errno=True)
    lib.selabel_open.argtypes = [ctypes.c_uint, ctypes.POINTER(SelinuxOpt), ctypes.c_uint]
    lib.selabel_open.restype = ctypes.c_void_p
    lib.selabel_lookup_raw.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.c_char_p, ctypes.c_int]
    lib.selabel_lookup_raw.restype = ctypes.c_int
    lib.selabel_close.argtypes = [ctypes.c_void_p]
    lib.freecon.argtypes = [ctypes.c_void_p]
    with tempfile.TemporaryDirectory(prefix='veux-contexts-') as tmp:
        f = Path(tmp) / 'file_contexts'
        f.write_bytes(b'\n'.join(contexts) + b'\n')
        # SELABEL_CTX_FILE=0; SELABEL_OPT_PATH=3.
        opt = SelinuxOpt(3, os.fsencode(f))
        handle = lib.selabel_open(0, ctypes.byref(opt), 1)
        if not handle:
            raise ValueError('cannot load candidate file contexts: ' + os.strerror(ctypes.get_errno()))
        try:
            label = ctypes.c_void_p()
            rc = lib.selabel_lookup_raw(handle, ctypes.byref(label), os.fsencode(path), stat.S_IFREG)
            if rc or not label.value:
                raise ValueError('no candidate SELinux context for ' + path + ': ' + os.strerror(ctypes.get_errno()))
            try:
                return ctypes.string_at(label)
            finally:
                lib.freecon(label)
        finally:
            lib.selabel_close(handle)


def matrix_label(contexts, peer_path, target_path, peer_attrs, stock_attrs):
    actual = peer_attrs.get('security.selinux', b'')
    peer_expected = lookup(contexts, peer_path)
    target_expected = lookup(contexts, target_path)
    if not actual or actual.rstrip(b'\0') != peer_expected:
        raise ValueError(f'ColorOS peer label mismatch: {peer_path}; image={actual!r}, policy={peer_expected!r}')
    if not target_expected.startswith(b'u:object_r:') or not target_expected.endswith(b':s0'):
        raise ValueError('unexpected Android XML label: ' + repr(target_expected))
    # A new XML is not a binary clone. Do not propagate capabilities or other
    # unrelated xattrs. Keep the actual donor convention for the trailing NUL.
    label = target_expected + (b'\0' if actual.endswith(b'\0') else b'')
    return {'security.selinux': label}, {
        'peer_path': peer_path, 'target_path': target_path,
        'peer_label': actual.rstrip(b'\0').decode('ascii'),
        'stock_label': stock_attrs.get('security.selinux', b'').rstrip(b'\0').decode('ascii'),
        'target_label': target_expected.decode('ascii'),
        'peer_xattr_names': sorted(peer_attrs), 'stock_xattr_names': sorted(stock_attrs),
    }
