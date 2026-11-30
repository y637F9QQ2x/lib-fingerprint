try:
    from .lib_fingerprint.plugin import register as _r

    _r()
except ImportError:
    pass
