# -*- coding: utf-8 -*-
"""Read-only code lives in HERE; installed mutable state lives in DATA_DIR."""
import os

HERE = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.abspath(os.environ.get("PHONEPROXY_DATA_DIR") or HERE)


def data(*parts):
    return os.path.join(DATA_DIR, *parts)


def ensure_data():
    os.makedirs(DATA_DIR, exist_ok=True)
    os.makedirs(os.path.join(DATA_DIR, "logs"), exist_ok=True)
    return DATA_DIR


def _never_crash_on_console_encoding():
    """Windows terminals/pipes may be cp1252 or cp936 while log messages are Chinese.

    Printing Chinese to a cp1252 pipe raised UnicodeEncodeError and aborted a
    maintenance round. Keep each stream's own encoding (so a GBK console still
    shows real Chinese) and only replace characters that encoding cannot hold.
    """
    import sys
    for stream in (getattr(sys, "stdout", None), getattr(sys, "stderr", None)):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(errors="replace")
            except Exception:
                pass


_never_crash_on_console_encoding()
