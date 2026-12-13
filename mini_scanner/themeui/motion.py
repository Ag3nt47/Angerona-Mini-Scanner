"""Angerona motion accessibility preferences."""
import ctypes
import os
import sys

def _windows_client_animations_enabled() -> bool:
    """Honor the Windows accessibility preference when it is available."""
    if sys.platform != "win32":
        return True
    try:
        # SPI_GETCLIENTAREAANIMATION
        enabled = ctypes.c_int(1)
        ok = ctypes.windll.user32.SystemParametersInfoW(
            0x1042, 0, ctypes.byref(enabled), 0
        )
        return bool(enabled.value) if ok else True
    except Exception:
        return True


def motion_allowed(config=None) -> bool:
    """Central motion gate used by the reveal animation."""
    if str(os.environ.get("ANGERONA_REDUCE_MOTION", "")).strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }:
        return False
    if config is not None and not bool(getattr(config, "ui_motion_enabled", True)):
        return False
    return _windows_client_animations_enabled()
