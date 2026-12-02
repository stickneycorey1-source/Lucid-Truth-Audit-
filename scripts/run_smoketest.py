import os


def _clean_secret(name: str) -> str:
    raw = os.environ.get(name, "")
    # Strip spaces, tabs, and CR/LF newlines that break HTTP header validation
    return raw.strip()


api_key = _clean_secret("LTA_API_KEY")
shadow_key = _clean_secret("LTA_SHADOW_KEY")
