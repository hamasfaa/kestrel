import re

import kestrel


def test_version_is_read_from_installed_metadata() -> None:
    assert re.fullmatch(r"\d+\.\d+\.\d+.*", kestrel.__version__)
