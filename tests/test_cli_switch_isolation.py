"""The CLI's module-level switches never leak from one test into the next (conftest._reset_cli_switches).

Tests in a file run in order, so the first test leaves every switch flipped and the second checks the defaults.
"""
from asca import fsutil, knownmal, models, pystartup

import conftest


def test_flip_every_switch():
    fsutil.HOME_ONLY = True
    knownmal.ENABLED = False
    knownmal.SNAPSHOT = False
    models.TEMPLATE_AGENT = False
    pystartup.DATA_PICKLES = False


def test_next_test_sees_defaults():
    assert fsutil.HOME_ONLY is False
    assert knownmal.ENABLED is True and knownmal.SNAPSHOT is True
    assert models.TEMPLATE_AGENT is True and pystartup.DATA_PICKLES is True


def test_defaults_were_captured_unflipped():
    assert {n: v for _, n, v in conftest._CLI_SWITCH_DEFAULTS} == {
        "HOME_ONLY": False, "ENABLED": True, "SNAPSHOT": True, "TEMPLATE_AGENT": True, "DATA_PICKLES": True}
