"""feat-cynos-key-and-router: Cynos (Averlon) `sk-cy-` keys and the api.cynos.averlon.ai model endpoint."""
import random
import string

from asca import provexpo, respond, secrets
from asca.model import Severity

from tests.test_provexpo import _hermes, _run


def key(seed: int, n: int = 36, alphabet: str = string.ascii_lowercase + string.digits) -> str:
    """A Cynos-shaped key made at run time (sk-cy- + 36 of [a-z0-9-]), so the repo holds no key-shaped string."""
    rnd = random.Random(seed)
    body = [rnd.choice(alphabet) for _ in range(n)]
    for i in (8, 13, 18, 23):                     # a few dashes, as in the real key's alphabet
        if i < n:
            body[i] = "-"
    return "sk-cy-" + "".join(body)


def _rules(line: str) -> list[tuple[str, str]]:
    return [(r, lbl) for r, _s, lbl, _v, _e in secrets.iter_line_secrets(line, set())]


def test_cynos_key_gets_its_own_rule_once():
    k = key(1)
    assert len(k) == 42
    for line in (f"CYNOS_API_KEY={k}", f'{{"key": "{k}"}}', f"export CYNOS_API_KEY='{k}' # cynos"):
        assert _rules(line) == [("secret.cynos-key", "Cynos API key")], line


def test_other_sk_cy_shapes_are_still_flagged_as_generic_keys():
    for k in (key(2, 40), key(3, 36, string.ascii_letters + string.digits), key(4, 30)):
        assert _rules(f"token = {k}") == [("secret.openai-key", "OpenAI-style API key")], k
    assert _rules(f"x={'sk-' + key(5)[6:] + 'abcd'}") == [("secret.openai-key", "OpenAI-style API key")]


def test_fixture_words_after_the_prefix_are_ignored():
    assert secrets._KNOWN_PREFIX.match("sk-cy-abc").group(0) == "sk-cy-"


def test_rotation_steps_name_the_cynos_console():
    assert "app.cynos.averlon.ai" in respond.STEPS["Cynos API key"]


def test_cynos_endpoint_is_rated_like_other_routers(tmp_path):
    assert provexpo.ROUTERS["api.cynos.averlon.ai"] == "Cynos (Averlon)"
    h = _hermes(tmp_path, "model:\n  base_url: https://api.cynos.averlon.ai/v1\n")
    sent, _ = _run(tmp_path, h)
    assert [(f.rule, f.severity) for f in sent] == [("secret.sent-to-provider", Severity.HIGH)]
    assert "Cynos (Averlon)" in sent[0].title
