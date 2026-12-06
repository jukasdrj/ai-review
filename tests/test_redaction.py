"""Redaction checks for ai_review.py and tools/review.sh. Stdlib only: python3 -m unittest discover tests

Fake secrets are assembled at runtime so no secret-shaped literal sits in the repo.
"""

import os
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import ai_review  # noqa: E402

X = "x" * 40
FAKES = {
    "ghp": "gh" + "p_" + "A1" * 18,
    "gho": "gh" + "o_" + "B2" * 18,
    "pat": "github" + "_pat_" + "11ABC_" + "z9" * 20,
    "sk": "s" + "k-" + "proj-" + "Q7" * 15,
    "sk-ant": "s" + "k-ant-" + "api03-" + "R5_" * 12 + "-tail",
}
PEM = "\n".join(["-----BEGIN " + "PRIVATE KEY-----", "MIIE" + X, X, "-----END " + "PRIVATE KEY-----"])
EC_PEM = "\n".join(["-----BEGIN EC " + "PRIVATE KEY-----", X, "-----END EC " + "PRIVATE KEY-----"])
CUT_PEM = "\n".join(["-----BEGIN " + "PRIVATE KEY-----", X, X])  # truncated, no END


def body_bits(secret):
    """Pieces of the secret that must not survive, beyond any kept prefix."""
    return [secret[-16:], secret[8:24]]


class Base:
    def scrub(self, text):  # pragma: no cover - overridden
        raise NotImplementedError

    def assertGone(self, secret, out):
        for bit in body_bits(secret):
            self.assertNotIn(bit, out)

    def test_tokens(self):
        for name, token in FAKES.items():
            with self.subTest(name):
                out = self.scrub(f"+ value = call({token!r})\nnext line\n")
                self.assertGone(token, out)
                self.assertIn("next line", out)

    def test_pem_blocks(self):
        for name, pem in {"pkcs8": PEM, "ec": EC_PEM, "diff": "\n".join("+" + l for l in PEM.splitlines())}.items():
            with self.subTest(name):
                out = self.scrub(f"before\n{pem}\nafter\n")
                self.assertNotIn(X, out)
                self.assertIn("before", out)
                self.assertIn("after", out)

    def test_unterminated_pem_is_cut_to_the_end(self):
        out = self.scrub(f"keep me\n{CUT_PEM}\n")
        self.assertNotIn(X, out)
        self.assertIn("keep me", out)

    def test_plain_text_untouched(self):
        text = "sk- is a prefix; ghp_short; task-list-management and a risk-assessment-checklist-for-review.\n"
        self.assertEqual(self.scrub(text), text)


class KeywordCases:
    """review.sh and the diff scrubber also catch long values next to key/token/secret/password."""

    def test_keyword_values(self):
        value = "V" * 8 + "w9" * 10
        for line in [f'api_key = "{value}"', f'"token": "{value}"', f"PASSWORD={value}",
                     f"Authorization: Bearer {value}"]:
            with self.subTest(line):
                self.assertNotIn(value, self.scrub(line + "\n"))


class ReviewSh(KeywordCases, Base, unittest.TestCase):
    def scrub(self, text):
        env = {k: v for k, v in os.environ.items() if k != "OLLAMA_API_KEY"}
        env["CRITIC_ENV_FILE"] = "/nonexistent"
        r = subprocess.run([str(ROOT / "tools/review.sh"), "--redact-only", "-"], input=text,
                           capture_output=True, text=True, env=env, check=True)
        return r.stdout


class AiReviewDiff(KeywordCases, Base, unittest.TestCase):
    def scrub(self, text):
        return ai_review.redact(text)[0]


class AiReviewComment(Base, unittest.TestCase):
    def scrub(self, text):
        return ai_review.clean(text, 100000)

    def test_plain_text_untouched(self):  # clean() also strips HTML; plain text only here
        text = "sk- is a prefix; ghp_short; task-list-management and a risk-assessment-checklist-for-review."
        self.assertEqual(self.scrub(text), text)



class ReviewShFlags(unittest.TestCase):
    def test_redact_only_refuses_other_modes(self):
        for args in (["-2", "--redact-only"], ["--redact-only", "-f"]):
            with self.subTest(args):
                r = subprocess.run([str(ROOT / "tools/review.sh"), *args, "-"], input="x\n",
                                   capture_output=True, text=True)
                self.assertEqual(r.returncode, 2)

    def test_unterminated_block_is_reported(self):
        r = subprocess.run([str(ROOT / "tools/review.sh"), "--redact-only", "-"], input=f"a\n{CUT_PEM}\n",
                           capture_output=True, text=True, check=True)
        self.assertIn("unterminated", r.stdout)
        self.assertIn("unterminated", r.stderr)


if __name__ == "__main__":
    unittest.main()
