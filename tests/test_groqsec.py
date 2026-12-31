import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import groqsec  # noqa: E402


class GroqsecTests(unittest.TestCase):
    def test_lines_and_evidence(self):
        chunk = groqsec.Chunk("a.js", "one\ntwo\nthree", 100, 102)
        raw = [
            {"evidence": "two", "line_start": 2, "line_end": 2},
            {"evidence": "made up", "line_start": None, "line_end": 99},
            "junk",
        ]
        good, bad = groqsec.postprocess(raw, chunk)
        self.assertEqual((good["line_start"], good["verified"]), (101, True))
        self.assertEqual((bad["line_end"], bad["verified"]), (0, False))
        self.assertEqual(raw[0]["line_start"], 2)

    def test_split_keeps_every_line(self):
        text = "\n".join(f"const value{i} = fetch('/api/{i}');" for i in range(400))
        chunk = groqsec.Chunk("a.js", text, 1, 400)
        parts = groqsec.split_to_fit("ctx", chunk, 900)
        self.assertGreater(len(parts), 1)
        self.assertEqual("\n".join(p.text for p in parts), text)
        for part in parts:
            self.assertLessEqual(groqsec.prompt_tokens("ctx", part), 900)
            self.assertEqual(part.line_end - part.line_start, part.text.count("\n"))

    def test_redaction(self):
        jwt = "eyJ" + "a" * 12 + "." + "b" * 12 + "." + "c" * 12
        text = f'const password = "hunter2hunter2";\nconst t = "{jwt}";\nrun();'
        out = groqsec.redact(text)
        self.assertNotIn("hunter2", out)
        self.assertNotIn(jwt, out)
        self.assertEqual(out.count("\n"), text.count("\n"))


if __name__ == "__main__":
    unittest.main()
