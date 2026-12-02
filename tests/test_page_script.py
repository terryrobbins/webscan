"""A guard for the page's script, which the other tests do not run: declaring a name twice
stops the whole script from loading."""
import collections
import re
import unittest
from pathlib import Path

PAGE = Path(__file__).resolve().parent.parent / "ui.html"
DECLARED = re.compile(r"^(?:async )?(?:const|let|function)\s+([A-Za-z_$][\w$]*)", re.M)


class Names(unittest.TestCase):
    def test_no_top_level_name_is_declared_twice(self):
        script = "\n".join(re.findall(r"<script>(.*?)</script>", PAGE.read_text(encoding="utf-8"), re.S))
        names = collections.Counter(DECLARED.findall(script))
        self.assertGreater(len(names), 50)
        self.assertEqual([n for n, count in names.items() if count > 1], [])


if __name__ == "__main__":
    unittest.main()
