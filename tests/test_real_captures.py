import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CAPTURES = ROOT / "captures"
EXPECTED = Path(__file__).resolve().parent / "expected"


@unittest.skipUnless(CAPTURES.is_dir(), "lab captures stay local and are not on GitHub")
class RealCaptureTests(unittest.TestCase):
    def test_outputs_match_baseline(self):
        expected_files = sorted(EXPECTED.glob("*.txt"))
        self.assertEqual(len(expected_files), 14)
        for expected_file in expected_files:
            capture_name, detector = expected_file.stem.split("__")
            with self.subTest(capture=capture_name, detector=detector):
                result = subprocess.run(
                    [sys.executable, str(ROOT / f"{detector}.py"), f"captures/{capture_name}.pcap"],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                expected = expected_file.read_text(encoding="utf-8-sig").splitlines()
                self.assertEqual(result.stdout.splitlines(), expected)


if __name__ == "__main__":
    unittest.main()