import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CAPTURES = ROOT / "captures"
EXPECTED = Path(__file__).resolve().parent / "expected"


def run(*command):
    return subprocess.run(
        [sys.executable, *command],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
    )


def expected_lines(capture_name, detector):
    path = EXPECTED / f"{capture_name}__{detector}.txt"
    return path.read_text(encoding="utf-8-sig").splitlines()


@unittest.skipUnless(CAPTURES.is_dir(), "lab captures stay local and are not on GitHub")
class RealCaptureTests(unittest.TestCase):
    def test_outputs_match_baseline(self):
        expected_files = sorted(EXPECTED.glob("*.txt"))
        self.assertEqual(len(expected_files), 24)
        for expected_file in expected_files:
            capture_name, detector = expected_file.stem.split("__")
            with self.subTest(capture=capture_name, detector=detector):
                result = run(str(ROOT / f"{detector}.py"), f"captures/{capture_name}.pcap")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.splitlines(), expected_lines(capture_name, detector))

    def test_single_command_matches_baseline(self):
        capture_names = sorted({path.stem.split("__")[0] for path in EXPECTED.glob("*.txt")})
        self.assertEqual(len(capture_names), 8)
        for capture_name in capture_names:
            with self.subTest(capture=capture_name):
                result = run(str(ROOT / "pcapdetect.py"), f"captures/{capture_name}.pcap")
                self.assertEqual(result.returncode, 0, result.stderr)
                expected = (
                    ["== scan detector =="]
                    + expected_lines(capture_name, "detect_scan")
                    + ["", "== beacon detector =="]
                    + expected_lines(capture_name, "detect_beacon")
                    + ["", "== dns detector =="]
                    + expected_lines(capture_name, "detect_dns")
                )
                self.assertEqual(result.stdout.splitlines(), expected)


if __name__ == "__main__":
    unittest.main()