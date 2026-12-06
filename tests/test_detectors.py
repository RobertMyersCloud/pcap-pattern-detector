import subprocess
import sys
import tempfile
import unittest
from decimal import Decimal
from pathlib import Path

from scapy.all import Ether, IP, TCP, wrpcap, wrpcapng

ROOT = Path(__file__).resolve().parents[1]
CLIENT = "192.0.2.10"
SERVER = "198.51.100.20"


def packet(time, *, sport=50000, dport=443, seq=100, flags="S", src=CLIENT, dst=SERVER):
    frame = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(
        src=src, dst=dst
    ) / TCP(sport=sport, dport=dport, seq=seq, flags=flags)
    frame.time = Decimal(str(time))
    return frame


class DetectorTests(unittest.TestCase):
    def run_capture(self, script, frames, *options, pcapng=False, expected_code=0):
        with tempfile.TemporaryDirectory() as temp:
            capture = Path(temp) / ("sample capture.pcapng" if pcapng else "sample capture.pcap")
            writer = wrpcapng if pcapng else wrpcap
            writer(str(capture), frames)
            result = subprocess.run(
                [sys.executable, str(ROOT / script), str(capture), *options],
                cwd=temp,
                capture_output=True,
                text=True,
                timeout=30,
            )
        self.assertEqual(result.returncode, expected_code, result.stderr)
        return result.stdout if expected_code == 0 else result.stderr

    def test_scan_includes_boundary_and_ecn_but_ignores_syn_ack(self):
        frames = [packet(t, dport=p) for t, p in zip((0, 10, 20, 30), range(80, 84))]
        frames += [
            packet(60, dport=84, flags="SEC"),
            packet(61, dport=86, flags="SA", src=SERVER, dst=CLIENT),
            packet(120, dport=85),
        ]
        output = self.run_capture("detect_scan.py", frames)
        self.assertIn(f"SCAN SUSPECTED: {CLIENT} -> {SERVER}", output)
        self.assertIn("5 distinct ports in 60.0 seconds", output)
        self.assertIn("ports in that window: [80, 81, 82, 83, 84]", output)
        self.assertIn("whole capture: 6 distinct ports", output)
        self.assertIn("Checked 1 source/destination pair(s)", output)

    def test_scan_does_not_count_duplicates_or_merge_targets(self):
        frames = [packet(t, dport=p) for t, p in zip((0, 10, 20, 30), range(80, 84))]
        frames += [
            packet(0, dport=80),
            packet(60.000001, dport=84),
            packet(20, dport=85, dst="198.51.100.21"),
        ]
        output = self.run_capture("detect_scan.py", frames)
        self.assertNotIn("SCAN SUSPECTED", output)
        self.assertIn("busiest window: 4 distinct ports", output)
        self.assertIn("Checked 2 source/destination pair(s)", output)

    def test_beacon_handles_long_retries_and_reused_ports(self):
        frames = [packet(t, seq=100 + i, flags="SEC") for i, t in enumerate(range(0, 10, 2))]
        frames += [packet(t) for t in (16, 32, 64)]
        frames += [packet(9, seq=999, flags="SA")]
        output = self.run_capture("detect_beacon.py", frames)
        self.assertIn(f"BEACON SUSPECTED: {CLIENT} -> {SERVER}:443", output)
        self.assertIn("5 connections, every 2.00s on average", output)
        self.assertIn("Ignored 3 retried SYN(s)", output)

    def test_beacon_skips_zero_span_and_rejects_irregular_traffic(self):
        frames = [packet(1, sport=50000 + i) for i in range(5)]
        frames += [
            packet(t, dport=80, sport=50000 + i)
            for i, t in enumerate((0, 1, 2, 3, 100))
        ]
        output = self.run_capture("detect_beacon.py", frames)
        self.assertIn(f"not scored: {CLIENT} -> {SERVER}:443", output)
        self.assertIn(f"not flagged: {CLIENT} -> {SERVER}:80", output)
        self.assertNotIn("BEACON SUSPECTED", output)

    def test_packet_reader_accepts_pcapng_path(self):
        output = self.run_capture("read_packets.py", [packet(1)], pcapng=True)
        self.assertIn(f"1.000000  {CLIENT}:50000 -> {SERVER}:443  S", output)
        self.assertIn("Loaded 1 packets", output)

    def test_scan_options_change_the_threshold_and_window(self):
        frames = [packet(t, dport=p) for t, p in zip((0, 10, 20, 30, 40), range(80, 85))]
        self.assertIn("SCAN SUSPECTED", self.run_capture("detect_scan.py", frames))
        output = self.run_capture("detect_scan.py", frames, "--min-ports", "6")
        self.assertIn(f"not flagged: {CLIENT} -> {SERVER}", output)
        self.assertIn("(alert at 6+ ports within 60s)", output)
        output = self.run_capture("detect_scan.py", frames, "--window", "30")
        self.assertIn("busiest window: 4 distinct ports in 30.0 seconds", output)
        self.assertIn("(alert at 5+ ports within 30s)", output)

    def test_beacon_options_change_the_threshold_and_minimum(self):
        frames = [packet(t, sport=50000 + i) for i, t in enumerate((0, 10, 21, 30, 41))]
        self.assertIn("BEACON SUSPECTED", self.run_capture("detect_beacon.py", frames))
        output = self.run_capture("detect_beacon.py", frames, "--max-jitter", "0.05")
        self.assertIn(f"not flagged: {CLIENT} -> {SERVER}:443", output)
        self.assertIn("jitter 9.3% (threshold 5%)", output)
        output = self.run_capture("detect_beacon.py", frames, "--min-connections", "6")
        self.assertNotIn(CLIENT, output)
        self.assertIn("Checked 1 source/destination/port combination(s)", output)

    def test_invalid_options_are_rejected(self):
        bad_options = (
            ("detect_scan.py", "--min-ports", "0"),
            ("detect_scan.py", "--window", "0"),
            ("detect_beacon.py", "--min-connections", "2"),
            ("detect_beacon.py", "--max-jitter", "30"),
        )
        for script, option, value in bad_options:
            with self.subTest(option=option, value=value):
                error = self.run_capture(script, [packet(1)], option, value, expected_code=2)
                self.assertIn("must be", error)

        output = self.run_capture("read_packets.py", [packet(1)], pcapng=True)
        self.assertIn(f"1.000000  {CLIENT}:50000 -> {SERVER}:443  S", output)
        self.assertIn("Loaded 1 packets", output)


    def test_single_command_runs_one_or_both_detectors(self):
        frames = [packet(t, dport=p) for t, p in zip((0, 10, 20, 30, 40), range(80, 85))]
        output = self.run_capture("pcapdetect.py", frames)
        self.assertIn("== scan detector ==", output)
        self.assertIn("== beacon detector ==", output)
        self.assertIn(f"SCAN SUSPECTED: {CLIENT} -> {SERVER}", output)
        output = self.run_capture("pcapdetect.py", frames, "--only", "beacon")
        self.assertNotIn("== scan detector ==", output)
        self.assertIn("== beacon detector ==", output)
        output = self.run_capture("pcapdetect.py", frames, "--only", "scan", "--min-ports", "6")
        self.assertIn(f"not flagged: {CLIENT} -> {SERVER}", output)
        error = self.run_capture("pcapdetect.py", frames, "--max-jitter", "30", expected_code=2)
        self.assertIn("must be", error)

    def allowlist_file(self, folder, text):
        path = Path(folder) / "allow list.txt"
        path.write_text(text, encoding="utf-8-sig")
        return str(path)

    def test_beacon_allowlist_suppresses_only_matching_streams(self):
        frames = [packet(t, sport=50000 + i, seq=100 + i) for i, t in enumerate(range(0, 50, 10))]
        frames += [packet(t, sport=51000 + i, seq=200 + i, dport=8443) for i, t in enumerate(range(0, 50, 10))]
        frames += [packet(t, sport=52000 + i, seq=300 + i, dport=80) for i, t in enumerate((0, 1, 2, 3, 100))]
        output = self.run_capture("detect_beacon.py", frames)
        self.assertNotIn("Allowlist", output)
        with tempfile.TemporaryDirectory() as folder:
            allow = self.allowlist_file(folder, f"# known service\n{SERVER}:443  # health check\n")
            output = self.run_capture("detect_beacon.py", frames, "--allow", allow)
            self.assertIn(f"allowed (allowlist): {CLIENT} -> {SERVER}:443", output)
            self.assertIn(f"BEACON SUSPECTED: {CLIENT} -> {SERVER}:8443", output)
            self.assertIn("1 stream(s) that would have alerted were allowed", output)
            allow = self.allowlist_file(folder, f"{SERVER}\n")
            output = self.run_capture("pcapdetect.py", frames, "--only", "beacon", "--allow", allow)
            self.assertNotIn("BEACON SUSPECTED", output)
            self.assertIn(f"not flagged: {CLIENT} -> {SERVER}:80", output)
            self.assertIn("2 stream(s) that would have alerted were allowed", output)

    def test_bad_allowlist_files_are_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            missing = str(Path(folder) / "missing.txt")
            error = self.run_capture("detect_beacon.py", [packet(1)], "--allow", missing, expected_code=2)
            self.assertIn("cannot read", error)
            bad_lines = (
                ("10.10.30.999", "is not an IPv4 address"),
                (f"{SERVER}:0", "needs a port from 1 to 65535"),
                (f"{SERVER}:https", "needs a port from 1 to 65535"),
            )
            for line, message in bad_lines:
                with self.subTest(line=line):
                    allow = self.allowlist_file(folder, f"# header\n{line}\n")
                    error = self.run_capture("detect_beacon.py", [packet(1)], "--allow", allow, expected_code=2)
                    self.assertIn(f"line 2: {line!r} {message}", error)
                    
if __name__ == "__main__":
    unittest.main()