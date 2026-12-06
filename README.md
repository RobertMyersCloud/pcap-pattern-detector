# PCAP Pattern Detector

[![tests](https://github.com/RobertMyersCloud/pcap-pattern-detector/actions/workflows/tests.yml/badge.svg)](https://github.com/RobertMyersCloud/pcap-pattern-detector/actions/workflows/tests.yml)

Two small Python detectors that read a packet capture and flag two behaviors: **port scanning** and **beacon-like periodic connections**. I wrote them to find in code what I had first found by hand in my [packet analysis lab](https://github.com/RobertMyersCloud/packet-analysis-lab), then tested them on fresh traffic from my own lab range, including traffic built to get past them.

## At a Glance
- **What I did:** Wrote a scan detector and a beacon detector in Python with scapy, generated new test traffic between two lab hosts, and recorded what each detector caught, missed, and got wrong.
- **What it shows:** Turning a manual packet-analysis finding into a repeatable detection rule, then testing that rule against traffic it wasn't built around and tuning it from measured results.
- **What I found:** The first scan detector could be hidden by a single later connection, because it measured a host's whole time in the capture instead of a time window. The beacon detector counted retried SYNs as new connections. Both are fixed, and each fix was checked against the earlier results so nothing that worked before broke.
- **Why it matters for detection and response:** A rule that has only been tested on the traffic it was written for hasn't really been tested. Most of the useful findings here came from the tests built to make the detectors fail.

---

## How the Detectors Work

Both detectors look for IPv4 TCP packets with SYN set and ACK clear. This includes connection attempts with ECN flags. A scan and a beacon are both defined by what a host *tries* to connect to, not by how the other side answers.

### Scan detector (`detect_scan.py`)

A scan is one source sending connection attempts to many different ports on one target in a short time.

- Groups SYNs by source and destination.
- Treats every SYN as the possible start of a 60-second window and finds the window with the most distinct destination ports. The window's start and end move forward together through the sorted SYNs, so each SYN is handled a fixed number of times instead of being compared with every later SYN.
- Alerts when that busiest window has **5 or more distinct ports**.

For every pair it prints the busiest window and the whole-capture totals, flagged or not, so a miss shows which condition failed.

### Beacon detector (`detect_beacon.py`)

A beacon is one host connecting to the same service over and over at a steady interval.

- Groups connections by source, destination, and destination port.
- Needs at least 5 connections to judge timing.
- Measures the gaps between connections, then divides the spread of the gaps (standard deviation) by the average gap. I call that ratio **jitter**. Dividing by the average makes a 1-second wobble on a 10-second beacon score differently from a 1-second wobble on an hourly one.
- Alerts when jitter is **30% or less**.
- A SYN with the same source and destination IPs, ports, and initial TCP sequence number as another SYN in the capture counts as a retry. The detector keeps the earliest timestamp for that attempt and reports how many repeats it ignored.
- If all attempts in a group share one timestamp, there is no measurable interval and the detector skips scoring that group.
- Destinations in an allowlist file (`--allow`) are still measured and printed, but their alerts are reported as `allowed (allowlist)`. See [Allowlist for Known Periodic Traffic](#allowlist-for-known-periodic-traffic).

It prints the measurement for every stream it checks, flagged or not.

## Usage

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

.\.venv\Scripts\python.exe pcapdetect.py path\to\capture.pcap
```

`pcapdetect.py` runs both detectors on one capture and prints a section for each. I call the environment's Python by its path instead of activating the environment, because Windows blocks the activation script under its default execution policy.

Options:

| Option | Default | What it changes |
|---|---|---|
| `--only scan` or `--only beacon` | both | Runs one detector |
| `--min-ports` | 5 | Distinct ports in one window needed for a scan alert |
| `--window` | 60 | Scan window length, in whole seconds |
| `--min-connections` | 5 | Connections needed before a stream's timing is scored (3 or more) |
| `--max-jitter` | 0.30 | Highest jitter that still counts as a beacon, as a fraction (0.30 means 30%) |
| `--allow FILE` | none | Known periodic destinations, one `DST` or `DST:PORT` per line. Matching beacon alerts are reported as allowed |

Values that make no sense, like a window of 0 or a jitter of `30` instead of `0.30`, are rejected with an error instead of producing results. `-h` lists every option.

Allowlist files take one entry per line, and `#` starts a comment, so each entry can carry its reason:

```text
# Known periodic traffic
198.51.100.20:443   # vendor update check, this port only
203.0.113.5         # monitoring server, any port
```

The detectors also still run on their own, with the same options:

```powershell
.\.venv\Scripts\python.exe detect_scan.py path\to\capture.pcap --min-ports 6
.\.venv\Scripts\python.exe detect_beacon.py path\to\capture.pcap --max-jitter 0.10
.\.venv\Scripts\python.exe read_packets.py path\to\capture.pcap
```

The scripts accept PCAP and PCAPNG files. `read_packets.py` prints each IPv4 TCP packet on one line and reports the total number of packets read.

## Run the automated tests

After installing the requirements, run this from the repository root:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

There are two sets of tests:

- **Generated captures (`tests/test_detectors.py`).** These build small captures with Scapy in temporary directories and run the scripts against them. They cover the scan window boundary, distinct ports, ECN and SYN-ACK handling, beacon timing and retries, reading PCAPNG, each option changing the result, bad option values being rejected, the single command, and the allowlist (matching, comments, and bad files). They need no live traffic, administrator access, or private captures, and they run on GitHub on every push.
- **My saved lab captures (`tests/test_real_captures.py`).** These run both detectors and the single command on the seven captures behind the results in this README and compare the output line for line with the verified outputs in `tests/expected/`. The captures stay off GitHub because they hold MAC addresses and full network detail, so these tests skip there and run on my machine.

---

## Test Environment

| Role | Host | Address |
|---|---|---|
| Traffic source | Victus (Windows 11) | `10.10.20.102` |
| Target and capture point | ENVY (Fedora) | `10.10.30.10`, VLAN 30 enclave |

ENVY is the protected enclave host from [Prove-It NET-008](https://github.com/RobertMyersCloud/prove-it/tree/main/01-networking/NET-008-protected-systems-enclave). Its address changed after that project: it now has a DHCP reservation at `10.10.30.10`.

Its firewall only allows SSH from Victus, so the tests needed a temporary opening:

- I recorded the firewall's state first (`firewall-cmd --list-all`): no open ports, one rich rule allowing TCP 22 from `10.10.20.102/32`.
- I added one **runtime-only** rule (no `--permanent`) allowing TCP 65002 from `10.10.20.102/32` only.
- The test server was Python's built-in `http.server`, bound to `10.10.30.10`, serving a folder holding one test page and nothing else, running as my normal user.
- After testing I stopped the server and removed the rule. `--list-all` matched the starting state line for line. A request from Victus to port 65002 then timed out after 5 seconds.

Captures were taken on ENVY with tcpdump, filtered to Victus's traffic with SSH excluded:

```bash
sudo tcpdump -i enp0s20f0u3u3c2 -nn -Z robert-myers -w ~/pcap-tests/<test>.pcap 'host 10.10.20.102 and not port 22'
```

Excluding port 22 kept my own SSH sessions out of the captures. It also means a scan probe to port 22 wouldn't be captured, so the generated scans used 8080 in its place.

The two original captures (`capture6-recon-scan`, `capture7-periodic-traffic`) come from the packet analysis lab, from when ENVY was at `10.10.30.100`.

### Test traffic

| Test | How it was generated (from Victus) |
|---|---|
| 1. Steady beacon | 12 HTTP requests, 10 seconds apart |
| 2. Jittered beacon | 12 HTTP requests, each wait random between 7 and 13 seconds (±30%) |
| 3. Slow scan | TCP connection attempts to 11 ports with a 10-second pause between them (about 11.1 seconds apart in the capture) |
| 3b. Fast scan, then a request | The same 11 ports with a 0.5-second pause between them, then a 90-second pause, then one HTTP request |
| 4. Human browsing | Refreshing the test page by hand in a browser at irregular moments |

Raw captures are not published. They contain MAC addresses and full lab network detail.

---

## Results

These are the original lab results, recorded with the five-second retry rule described below. The current implementation uses the initial sequence number to identify retries. The scan and jitter thresholds are unchanged.

| Capture | Scan detector | Beacon detector |
|---|---|---|
| Original fast scan (11 ports) | ✅ Flagged: 11 ports in 5.1 s | Not flagged (1–2 SYNs per port); 2 retries ignored |
| Original periodic traffic | Not flagged: 1 port | ✅ Flagged: 6 connections, every 10.04 s, jitter 0.1% |
| 1. Steady beacon | Not flagged: 1 port | ✅ Flagged: 12 connections, every 10.05 s, jitter 0.1% |
| 2. Jittered beacon | — | ✅ Flagged: 12 connections, every 10.81 s, jitter 16.7% |
| 3. Slow scan | ✅ Flagged: 6 ports in 56.1 s | — |
| 3b. Fast scan, then a request | ✅ Flagged: 11 ports in 16.2 s | — |
| 4. Human browsing | Not flagged: 1 port | Not flagged: 37 connections, jitter 128.2% |

Test 1's capture was 120 packets with 0 dropped by the kernel, 10 packets per connection. The detector counted all 12 connections and none of the earlier path-check request, which happened before the capture started.

### Before tuning

At the starting threshold of 10%, Test 2's jittered beacon (16.7%) was missed. That was the expected result: real command-and-control tools randomize their check-ins for exactly this reason. I didn't pick a new threshold until I had measured normal traffic (Test 4, 128.2%). 30% catches the jittered beacon and is still more than four times below the human browsing score.

| Traffic | Jitter | At 10% | At 30% |
|---|---|---|---|
| Steady beacon | 0.1% | Flagged | Flagged |
| Jittered beacon (±30%) | 16.7% | **Missed** | Flagged |
| Human browsing | 128.2% | Not flagged | Not flagged |

---

## Findings

### Finding 1: one later connection hid a fast scan

- **Expected:** a fast scan is flagged no matter what else the host does afterward.
- **Observed:** Test 3b, a fast 11-port scan followed 90 seconds later by one normal HTTP request, was **not flagged**. The detector reported 12 distinct ports in 108.8 seconds.
- **Root cause:** the original rule measured `max(times) - min(times)`, the time from a host's first SYN to its last in the whole capture. That's not a 60-second window. One later connection stretched it past 60 seconds, and the scan disappeared. Any scan inside a long capture would have disappeared the same way.
- **Fix:** a sliding window. Every SYN is treated as a possible window start, and the busiest 60-second window decides the alert.
- **Validation:** Test 3b is now flagged with 11 ports in 16.2 seconds, and that window doesn't include the later request's port (65002). The original fast scan is still flagged and the beacon captures are still not.

A side effect: Test 3's slow scan is now flagged, because probes about 11.1 seconds apart put 6 ports inside one window. That doesn't mean slow scans in general are caught. 5 ports within 60 seconds needs a probe at least every 15 seconds:

| Seconds between probes | Ports in the busiest 60 s window | Flagged |
|---|---|---|
| 0.5 (original scan) | all 11 | Yes |
| 11.1 (Test 3) | 6 | Yes |
| 15 | 5 | Yes, just |
| 20 | 4 | No |

### Finding 2: retried SYNs were counted as new connections

- **Expected:** each connection counts once.
- **Observed:** the first run of Test 4 reported 360 connections, an average of one every 0.53 seconds, far more than a person refreshing a page could produce. Counting by source port gave 360 SYNs from only 71 source ports.
- **Investigated:** I printed the packets for the source port that sent the most SYNs. ENVY answered every SYN immediately with a reset (`RA`), and Windows retried every 0.5 seconds, five times:

```text
1793971378.804  10.10.20.102:49771 -> 10.10.30.10:65002  S
1793971378.804  10.10.30.10:65002 -> 10.10.20.102:49771  RA
1793971379.317  10.10.20.102:49771 -> 10.10.30.10:65002  S
1793971379.317  10.10.30.10:65002 -> 10.10.20.102:49771  RA
1793971379.832  10.10.20.102:49771 -> 10.10.30.10:65002  S
```

A reset in answer to a SYN means nothing was listening: **the test server wasn't running during that run**, so it wasn't a valid browsing test. The same source port came back about 35 seconds later for a second burst.

- **Root cause (detector):** every SYN was counted as a new connection, so retries inflated the count and added false short gaps to the jitter.
- **Original fix:** a repeat SYN with the same source IP, source port, destination IP, and destination port within 5 seconds of the previous one is a retry and isn't counted. It is time-based, not "one per source port," because the same port can be reused for a genuinely new connection. Port 49771 did that after 35 seconds, and the valid Test 4 run had 37 accepted connections from only 35 source ports.
- **Validation:** Tests 1, 2, and 4 gave the same numbers as before the fix with 0 retries ignored. The original fast scan reports exactly 2 retries ignored: the second SYNs to ports 3389 and 65000 that I had documented by hand in the packet analysis lab.

**Test 4 was rerun** with the server confirmed up: 37 SYNs, 37 SYN-ACKs from ENVY, 0 resets. That run is the one in the results table. I saved the rerun under the same filename, which overwrote the invalid capture both on ENVY and locally. The packet listing above is the remaining record of it. Since then, every run gets its own filename.

**Current retry rule:** The five-second heuristic missed longer retries and could merge distinct attempts when a client reused its source port quickly. The detector now uses the initial TCP sequence number along with the addresses and ports.

---

## Retest After a Code Update

I later changed both detectors:

- Retries are matched by initial sequence number instead of a 5-second window. My packet analysis lab measured SYN retry gaps of about 1, 2, 4, and 8 seconds; under the old rule, an 8-second retry would have counted as a new connection.
- SYNs with ECN flags now count, and SYN-ACKs are excluded explicitly.
- The scan window moves its start and end together instead of rescanning from every SYN.
- A stream whose connections all share one timestamp is reported as not scored instead of dividing by a zero average gap.
- Five automated tests build their own captures and check the edge cases: the 60-second boundary, ECN SYNs, SYN-ACKs, reused ports, long retries, and PCAPNG input.

I reran both detectors on all seven saved captures before and after the change, with the same captures (SHA-256 checked against the originals), the same scapy version (2.8.0), and the same command. All 14 outputs matched except the wording of the retry line. Every verdict, count, interval, jitter value, and retry count was identical, so the results table above didn't change.

---

## Restructure: One Command and Real-Capture Tests

I restructured the project so it can grow past two detectors without copying code:

- **One packet reader.** `packets.py` reads the capture and hands back each SYN. Both detectors used to have their own copy of that code.
- **Thresholds are options.** The values the results were produced with are still the defaults.
- **One command.** `pcapdetect.py` runs either detector or both.

Before changing any code, I locked in a baseline:

1. Hashed the seven saved captures (SHA-256) in both copies I keep and confirmed the two sets were identical, and confirmed the environment loads scapy 2.8.0.
2. Ran both detectors on all seven captures and compared the 14 outputs with the outputs from the earlier retest. All 14 matched, so the published results still reproduce.
3. Saved those 14 outputs as `tests/expected/` and wrote a test that compares every run against them line for line.
4. Proved the test can fail. I set the jitter threshold back to 10% on purpose. Four checks failed, exactly the four captures that print a threshold, and the jittered beacon's verdict flipped. Then I restored the code from git and the test passed again.

Every change after that had to pass the baseline test before it was committed.

### Finding: a setting that was accepted but ignored

While wiring in the options, I missed three spots in the beacon detector that still used the old constants instead of the new options. Every test passed anyway. The tests only used the default values, and the defaults equal the constants, so the output didn't change. In that state, `--max-jitter 0.05` would have been accepted and then ignored.

- **How I caught it:** a search for the constant names, run alongside the tests, still found them below the option definitions.
- **Fix:** replaced the three constants with the options. Then I added tests that run each detector *with* each option and check that the result changes, plus tests that bad values are rejected.
- **Validation:** I put the constant back on the verdict line on purpose. The new option test failed, and its output showed the detector printing a 5% threshold while flagging a 9.3% stream as a beacon. I restored the line from git and every test passed.

The real-capture tests prove the defaults still reproduce the published results. The option tests prove each option actually changes something. Neither would have caught both problems on its own.

---

## Allowlist for Known Periodic Traffic

My periodic-traffic capture is legitimate traffic, and the beacon detector flags it at 0.1% jitter. That's the detector working, but a known service that alerts every day trains an analyst to ignore alerts. `--allow` takes a file of destinations that are known to be periodic.

How it works:

- **Allowed streams still print.** The verdict changes to `allowed (allowlist)` and the measurements stay on screen. Hiding them would mean a beacon to an allowlisted host leaves no trace in the output.
- **Only alerts change.** A stream that wasn't going to alert stays `not flagged`.
- **A summary line counts what the allowlist suppressed.** It only prints when `--allow` is used, so normal output doesn't change.
- **Entries can be narrow.** `DST:PORT` covers one port. A bare `DST` covers every port on that host.
- **Bad files stop the run.** A missing file, a bad address, or a bad port is rejected before the capture is read, and the error names the line.

Result on the periodic-traffic capture, with one entry for `10.10.30.100:65002`:

```text
== beacon detector ==
allowed (allowlist): 10.10.20.102 -> 10.10.30.100:65002
  6 connections, every 10.04s on average
  spread 0.006s, jitter 0.1% (threshold 30%)
Ignored 0 retried SYN(s) (matching endpoints, ports, and initial sequence)
Checked 1 source/destination/port combination(s) that sent SYNs
Allowlist captures\allowlist-lab.txt: 1 stream(s) that would have alerted were allowed
```

The connection count, interval, spread, and jitter match the published result exactly. Only the verdict changed.

Validation:

- All 14 baseline outputs still match line for line, because nothing new prints without `--allow`.
- Two new tests run on GitHub with generated captures. One checks that a `DST:PORT` entry allows only that port, a bare `DST` allows every port on the host, and a stream that wasn't alerting stays `not flagged`. The other checks that a missing file, a bad address, and bad ports are rejected with the right line number.
- I broke the matching on purpose by checking the source address instead of the destination. The allowlist test failed, and the output's summary line read `0 stream(s) that would have alerted were allowed`. I restored the file from git and all 13 tests passed.

---

## Limitations

- **Small sample.** The threshold was tuned on one capture of each kind, in my lab, not on real network traffic.
- **Legitimate scheduled traffic will be flagged** unless it is allowlisted. Update checks, health monitors, and polling agents really are periodic. A beacon alert is a lead for an analyst, not a verdict.
- **An allowlist is trust.** A beacon to an allowlisted destination doesn't alert. The printed measurements and the summary count are the only signs, so every entry needs a reason and a periodic review.
- **Beacons that change destination or port** are split into separate streams and may never reach 5 connections in one.
- **Scans slower than one probe per 15 seconds** are not flagged, and neither are scans spread across many source addresses, since each source/target pair is judged on its own.
- **TCP over IPv4 only.** UDP, ICMP, and IPv6 are ignored.
- **Capture size.** Both detectors stream packet records from disk, but keep SYN metadata in memory for grouping and sorting.
- **Retry identity.** Distinct attempts that reuse the same addresses, ports, and initial sequence number within one capture will be merged.
- **Reads saved captures only**, not live traffic.

## What I'd Improve Next

- Testing against longer, mixed captures with several hosts and real background traffic.

## Files

| File | Purpose |
|---|---|
| `pcapdetect.py` | Runs both detectors, or one with `--only`, in one command |
| `detect_scan.py` | Scan detector |
| `detect_beacon.py` | Beacon detector |
| `packets.py` | Shared capture reader that hands each SYN to the detectors |
| `read_packets.py` | Prints TCP packets from a capture, one line each |
| `tests/test_detectors.py` | End-to-end tests with generated captures |
| `tests/test_real_captures.py` | Compares output on my saved lab captures with the verified baseline |
| `tests/expected/` | The 14 verified detector outputs the real-capture tests compare against |
| `requirements.txt` | Pinned dependency: scapy 2.8.0, the version the results were produced with |
| `.github/workflows/tests.yml` | Runs the automated tests on every push and pull request |
| `LICENSE` | MIT License |
