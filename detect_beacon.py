import argparse
import ipaddress
import statistics

from packets import syn_attempts

MIN_CONNECTIONS = 5
MAX_JITTER = 0.30


def add_options(parser):
    parser.add_argument("--min-connections", type=int, default=MIN_CONNECTIONS,
                        help=f"connections needed before a stream is scored (default {MIN_CONNECTIONS})")
    parser.add_argument("--max-jitter", type=float, default=MAX_JITTER,
                        help=f"highest jitter that still alerts, as a fraction (default {MAX_JITTER})")
    parser.add_argument("--allow", metavar="FILE",
                        help="file of known periodic destinations, one DST or DST:PORT per line")


def load_allowlist(path):
    """Return the set of (destination, port) entries in an allowlist file. A port of None matches any port."""
    entries = set()
    with open(path, encoding="utf-8-sig") as lines:
        for number, line in enumerate(lines, start=1):
            text = line.split("#", 1)[0].strip()
            if not text:
                continue
            host, port = text, None
            if ":" in text:
                host, port_text = text.rsplit(":", 1)
                if not port_text.isdigit() or not 1 <= int(port_text) <= 65535:
                    raise ValueError(f"line {number}: {text!r} needs a port from 1 to 65535")
                port = int(port_text)
            try:
                host = str(ipaddress.IPv4Address(host))
            except ValueError:
                raise ValueError(f"line {number}: {host!r} is not an IPv4 address") from None
            entries.add((host, port))
    return entries


def check_options(parser, args):
    if args.min_connections < 3:
        parser.error("--min-connections must be 3 or more (jitter needs at least two gaps)")
    if not 0 < args.max_jitter <= 1:
        parser.error("--max-jitter must be above 0 and at most 1 (0.30 means 30%)")
    args.allowlist = set()
    if args.allow:
        try:
            args.allowlist = load_allowlist(args.allow)
        except OSError as error:
            parser.error(f"--allow: cannot read {args.allow}: {error.strerror}")
        except ValueError as error:
            parser.error(f"--allow: {error}")


def run(capture, args):
    conns = {}
    retries = 0
    allowed = 0

    for when, src, dst, sport, dport, seq in syn_attempts(capture):
        attempts = conns.setdefault((src, dst, dport), {})
        # TCP retransmits the original SYN with the same initial sequence number.
        attempt = (sport, seq)
        if attempt in attempts:
            retries += 1
            attempts[attempt] = min(attempts[attempt], when)
        else:
            attempts[attempt] = when

    for (src, dst, dport), attempts in conns.items():
        if len(attempts) < args.min_connections:
            continue
        times = sorted(attempts.values())
        gaps = [float(later - earlier) for earlier, later in zip(times, times[1:])]
        mean_gap = statistics.mean(gaps)
        if mean_gap <= 0:
            print(f"not scored: {src} -> {dst}:{dport}")
            print(f"  {len(times)} connection attempts share the same timestamp")
            continue
        spread = statistics.stdev(gaps)
        jitter = spread / mean_gap
        verdict = "BEACON SUSPECTED" if jitter <= args.max_jitter else "not flagged"
        if verdict == "BEACON SUSPECTED" and ((dst, None) in args.allowlist or (dst, dport) in args.allowlist):
            verdict = "allowed (allowlist)"
            allowed += 1
        print(f"{verdict}: {src} -> {dst}:{dport}")
        print(f"  {len(times)} connections, every {mean_gap:.2f}s on average")
        print(f"  spread {spread:.3f}s, jitter {jitter:.1%} (threshold {args.max_jitter:.0%})")

    print(f"Ignored {retries} retried SYN(s) (matching endpoints, ports, and initial sequence)")
    print(f"Checked {len(conns)} source/destination/port combination(s) that sent SYNs")
    if args.allow:
        print(f"Allowlist {args.allow}: {allowed} stream(s) that would have alerted were allowed")


def main():
    parser = argparse.ArgumentParser(description="Find periodic TCP connection attempts over IPv4.")
    parser.add_argument("capture", help="Path to a PCAP or PCAPNG file")
    add_options(parser)
    args = parser.parse_args()
    check_options(parser, args)
    run(args.capture, args)


if __name__ == "__main__":
    main()