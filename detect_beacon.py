import argparse
import statistics

from packets import syn_attempts

MIN_CONNECTIONS = 5
MAX_JITTER = 0.30


def add_options(parser):
    parser.add_argument("--min-connections", type=int, default=MIN_CONNECTIONS,
                        help=f"connections needed before a stream is scored (default {MIN_CONNECTIONS})")
    parser.add_argument("--max-jitter", type=float, default=MAX_JITTER,
                        help=f"highest jitter that still alerts, as a fraction (default {MAX_JITTER})")


def check_options(parser, args):
    if args.min_connections < 3:
        parser.error("--min-connections must be 3 or more (jitter needs at least two gaps)")
    if not 0 < args.max_jitter <= 1:
        parser.error("--max-jitter must be above 0 and at most 1 (0.30 means 30%)")


def run(capture, args):
    conns = {}
    retries = 0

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
        print(f"{verdict}: {src} -> {dst}:{dport}")
        print(f"  {len(times)} connections, every {mean_gap:.2f}s on average")
        print(f"  spread {spread:.3f}s, jitter {jitter:.1%} (threshold {args.max_jitter:.0%})")

    print(f"Ignored {retries} retried SYN(s) (matching endpoints, ports, and initial sequence)")
    print(f"Checked {len(conns)} source/destination/port combination(s) that sent SYNs")


def main():
    parser = argparse.ArgumentParser(description="Find periodic TCP connection attempts over IPv4.")
    parser.add_argument("capture", help="Path to a PCAP or PCAPNG file")
    add_options(parser)
    args = parser.parse_args()
    check_options(parser, args)
    run(args.capture, args)


if __name__ == "__main__":
    main()