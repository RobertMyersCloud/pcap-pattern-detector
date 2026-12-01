import argparse
from collections import Counter

from packets import syn_attempts

MIN_PORTS = 5
MAX_WINDOW = 60


def busiest_window(events, window):
    """Return the indices of the earliest window with the most distinct ports."""
    counts = Counter()
    end = best_start = best_end = best_count = 0
    for start, (start_time, start_port) in enumerate(events):
        while end < len(events) and events[end][0] - start_time <= window:
            counts[events[end][1]] += 1
            end += 1
        if len(counts) > best_count:
            best_start, best_end, best_count = start, end, len(counts)
        counts[start_port] -= 1
        if counts[start_port] == 0:
            del counts[start_port]
    return best_start, best_end


def add_options(parser):
    parser.add_argument("--min-ports", type=int, default=MIN_PORTS,
                        help=f"distinct ports needed to alert (default {MIN_PORTS})")
    parser.add_argument("--window", type=int, default=MAX_WINDOW,
                        help=f"window length in seconds (default {MAX_WINDOW})")


def check_options(parser, args):
    if args.min_ports < 1 or args.window < 1:
        parser.error("--min-ports and --window must be 1 or more")


def run(capture, args):
    syns = {}

    for when, src, dst, _sport, dport, _seq in syn_attempts(capture):
        syns.setdefault((src, dst), []).append((when, dport))

    for (src, dst), events in syns.items():
        events.sort()
        start, end = busiest_window(events, args.window)
        best_ports = {events[i][1] for i in range(start, end)}
        best_span = events[end - 1][0] - events[start][0]
        all_ports = {port for _, port in events}
        capture_span = events[-1][0] - events[0][0]
        verdict = "SCAN SUSPECTED" if len(best_ports) >= args.min_ports else "not flagged"
        print(f"{verdict}: {src} -> {dst}")
        print(
            f"  busiest window: {len(best_ports)} distinct ports in {best_span:.1f} seconds "
            f"(alert at {args.min_ports}+ ports within {args.window}s)"
        )
        print(f"  ports in that window: {sorted(best_ports)}")
        print(f"  whole capture: {len(all_ports)} distinct ports over {capture_span:.1f} seconds")

    print(f"Checked {len(syns)} source/destination pair(s) that sent SYNs")


def main():
    parser = argparse.ArgumentParser(description="Find bursts of TCP SYNs to distinct IPv4 ports.")
    parser.add_argument("capture", help="Path to a PCAP or PCAPNG file")
    add_options(parser)
    args = parser.parse_args()
    check_options(parser, args)
    run(args.capture, args)


if __name__ == "__main__":
    main()