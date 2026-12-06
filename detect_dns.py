import argparse

from packets import dns_queries

MIN_UNIQUE = 20
MIN_LENGTH = 25
TUNNEL_TYPES = {10, 16}


def add_options(parser):
    parser.add_argument("--min-unique", type=int, default=MIN_UNIQUE,
                        help=f"unique subdomains under one domain needed to alert (default {MIN_UNIQUE})")
    parser.add_argument("--min-length", type=float, default=MIN_LENGTH,
                        help=f"average subdomain length, in characters, needed to alert (default {MIN_LENGTH})")


def check_options(parser, args):
    if args.min_unique < 2:
        parser.error("--min-unique must be 2 or more")
    if args.min_length <= 0:
        parser.error("--min-length must be above 0")


def split_name(name):
    """Split a query name into (subdomain, parent domain), where the parent is the last two labels."""
    labels = name.lower().split(".")
    if len(labels) <= 2:
        return "", ".".join(labels)
    return ".".join(labels[:-2]), ".".join(labels[-2:])


def run(capture, args):
    groups = {}
    total = 0

    for when, src, dst, name, qtype in dns_queries(capture):
        total += 1
        subdomain, parent = split_name(name)
        group = groups.setdefault((src, parent), {"queries": 0, "subdomains": set(), "tunnel_types": 0})
        group["queries"] += 1
        if subdomain:
            group["subdomains"].add(subdomain)
        if qtype in TUNNEL_TYPES:
            group["tunnel_types"] += 1

    for (src, parent), group in sorted(groups.items()):
        unique = len(group["subdomains"])
        average = sum(len(s) for s in group["subdomains"]) / unique if unique else 0.0
        flagged = unique >= args.min_unique and average >= args.min_length
        verdict = "DNS TUNNEL SUSPECTED" if flagged else "not flagged"
        print(f"{verdict}: {src} -> *.{parent}")
        print(f"  {group['queries']} queries, {unique} unique subdomains, average length {average:.1f}")
        print(f"  {group['tunnel_types']} of {group['queries']} queries asked for TXT or NULL records")

    print(f"Checked {total} DNS queries in {len(groups)} source/domain pair(s)")


def main():
    parser = argparse.ArgumentParser(description="Find DNS queries that look like data tunneled through subdomains.")
    parser.add_argument("capture", help="Path to a PCAP or PCAPNG file")
    add_options(parser)
    args = parser.parse_args()
    check_options(parser, args)
    run(args.capture, args)


if __name__ == "__main__":
    main()
