import argparse

import detect_beacon
import detect_scan

DETECTORS = {"scan": detect_scan, "beacon": detect_beacon}


def main():
    parser = argparse.ArgumentParser(description="Run the scan and beacon detectors on one capture.")
    parser.add_argument("capture", help="Path to a PCAP or PCAPNG file")
    parser.add_argument("--only", choices=DETECTORS, help="run one detector instead of both")
    detect_scan.add_options(parser.add_argument_group("scan detector"))
    detect_beacon.add_options(parser.add_argument_group("beacon detector"))
    args = parser.parse_args()
    for detector in DETECTORS.values():
        detector.check_options(parser, args)

    names = [args.only] if args.only else list(DETECTORS)
    for number, name in enumerate(names):
        if number:
            print()
        print(f"== {name} detector ==")
        DETECTORS[name].run(args.capture, args)


if __name__ == "__main__":
    main()