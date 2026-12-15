import json
import sys

from mcp_abuse_harness.validation.run import check_documents, run_measured


def main() -> int:
    summary = run_measured()
    print(json.dumps(summary, indent=2))
    if "--check" in sys.argv:
        errors = check_documents(summary)
        if errors:
            for error in errors:
                print(f"error: {error}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
