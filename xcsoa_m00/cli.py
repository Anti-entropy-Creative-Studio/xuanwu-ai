"""Read-only CLI: operator-bound contracts and optional synthetic JSON request."""
import argparse
import json
from pathlib import Path
from .contracts import ContractCatalog, ContractError
from .requests import parse_request, normalize_legacy_request, parse_request_json as parse_json


def main(argv=None):
    parser = argparse.ArgumentParser(description="M00 offline contract entry")
    parser.add_argument("--binding", required=True)
    parser.add_argument("--request")
    parser.add_argument("--legacy-version")
    parser.add_argument("--deadline-unit", choices=["epoch_milliseconds", "epoch_seconds"])
    args = parser.parse_args(argv)
    try:
        catalog = ContractCatalog.from_file(args.binding)
        result = catalog.summary()
        if args.request:
            payload = parse_json(Path(args.request).read_bytes())
            if args.legacy_version is not None:
                request = normalize_legacy_request(payload, catalog,
                    legacy_version=args.legacy_version, deadline_unit=args.deadline_unit)
            else:
                if args.deadline_unit is not None:
                    raise ContractError("LEGACY_VERSION_REQUIRED")
                request = parse_request(payload, catalog)
            result["request_validation"] = {"result": "PASS",
                "canonical_field": "request_deadline_at", "field_count": len(request)}
        elif args.legacy_version is not None or args.deadline_unit is not None:
            raise ContractError("REQUEST_INPUT_REQUIRED")
        print(json.dumps(result, ensure_ascii=False, sort_keys=True))
        return 0
    except (ContractError, OSError) as error:
        print(json.dumps({"result": "ERROR", "code": str(error) if isinstance(error, ContractError)
                         else "INPUT_UNREADABLE"}))
        return 2
