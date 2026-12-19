"""Explicit maintenance plan entrypoint; no default production root or approval."""
import argparse
import json
from pathlib import Path
from .schema_bootstrap import (SchemaPlan, ShardNamespace, initialize_schema,
                               validate_schema, maintenance_write_footprint)
from .schema_preflight import preflight, preflight_target

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('plan','preflight','preflight-target',
                                          'initialize','validate'))
    parser.add_argument('--plan')
    parser.add_argument('--studio-root')
    parser.add_argument('--expected-plan-sha256')
    parser.add_argument('--maintenance-reference')
    parser.add_argument('--quiesce-receipt',
                        help='owner-signed writer exclusion receipt (JSON, non-secret)')
    parser.add_argument('--allow-key-read',action='store_true',
                        help='derive key_id in-process; key bytes are never printed')
    args=parser.parse_args()
    if args.action=='preflight-target':
        if not args.studio_root:
            parser.error('--studio-root is required for preflight-target')
        print(json.dumps(preflight_target(args.studio_root).as_dict(),
                         sort_keys=True, indent=2))
        return
    if not args.plan:
        parser.error('--plan is required for ' + args.action)
    data=json.loads(Path(args.plan).read_text())
    plan=SchemaPlan(Path(data['studio_root']),ShardNamespace(*data['namespace']),data['chat_id'],
                    data['source_ref'],data['binding_reference'],data.get('binding_status','SOURCE_BINDING_PENDING'))
    if args.action=='plan':
        result={'plan':plan.payload(),'plan_sha256':plan.plan_hash,
                'approval':'NOT_GRANTED_BY_THIS_COMMAND',
                'write_footprint':maintenance_write_footprint(plan)}
    elif args.action=='preflight':
        result=preflight(plan,
                         quiesce_receipt=Path(args.quiesce_receipt) if args.quiesce_receipt else None,
                         allow_key_read=args.allow_key_read).as_dict()
    elif args.action=='initialize':
        result=initialize_schema(plan,expected_plan_sha256=args.expected_plan_sha256,
                                 maintenance_reference=args.maintenance_reference)
    else: result=validate_schema(plan)
    print(json.dumps(result,sort_keys=True,indent=2))
if __name__=='__main__': main()
