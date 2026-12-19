"""Run the local monthly analysis export on the product host's existing idle cadence."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import argparse
import json
import logging
from pathlib import Path
import re
import time
from zoneinfo import ZoneInfo

from scripts.studio_service_control import _od02_read
from xcsoa_runtime.workspace.storage import digest
from .archive_sources import OwnerArchive
from .lake_rows import instant
from .monthly_lake import export_month, reconcile_retention

LOG = logging.getLogger(__name__)


def export_registered(inventory_ref, settings, *, month=None):
    inventory = _od02_read(inventory_ref)
    principal = settings['viewer_id']
    zone = settings.get('timezone', 'UTC')
    tz = ZoneInfo(zone)
    base = Path(settings['archive_root'])
    if not base.is_absolute() or any(p.is_symlink() for p in (base, *base.parents)):
        raise ValueError('local archive root must be an absolute direct path')
    studio = Path(inventory['studio_root']).resolve()
    if base.resolve() == studio or any(base.resolve().is_relative_to(studio/name) for name in ('Raw','R3','Retrieval')):
        raise ValueError('choose a separate analysis directory')
    # Separate instances even if two local operators configure the same parent root.
    root = base / digest([inventory['app'],inventory['tenant'],principal])
    try:
        owner = OwnerArchive(inventory_ref['path'],principal,retention_days=settings.get('retention_days'),
                             service_ref=settings.get('service_ref'))
    except PermissionError as exc:
        if str(exc) != 'CURRENT_R3_MEMBER_BINDING_REQUIRED':
            raise
        reconcile_retention(root,source_status=lambda _: 'REVOKED')
        return dict(root=str(root),status='REVOKED',months={})
    if owner.viewer.inventory != inventory:
        raise ValueError('registered inventory changed during archive read')
    reconcile_retention(root,source_status=owner.source_status,before_publish=owner.verify_current)
    if month is None:
        months = {datetime.now(tz).strftime('%Y-%m')}
        if root.is_dir():
            months.update(p.name for p in root.iterdir() if re.fullmatch(r'\d{4}-\d{2}',p.name))
        for rows in (owner.messages,owner.packets,owner.prescores,owner.events):
            for row in rows:
                ts = instant(row)
                if ts:
                    months.add(datetime.fromisoformat(ts).astimezone(tz).strftime('%Y-%m'))
    else:
        months = {month}
    source_version = settings.get('source_version')
    if not source_version:
        site = _od02_read(inventory['site'])
        source_version = (site.get('source_pin') or {}).get('commit') or 'UNKNOWN'
    published = {}
    for period in sorted(months):
        doc = export_month(root,period,source_version=source_version,source_status=owner.source_status,
            events=owner.events,messages=owner.messages,packets=owner.packets,prescores=owner.prescores,deliveries=owner.deliveries,
            timezone_name=zone,coverage_gaps=owner.coverage_gaps,before_publish=owner.verify_current)
        published[period] = doc['version']
    return dict(root=str(root),status='PUBLISHED',months=published)


class MonthlyArchiveJob:
    """The SDK idle hook submits at most one export. Owner/SQLite I/O runs off the foreground worker."""
    def __init__(self, inventory_ref, settings):
        self.inventory_ref = inventory_ref
        self.settings = settings
        self.executor = ThreadPoolExecutor(max_workers=1,thread_name_prefix='monthly-archive')
        self.future = None
        self.next_due = 0

    def poll(self):
        try:
            now = time.monotonic()
            if self.future is not None:
                if not self.future.done():
                    return
                finished, self.future = self.future, None
                finished.result()
            if now >= self.next_due:
                self.next_due = now + 86400
                self.future = self.executor.submit(export_registered,self.inventory_ref,self.settings)
        except Exception as exc:
            # A broken archive destination, policy, or storage reader cannot raise into the SDK loop.
            self.next_due = time.monotonic() + 300
            from scripts.studio_product_maintenance import diagnose
            diagnose('MONTHLY_ARCHIVE_DELAYED', exc, logger=LOG)

    def close(self):
        self.executor.shutdown(wait=False,cancel_futures=True)


def main():
    parser = argparse.ArgumentParser(description='Export authorized local Owner metadata by calendar month.')
    parser.add_argument('--inventory',required=True)
    parser.add_argument('--sha256',required=True,help='hash of the registered inventory')
    parser.add_argument('--viewer',required=True,help='exact isolated M03 principal')
    parser.add_argument('--destination',required=True)
    parser.add_argument('--timezone',default='UTC')
    parser.add_argument('--month',help='YYYY-MM; omit to catch up all observed months')
    parser.add_argument('--retention-days',type=int)
    parser.add_argument('--source-version',help='identity of the source that generated the Owner data')
    args = parser.parse_args()
    result = export_registered(dict(path=args.inventory,sha256=args.sha256),
        dict(viewer_id=args.viewer,archive_root=args.destination,timezone=args.timezone,
             retention_days=args.retention_days,source_version=args.source_version),month=args.month)
    print(json.dumps(result,ensure_ascii=False))


if __name__ == '__main__':
    main()
