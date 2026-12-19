"""Map the three published R02.1 package layouts into versioned native objects."""
from hashlib import sha256
from io import BytesIO
import json

from .retrieval_mapping import _canonical


def select_inner(archive, native_sha256, byte_limit):
    if not native_sha256 or archive.getinfo('CONTENTS.json').file_size > min(byte_limit,4<<20):
        raise ValueError('BATCH_EXACT_EDITION_REQUIRED')
    matches = [r for r in json.loads(archive.read('CONTENTS.json'))
               if r['native_sha256'] == native_sha256]
    if len(matches) != 1:
        raise ValueError('BATCH_EDITION_ABSENT_OR_AMBIGUOUS')
    row, = matches
    name = row['package']
    if archive.namelist().count(name) != 1 or archive.getinfo(name).file_size != row['bytes'] or row['bytes'] > byte_limit:
        raise ValueError('BATCH_PACKAGE_SIZE_MISMATCH')
    raw = archive.read(name)
    if sha256(raw).hexdigest() != row['sha256']:
        raise ValueError('BATCH_PACKAGE_BYTES_CHANGED')
    return raw, row


def _humanities(z, m):
    source = z.read('objects.jsonl')
    if sha256(source).hexdigest() != m['objects_sha256']:
        raise ValueError('CANDIDATE_OBJECT_BYTES_CHANGED')
    for line in BytesIO(source):
        r = json.loads(line)
        yield r['kind'], {'key':r['key']}, dict(value=r['value'], native_locator=r['locator'],
                                                dependencies=r['depends'])


def _stem(z, target, member_budget, max_objects):
    if target is not None and (set(target) != {'member','object_id'}
            or type(target['member']) is not str or type(target['object_id']) is not int or target['object_id'] < 0):
        raise ValueError('STRUCTURED_LOCATOR_REQUIRED')
    inventory_bytes = z.getinfo('members.json').file_size
    if target is not None and inventory_bytes > member_budget:
        raise ValueError('CANDIDATE_SIZE_OR_MEMBER_LIMIT')
    members = json.loads(z.read('members.json'))
    if target is not None:
        if len(members) > max_objects:
            raise ValueError('CANDIDATE_OBJECT_COUNT')
        members = [m for m in members if m.get('member') == target['member']]
        if len(members) != 1:
            raise ValueError('NATIVE_MEMBER_MISSING_OR_AMBIGUOUS')
    for member in members:
        if member.get('state') != 'PASS' or 'entry' not in member:
            continue
        if target is not None:
            if z.getinfo(member['entry']).file_size > member_budget - inventory_bytes:
                raise ValueError('CANDIDATE_SIZE_OR_MEMBER_LIMIT')
            if type(member['objects']) is not int or not 0 <= target['object_id'] < member['objects'] <= max_objects:
                raise ValueError('NATIVE_MEMBER_OBJECT_LIMIT_OR_MISSING')
        count = 0
        for line in BytesIO(z.read(member['entry'])):
            if target is not None and count >= max_objects:
                raise ValueError('CANDIDATE_OBJECT_COUNT')
            r = json.loads(line)
            yield r['kind'], dict(member=member['member'],object_id=r['object_id']), dict(
                value=r['data'], native_locator=r['locator'], member_sha256=member['sha256'],
                label=r['label'], dependencies=r['refs'], coverage=member.get('coverage'),
                source_profile=member.get('profile'))
            count += 1
        if count != member['objects']:
            raise ValueError('NATIVE_MEMBER_OBJECT_COUNT')


def _pdf(z, target, member_budget, max_objects):
    if target is None:
        page_files = sorted(name for name in z.namelist() if name.startswith('pages/') and name.endswith('.json'))
    else:
        if (set(target) not in ({'page'}, {'page','block'}) or type(target['page']) is not int
                or target['page'] < 1 or 'block' in target and (type(target['block']) is not int or target['block'] < 0)):
            raise ValueError('STRUCTURED_LOCATOR_REQUIRED')
        page_file = f"pages/{target['page']:05d}.json"
        if z.getinfo(page_file).file_size > member_budget:
            raise ValueError('CANDIDATE_SIZE_OR_MEMBER_LIMIT')
        page_files = (page_file,)
    for page_file in page_files:
        record = json.loads(z.read(page_file))
        if target is not None and len(record['blocks']) + 1 > max_objects:
            raise ValueError('CANDIDATE_OBJECT_COUNT')
        p = record['page']
        page = p['physical_page']
        if page_file != f'pages/{page:05d}.json':
            raise ValueError('PDF_PAGE_MEMBER_MISMATCH')
        yield 'page', {'page':page}, p
        for block in record['blocks']:
            yield block['kind'], dict(page=page,block=block['native_block']), dict(
                block, coord_space=p['coord_space'], reading_order=p['reading_order_projection']['status'])
    if target is not None:
        return
    for i,node in enumerate(json.loads(z.read('outline.json'))):
        yield 'outline', {'outline':i},node
    for i,edge in enumerate(json.loads(z.read('cross_page_edges.json'))):
        yield 'cross_page_edge', {'cross_page_edge':i},edge


def read_variant(z, m, *, descriptor, native_sha256, max_objects, target, member_budget):
    from .native_asset import NativeCandidate
    gen = m['generation']
    if gen == 'r021-hum.1':
        kind, edition, source, license = m['format'], m['version'], m['source_ref'], m['license']
        rows = _humanities(z,m)
        formal = m.get('ingestion_authorized')
    elif gen == 'r021.stem.1':
        kind, edition, source, license = m['format'], m['source_sha256'], m['asset_id'], m['license']
        rows = _stem(z, target, member_budget, max_objects)
        formal = m.get('ingestion_authorized')
    elif gen == 'r021.pdf.blocks.v1':
        attribution = m['attribution']
        kind, edition, source, license = 'pdf', m['native_sha256'], attribution['source_ref'], attribution['license']
        rows = _pdf(z, target, member_budget, max_objects)
        formal = m.get('l4_ingestion_authorized')
    else:
        raise ValueError('UNSUPPORTED_NATIVE_PACKAGE_GENERATION')
    if native_sha256 is not None and edition != native_sha256:
        raise ValueError('NATIVE_EDITION_MISMATCH')
    if descriptor and (descriptor['generation'],descriptor['source_ref'],descriptor['native_sha256']) != (gen,source,edition):
        raise ValueError('BATCH_INNER_SOURCE_MISMATCH')
    allowed = formal is True and (descriptor is None or descriptor.get('formal_ingestion') is True)
    manifest = dict(m, native_sha256=edition, source_ref=source, parse_generation=gen, kind=kind,
                    license=license, ingestion_authorized=allowed, batch_entry=descriptor,
                    completeness_scope=m.get('scope') or m.get('research_use'))
    records,seen = [], set()
    target_key = _canonical(target) if target is not None else None
    for kind,locator,value in rows:
        if len(records) >= max_objects:
            raise ValueError('CANDIDATE_OBJECT_COUNT')
        key = _canonical(locator)
        if key in seen:
            raise ValueError('NATIVE_LOCATOR_AMBIGUOUS')
        seen.add(key)
        if target_key is not None and key != target_key:
            continue
        records.append(dict(source_ref=source,version=edition,parse_generation=gen,kind=kind,
                            locator=locator,payload=value))
    if gen == 'r021-hum.1' and len(records) != m['objects']:
        raise ValueError('CANDIDATE_OBJECT_COUNT')
    if target is not None:
        if not records:
            raise KeyError('NATIVE_LOCATOR_NOT_FOUND')
        manifest['completeness_scope'] = 'selected native object only'
    manifest['object_count'] = len(records)
    return NativeCandidate(manifest,tuple(records))


def permanent_projection(manifest, row, policy):
    """Limit the permanent index to the reviewed source, member and permitted chapters."""
    generation = manifest.get('generation')
    if generation is None:
        return 'LOCATOR' if manifest['kind'] == 'tei' or manifest.get('content_scope') == 'METADATA_ONLY' else 'BODY'
    family = {'r021.stem.1':'stem', 'r021.pdf.blocks.v1':'pdf-block', 'r021-hum.1':'humanities'}[generation]
    if not isinstance(policy, dict) or policy.get('family') != family:
        raise PermissionError('HOST_SOURCE_PROJECTION_REQUIRED')
    locator = row['locator']
    payload = row['payload']
    if family == 'stem':
        member = locator['member']
        selected = policy.get('members', {}).get(member)
        if selected is None:  # Partial member grants exclude unapproved names even from navigation.
            return 'EXCLUDE'
        if selected not in ('native', 'locator-only', 'defensive-controls'):
            raise PermissionError('UNKNOWN_MEMBER_PROJECTION')
        if selected == 'native' and payload.get('source_profile') == 'native':
            return 'BODY'
        return 'LOCATOR'
    selected = policy.get('source_profile')
    if family == 'humanities':
        if selected not in ('native', 'locator-only'):
            raise PermissionError('HOST_SOURCE_PROJECTION_REQUIRED')
        return 'BODY' if selected == 'native' else 'LOCATOR'
    if selected not in ('score_geometry', 'mixed_chapter', 'native_text'):
        raise PermissionError('HOST_SOURCE_PROJECTION_REQUIRED')
    if ('block' not in locator or payload.get('view') == 'source_reference_only'
            or 'third_party_credit' in payload.get('risk', ()) or 'text' not in payload):
        return 'LOCATOR'
    declared = manifest['attribution'].get('mode')
    if selected == declared == 'native_text':
        return 'BODY'
    if selected == declared == 'mixed_chapter':
        license = policy.get('chapter_license')
        if (license in ('CC BY 3.0', 'CC BY 4.0') and license == manifest['attribution'].get('chapter_license')
                and locator['page'] in policy.get('pages', ())):
            return 'BODY'
    return 'LOCATOR'
