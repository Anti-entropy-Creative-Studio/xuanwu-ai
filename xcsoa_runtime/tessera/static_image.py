"""One authenticated Feishu attachment on the existing Native input path."""
import base64
from dataclasses import dataclass
import hashlib
import io
import warnings

from xcsoa_runtime.tessera.tessera_wire import ContextHold
from xcsoa_runtime.workspace.storage import digest


@dataclass(frozen=True)
class StaticImage:
    data: bytes
    mime: str
    width: int
    height: int
    source_ref: str
    message_ref: str
    message_revision: int
    storage_ref: str
    payload_hash: str
    authenticated_payload_hash: str
    image_sha256: str
    resource_ordinal: int | None = None

    def native_part(self):
        encoded = base64.b64encode(self.data).decode('ascii')
        return dict(type='image', data_url=f'data:{self.mime};base64,{encoded}')

    def witness(self):
        value = dict(source_ref=self.source_ref, message_ref=self.message_ref,
                    message_revision=self.message_revision, storage_ref=self.storage_ref,
                    payload_hash=self.payload_hash, authenticated_payload_hash=self.authenticated_payload_hash,
                    image_sha256=self.image_sha256, mime_type=self.mime, byte_len=len(self.data),
                    width=self.width, height=self.height, wire_part_index=1)
        if self.resource_ordinal is not None:
            value["resource_ordinal"] = self.resource_ordinal
        return value


def inspect_image(data, *, max_bytes, max_pixels):
    from PIL import Image
    if type(data) is not bytes or not 0 < len(data) <= max_bytes:
        raise ContextHold('STATIC_IMAGE_BYTE_LIMIT')
    try:
        with warnings.catch_warnings():
            warnings.simplefilter('error', Image.DecompressionBombWarning)
            with Image.open(io.BytesIO(data), formats=('PNG','JPEG','WEBP')) as image:
                fmt = image.format
                width, height = image.size
                if not 0 < width * height <= max_pixels or getattr(image, 'n_frames', 1) != 1:
                    raise ContextHold('STATIC_IMAGE_DECODE_LIMIT_OR_ANIMATION')
                image.verify()
            with Image.open(io.BytesIO(data), formats=(fmt,)) as image:
                image.load()
    except (OSError, ValueError, SyntaxError, Image.DecompressionBombError, Image.DecompressionBombWarning) as exc:
        raise ContextHold('STATIC_IMAGE_CORRUPT_OR_UNSUPPORTED') from exc
    return {'PNG':'image/png','JPEG':'image/jpeg','WEBP':'image/webp'}[fmt], width, height


def packet_image(controller, work, gate, item, config, *, verify_only=None):
    """The native processor accepts one image part. Bind it to the selected packet ordinal."""
    gate = getattr(gate, 'platform_gate', gate)
    ctx = controller._context_for(work)
    ref, ordinal = item['message_ref'], item['ordinal']
    row = gate._registered_resource_row(ctx, work, ref)
    if verify_only is None:
        _, raw, deps = gate.read_registered_occurrence(ctx, work, ref, ordinal)
    else:
        _, raw, deps = gate._registered_occurrence(ctx, work, ref, ordinal, body=False)
    dep = deps[0]
    if row['origin']['resources'][ordinal]['type'] != 'image' or dep['resource_sha256'] != item['content_sha256']:
        raise ContextHold('PACKET_IMAGE_SOURCE_CHANGED')
    store = gate.resource_store
    with store._db(store.journal) as db:
        event = db.execute('SELECT event_id FROM operations WHERE message_id=? AND auth_hash=? ORDER BY revision DESC LIMIT 1',
                           (ref, row['origin']['authenticated_payload_hash'])).fetchone()
    if not event:
        raise ContextHold('PACKET_IMAGE_SOURCE_CHANGED')
    committed = gate.sources.shard_store.committed_delivery(ctx, row['source_ref'], event[0])
    payload_sha = digest(committed['payload'])
    auth_sha = row['origin']['authenticated_payload_hash']
    if verify_only is not None:
        if (payload_sha != verify_only.payload_hash or auth_sha != verify_only.authenticated_payload_hash
                or dep['message_revision'] != verify_only.message_revision):
            raise ContextHold('PACKET_IMAGE_SOURCE_CHANGED')
        return
    mime, width, height = inspect_image(raw, max_bytes=config.vision_max_bytes, max_pixels=config.vision_max_pixels)
    return StaticImage(raw, mime, width, height, row['source_ref'], ref, dep['message_revision'],
                       item['source_ref'], payload_sha, auth_sha, dep['resource_sha256'], ordinal)


def current_image(controller, work, profile, config, *, verify_only=None):
    from xcsoa_runtime.evidence.l1.l1_source_receipt import L1ReceiptAuthority
    from xcsoa_runtime.evidence.l1.raw_storage_contract import namespace_hash_for_identity
    ctx = controller._context_for(work)
    sources = controller.sources
    sources.require(ctx, 'READ')
    env = ctx.envelope
    msg = env.message
    if len(msg.resources) != 1 or msg.resources[0].type != 'image':
        raise ContextHold('ONE_AUTHENTICATED_IMAGE_REQUIRED')
    if not config.vision_enabled or profile.processor_kind != 'STATIC_IMAGE_VISION':
        raise ContextHold('STATIC_IMAGE_PROFILE_REQUIRED')
    authority = sources._source_receipt_authority
    if (type(authority) is not L1ReceiptAuthority or authority._store is not sources.shard_store
            or authority._storage is None):
        raise ContextHold('ORIGINAL_ATTACHMENT_OWNER_REQUIRED')
    source = 'chat-current'
    committed = sources.shard_store.committed_delivery(ctx, source, env.event_id)
    row = sources.shard_store.read_message(ctx, source, msg.message_id)
    origin = sources.shard_store.message_origin(ctx, source, msg.message_id)
    expected = [dict(type='image', file_key=msg.resources[0].file_key, file_name=msg.resources[0].file_name)]
    if (not row or not origin or committed['message_ref'] != msg.message_id or
            origin['authenticated_payload_hash'] != env.payload_hash or origin['resources'] != expected or
            committed['origin']['authenticated_payload_hash'] != env.payload_hash or
            committed['origin']['resources'] != expected or row['chat_id'] != ctx.conversation_ref or
            row['member_id'] != ctx.member_id or not row['artifact_ref']):
        raise ContextHold('STATIC_IMAGE_ORIGIN_CHANGED')
    storage = authority._storage
    loc = storage.visibility_locator(row['artifact_ref'])
    if (not loc or loc['state'] not in ('PROMOTED_TO_EVIDENCE','SHARED_OBSERVED')
            or loc['file_key'] != msg.resources[0].file_key or loc['resource_type'] != 'image'
            or loc['chat_id'] != ctx.conversation_ref or loc['message_id'] != msg.message_id):
        raise ContextHold('STATIC_IMAGE_ATTACHMENT_CHANGED')
    ns = namespace_hash_for_identity(*sources.shard_store.namespace.key)
    sid = storage.storage_ref_id(ctx.conversation_ref, msg.message_id, loc['file_key'],
                                  loc['content_sha256'], 'image', namespace_hash=ns)
    if sid != row['artifact_ref'] or loc['namespace_hash'] != ns:
        raise ContextHold('STATIC_IMAGE_NAMESPACE_CHANGED')
    payload_hash = digest(committed['payload'])
    if verify_only is not None:
        if (verify_only.storage_ref != sid or verify_only.message_ref != msg.message_id
                or verify_only.message_revision != row['message_revision'] or verify_only.payload_hash != payload_hash
                or verify_only.authenticated_payload_hash != env.payload_hash or verify_only.image_sha256 != loc['content_sha256']):
            raise ContextHold('STATIC_IMAGE_SOURCE_CHANGED')
        return
    data = storage.read_published_bytes_bounded(loc['relpath'], max_bytes=config.vision_max_bytes,
        expected_sha256=loc['content_sha256'], expected_byte_size=loc['byte_size'], storage_ref_id=sid)
    mime, width, height = inspect_image(data, max_bytes=config.vision_max_bytes, max_pixels=config.vision_max_pixels)
    return StaticImage(data, mime, width, height, source, msg.message_id, row['message_revision'], sid,
                       payload_hash, env.payload_hash, hashlib.sha256(data).hexdigest())


def processing_evidence(report, *, config, profile, image, wire_sha, total, origin, wrote, challenge, completed=False):
    """A separately provisioned processor attests the completed operation and exact input.
    A normal chat.end or an unsigned extension establishes no part processing.
    """
    result = dict(processor_witness='UNKNOWN', known_input_tokens=total, media_tokens='UNKNOWN',
                  text_input_tokens='UNKNOWN', cost_finality='PARTIAL_UNKNOWN',
                  accounting='MEDIA_IS_INCLUDED_IN_TOTAL')
    if completed is True and wrote is True and origin == 'LOCAL_TRANSPORT' and type(total) is int and total > 0:
        result['cost_finality'] = 'KNOWN_INPUT_TOTAL_MEDIA_BREAKDOWN_UNKNOWN'
    if wrote is not True or origin != 'LOCAL_TRANSPORT' or type(report) is not dict or not config.vision_witness_public_key:
        return result
    from xcsoa_runtime.workspace.storage import canonical
    expected = dict(schema='NATIVE_PROCESSED_IMAGE_V1', challenge=challenge,
                    model_instance_id=config.instance_id, processor_kind=profile.processor_kind,
                    processor_identity_sha256=profile.processor_identity_sha256,
                    input_wire_sha256=wire_sha, image_sha256=image.image_sha256, part_index=1)
    if set(report) != {*expected, 'signature', 'media_tokens'} or any(report[k] != v for k,v in expected.items()):
        return result
    media = report['media_tokens']
    if media is not None and (type(media) is not int or type(total) is not int or not 0 < media <= total):
        return result
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        return result
    try:
        signature = bytes.fromhex(report['signature'])
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(config.vision_witness_public_key))
        key.verify(signature, canonical(dict(expected, media_tokens=media)).encode())
    except (TypeError, ValueError, InvalidSignature):
        return result
    result['processor_witness'] = dict(expected, media_tokens=media, signature=report['signature'])
    if media is not None:
        result['media_tokens'] = media
        if completed is True:
            result['cost_finality'] = 'KNOWN_INPUT_TOTAL_AND_MEDIA'
        # Remainder can include control/template tokens and is not a text-only observation.
    return result


@dataclass(frozen=True)
class DocumentImage:
    data: bytes
    mime: str
    width: int
    height: int
    observation_ref: str
    artifact_id: str
    edition: str
    locator: dict
    image_sha256: str

    native_part = StaticImage.native_part

    def witness(self):
        return dict(source_ref='native-document', observation_ref=self.observation_ref,
                    artifact_id=self.artifact_id, edition=self.edition, locator=self.locator,
                    image_sha256=self.image_sha256, mime_type=self.mime, byte_len=len(self.data),
                    width=self.width, height=self.height, wire_part_index=1)


def selected_document_image(controller, work, projection, profile, config, *, verify_only=None):
    """Resolve one already-selected, freshly authorized tool observation into the normal image part."""
    rows = [ob for ob in projection.get('observations', ()) if ob.get('output_type')=='DocumentEvidence'
            and ob.get('result', {}).get('media')]
    if not rows:
        if verify_only is not None:
            raise ContextHold('DOCUMENT_IMAGE_SELECTION_CHANGED')
        return None
    if len(rows)!=1:
        raise ContextHold('SELECT_ONE_DOCUMENT_REGION_PER_CALL')
    if not config.vision_enabled or profile.processor_kind!='STATIC_IMAGE_VISION':
        raise ContextHold('DOCUMENT_IMAGE_VISION_REQUIRED')
    ref = rows[0]['observation_ref']
    original = next((ob for ob in work['observations'] if ob['observation_ref']==ref), None)
    if original is None or original['output_type']!='DocumentEvidence':
        raise ContextHold('DOCUMENT_OBSERVATION_CHANGED')
    result = original['result']
    ctx = controller._context_for(work)
    controller.executor.source_view.validate_result(ctx,result)
    evidence = result['evidence']
    media = result['media']
    if rows[0]['result'].get('media') != media or media['sha256'] != evidence['media_sha256']:
        raise ContextHold('DOCUMENT_MEDIA_BINDING_CHANGED')
    controller.journal.verify_artifacts([media])
    if verify_only is not None:
        if verify_only.observation_ref!=ref or verify_only.image_sha256!=media['sha256']:
            raise ContextHold('DOCUMENT_IMAGE_SELECTION_CHANGED')
        return
    with (controller.journal.root / media['ref']).open('rb') as stream:
        data = stream.read(config.vision_max_bytes + 1)
    mime, width, height = inspect_image(data, max_bytes=config.vision_max_bytes, max_pixels=config.vision_max_pixels)
    if digest(data) != media['sha256']:
        raise ContextHold('DOCUMENT_IMAGE_BYTES_CHANGED')
    return DocumentImage(data, mime, width, height, ref, evidence['artifact_id'], evidence['version'],
                         evidence['locator'], media['sha256'])
