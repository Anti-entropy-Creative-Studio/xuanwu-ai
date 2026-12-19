"""Build one real synthetic demo: 3 messages, 2 authors, 1 attachment -> MD+SQLite.

Run only in the isolated F0 clone. Uses the real M03 authority and ChatShardStore
test fixture from DS01; no Feishu API, model, download or production database.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys

_ROOT = Path(__file__).resolve().parents[3]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from xcsoa_runtime.context.derived.authorization import M03CacheAuthorization
from xcsoa_runtime.context.derived.l1_reader import ChatShardEvidenceReader
from xcsoa_runtime.context.derived.layout import PerScopePhysicalLayout
from xcsoa_runtime.context.derived.service import DerivedEvidenceService
from xcsoa_runtime.context.derived.summary import DeterministicSummarizer
from tests.f0_topology.fixtures import (CHAT, MEMBER_B, NOW, OWNER, REPLY_ONE,
    REPLY_TWO, ROOT_MESSAGE, THREAD_ID, TopologyFixture, file_content)

STATUS = "SYNTHETIC_OFFLINE_DEMO_NOT_PRODUCTION"


def sha256_bytes(value):
    return hashlib.sha256(value).hexdigest()


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default=str(_ROOT / "F0_MD_SQLITE_DEMO"))
    args = parser.parse_args(argv)
    output = Path(args.output).resolve()
    if output.exists() and any(output.iterdir()):
        raise SystemExit("OUTPUT_EXISTS_USE_NEW_PATH: " + str(output))
    output.mkdir(parents=True, exist_ok=True)
    f = TopologyFixture()
    layout = None
    try:
        root_env, _ = f.event(event="ev-root", message=ROOT_MESSAGE, text="根消息：设备法线异常。")
        f.provision(root_env)
        f.ingest(root_env)
        reply_one, _ = f.event(event="ev-r1", message=REPLY_ONE, sender=MEMBER_B,
            at=NOW + 1000, text="我判断是灯光设置问题，建议先核查灯光。",
            thread=THREAD_ID, root=ROOT_MESSAGE, parent=ROOT_MESSAGE)
        f.ingest(reply_one)
        reply_two, _ = f.event(event="ev-r2", message=REPLY_TWO, sender=OWNER,
            at=NOW + 2000, text="我不同意，法线贴图本身像是损坏的。",
            thread=THREAD_ID, root=ROOT_MESSAGE, parent=REPLY_ONE)
        f.ingest(reply_two)
        file_message, _ = f.event(event="ev-file", message="om_topic_file_1",
            sender=MEMBER_B, at=NOW + 3000, kind="file",
            content=file_content("file_demo_pdf", "现场照片.pdf"),
            thread=THREAD_ID, root=ROOT_MESSAGE, parent=REPLY_ONE)
        f.ingest(file_message)
        ctx = f.context(root_env)
        def per_source(context, refs):
            return all(f.store.read_message(context, "chat-current", ref) is not None
                       for ref in refs)
        auth = M03CacheAuthorization(f.authority, ctx, scope=CHAT,
            per_source_authorizer=per_source)
        reader = ChatShardEvidenceReader(f.store)
        layout = PerScopePhysicalLayout(output / "cache")
        service = DerivedEvidenceService(reader=reader, layout=layout,
            summarizer=DeterministicSummarizer())
        now = NOW + 5000
        receipt = service.build(auth, subject=OWNER, scope_ref=CHAT,
            thread_ref=ROOT_MESSAGE, now_ms=now)
        cache = layout.cache_for(CHAT)
        result = service.retrieve(auth, subject=OWNER, scope_ref=CHAT,
            bundle_id=receipt.bundle.bundle_id, now_ms=now + 1)
        if result.status != "HIT":
            raise RuntimeError("DEMO_CACHE_NOT_HIT: " + result.status)
        artifact = cache.markdown.read_relpath(receipt.md_relpath)
        integrity = cache.integrity(receipt.bundle.bundle_id)
        db_row = cache.conn.execute("SELECT md_body, md_sha256, md_relpath "
            "FROM derived_projections WHERE bundle_id=?",
            (receipt.bundle.bundle_id,)).fetchone()
        file_sha = sha256_bytes(artifact.path.read_bytes())
        body_sha = sha256_bytes(db_row["md_body"].encode("utf-8"))
        hits = cache.search(subject=OWNER, scope_ref=CHAT, query="法线",
            authorization=auth, now_ms=now + 2)
        receipt_doc = dict(
            status=STATUS,
            synthetic_only=True,
            real_feishu="NOT_RUN", real_model="NOT_RUN", attachment_download="NOT_RUN",
            production_ready=False,
            bundle=dict(bundle_id=receipt.bundle.bundle_id,
                thread_id=receipt.bundle.thread_id,
                root_message_ref=receipt.bundle.root_message_ref,
                source_fingerprint=receipt.bundle.source_fingerprint,
                policy_epoch=receipt.bundle.policy_epoch_at_build,
                observed_messages=receipt.bundle.coverage.observed_messages,
                observed_authors=receipt.bundle.coverage.observed_authors,
                participants=[dict(x) for x in receipt.bundle.participants],
                conflicts=[dict(x) for x in receipt.bundle.conflicts],
                resource_refs=[dict(x) for x in receipt.bundle.resource_refs]),
            markdown=dict(relpath=artifact.relpath,
                absolute_path=str(artifact.path), size_bytes=artifact.size,
                file_sha256=file_sha, db_body_sha256=body_sha,
                row_md_sha256=db_row["md_sha256"],
                equality=(file_sha == body_sha == db_row["md_sha256"]),
                utf8_reopen_ok=(artifact.path.read_text(encoding="utf-8") == artifact.text)),
            sqlite=dict(path=str(cache.db_path), md_body_chars=len(db_row["md_body"]),
                integrity=integrity),
            query=dict(text="法线", hit_count=len(hits),
                bundle_ids=[hit.bundle_id for hit in hits],
                snippets=[hit.snippet for hit in hits]),
            receipt=dict(cache_status=receipt.status, md_sha256=receipt.md_sha256,
                md_relpath=receipt.md_relpath, valid_until_ms=receipt.valid_until_ms),
            verification_command="python3 -m f0_evidence_r2.verify_demo --output " + str(output),
            unverified=["real Feishu payload", "real FAST/VISION model",
                        "attachment bytes/download", "production deployment"])
        text = json.dumps(receipt_doc, ensure_ascii=False, indent=2, sort_keys=True)
        (output / "DEMO_RECEIPT.json").write_text(text + "\n", encoding="utf-8")
        print(text)
        return 0
    finally:
        if layout is not None:
            layout.close()
        f.close()


if __name__ == "__main__":
    raise SystemExit(main())
