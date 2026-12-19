"""Explicit provenance and unverified-behaviour matrix for the F0 candidate."""

PROVENANCE = {
    "webhook_json": "SYNTHETIC_WEBHOOK_JSON_PLATFORM_NOT_WITNESSED",
    "sdk_object": "SYNTHETIC_SDK_OBJECT_SHAPE_PLATFORM_NOT_WITNESSED",
    "markdown": "DERIVED_SUMMARY_NOT_SOURCE_OF_TRUTH",
    "sqlite": "DERIVED_L2_CACHE_NOT_SOURCE_TRUTH",
}

UNVERIFIED = (
    dict(item="REAL_FEISHU_PAYLOAD", status="NOT_WITNESSED",
         note="No packet capture or live SDK session; all messages are synthetic."),
    dict(item="REAL_SDK_LISTENER", status="NOT_RUN",
         note="No Feishu webhook listener, credential loader or network request."),
    dict(item="REAL_FAST_VISION_MODEL", status="NOT_RUN",
         note="Only deterministic and synthetic stub summarizers were exercised."),
    dict(item="ATTACHMENT_BYTES_DOWNLOAD", status="NOT_RUN",
         note="Resource keys/carriers are metadata; no bytes were downloaded or parsed."),
    dict(item="PRODUCTION_M03_PER_MESSAGE_CACHE_AUTH", status="PENDING_INTERFACE_REVIEW",
         note="M03 adapter checks current chat scope; per-message cache authorization needs Owner wiring."),
    dict(item="TESSERA_DERIVED_BUNDLE_BRANCH", status="PENDING_INTERFACE_REVIEW",
         note="Current tessera_source.prepare has no F0DerivedEvidenceBundleProjection branch."),
    dict(item="PERF01_PHYSICAL_LAYOUT_BENCHMARK", status="NOT_RUN",
         note="Local timing observations are too small to select A/B/C."),
    dict(item="MEMBERS_ARCHIVE_WEEKLY_DOCX", status="NOT_IMPLEMENTED_NOT_RUN",
         note="Formal Members/Artifact/L3/L5 and DOCX delivery remain outside this round."),
    dict(item="RECALL_EVENT_INGEST", status="UNSUPPORTED_OFFLINE",
         note="DS01 showed recalled_v1 is rejected; cache invalidation is a separate host call."),
)
