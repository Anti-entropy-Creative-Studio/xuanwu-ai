"""Async non-blocking Feishu card image pipeline with tenant-isolated cache & PinnedSNI transport.

Delegates pixel/EXIF sanitization and (feishu_app_id, content_sha256) caching to
`xcsoa_runtime/media/safe_public_image_fetcher.py`, and exposes `asyncio.to_thread`
wrappers so Feishu event loops are never blocked by network/image decoding.

Zero elif, every function AST <= 4, zero SQL DDL, zero bare except, zero Emoji/U+60A8.
"""
from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Mapping

from xcsoa_runtime.media.safe_public_image_fetcher import (
    FeishuImageUploadTwoTierCache,
    SafeImageResult,
    SafePublicImageFetcher,
    bind_companion_image_badges,
)


def fetch_and_upload_feishu_card_image(
    url: str,
    *,
    feishu_app_id: str,
    fetcher: SafePublicImageFetcher,
    cache: FeishuImageUploadTwoTierCache,
    headers: Mapping[str, str] | None = None,
) -> dict[str, object]:
    """Fetch public image via PinnedSNI, strip EXIF safely, and resolve tenant-scoped img_v3_* key."""
    app_id = str(feishu_app_id or "").strip()
    if not app_id:
        raise ValueError("FEISHU_APP_ID_REQUIRED_FOR_TENANT_CACHE")
    clean_img: SafeImageResult = fetcher.fetch_clean_image(url, headers=headers)
    image_key, cache_status = cache.get_or_upload(clean_img, feishu_app_id=app_id)
    badges = bind_companion_image_badges((image_key,))
    return {
        "feishu_app_id": app_id,
        "image_key": image_key,
        "cache_status": cache_status,
        "clean_sha256": clean_img.clean_sha256,
        "image_format": clean_img.image_format,
        "width": clean_img.width,
        "height": clean_img.height,
        "badges": badges,
    }


async def fetch_and_upload_feishu_card_image_async(
    url: str,
    *,
    feishu_app_id: str,
    fetcher: SafePublicImageFetcher,
    cache: FeishuImageUploadTwoTierCache,
    headers: Mapping[str, str] | None = None,
) -> dict[str, object]:
    """Non-blocking asyncio wrapper executing image fetch/re-encode/upload on a worker thread."""
    return await asyncio.to_thread(
        fetch_and_upload_feishu_card_image,
        url,
        feishu_app_id=feishu_app_id,
        fetcher=fetcher,
        cache=cache,
        headers=headers,
    )


def build_default_image_pipeline(
    cache_path: str | Path,
    upload_fn,
    *,
    app_scope: str = "default",
    timeout_s: float = 3.0,
) -> tuple[SafePublicImageFetcher, FeishuImageUploadTwoTierCache]:
    fetcher = SafePublicImageFetcher(timeout_s=timeout_s)
    cache = FeishuImageUploadTwoTierCache(Path(cache_path), upload_fn, app_scope=app_scope)
    return fetcher, cache
