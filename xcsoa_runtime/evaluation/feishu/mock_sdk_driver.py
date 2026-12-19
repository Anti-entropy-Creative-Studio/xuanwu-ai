"""
XUANWU Flash C — Mock Feishu SDK Driver
High-fidelity offline synthetic test double for Feishu Open API.
Simulates all 15 scenarios (pagination, threads, attachments, errors, rate limits, edits, recalls).
"""
from dataclasses import dataclass, field
from typing import Dict, Any, List, Optional, Tuple


@dataclass
class MockAPIResponse:
    status_code: int = 200
    content: Optional[bytes] = None
    items: List[Dict[str, Any]] = field(default_factory=list)
    item: Optional[Dict[str, Any]] = None
    has_more: bool = False
    page_token: Optional[str] = None
    mime_type: Optional[str] = None
    error_code: Optional[str] = None
    retryable: bool = False


class MockFeishuSDKDriver:
    """
    Simulates Feishu IM OpenAPI without network I/O.
    """

    def __init__(self):
        # (container_type, container_id) -> list of raw message dicts
        self._messages_by_container: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
        # message_id -> raw message dict
        self._messages_by_id: Dict[str, Dict[str, Any]] = {}
        # (message_id, file_key) -> (bytes, mime_type)
        self._resources: Dict[Tuple[str, str], Tuple[bytes, str]] = {}
        # Fault injection hooks
        self.download_faults: Dict[Tuple[str, str], MockAPIResponse] = {}
        self.list_faults: Dict[Tuple[str, str], MockAPIResponse] = {}
        self.get_message_faults: Dict[str, MockAPIResponse] = {}

    def seed_message(self, msg_dict: Dict[str, Any]):
        msg_id = msg_dict["message_id"]
        chat_id = msg_dict["chat_id"]
        thread_id = msg_dict.get("thread_id")

        self._messages_by_id[msg_id] = msg_dict

        # Add to chat container
        chat_key = ("chat", chat_id)
        if chat_key not in self._messages_by_container:
            self._messages_by_container[chat_key] = []
        self._messages_by_container[chat_key].append(msg_dict)

        # Add to thread container if thread_id present
        if thread_id:
            th_key = ("thread", thread_id)
            if th_key not in self._messages_by_container:
                self._messages_by_container[th_key] = []
            self._messages_by_container[th_key].append(msg_dict)

    def seed_resource(self, message_id: str, file_key: str, data: bytes, mime_type: str = "application/octet-stream"):
        self._resources[(message_id, file_key)] = (data, mime_type)

    def list_messages(self, container_id_type: str, container_id: str,
                      page_size: int = 20, page_token: Optional[str] = None,
                      sort_type: str = "ByCreateTimeAsc",
                      start_time: Optional[int] = None,
                      end_time: Optional[int] = None,
                      token: Optional[str] = None) -> MockAPIResponse:
        key = (container_id_type, container_id)
        if key in self.list_faults:
            return self.list_faults[key]

        all_msgs = list(self._messages_by_container.get(key, []))

        # Filter by time if given (start_time and end_time are seconds in Feishu API)
        if start_time is not None:
            all_msgs = [m for m in all_msgs if int(m.get("create_time", 0)) >= start_time * 1000]
        if end_time is not None:
            all_msgs = [m for m in all_msgs if int(m.get("create_time", 0)) <= end_time * 1000]

        # Sort
        reverse = (sort_type == "ByCreateTimeDesc")
        all_msgs.sort(key=lambda m: int(m.get("create_time", 0)), reverse=reverse)

        # Pagination
        start_idx = 0
        if page_token and page_token.startswith("offset_"):
            try:
                start_idx = int(page_token.split("_")[1])
            except ValueError:
                start_idx = 0

        end_idx = start_idx + page_size
        sliced = all_msgs[start_idx:end_idx]
        has_more = end_idx < len(all_msgs)
        next_token = f"offset_{end_idx}" if has_more else None

        return MockAPIResponse(
            status_code=200,
            items=sliced,
            has_more=has_more,
            page_token=next_token,
        )

    def get_message(self, message_id: str, token: Optional[str] = None) -> MockAPIResponse:
        if message_id in self.get_message_faults:
            return self.get_message_faults[message_id]

        msg = self._messages_by_id.get(message_id)
        if not msg:
            return MockAPIResponse(status_code=404, error_code="MESSAGE_NOT_FOUND")

        return MockAPIResponse(status_code=200, item=msg)

    def get_message_resource(self, message_id: str, file_key: str, resource_type: str,
                             token: Optional[str] = None) -> MockAPIResponse:
        key = (message_id, file_key)
        if key in self.download_faults:
            return self.download_faults[key]

        # Verify key exists
        if key not in self._resources:
            # Check if message exists
            if message_id not in self._messages_by_id:
                return MockAPIResponse(status_code=404, error_code="MESSAGE_NOT_FOUND", retryable=False)
            # Message exists but key doesn't match
            return MockAPIResponse(status_code=403, error_code="MESSAGE_RESOURCE_KEY_MISMATCH", retryable=False)

        data, mime = self._resources[key]
        return MockAPIResponse(status_code=200, content=data, mime_type=mime)
