"""Asynchronous webhook alert dispatcher for unattended server operation."""

from __future__ import annotations

import json
import queue
import threading
import time
import urllib.error
import urllib.request
from typing import Any


class WebhookNotifier:
    """Delivers critical/warning alerts to an HTTP webhook without blocking Watchdog."""

    DEFAULT_CATEGORIES = {"OFFLINE", "RECOVERED", "CPU_HIGH", "RAM_HIGH", "DISK_HIGH", "DESK_ISSUE"}

    def __init__(self, webhook_url: str | None = None, categories: set[str] | None = None) -> None:
        self._lock = threading.Lock()
        self.webhook_url = (webhook_url or "").strip()
        self.categories = categories or set(self.DEFAULT_CATEGORIES)
        self._queue: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=200)
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

        self.sent_count = 0
        self.failed_count = 0
        self.last_status = "Chưa cấu hình"
        self.last_sent_at: float | None = None

    def set_webhook_url(self, url: str) -> None:
        with self._lock:
            self.webhook_url = url.strip()
            if not self.webhook_url:
                self.last_status = "Đã tắt Webhook"
            else:
                self.last_status = "Sẵn sàng gửi cảnh báo ngoài giờ"

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "enabled": bool(self.webhook_url),
                "webhook_url": self.webhook_url,
                "sent_count": self.sent_count,
                "failed_count": self.failed_count,
                "last_status": self.last_status,
                "last_sent_at": self.last_sent_at,
            }

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._worker_loop, name="Server-Webhook-Notifier", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=timeout)
            self._thread = None

    def enqueue(self, alert: dict[str, Any]) -> None:
        """Queue an alert for async webhook delivery if configured."""
        with self._lock:
            url = self.webhook_url
        if not url or alert.get("category") not in self.categories:
            return
        try:
            self._queue.put_nowait(alert)
        except queue.Full:
            pass

    def _worker_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                alert = self._queue.get(timeout=0.5)
            except queue.Empty:
                continue

            with self._lock:
                url = self.webhook_url
            if not url:
                continue

            text_msg = (
                f"[{alert.get('category')}] {alert.get('machine_id')} ({alert.get('lab_room')}): "
                f"{alert.get('message')}"
            )
            # Payload compatible with Discord ("content"), Slack ("text"), and custom JSON hooks
            body = json.dumps(
                {
                    "content": text_msg,
                    "text": text_msg,
                    "alert": alert,
                },
                ensure_ascii=False,
            ).encode("utf-8")

            req = urllib.request.Request(
                url,
                data=body,
                headers={"Content-Type": "application/json", "User-Agent": "LabMonitor-LMP/1.0"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=5.0) as resp:
                    with self._lock:
                        self.sent_count += 1
                        self.last_sent_at = time.time()
                        self.last_status = f"OK (HTTP {resp.status})"
            except (urllib.error.URLError, OSError, TimeoutError) as exc:
                with self._lock:
                    self.failed_count += 1
                    self.last_status = f"Lỗi gửi: {exc}"

