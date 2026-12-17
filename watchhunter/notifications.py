"""Opt-in local desktop notifications for high-priority, high-score alerts.

Local-first by design: delivery uses only operating-system facilities already
present on the machine (``notify-send`` on Linux, ``osascript`` on macOS and
the Windows toast API through PowerShell). No external service, webhook,
account or telemetry is involved, and no alert text leaves the computer.

Notifications are disabled by default. When enabled, only alerts created by a
collection run are considered (never the existing backlog or a rematch of
stored events), fictional demo alerts are skipped, and each grouped story
(one target + normalized title, across sources) is notified at most once.
Delivery is best-effort: an unsupported platform or a missing helper degrades
to a recorded failure, never to a failed collection.
"""

from __future__ import annotations

import hashlib
import os
import platform
import re
import shutil
import subprocess
from dataclasses import dataclass

from hunter_common import utc_now

from .core import PRIORITIES, group_alerts, normalize, score_alert

LANGUAGES = ("es", "en")
MAX_NOTIFICATIONS_PER_RUN = 5
_PRIORITY_RANK = {name: rank for rank, name in enumerate(PRIORITIES)}
_PRIORITY_LABEL = {
    "es": {"high": "alta", "medium": "media", "low": "baja"},
    "en": {"high": "high", "medium": "medium", "low": "low"},
}

# Static scripts: untrusted alert text is passed as argv (macOS/Linux) or via
# environment variables (Windows), never interpolated into a command string.
_MACOS_SCRIPT = "on run argv\n display notification (item 2 of argv) with title (item 1 of argv)\nend run"
_WINDOWS_SCRIPT = (
    "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType=WindowsRuntime] | Out-Null; "
    "$template = [Windows.UI.Notifications.ToastTemplateType]::ToastText02; "
    "$xml = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent($template); "
    "$texts = $xml.GetElementsByTagName('text'); "
    "$texts.Item(0).AppendChild($xml.CreateTextNode($env:WATCHHUNTER_NOTIFY_TITLE)) | Out-Null; "
    "$texts.Item(1).AppendChild($xml.CreateTextNode($env:WATCHHUNTER_NOTIFY_BODY)) | Out-Null; "
    "$toast = [Windows.UI.Notifications.ToastNotification]::new($xml); "
    "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('WatchHunter').Show($toast)"
)


@dataclass(frozen=True)
class NotificationSettings:
    """Persisted opt-in and thresholds; disabled unless explicitly enabled."""

    enabled: bool = False
    min_score: int = 70
    min_priority: str = "high"
    language: str = "es"

    def __post_init__(self):
        if type(self.enabled) is not bool:
            raise ValueError("enabled must be a boolean / enabled debe ser booleano.")
        if type(self.min_score) is not int or not 0 <= self.min_score <= 100:
            raise ValueError("Minimum score must be an integer 0–100 / La puntuación mínima debe ser un entero 0–100.")
        if self.min_priority not in PRIORITIES:
            raise ValueError("Invalid minimum priority / Prioridad mínima no válida.")
        if self.language not in LANGUAGES:
            raise ValueError("Invalid notification language / Idioma de notificación no válido.")


def _ensure_tables(store) -> None:
    with store.connect() as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS notification_settings (
                id INTEGER PRIMARY KEY CHECK(id=1),
                enabled INTEGER NOT NULL DEFAULT 0,
                min_score INTEGER NOT NULL DEFAULT 70 CHECK(min_score BETWEEN 0 AND 100),
                min_priority TEXT NOT NULL DEFAULT 'high' CHECK(min_priority IN ('low','medium','high')),
                language TEXT NOT NULL DEFAULT 'es' CHECK(language IN ('es','en'))
            );
            CREATE TABLE IF NOT EXISTS notification_log (
                dedup_key TEXT PRIMARY KEY,
                alert_id INTEGER NOT NULL,
                rule_id INTEGER NOT NULL,
                score INTEGER NOT NULL,
                notified_at TEXT NOT NULL
            );
        """)


def load_settings(store) -> NotificationSettings:
    """Return persisted settings, or the disabled defaults if never saved."""
    _ensure_tables(store)
    with store.connect() as db:
        row = db.execute("SELECT enabled,min_score,min_priority,language FROM notification_settings WHERE id=1").fetchone()
    if row is None:
        return NotificationSettings()
    try:
        return NotificationSettings(bool(row["enabled"]), int(row["min_score"]), row["min_priority"], row["language"])
    except (TypeError, ValueError):
        # A hand-edited/corrupt row must not enable notifications or crash a
        # collection; fall back to the safe disabled defaults.
        return NotificationSettings()


def save_settings(store, settings: NotificationSettings) -> NotificationSettings:
    if not isinstance(settings, NotificationSettings):
        raise ValueError("settings must be NotificationSettings")
    _ensure_tables(store)
    with store.connect() as db:
        db.execute(
            "INSERT INTO notification_settings(id,enabled,min_score,min_priority,language) VALUES(1,?,?,?,?) "
            "ON CONFLICT(id) DO UPDATE SET enabled=excluded.enabled,min_score=excluded.min_score,"
            "min_priority=excluded.min_priority,language=excluded.language",
            (int(settings.enabled), settings.min_score, settings.min_priority, settings.language),
        )
    return settings


def qualifies(alert: dict, settings: NotificationSettings) -> bool:
    """True when priority and relevance score both meet the thresholds."""
    if not settings.enabled or alert.get("is_demo"):
        return False
    priority = str(alert.get("rule_priority") or "medium")
    if _PRIORITY_RANK.get(priority, _PRIORITY_RANK["medium"]) < _PRIORITY_RANK[settings.min_priority]:
        return False
    score = alert.get("score") or score_alert(alert)
    return int(score["total"]) >= settings.min_score


def dedup_key(alert: dict) -> str:
    """One notification per grouped story: target + normalized title."""
    title = " ".join(normalize(str(alert.get("title", ""))).split())
    return hashlib.sha256(f"{alert.get('rule_id')}\0{title}".encode("utf-8")).hexdigest()


def _claim(store, alert: dict) -> bool:
    """Atomically claim a story before sending, so concurrent collectors
    cannot both notify it. Released again if delivery fails."""
    _ensure_tables(store)
    score = alert.get("score") or score_alert(alert)
    with store.connect() as db:
        cursor = db.execute(
            "INSERT OR IGNORE INTO notification_log(dedup_key,alert_id,rule_id,score,notified_at) VALUES(?,?,?,?,?)",
            (dedup_key(alert), int(alert["alert_id"]), int(alert["rule_id"]), int(score["total"]), utc_now()),
        )
        return cursor.rowcount == 1


def _release(store, alert: dict) -> None:
    with store.connect() as db:
        db.execute("DELETE FROM notification_log WHERE dedup_key=?", (dedup_key(alert),))


def _clean_text(value: object, limit: int) -> str:
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", str(value))
    return " ".join(text.split())[:limit]


def notification_support(system: str | None = None, which=shutil.which) -> tuple[bool, str]:
    """Whether a local delivery helper appears available, without sending."""
    system = (system or platform.system()).lower()
    if system == "linux":
        return (True, "notify-send") if which("notify-send") else (False, "notify-send not found")
    if system == "darwin":
        return (True, "osascript") if which("osascript") else (False, "osascript not found")
    if system == "windows":
        helper = which("powershell.exe") or which("powershell") or which("pwsh.exe") or which("pwsh")
        return (True, "Windows toast via PowerShell") if helper else (False, "PowerShell not found")
    return False, f"unsupported platform: {system or 'unknown'}"


def deliver_local(title: str, body: str, system: str | None = None,
                  runner=subprocess.run, which=shutil.which) -> tuple[bool, str]:
    """Show one local desktop notification. Never raises for platform issues."""
    title, body = _clean_text(title, 120), _clean_text(body, 240)
    system = (system or platform.system()).lower()
    env = None
    if system == "linux":
        helper = which("notify-send")
        if not helper:
            return False, "notify-send not found"
        command = [helper, "--app-name=WatchHunter", "--urgency=normal", "--", title, body]
    elif system == "darwin":
        helper = which("osascript")
        if not helper:
            return False, "osascript not found"
        command = [helper, "-e", _MACOS_SCRIPT, title, body]
    elif system == "windows":
        helper = which("powershell.exe") or which("powershell") or which("pwsh.exe") or which("pwsh")
        if not helper:
            return False, "PowerShell not found"
        command = [helper, "-NoProfile", "-NonInteractive", "-Command", _WINDOWS_SCRIPT]
        env = {**os.environ, "WATCHHUNTER_NOTIFY_TITLE": title, "WATCHHUNTER_NOTIFY_BODY": body}
    else:
        return False, f"unsupported platform: {system or 'unknown'}"
    try:
        completed = runner(command, capture_output=True, text=True, timeout=10,
                           stdin=subprocess.DEVNULL, env=env, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        return False, f"{type(error).__name__}: {error}"[:200]
    if completed.returncode != 0:
        detail = _clean_text(getattr(completed, "stderr", "") or "", 200)
        return False, detail or f"notification helper exited {completed.returncode}"
    return True, "delivered"


def _send(sender, title: str, body: str) -> tuple[bool, str]:
    try:
        result = sender(title, body)
    except Exception as error:  # delivery must never break collection
        return False, f"{type(error).__name__}: {error}"[:200]
    if isinstance(result, tuple):
        return bool(result[0]), str(result[1])[:200] if len(result) > 1 else ""
    return bool(result), ""


def _alert_text(alert: dict, settings: NotificationSettings) -> tuple[str, str]:
    score = int((alert.get("score") or score_alert(alert))["total"])
    priority = _PRIORITY_LABEL[settings.language].get(str(alert.get("rule_priority") or "medium"), "medium")
    if settings.language == "en":
        title = f"WatchHunter · {priority}-priority alert (score {score}/100)"
    else:
        title = f"WatchHunter · alerta de prioridad {priority} (puntuación {score}/100)"
    body = f"{alert.get('rule_name', '')}: {alert.get('title', '')}"
    sources = alert.get("corroborating_sources") or [alert.get("source")]
    if len(sources) > 1:
        body += f" · {len(sources)} " + ("sources" if settings.language == "en" else "fuentes")
    return title, body


def _summary_text(count: int, settings: NotificationSettings) -> tuple[str, str]:
    if settings.language == "en":
        return "WatchHunter · more high-priority alerts", f"{count} more qualifying alerts are waiting in Updates."
    return "WatchHunter · más alertas de prioridad alta", f"{count} alertas más que cumplen el umbral esperan en Novedades."


def send_test_notification(language: str = "es", sender=None) -> tuple[bool, str]:
    """Explicit test from the UI/CLI; works even while notifications are off,
    so the platform can be verified before opting in."""
    if language not in LANGUAGES:
        raise ValueError("Invalid notification language / Idioma de notificación no válido.")
    if language == "en":
        title, body = "WatchHunter · test notification", "Local notifications work on this computer. No data left the machine."
    else:
        title, body = "WatchHunter · notificación de prueba", "Las notificaciones locales funcionan en este equipo. Ningún dato ha salido del equipo."
    return _send(sender or deliver_local, title, body)


def _candidate_groups(store, new_alerts: list[dict]) -> list[dict]:
    """Group new alerts with earlier alerts for the same targets, so the
    score includes cross-source corroboration from previous polls too."""
    new_ids = {int(alert["alert_id"]) for alert in new_alerts}
    by_id = {int(alert["alert_id"]): alert for alert in new_alerts}
    for rule_id in {alert["rule_id"] for alert in new_alerts}:
        for row in store.alerts(rule_id=rule_id, limit=2000):
            by_id.setdefault(int(row["alert_id"]), row)
    groups = []
    for group in group_alerts(list(by_id.values())):
        members = group["alerts"]
        if not any(int(member["alert_id"]) in new_ids for member in members):
            continue
        if not any(int(member["alert_id"]) in new_ids and member.get("status", "pending") == "pending"
                   for member in members):
            continue
        groups.append(group)
    return groups


def notify_new_alerts(store, new_alerts: list[dict], settings: NotificationSettings | None = None,
                      sender=None, max_notifications: int = MAX_NOTIFICATIONS_PER_RUN) -> dict:
    """Notify qualifying newly-created alerts once per grouped story.

    Returns a bounded summary safe to embed in a collection result. Overflow
    beyond ``max_notifications`` is folded into one summary notification
    instead of flooding the desktop on a first poll.
    """
    settings = settings if settings is not None else load_settings(store)
    summary = {"enabled": settings.enabled, "considered": len(new_alerts), "eligible": 0,
               "sent": 0, "duplicates": 0, "failed": 0, "skipped_demo": 0,
               "summarized": 0, "errors": []}
    if not settings.enabled or not new_alerts:
        summary["skipped_demo"] = sum(1 for alert in new_alerts if alert.get("is_demo"))
        return summary
    if type(max_notifications) is not int or max_notifications < 1:
        raise ValueError("max_notifications must be a positive integer")
    send = sender or deliver_local
    eligible = []
    for group in _candidate_groups(store, new_alerts):
        representative = group["alert"]
        if representative.get("is_demo"):
            summary["skipped_demo"] += 1
        elif qualifies(representative, settings):
            eligible.append(representative)
    summary["eligible"] = len(eligible)
    individual = eligible if len(eligible) <= max_notifications else eligible[:max_notifications - 1]
    overflow = eligible[len(individual):]

    for alert in individual:
        if not _claim(store, alert):
            summary["duplicates"] += 1
            continue
        ok, reason = _send(send, *_alert_text(alert, settings))
        if ok:
            summary["sent"] += 1
        else:
            _release(store, alert)  # a later poll may retry once delivery works
            summary["failed"] += 1
            if len(summary["errors"]) < 3:
                summary["errors"].append(reason or "delivery failed")

    if overflow:
        claimed = []
        for alert in overflow:
            if _claim(store, alert):
                claimed.append(alert)
            else:
                summary["duplicates"] += 1
        if claimed:
            ok, reason = _send(send, *_summary_text(len(claimed), settings))
            if ok:
                summary["sent"] += 1
                summary["summarized"] = len(claimed)
            else:
                for alert in claimed:
                    _release(store, alert)
                summary["failed"] += 1
                if len(summary["errors"]) < 3:
                    summary["errors"].append(reason or "delivery failed")
    return summary
