import json
from pathlib import Path


PROGRESS = Path.home() / ".belajaring_ui" / "progress.json"


def completed_lessons():
    try:
        values = json.loads(PROGRESS.read_text(encoding="utf-8"))
        return set(values.get("completed", []))
    except (OSError, ValueError, AttributeError):
        return set()


def mark_complete(title):
    values = completed_lessons()
    values.add(title)
    PROGRESS.parent.mkdir(parents=True, exist_ok=True)
    PROGRESS.write_text(json.dumps({"completed": sorted(values)}, indent=2), encoding="utf-8")
