import json
import os
import urllib.request

from PyQt5.QtCore import QThread, pyqtSignal


class OllamaHint(QThread):
    result = pyqtSignal(str)
    error = pyqtSignal(str)

    def __init__(self, context, level):
        super().__init__()
        self.context, self.level = context, level

    def run(self):
        try:
            base = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")
            model = os.getenv("OLLAMA_MODEL", "llama3.2")
            prompt = (
                f"You are a patient networking tutor. Give hint level {self.level} of 3. "
                "Be concise, safe, and do not reveal a full solution unless level 3. "
                "Only guide authorized local lab work. Context:\n" + self.context[-6000:]
            )
            payload = json.dumps({"model": model, "prompt": prompt, "stream": False}).encode()
            req = urllib.request.Request(base + "/api/generate", data=payload,
                                         headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=90) as response:
                self.result.emit(json.loads(response.read().decode()).get("response", "No hint returned."))
        except Exception as exc:
            self.error.emit(f"Could not reach Ollama: {exc}")
