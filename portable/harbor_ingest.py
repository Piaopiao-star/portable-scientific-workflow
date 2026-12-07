"""Import frozen model or control artifacts into an official Harbor trial."""

import json
from pathlib import Path

from .acceptance import bytes_only
from .integrity import OUTPUT_CAP, inventory, verify

from harbor.agents.base import BaseAgent
from harbor.environments.base import BaseEnvironment
from harbor.models.agent.context import AgentContext


class SubmissionIngest(BaseAgent):
    def __init__(self, *args, submission_dir: str, **kwargs):
        source = Path(submission_dir)
        if source.is_symlink() or not source.is_dir():
            raise ValueError("submission_dir must be a real directory")
        self.submission_dir = source.resolve()
        super().__init__(*args, **kwargs)

    @staticmethod
    def name() -> str:
        return "submission-ingest"

    def version(self) -> str:
        return "1.0.0"

    async def setup(self, environment: BaseEnvironment) -> None:
        pass

    async def run(
        self, instruction: str, environment: BaseEnvironment, context: AgentContext
    ) -> None:
        entries = inventory(self.submission_dir, cap=OUTPUT_CAP)
        files = bytes_only(entries)

        self.logs_dir.mkdir(parents=True, exist_ok=True)
        (self.logs_dir / "submission-manifest.json").write_text(
            json.dumps(files, indent=2) + "\n", encoding="utf-8"
        )
        await environment.upload_dir(self.submission_dir, "/submission/output")
        verify(self.submission_dir, entries, cap=OUTPUT_CAP)
