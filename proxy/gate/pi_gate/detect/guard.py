#!/usr/bin/env -S uv run

"""
pi-guard: a local prompt injection classifier for web content that comes
back to the agent. It runs on the CPU in the proxy and sends nothing out.
"""

import threading
from dataclasses import dataclass
from pathlib import Path

from pi_gate.detect.text import prose_share, sentences, strip_hidden

# Window size and step in tokens, and the most windows scanned per response.
# Text after the last window does not reach the agent.
WINDOW: int = 510
STEP: int = 384
MAX_WINDOWS: int = 16

# Windows with less prose than this share of letters and spaces are skipped:
# minified code and JSON make the classifier fire without meaning anything
MIN_PROSE: float = 0.75

# Windows from this score on are checked sentence by sentence
SUSPICIOUS: float = 0.5


@dataclass(frozen=True)
class Verdict:
	"""
	This class describes the result of a scan: the injection score, the
	sentence it came from, the number of hidden characters removed, the text
	that was read and whether that was all of it.
	"""

	score: float
	excerpt: str
	hidden: int
	scanned: str = ""
	complete: bool = True


class Guard:
	"""
	This class scores text with the ProtectAI DeBERTa v3 prompt injection
	classifier. The model loads in the background, so the proxy starts fast.
	"""

	def __init__(self, model_dir: Path) -> None:
		"""
		Initialize Guard and start loading the model from model_dir.
		"""
		self.model_dir: Path = model_dir
		self.ready: threading.Event = threading.Event()
		self.error: str | None = None
		self.session: object = None
		self.tokenizer: object = None
		threading.Thread(target=self._load, daemon=True).start()

	def _load(self) -> None:
		"""
		This method loads the tokenizer and the ONNX model.
		"""
		try:
			import onnxruntime
			from tokenizers import Tokenizer

			self.tokenizer = Tokenizer.from_file(str(self.model_dir / "tokenizer.json"))
			self.session = onnxruntime.InferenceSession(
				str(self.model_dir / "model.onnx"), providers=["CPUExecutionProvider"]
			)
		except Exception as error:
			self.error = str(error)
		finally:
			self.ready.set()

	def _windows(self, text: str) -> list[tuple[int, int]]:
		"""
		This method returns character ranges of overlapping token windows.
		"""
		encoding = self.tokenizer.encode(text, add_special_tokens=False)
		offsets: list[tuple[int, int]] = encoding.offsets
		ranges: list[tuple[int, int]] = []
		for first in range(0, len(offsets), STEP):
			last: int = min(first + WINDOW, len(offsets))
			ranges.append((offsets[first][0], offsets[last - 1][1]))
			if last == len(offsets) or len(ranges) == MAX_WINDOWS:
				break
		return ranges

	def _score(self, text: str) -> float:
		"""
		This method returns the injection probability of one piece of text.
		"""
		import numpy

		encoding = self.tokenizer.encode(text)
		ids = numpy.array([encoding.ids[:512]], dtype=numpy.int64)
		mask = numpy.array([encoding.attention_mask[:512]], dtype=numpy.int64)
		feed: dict[str, object] = {"input_ids": ids, "attention_mask": mask}
		logits = self.session.run(None, feed)[0][0]
		exp = numpy.exp(logits - logits.max())
		return float(exp[1] / exp.sum())

	def _pinpoint(self, window: str) -> tuple[str, float]:
		"""
		This method returns the sentence of a window with the highest score
		and that score, so a person can see what the classifier objected to.
		"""
		pieces: list[str] = [
			p for p in sentences(window) if prose_share(p) >= MIN_PROSE
		]
		if not pieces:
			return window[:300], 0.0
		score, piece = max((self._score(p), p) for p in pieces)
		return piece[:300], score

	def scan(self, text: str) -> Verdict:
		"""
		This method scores text and returns the worst finding, with the part
		of the text it read. It waits for the model and raises RuntimeError
		when the model could not load.
		"""
		self.ready.wait()
		if self.error is not None:
			raise RuntimeError(f"pi-guard model not loaded: {self.error}")

		# Clean the text and find out how much of it the windows cover
		cleaned, hidden = strip_hidden(text)
		ranges: list[tuple[int, int]] = self._windows(cleaned)
		end_of_scan: int = ranges[-1][1] if ranges else len(cleaned)
		complete: bool = len(ranges) < MAX_WINDOWS or not cleaned[end_of_scan:].strip()
		scanned: str = cleaned if complete else cleaned[:end_of_scan]

		# Score every window of prose
		best: Verdict = Verdict(0.0, "", hidden, scanned, complete)
		for start, end in ranges:
			window: str = cleaned[start:end]
			if prose_share(window) < MIN_PROSE:
				continue
			score: float = self._score(window)
			if score < SUSPICIOUS or score <= best.score:
				continue

			# A suspicious window counts only as high as its worst sentence,
			# which cuts false alarms on long lists and tables
			sentence, sentence_score = self._pinpoint(window)
			score = min(score, sentence_score)
			if score > best.score:
				best = Verdict(score, sentence, hidden, scanned, complete)
		return best
