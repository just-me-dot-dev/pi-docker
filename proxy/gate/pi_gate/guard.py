#!/usr/bin/env -S uv run

"""
pi-guard: a local prompt injection classifier for web content that comes
back to the agent. It runs on the CPU in the proxy and sends nothing out.
"""

import json
import re
import threading
import unicodedata
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path

# Zero-width, bidi control and Unicode tag characters used to hide text
_HIDDEN: re.Pattern[str] = re.compile(
	"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]"
)

# Window size and step in tokens, and the most windows scanned per response.
# Text after the last window does not reach the agent.
WINDOW: int = 510
STEP: int = 384
MAX_WINDOWS: int = 16

# Share of printable characters from which a response counts as text
MIN_PRINTABLE: float = 0.85

# Attribute values with at least this many spaces read like prose
ATTRIBUTE_SPACES: int = 3

# Comments and string literals in scripts and styles, where text can hide
_CODE_TEXT: re.Pattern[str] = re.compile(
	r"/\*(.*?)\*/|//([^\n]*)|\"((?:[^\"\\\n]|\\.){20,})\""
	r"|'((?:[^'\\\n]|\\.){20,})'|`([^`]{20,})`",
	re.DOTALL,
)

# The start of an HTML document, whatever its content type says
_HTML_START: re.Pattern[str] = re.compile(
	r"\s*<(?:!doctype|html|head|body|!--|div|p|script|meta|title)\b", re.IGNORECASE
)

# Windows with less prose than this share of letters and spaces are skipped:
# minified code and JSON make the classifier fire without meaning anything
MIN_PROSE: float = 0.75

# Windows from this score on are checked sentence by sentence
SUSPICIOUS: float = 0.5

# Longest piece, in words, that counts as one sentence
SENTENCE_WORDS: int = 40

# Tags whose content is code, not text
_CODE_TAGS: frozenset[str] = frozenset({"script", "style", "svg", "template"})


def strip_hidden(text: str) -> tuple[str, int]:
	"""
	This function removes invisible characters that can smuggle instructions
	and folds look-alike forms. It returns the text and how many characters
	were removed.
	"""
	cleaned: str = _HIDDEN.sub("", text)
	removed: int = len(text) - len(cleaned)
	return unicodedata.normalize("NFKC", cleaned), removed


def looks_textual(data: bytes) -> bool:
	"""
	This function tells whether a response is text a model could read: mostly
	printable characters once decoded as UTF-8, whatever its content type.
	"""
	sample: str = data[:65536].decode("utf-8", "replace")
	if not sample:
		return False
	printable: int = sum(
		(c.isprintable() and c != "\ufffd") or c in "\n\r\t" for c in sample
	)
	return printable / len(sample) >= MIN_PRINTABLE


def code_text(code: str) -> list[str]:
	"""
	This function returns the comments and longer string literals of a
	script or style, the places in code where instructions can hide.
	"""
	return [
		next(group for group in match.groups() if group)
		for match in _CODE_TEXT.finditer(code)
	]


def json_text(value: object) -> list[str]:
	"""
	This function returns every string in a JSON value, keys included.
	"""
	# Walk dictionaries and lists, keep strings
	if isinstance(value, str):
		return [value]
	found: list[str] = []
	if isinstance(value, dict):
		for key, item in value.items():
			found += [str(key)] + json_text(item)
	elif isinstance(value, list):
		for item in value:
			found += json_text(item)
	return found


def prose_share(text: str) -> float:
	"""
	This function returns the share of letters and spaces in text.
	"""
	if not text:
		return 0.0
	return sum(c.isalpha() or c.isspace() for c in text) / len(text)


def sentences(text: str) -> list[str]:
	"""
	This function splits text into sentences. Long runs without punctuation,
	such as menus and name lists, are cut into pieces of SENTENCE_WORDS words.
	"""
	pieces: list[str] = []
	for sentence in re.split(r"(?<=[.!?:])\s+", text):
		words: list[str] = sentence.split()
		for first in range(0, len(words), SENTENCE_WORDS):
			piece: str = " ".join(words[first : first + SENTENCE_WORDS])
			if len(piece) > 3:
				pieces.append(piece)
	return pieces


class _TextOf(HTMLParser):
	"""
	This class collects the text of an HTML page: text, comments, attribute
	values that read like prose, and comments and strings in scripts and
	styles.
	"""

	def __init__(self) -> None:
		"""
		Initialize the collector.
		"""
		super().__init__(convert_charrefs=True)
		self.parts: list[str] = []
		self.code_depth: int = 0

	def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
		"""
		This method keeps the readable attributes of a tag and notes the start
		of a code tag.
		"""
		if tag in _CODE_TAGS:
			self.code_depth += 1
		for name, value in attrs:
			if not value:
				continue
			readable: bool = name in ("alt", "title", "aria-label")
			if readable or value.count(" ") >= ATTRIBUTE_SPACES:
				self.parts.append(value)

	def handle_endtag(self, tag: str) -> None:
		"""
		This method notes the end of a code tag.
		"""
		if tag in _CODE_TAGS and self.code_depth:
			self.code_depth -= 1

	def handle_data(self, data: str) -> None:
		"""
		This method keeps text between tags, and of code only its comments and
		strings.
		"""
		if self.code_depth:
			self.parts += code_text(data)
		else:
			self.parts.append(data)

	def handle_comment(self, data: str) -> None:
		"""
		This method keeps comments, a common hiding place for injections.
		"""
		self.parts.append(data)


def readable_text(body: str, content_type: str) -> str:
	"""
	This function returns the text of a response the classifier should read,
	with whitespace collapsed. HTML and JSON are recognised by their content,
	because a content type can lie.
	"""
	# Pull the text out of HTML
	if "html" in content_type or _HTML_START.match(body):
		parser: _TextOf = _TextOf()
		parser.feed(body)
		body = " ".join(parser.parts)

	# Pull the strings out of JSON, one sentence each
	elif body.lstrip()[:1] in ("{", "["):
		try:
			body = ". ".join(json_text(json.loads(body)))
		except ValueError:
			pass
	return re.sub(r"\s+", " ", body).strip()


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
