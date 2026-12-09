#!/usr/bin/env -S uv run

"""
Text extraction for pi-guard: what a model would read in a response. It
strips hidden characters, pulls the text out of HTML, scripts and JSON, and
splits it into sentences.
"""

import json
import re
import unicodedata
from html.parser import HTMLParser

# Zero-width, bidi control and Unicode tag characters used to hide text
_HIDDEN: re.Pattern[str] = re.compile(
	"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]"
)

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
