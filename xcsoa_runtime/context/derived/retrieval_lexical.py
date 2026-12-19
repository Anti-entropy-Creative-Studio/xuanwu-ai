"""Versioned Han + Latin lexical term flow for the isolated retrieval store.

The original text and its exact spans are never rewritten. This module only
produces normalized, whitespace-separated term streams that an FTS5 unicode61
column can index, plus a literal-only MATCH compiler.

Profile LEX_V1_HAN1_HAN2_LATIN:
  * Han runs -> every single character (unigram) and every adjacent pair (bigram)
  * Latin/identifier runs -> casefolded token, including internal . _ : / - and digits
  * punctuation, emoji and whitespace only separate runs

The profile is versioned data, not a hidden behaviour switch: a query compiled
under one profile is only meaningful against FTS built under the same profile.
"""
from dataclasses import dataclass
import re
from types import MappingProxyType

LEXICAL_PROFILE_ID = "LEX_V1_HAN1_HAN2_LATIN"
MAX_TERM_CHARS = 512
MAX_TERMS = 200000

_HAN = r"\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\U00020000-\U0002ffff"
_RUN = re.compile("[" + _HAN + r"]+|[A-Za-z0-9][A-Za-z0-9_.:/+-]*")
_IS_HAN_RUN = re.compile("^[" + _HAN + r"]+$")


class LexicalInputRejected(ValueError):
    """The supplied text cannot be compiled into a lexical profile."""


def _bounded(terms):
    if len(terms) > MAX_TERMS:
        raise LexicalInputRejected("LEXICAL_TERM_BUDGET_EXCEEDED")
    return " ".join(terms)


def lexical_terms(text, *, title=""):
    """Return the four normalized channels for one chunk; text is not modified."""
    if type(text) is not str:
        raise LexicalInputRejected("LEXICAL_TEXT_REQUIRED")
    if len(text) > 1_000_000:
        raise LexicalInputRejected("LEXICAL_TEXT_TOO_LARGE")
    if type(title) is not str:
        raise LexicalInputRejected("LEXICAL_TITLE_REQUIRED")

    han1, han2, latin = [], [], []
    out_of_range = 0
    for run in _RUN.findall(text):
        if _IS_HAN_RUN.match(run):
            for char in run:
                han1.append(char)
            for index in range(len(run) - 1):
                han2.append(run[index:index + 2])
        else:
            token = run.casefold()
            if len(token) > MAX_TERM_CHARS:
                token = token[:MAX_TERM_CHARS]
            latin.append(token)
    title_terms = []
    for run in _RUN.findall(title):
        token = run.casefold()
        title_terms.append(token)
    return dict(title_terms=_bounded(title_terms),
                han1_terms=_bounded(han1),
                han2_terms=_bounded(han2),
                latin_terms=_bounded(latin))


def compile_match(query):
    """Compile user text into a literal-only FTS5 MATCH expression.

    Every term is quoted, embedded quotes are doubled, and terms are AND-ed.
    FTS operators, NEAR, column filters and parentheses typed by a user stay
    literal text and can never become query syntax.
    """
    if type(query) is not str:
        raise LexicalInputRejected("LEXICAL_QUERY_REQUIRED")
    if not query.strip():
        raise LexicalInputRejected("LEXICAL_QUERY_EMPTY")
    if len(query) > 4096:
        raise LexicalInputRejected("LEXICAL_QUERY_TOO_LARGE")
    terms = []
    for run in _RUN.findall(query):
        if _IS_HAN_RUN.match(run):
            # REPAIR1: index only unigram (single char) and adjacent bigram.
            # A longer Han run is never required as one full-run token, which
            # would never be indexed for 3+ characters.
            if len(run) == 1:
                terms.append(run)
            else:
                for index in range(len(run) - 1):
                    terms.append(run[index:index + 2])
        else:
            terms.append(run.casefold())
    seen, ordered = set(), []
    for term in terms:
        if term not in seen:
            seen.add(term)
            ordered.append(term)
    if not ordered:
        raise LexicalInputRejected("LEXICAL_QUERY_EMPTY")
    if len(ordered) > 64:
        ordered = ordered[:64]
    _STOP_BIGRAMS = frozenset({
        "帮我", "我找", "找一", "一下", "下昨", "请问", "问一", "告诉", "诉我",
        "看看", "查一", "查下", "刚才", "之前", "那个", "关于", "怎么", "什么",
        "记得", "得昨", "天讨", "讨论", "论的",
    })
    is_conversational_han = (
        len(ordered) >= 5
        and all(_IS_HAN_RUN.match(t) for t in ordered)
        and (len(ordered) >= 6 or any(t in _STOP_BIGRAMS for t in ordered))
    )
    if not is_conversational_han:
        return " AND ".join('"' + term.replace('"', '""') + '"' for term in ordered)
    filtered = [t for t in ordered if t not in _STOP_BIGRAMS] or ordered
    return " OR ".join('"' + term.replace('"', '""') + '"' for term in filtered)


def score_terms(query, channels):
    """Deterministic lexical score over one chunk's normalized channels.

    Deliberately not BM25: no corpus-global document frequency or hidden
    statistics, so an unauthorized corpus cannot shift the authorized order.
    """
    wanted = set()
    for run in _RUN.findall(query):
        if _IS_HAN_RUN.match(run):
            if len(run) == 1:
                wanted.add(("han1", run))
            else:
                for index in range(len(run) - 1):
                    wanted.add(("han2", run[index:index + 2]))
        else:
            wanted.add(("latin", run.casefold()))
    if not wanted:
        return 0
    present = {}
    for channel in ("title_terms", "han1_terms", "han2_terms", "latin_terms"):
        present[channel] = set((channels[channel] or "").split())
    hits = 0
    for channel, term in wanted:
        if term in present.get(channel + "_terms", ()):
            hits += 1
    return hits

# Version 1 remains readable with its original punctuation and rank behavior.
# Version 2 spells punctuation as indexable terms: unicode61 would otherwise
# discard a quoted standalone "*" or split an identifier such as "C++".
LITERAL_PROFILE_ID = "ZH_EN_LITERAL_V2"
_LITERAL_RUN = re.compile("[" + _HAN + r"]+|[a-zA-Z0-9]+|[^\s]")


def _literal_stream(text):
    tokens = []
    for match in _LITERAL_RUN.finditer(text):
        token = match.group()
        if _IS_HAN_RUN.fullmatch(token):
            tokens.append(token)
        elif token.isascii() and token.isalnum():
            tokens.append("word" + token.casefold())
        else:
            tokens.append("symbol" + format(ord(token), "x"))
        if len(tokens) > MAX_TERMS:
            raise LexicalInputRejected("LEXICAL_TERM_BUDGET_EXCEEDED")
    return " ".join(tokens)


def _literal_terms(text, *, title=""):
    if type(text) is not str or type(title) is not str or max(len(text), len(title)) > 1_000_000:
        raise LexicalInputRejected("LEXICAL_TEXT_INVALID")
    return lexical_terms(_literal_stream(text), title=_literal_stream(title))


def _literal_query(query):
    if type(query) is not str or len(query) > 4096:
        raise LexicalInputRejected("LEXICAL_QUERY_INVALID")
    return _literal_stream(query)


def _literal_match(query):
    return compile_match(_literal_query(query))


def _literal_score(query, channels):
    return score_terms(_literal_query(query), channels)


@dataclass(frozen=True)
class LexicalProfile:
    tokenize: object
    compile: object
    rank: object


LEXICAL_PROFILES = MappingProxyType({
    LEXICAL_PROFILE_ID: LexicalProfile(lexical_terms, compile_match, score_terms),
    LITERAL_PROFILE_ID: LexicalProfile(_literal_terms, _literal_match, _literal_score),
})
