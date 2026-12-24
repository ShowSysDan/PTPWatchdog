#!/usr/bin/env python3
"""Find text that does not obey ASD-STE100 (Simplified Technical English).
From 321Theater's tools/check_ste.py; keep the two alike.

Static, no app import, no database. Reads the word table in STE_STYLE.md
("Words to replace") and checks the human-readable text in the files given:

  .md    prose (fenced code, inline code, URLs and HTML tags are skipped;
         in CHANGELOG.md the entries before 2.0.0 are skipped, see
         STE_STYLE.md section 1)
  .html  text between tags, title= / placeholder= / aria-label= / alt=
         values, and JavaScript string literals of 3 or more words
  .js    string literals of 3 or more words
  .py    string literals of 4 or more words that are not docstrings,
         SQL or log lines

For each sentence it reports words from the table (with the approved
alternatives) and sentences that are longer than the limit (25 words; STE
rule 6.3. Instructions have a limit of 20 words, rule 5.1, but the checker
cannot tell an instruction from a description).

It cannot check grammar, voice, tense or meaning. Read the text again.

Usage:
  python3 tools/check_ste.py FILE [FILE ...] [--summary] [--max-words N]
Exit status: 0 = no finding, 1 = findings (the count is printed last).
"""
import io
import os
import re
import sys
import tokenize

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STYLE = os.path.join(ROOT, 'STE_STYLE.md')

# CHANGELOG.md entries before this version are a record and are not checked
# (STE_STYLE.md section 1).
HISTORY_KEEP_FROM = (2, 0, 0)


def load_table():
    text = open(STYLE, encoding='utf-8').read()
    m = re.search(r'<!-- ste-table-start -->(.*?)<!-- ste-table-end -->', text, re.S)
    table = {}
    if not m:
        return table
    for line in m.group(1).splitlines():
        cells = [c.strip() for c in line.strip().strip('|').split('|')]
        if len(cells) < 2 or cells[0] in ('Not approved', '---', ''):
            continue
        table[cells[0].lower()] = (cells[1], cells[2] if len(cells) > 2 else '')
    return table


TABLE = load_table()
PHRASES = {k: v for k, v in TABLE.items() if ' ' in k or "'" in k or '.' in k}
WORDS = {k: v for k, v in TABLE.items() if k not in PHRASES}


def _stems(w):
    yield w
    if w.endswith('ies'):
        yield w[:-3] + 'y'
    if w.endswith('es'):
        yield w[:-2]
    if w.endswith('s'):
        yield w[:-1]
    if w.endswith('ied'):
        yield w[:-3] + 'y'
    if w.endswith('ed'):
        yield w[:-2]
        yield w[:-1]
        if len(w) > 4 and w[-3] == w[-4]:
            yield w[:-3]
    if w.endswith('ing'):
        yield w[:-3]
        yield w[:-3] + 'e'
        if len(w) > 5 and w[-4] == w[-5]:
            yield w[:-4]
    if w.endswith('ly'):
        yield w[:-2]


# Inflected forms that a stem would match by mistake.
_NOT_FORMS = {'needle', 'hasn', 'notes', 'noted', 'listing', 'settings',
              'orders', 'states', 'stated', 'cases', 'kinds', 'views',
              'viewer', 'viewers', 'reasons', 'places', 'options',
              'features', 'issues', 'covers', 'mainly', 'only', 'early',
              'stored', 'stores', 'storage', 'runs', 'running', 'runner',
              'leaves', 'tracks', 'exits', 'over', 'approved',
              'immediately', 'completed', 'fixed', 'missed'}
_NOUN_OK = {'note', 'notes', 'view', 'views', 'store', 'run', 'runs',
            'track', 'tracks', 'order', 'switch', 'setting', 'settings',
            'option', 'options', 'state', 'issue', 'feature', 'kind',
            'case', 'place', 'over', 'current', 'default', 'request',
            'requests', 'call'}


def find_words(sentence):
    hits = []
    low = ' ' + sentence.lower() + ' '
    for ph, (use, note) in PHRASES.items():
        if re.search(r"(?<![\w'])" + re.escape(ph) + r"(?![\w'])", low):
            hits.append((ph, use, note))
    for m in re.finditer(r"[A-Za-z][a-z]+(?:'[a-z]+)?", sentence):
        raw = m.group(0)
        w = raw.lower()
        if "'" in w:
            continue  # contractions are phrases
        if w in _NOUN_OK and w not in WORDS:
            continue
        for s in _stems(w):
            if s in WORDS:
                if w in _NOT_FORMS and s != w:
                    break
                use, note = WORDS[s]
                hits.append((raw, use, note))
                break
    return hits


SENT_END = re.compile(r'(?<=[.!?])\s+(?=[A-Z"(])')


def sentences(text):
    text = re.sub(r'\s+', ' ', text).strip()
    if not text:
        return []
    return [s for s in SENT_END.split(text) if s.strip()]


def word_count(sentence):
    # rule 8.5: a parenthesis is one word; rule 8.6: quoted text is one word
    s = re.sub(r'\([^)]*\)', ' X ', sentence)
    s = re.sub(r'"[^"]*"|“[^”]*”', ' X ', s)
    return len([w for w in re.split(r'\s+', s) if re.search(r'[A-Za-z0-9]', w)])


# ---------------------------------------------------------------- extractors
# Each yields (line_number, text).

def _line_of(src, pos):
    return src.count('\n', 0, pos) + 1


def extract_md(src, path):
    lines = src.split('\n')
    skip_history = os.path.basename(path) == 'CHANGELOG.md'
    keep_entry = True
    in_table = False
    fence = False
    for i, line in enumerate(lines, 1):
        if '<!-- ste-table-start -->' in line:
            in_table = True
        if '<!-- ste-table-end -->' in line:
            in_table = False
            continue
        if in_table:
            continue
        if line.strip().startswith('```'):
            fence = not fence
            continue
        if fence:
            continue
        if skip_history:
            m = re.match(r'## \[(\d+)\.(\d+)\.(\d+)\]', line)
            if m:
                keep_entry = tuple(int(x) for x in m.groups()) >= HISTORY_KEEP_FROM
            if not keep_entry:
                continue
        t = re.sub(r'`[^`]*`', ' X ', line)
        t = re.sub(r'\]\([^)]*\)', ']', t)
        t = re.sub(r'https?://\S+', ' X ', t)
        t = re.sub(r'<[^>]+>', ' ', t)
        t = re.sub(r'[*_#>|]', ' ', t)
        if t.strip():
            yield i, t


_STR_RE = re.compile(r"""'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"|`(?:[^`\\]|\\.)*`""")


def _prose_literal(s, min_words):
    s = s[1:-1]
    s = re.sub(r'\$\{[^}]*\}', ' X ', s)
    s = re.sub(r'<[^>]+>', ' ', s)
    s = re.sub(r'&[a-z]+;', ' ', s)
    words = re.findall(r"[A-Za-z][A-Za-z'’-]*", s)
    if len(words) < min_words:
        return None
    if re.search(r'\b(SELECT|INSERT|UPDATE|DELETE FROM|WHERE|JOIN)\b', s):
        return None
    if re.search(r'[{};]\s*$|^\s*[.#][\w-]+\s*[{,]|:\s*\d+px', s):
        return None  # CSS
    if not re.search(r'[a-z]{3,} [a-z]{2,}', s):
        return None
    return s


def extract_js_text(src, base_line=1, min_words=3):
    for m in _STR_RE.finditer(src):
        s = _prose_literal(m.group(0), min_words)
        if s:
            yield base_line + _line_of(src, m.start()) - 1, s


def extract_html(src, path):
    # scripts: string literals only
    for m in re.finditer(r'<script\b[^>]*>(.*?)</script>', src, re.S | re.I):
        yield from extract_js_text(m.group(1), _line_of(src, m.start(1)))
    body = re.sub(r'<script\b[^>]*>.*?</script>|<style\b[^>]*>.*?</style>',
                  lambda m: '\n' * m.group(0).count('\n'), src, flags=re.S | re.I)
    body = re.sub(r'\{#.*?#\}|\{%.*?%\}', lambda m: '\n' * m.group(0).count('\n'), body, flags=re.S)
    for m in re.finditer(r'\b(?:title|placeholder|aria-label|alt|data-tip|data-help)\s*=\s*"([^"]*)"', body):
        v = re.sub(r'\{\{.*?\}\}', ' X ', m.group(1))
        if len(v.split()) >= 3:
            yield _line_of(body, m.start()), v
    text = re.sub(r'<[^>]*>', lambda m: ' ' + '\n' * m.group(0).count('\n'), body)
    text = re.sub(r'\{\{.*?\}\}', ' X ', text, flags=re.S)
    text = re.sub(r'&[a-z#0-9]+;', ' ', text)
    for i, line in enumerate(text.split('\n'), 1):
        if len(re.findall(r'[A-Za-z]{2,}', line)) >= 2:
            yield i, line


_LOG_RE = re.compile(r'^[A-Z][A-Z0-9_]{3,} |%s|%\(|\{[a-z_]+\}=')


def extract_py(src, path):
    try:
        toks = list(tokenize.generate_tokens(io.StringIO(src).readline))
    except (tokenize.TokenError, SyntaxError):
        return
    prev = None
    for tok in toks:
        if tok.type == tokenize.STRING:
            raw = tok.string
            body = re.sub(r'^[rbuRBUfF]*', '', raw)
            docstring = (body.startswith('"""') or body.startswith("'''")) and (
                prev is None or prev.type in (tokenize.NEWLINE, tokenize.INDENT,
                                              tokenize.DEDENT, tokenize.NL))
            if not docstring and not body.startswith(('"""', "'''")):
                s = _prose_literal(body, 4)
                if s and not _LOG_RE.search(s):
                    yield tok.start[0], s
        if tok.type not in (tokenize.COMMENT, tokenize.NL):
            prev = tok


def extract(path):
    src = open(path, encoding='utf-8', errors='replace').read()
    ext = os.path.splitext(path)[1].lower()
    if ext == '.md':
        return extract_md(src, path)
    if ext in ('.html', '.htm'):
        return extract_html(src, path)
    if ext == '.js':
        return extract_js_text(src)
    if ext == '.py':
        return extract_py(src, path)
    return iter(())


def main(argv):
    max_words = 25
    summary = False
    files = []
    it = iter(argv)
    for a in it:
        if a == '--summary':
            summary = True
        elif a == '--max-words':
            max_words = int(next(it))
        elif a in ('-h', '--help'):
            print(__doc__)
            return 0
        else:
            files.append(a)
    if not TABLE:
        print('check_ste: no word table found in STE_STYLE.md', file=sys.stderr)
        return 2
    total = 0
    for path in files:
        n = 0
        for line, text in extract(path):
            for s in sentences(text):
                for word, use, note in find_words(s):
                    n += 1
                    if not summary:
                        extra = f'  ({note})' if note else ''
                        print(f'{path}:{line}: "{word}" -> {use}{extra}')
                wc = word_count(s)
                if wc > max_words:
                    n += 1
                    if not summary:
                        print(f'{path}:{line}: sentence has {wc} words (max {max_words}): {s[:90]}...')
        if summary:
            print(f'{n:6d}  {path}')
        total += n
    print(f'{total} finding(s)')
    return 1 if total else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
