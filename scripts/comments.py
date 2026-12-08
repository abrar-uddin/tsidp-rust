#!/usr/bin/env python3
import pathlib
import sys

ROOTS = ["src", "tests", "scripts", "formal/check.sh"]
C_LIKE = {".rs", ".js", ".css"}
HASH = {".sh", ".py", ".ps1"}


def rust_like(text, nested, quotes, raw):
  spans, i, n = [], 0, len(text)
  while i < n:
    c, two = text[i], text[i:i + 2]
    if two == "//" and "//" in quotes["line"]:
      j = text.find("\n", i)
      j = n if j < 0 else j
      spans.append((i, j))
      i = j
    elif two == "/*":
      depth, j = 1, i + 2
      while j < n and depth:
        if text[j:j + 2] == "/*" and nested:
          depth, j = depth + 1, j + 2
        elif text[j:j + 2] == "*/":
          depth, j = depth - 1, j + 2
        else:
          j += 1
      spans.append((i, j))
      i = j
    elif raw and c == "r" and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")) and text[i + 1:i + 2] in ('"', "#"):
      j = i + 1
      while j < n and text[j] == "#":
        j += 1
      if j < n and text[j] == '"':
        end = text.find('"' + "#" * (j - i - 1), j + 1)
        i = n if end < 0 else end + j - i
      else:
        i += 1
    elif c in quotes["string"]:
      j = i + 1
      while j < n and text[j] != c:
        j += 2 if text[j] == "\\" else 1
      i = j + 1
    elif c == "'" and raw:
      if text[i + 1:i + 2] == "\\":
        j = text.find("'", i + 3)
        i = n if j < 0 else j + 1
      elif text[i + 2:i + 3] == "'":
        i += 3
      else:
        i += 1
    else:
      i += 1
  return spans


def hash_lines(text):
  spans, pos = [], 0
  for number, line in enumerate(text.split("\n")):
    if line.lstrip().startswith("#") and not (number == 0 and line.startswith("#!")):
      spans.append((pos + len(line) - len(line.lstrip()), pos + len(line)))
    pos += len(line) + 1
  return spans


def comments(path, text):
  if path.suffix == ".rs":
    return rust_like(text, True, {"line": ["//"], "string": '"'}, True)
  if path.suffix == ".js":
    return rust_like(text, False, {"line": ["//"], "string": "\"'`"}, False)
  if path.suffix == ".css":
    return rust_like(text, False, {"line": [], "string": "\"'"}, False)
  return hash_lines(text)


def strip(text, spans):
  out, last = [], 0
  for a, b in spans:
    out.append(text[last:a])
    last = b
  out.append(text[last:])
  lines = []
  for old, new in zip(text.split("\n"), "".join(out).split("\n")) if text.count("\n") == "".join(out).count("\n") else [(None, l) for l in "".join(out).split("\n")]:
    if new.strip() == "" and old is not None and old.strip() != "":
      continue
    lines.append(new.rstrip())
  return "\n".join(lines)


def files():
  for root in ROOTS:
    p = pathlib.Path(root)
    for f in ([p] if p.is_file() else sorted(p.rglob("*"))):
      if f.is_file() and f.suffix in C_LIKE | HASH:
        yield f


def main():
  mode = sys.argv[1] if len(sys.argv) > 1 else "check"
  if mode not in ("check", "strip"):
    sys.exit("usage: scripts/comments.py check|strip")
  found = 0
  for f in files():
    text = f.read_text(encoding="utf-8")
    spans = comments(f, text)
    if not spans:
      continue
    found += len(spans)
    if mode == "strip":
      f.write_text(strip(text, spans), encoding="utf-8", newline="\n")
    else:
      for a, _ in spans:
        print(f"{f.as_posix()}:{text.count(chr(10), 0, a) + 1}: comment")
  print(f"{found} comments {'removed' if mode == 'strip' else 'found'}")
  sys.exit(1 if found and mode == "check" else 0)


main()
