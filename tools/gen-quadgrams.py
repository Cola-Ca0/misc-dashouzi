#!/usr/bin/env python3
"""从本机 Python 文档语料生成英文四字母组表 → src/17-quadgrams.js

用法：python tools/gen-quadgrams.py
表是生成产物：提交进仓库，离线可用，不手改。
"""
import math
import re
import sys
from pathlib import Path

KEEP = 2000


def corpus_text():
    try:
        import pydoc_data.topics as t
        return '\n'.join(t.topics.values())
    except Exception as e:  # noqa: BLE001
        sys.exit('找不到 pydoc_data.topics 语料: %s' % e)


def main():
    text = corpus_text()
    letters = re.sub(r'[^A-Za-z]', '', text).upper()
    counts = {}
    for i in range(len(letters) - 3):
        q = letters[i:i + 4]
        counts[q] = counts.get(q, 0) + 1
    total = sum(counts.values())
    top = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:KEEP]
    items = ' '.join('%s,%d' % (q, round(math.log10(c / total) * 1000)) for q, c in top)
    floor = round(math.log10(0.5 / total) * 1000)
    out = Path(__file__).resolve().parent.parent / 'src' / '17-quadgrams.js'
    out.write_text(
        "/* misc大手子 — 17 四字母组英文频率表（生成产物，勿手改）\n"
        " * 由 tools/gen-quadgrams.py 从本机 Python 文档语料统计：%d 个字母 / %d 种四字母组 / 取前 %d。\n"
        " * 值 = round(log10(概率) × 1000)，按频率从高到低排列；未知组用 QUADGRAM_FLOOR。\n"
        " */\n"
        "(function (root) {\n"
        "  'use strict';\n"
        "  const MDZ = root.MDZ = root.MDZ || {};\n"
        "  const RAW = '%s';\n"
        "  const map = new Map();\n"
        "  for (const item of RAW.split(' ')) {\n"
        "    if (item.length > 5) map.set(item.slice(0, 4), Number(item.slice(5)));\n"
        "  }\n"
        "  MDZ.QUADGRAMS = map;\n"
        "  MDZ.QUADGRAM_FLOOR = %d;\n"
        "})(typeof globalThis !== 'undefined' ? globalThis : this);\n"
        % (len(letters), len(counts), len(top), items, floor),
        encoding='utf-8')
    print('wrote %s  letters=%d quads=%d keep=%d floor=%d' % (out, len(letters), len(counts), len(top), floor))


if __name__ == '__main__':
    main()
