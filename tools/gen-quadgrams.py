#!/usr/bin/env python3
"""从本机英文语料生成英文四字母组表 → src/17-quadgrams.js

用法：python tools/gen-quadgrams.py
语料：Python 文档（pydoc_data.topics）+ ~/.claude/skills、~/.claude/plugins 的英文 markdown。
表是生成产物：提交进仓库，离线可用，不手改。

输出格式（紧凑）：QUADS 是 4 字母一组的连续字符串，SCORES 每项 2 个 base64 字符（12 位偏移），
值 = LO + offset = round(log10(概率) × 1000)。20k 组约 120 KB。
"""
import math
import os
import re
import sys
from pathlib import Path

KEEP = 20000
AB = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'


def corpus_parts():
    parts = []
    try:
        import pydoc_data.topics as t
        parts.append(('pydoc_data.topics', '\n'.join(t.topics.values())))
    except Exception as e:  # noqa: BLE001
        print('跳过 pydoc_data.topics: %s' % e)
    home = Path(os.path.expanduser('~'))
    for label, root in [('skills', home / '.claude' / 'skills'), ('plugins', home / '.claude' / 'plugins')]:
        if not root.is_dir():
            continue
        chunks = []
        for p in sorted(root.rglob('*.md')):
            try:
                chunks.append(p.read_text(encoding='utf-8', errors='ignore'))
            except OSError:
                pass
        parts.append((label, '\n'.join(chunks)))
    return parts


def main():
    parts = corpus_parts()
    # 四字母组保留词边界：非字母串折成一个空格（第 27 个符号）。空格参与的组能压住
    # 「TION/MENT 伪英文」—— 真实英文的词边界组（" WAS"、"THE "）在语料里是常见组。
    counts = {}
    for label, raw in parts:
        norm = ' ' + re.sub(r'[^A-Za-z]+', ' ', raw).upper().strip() + ' '
        for i in range(len(norm) - 3):
            q = norm[i:i + 4]
            counts[q] = counts.get(q, 0) + 1
    total = sum(counts.values())
    letters = sum(1 for label, raw in parts for ch in raw if ch.isalpha())
    top = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:KEEP]
    scores = [round(math.log10(c / total) * 1000) for _, c in top]
    lo = min(scores)
    offs = [s - lo for s in scores]
    if max(offs) > 4095:
        sys.exit('分数跨度超过 12 位编码（%d）' % max(offs))
    quads = ''.join(q for q, _ in top)
    sc = ''.join(AB[o >> 6] + AB[o & 63] for o in offs)
    floor = lo - 200
    src_desc = ' + '.join('%s(%d 字母)' % (label, sum(1 for ch in s if ch.isalpha())) for label, s in parts)
    out = Path(__file__).resolve().parent.parent / 'src' / '17-quadgrams.js'
    out.write_text(
        "/* misc大手子 — 17 四字母组英文频率表（生成产物，勿手改）\n"
        " * 由 tools/gen-quadgrams.py 从本机英文语料统计：%d 个字母 / %d 种四字母组 / 取前 %d。\n"
        " * 语料：%s\n"
        " * 值 = round(log10(概率) × 1000) = QUADGRAM_LO + 12 位偏移；未知组用 QUADGRAM_FLOOR。\n"
        " */\n"
        "(function (root) {\n"
        "  'use strict';\n"
        "  const MDZ = root.MDZ = root.MDZ || {};\n"
        "  const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';\n"
        "  const QUADS = '%s';\n"
        "  const SCORES = '%s';\n"
        "  const INDEX = new Uint8Array(128);\n"
        "  for (let i = 0; i < ALPHABET.length; i++) INDEX[ALPHABET.charCodeAt(i)] = i;\n"
        "  const map = new Map();\n"
        "  for (let i = 0; i < QUADS.length / 4; i++) {\n"
        "    const off = (INDEX[SCORES.charCodeAt(i * 2)] << 6) | INDEX[SCORES.charCodeAt(i * 2 + 1)];\n"
        "    map.set(QUADS.slice(i * 4, i * 4 + 4), %d + off);\n"
        "  }\n"
        "  MDZ.QUADGRAMS = map;\n"
        "  MDZ.QUADGRAM_FLOOR = %d;\n"
        "})(typeof globalThis !== 'undefined' ? globalThis : this);\n"
        % (letters, len(counts), len(top), src_desc, quads, sc, lo, floor),
        encoding='utf-8')
    print('wrote %s  letters=%d quads=%d keep=%d lo=%d floor=%d size=%d' % (
        out, letters, len(counts), len(top), lo, floor, out.stat().st_size))
    print('corpus:', src_desc)


if __name__ == '__main__':
    main()
