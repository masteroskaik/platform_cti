"""Évalue l'assistant sur eval/rag_questions.json et écrit un rapport Markdown : python -m app.rag.evaluate"""
from __future__ import annotations

import json
import pathlib
import re
import sys

import psycopg
from psycopg.rows import dict_row

from app.config import get_settings
from app.rag.assistant import ask, get_llm
from app.rag.embeddings import EmbeddingClient

QUESTIONS = pathlib.Path(__file__).resolve().parents[2] / "eval" / "rag_questions.json"


def judge(expect: dict, result: dict) -> tuple[bool, str]:
    refs = {s["ref"] for s in result["sources"]}
    if expect.get("refuse"):
        ok = result["refused"] and not refs
        return ok, "refus attendu" + ("" if ok else " : le système a répondu")
    if "refuse_or_cite" in expect:
        ok = result["refused"] or bool(refs & set(expect["refuse_or_cite"]))
        return ok, "refus ou citation attendus"
    if "cite" in expect:
        ok = set(expect["cite"]) <= refs
        return ok, f"citations attendues : {', '.join(expect['cite'])}"
    if "cite_pattern" in expect:
        ok = any(re.match(expect["cite_pattern"], r) for r in refs)
        return ok, f"citation au format {expect['cite_pattern']}"
    return False, "critère inconnu"


def main() -> int:
    s = get_settings()
    llm = get_llm(s)
    if llm is None:
        print("GROQ_API_KEY manquante : impossible d'évaluer l'assistant.")
        return 1
    embedder = EmbeddingClient(s)
    rows, passed = [], 0
    with psycopg.connect(s.database_url, autocommit=True, prepare_threshold=None, row_factory=dict_row) as conn:
        for q in json.loads(QUESTIONS.read_text(encoding="utf-8")):
            try:
                res = ask(conn, q["question"], s, llm=llm, embedder=embedder)
            except Exception as exc:  # noqa: BLE001
                res = {"answer": f"ERREUR : {exc}", "sources": [], "refused": False, "warnings": [], "retrieval": "-"}
            ok, why = judge(q["expect"], res)
            passed += ok
            rows.append(f"| {q['id']} | {q['question']} | {why} | {'OK' if ok else 'ÉCHEC'} | {', '.join(x['ref'] for x in res['sources']) or '-'} | {res['answer'][:90].replace('|', '/').replace(chr(10), ' ')} |")
    report = ["# Évaluation de l'assistant IA", "", f"Résultat : **{passed}/{len(rows)}** questions conformes.", "",
              "| N° | Question | Attendu | Verdict | Sources citées | Début de réponse |", "|---|---|---|---|---|---|", *rows]
    out = pathlib.Path("evaluation-rag.md")
    out.write_text("\n".join(report), encoding="utf-8")
    print(f"{passed}/{len(rows)} conformes ; rapport écrit dans {out.resolve()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
