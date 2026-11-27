#!/usr/bin/env python3
"""
Reproducible Human-Judged Document Ranking (NDCG@k) and Fuzzy Recall Evaluation
for ETLVS on Dataset C: BEIR NFCorpus Biomedical Benchmark.

Reference benchmark:
  Vera Boteva, Demian Gholipour, Artem Sokolov, and Stefan Riezler,
  "A Full-Text Learning to Rank Dataset for Medical Information Retrieval,"
  in Advances in Information Retrieval (ECIR 2016), LNCS vol. 9626, pp. 716-722.

Matches the evaluation protocol described in Section VII-B of:
  "Blockchain-Assisted Verifiable Ranked Fuzzy Search over Encrypted Cloud Data
   with Edge-Assisted Decryption" (IEEE Transactions on Cloud Computing)

Protocol summary:
  - Corpus: 3,633 biomedical documents with explicit 'title' and 'text' (abstract) fields
  - Preprocessing: lowercasing, alphabetic tokenization, NLTK English stop-word removal,
    and Porter stemming (identical to Dataset A and Dataset B)
  - Keyword-level fuzzy recall: Pairs coding (l=256), q=5 MinHash LSH tables (LSH_K=8,
    4 bands of width 2), 200 sampled queries (3 <= len <= 12, 2 <= df <= 0.3*N), ED <= 1
  - Document-level ranking ablation (external 3-level human relevance judgments qrels in {0,1,2}):
      1. Unranked Match (corpus order among matching documents, w/o TF-IDF)
      2. Nonnegative Log-Frequency TF-IDF Only: (g1, g2, g3) = (0.0, 0.0, 1.0), i.e., Z_ij = 1
      3. ETLVS (TF-IDF + Field Weighting WZS): (g1, g2, g3) = (0.5, 0.3, 0.2) over
         title (f1), lead/first abstract sentence (f2), and full document presence (f3)

Usage:
  # Option 1: Automatic download from official BEIR archive (~2.3 MB)
  python experiments/nfcorpus_ranking_ndcg.py --download

  # Option 2: Point to an already-extracted 'nfcorpus/' folder
  python experiments/nfcorpus_ranking_ndcg.py /path/to/nfcorpus
"""

import json
import os
import random
import re
import sys
import urllib.request
import zipfile
from collections import Counter, defaultdict
from math import log, log2

from nltk.corpus import stopwords
from nltk.stem import PorterStemmer

BEIR_NFCORPUS_URL = (
    "https://public.ukp.informatik.tu-darmstadt.de/thakur/BEIR/datasets/nfcorpus.zip"
)

SEED = 20251125
N_RECALL_QUERIES = 200
L_BITS = 256
Q_TABLES = 5
LSH_K = 8
BAND = 4
K_LIST = [5, 10, 15, 20, 25]


def resolve_nfcorpus_dir() -> str:
    if len(sys.argv) > 1 and sys.argv[1] == "--download":
        cache_root = os.path.join(os.path.dirname(__file__), "data")
        os.makedirs(cache_root, exist_ok=True)
        zip_path = os.path.join(cache_root, "nfcorpus.zip")
        target_dir = os.path.join(cache_root, "nfcorpus")
        if not os.path.isdir(target_dir):
            if not os.path.isfile(zip_path):
                print(f"Downloading NFCorpus from {BEIR_NFCORPUS_URL} ...")
                urllib.request.urlretrieve(BEIR_NFCORPUS_URL, zip_path)
            with zipfile.ZipFile(zip_path, "r") as zf:
                zf.extractall(cache_root)
        return target_dir

    path = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("NFCORPUS_DIR", "")
    if not path or not os.path.isdir(path):
        print(
            "Error: Provide the path to an extracted 'nfcorpus/' directory or pass '--download'.\n"
            "Usage:\n"
            "  python experiments/nfcorpus_ranking_ndcg.py --download\n"
            "  python experiments/nfcorpus_ranking_ndcg.py /path/to/nfcorpus",
            file=sys.stderr,
        )
        sys.exit(1)
    return path


def preprocess(text: str, stop_words, stemmer):
    text = text.lower()
    text = re.sub(r"[^a-z\s]", " ", text)
    return [stemmer.stem(t) for t in text.split() if t not in stop_words]


def pairs_coding(word: str):
    pairs = [word[i : i + 2] for i in range(len(word) - 1)]
    if not pairs:
        pairs = [word[:1] + " "]
    vec = [0] * L_BITS
    for p in pairs:
        h = 0
        for ch in p:
            h = (h * 131 + ord(ch)) % L_BITS
        vec[h] = 1
    return vec


def build_lsh_tables():
    perms = []
    for _ in range(Q_TABLES):
        table_perms = []
        for _ in range(LSH_K):
            perm = list(range(L_BITS))
            random.shuffle(perm)
            table_perms.append(perm)
        perms.append(table_perms)
    return perms


def lsh_signature(vec, perms):
    sigs = []
    for table in perms:
        sig = []
        for perm in table:
            m = L_BITS
            for idx in perm:
                if vec[idx] == 1:
                    m = idx
                    break
            sig.append(m)
        sigs.append(tuple(sig))
    return sigs


def lsh_bands(sigs):
    sz = LSH_K // BAND
    return [[s[i * sz : (i + 1) * sz] for i in range(BAND)] for s in sigs]


def within_ed1(w1: str, w2: str) -> bool:
    if w1 == w2:
        return True
    if abs(len(w1) - len(w2)) > 1:
        return False
    if len(w1) == w2.__len__():
        return sum(1 for a, b in zip(w1, w2) if a != b) == 1
    if len(w1) > len(w2):
        w1, w2 = w2, w1
    i = j = diff = 0
    while i < len(w1) and j < len(w2):
        if w1[i] == w2[j]:
            i += 1
            j += 1
        else:
            diff += 1
            j += 1
            if diff > 1:
                return False
    return diff + (len(w2) - j) <= 1


def dcg_at_k(rels, k: int) -> float:
    return sum((2**r - 1.0) / log2(i + 2) for i, r in enumerate(rels[:k]))


def ndcg_at_k(pred_ids, rel_dict, k: int) -> float:
    idcg_val = dcg_at_k(sorted(rel_dict.values(), reverse=True), k)
    if idcg_val <= 0.0:
        return 0.0
    rels = [rel_dict.get(d, 0) for d in pred_ids[:k]]
    return dcg_at_k(rels, k) / idcg_val


def load_qrels(data_dir: str, splits, valid_docs):
    qrels = defaultdict(dict)
    for sp in splits:
        qpath = os.path.join(data_dir, "qrels", sp)
        with open(qpath, "r", encoding="utf-8") as f:
            next(f)
            for line in f:
                parts = line.strip().split("\t")
                if len(parts) >= 3:
                    qid, did, score = parts[0], parts[1], int(parts[2])
                    if score > 0 and did in valid_docs:
                        qrels[qid][did] = max(qrels[qid].get(did, 0), score)
    return qrels


def main():
    data_dir = resolve_nfcorpus_dir()
    stop_words = set(stopwords.words("english"))
    stemmer = PorterStemmer()

    docs = {}
    doc_ids = []
    total_chars = 0
    with open(os.path.join(data_dir, "corpus.jsonl"), "r", encoding="utf-8") as f:
        for line in f:
            obj = json.loads(line)
            title = obj.get("title", "")
            text = obj.get("text", "")
            combined = (title + " " + text).strip()
            if combined:
                total_chars += len(combined)
                docs[obj["_id"]] = (title, text)
                doc_ids.append(obj["_id"])

    tf_full = {}
    tf_title = {}
    tf_lead = {}
    df = defaultdict(int)
    for did in doc_ids:
        title, body = docs[did]
        t_title = preprocess(title, stop_words, stemmer)
        t_body = preprocess(body, stop_words, stemmer)
        c_full = Counter(t_title + t_body)
        tf_full[did] = c_full
        tf_title[did] = Counter(t_title)
        first_sent = body.split(". ")[0] if ". " in body else body[:250]
        tf_lead[did] = Counter(preprocess(first_sent, stop_words, stemmer))
        for term in c_full:
            df[term] += 1

    n_docs = len(doc_ids)
    vocab = sorted(df.keys())

    # 1. Keyword-level fuzzy recall (ED <= 1) using identical Enron LSH protocol
    random.seed(SEED)
    perms = build_lsh_tables()
    vocab_vecs = {w: pairs_coding(w) for w in vocab}
    band_index = defaultdict(set)
    for w in vocab:
        bands = lsh_bands(lsh_signature(vocab_vecs[w], perms))
        for t_idx in range(Q_TABLES):
            for band in bands[t_idx]:
                band_index[(t_idx, band)].add(w)

    candidates = [
        t for t in vocab if 3 <= len(t) <= 12 and 2 <= df[t] <= int(n_docs * 0.3)
    ]
    sampled_queries = random.sample(candidates, min(N_RECALL_QUERIES, len(candidates)))
    recalls = []
    for term in sampled_queries:
        gt = [t for t in vocab if within_ed1(term, t)]
        if not gt:
            continue
        qbands = lsh_bands(lsh_signature(vocab_vecs[term], perms))
        retrieved = set()
        for t_idx in range(Q_TABLES):
            for band in qbands[t_idx]:
                retrieved |= band_index[(t_idx, band)]
        recalls.append(len(retrieved & set(gt)) / len(gt))
    avg_recall = sum(recalls) / len(recalls)

    print("=" * 72)
    print("ETLVS Evaluation on Dataset C (BEIR NFCorpus Biomedical Benchmark)")
    print("=" * 72)
    print(f"Documents (n)               : {n_docs}")
    print(f"Unique stemmed keywords (m) : {len(vocab)}")
    print(f"Total characters            : {total_chars}")
    print(
        f"Keyword-level fuzzy recall  : {avg_recall:.4f} "
        f"(ED <= 1, {len(recalls)} queries, l={L_BITS}, q={Q_TABLES})"
    )

    # 2. Human-judged document-level ranking ablation (NDCG@k)
    queries = {}
    with open(os.path.join(data_dir, "queries.jsonl"), "r", encoding="utf-8") as f:
        for line in f:
            obj = json.loads(line)
            queries[obj["_id"]] = obj["text"]

    valid_doc_set = set(doc_ids)
    for split_label, splits in [
        ("All human-judged splits (train+dev+test)", ["test.tsv", "dev.tsv", "train.tsv"]),
        ("Official BEIR test.tsv split", ["test.tsv"]),
    ]:
        qrels = load_qrels(data_dir, splits, valid_doc_set)
        qlist = sorted(
            (qid, preprocess(qt, stop_words, stemmer)[0])
            for qid, qt in queries.items()
            if qid in qrels
            and len(preprocess(qt, stop_words, stemmer)) == 1
            and df.get(preprocess(qt, stop_words, stemmer)[0], 0) >= 5
        )
        print("-" * 72)
        print(f"Human-Judged Document Ranking ({split_label}, {len(qlist)} queries)")
        print(f"{'k':>4} | {'Unranked':>12} | {'TF-IDF (0,0,1)':>16} | {'ETLVS +WZS (0.5,0.3,0.2)':>24}")
        print("-" * 72)
        for k in K_LIST:
            u_vals, t_vals, w_vals = [], [], []
            for qid, w in qlist:
                matching = [d for d in doc_ids if tf_full[d].get(w, 0) > 0]
                idf = 1.0 + log((n_docs + 1) / (df[w] + 1))
                tf_scored = []
                wzs_scored = []
                for d in matching:
                    cnt = tf_full[d][w]
                    wf = (1.0 + log(cnt)) * idf
                    f1 = 1.0 if tf_title[d].get(w, 0) > 0 else 0.0
                    f2 = 1.0 if tf_lead[d].get(w, 0) > 0 else 0.0
                    z = 0.5 * f1 + 0.3 * f2 + 0.2
                    tf_scored.append((wf, d))
                    wzs_scored.append((z * wf, d))
                tf_scored.sort(key=lambda x: (-x[0], x[1]))
                wzs_scored.sort(key=lambda x: (-x[0], x[1]))
                u_vals.append(ndcg_at_k(matching, qrels[qid], k))
                t_vals.append(ndcg_at_k([d for _, d in tf_scored], qrels[qid], k))
                w_vals.append(ndcg_at_k([d for _, d in wzs_scored], qrels[qid], k))
            print(
                f"{k:>4d} | {sum(u_vals)/len(u_vals):>12.4f} | "
                f"{sum(t_vals)/len(t_vals):>16.4f} | {sum(w_vals)/len(w_vals):>24.4f}"
            )
    print("=" * 72)


if __name__ == "__main__":
    main()
