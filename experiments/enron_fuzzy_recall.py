#!/usr/bin/env python3
"""
Reproducible Keyword-Level Fuzzy Recall Evaluation for ETLVS (Dataset B: Enron).

Matches the evaluation protocol described in Section VII-B of:
  "Blockchain-Assisted Verifiable Ranked Fuzzy Search over Encrypted Cloud Data
   with Edge-Assisted Decryption" (IEEE Transactions on Cloud Computing)

Protocol parameters:
  - Pairs coding binary vector length: l = 256 bits
  - LSH tables: q = 5 independently parameterized MinHash tables
  - MinHash signature length per table: LSH_K = 8
  - Banding rule: BAND = 4 bands of width 2 (intra-band AND, cross-band/table OR)
  - Corpus size: N_DOCS = 1,000 Enron emails (CMU Enron Email Dataset maildir/)
  - Sampled queries: N_QUERIES = 200 keywords (3 <= len <= 12, 2 <= df <= 0.3 * N)
  - Ground-truth neighbor set G(w): all vocabulary terms within edit distance <= 1
  - Metric: Keyword-level recall = |R(w) ∩ G(w)| / |G(w)|

Usage:
  python experiments/enron_fuzzy_recall.py /path/to/enron_mail_20150507/maildir
  # or:
  ENRON_MAILDIR=/path/to/maildir python experiments/enron_fuzzy_recall.py
"""

import os
import re
import sys
import random
from collections import Counter, defaultdict

from nltk.corpus import stopwords
from nltk.stem import PorterStemmer

# ---------------- Protocol Parameters ----------------
N_DOCS = 1000
N_QUERIES = 200
SEED = 20251125

L_BITS = 256      # Pairs coding binary feature vector length
Q_TABLES = 5      # Number of independent LSH tables
LSH_K = 8         # MinHash signature elements per LSH table
BAND = 4          # Number of bands per table (band width = LSH_K // BAND = 2)


def get_maildir_path() -> str:
    if len(sys.argv) > 1:
        path = sys.argv[1]
    else:
        path = os.environ.get("ENRON_MAILDIR", "")
    if not path or not os.path.isdir(path):
        print(
            "Error: Please provide the path to the extracted CMU Enron 'maildir/' directory.\n"
            "Usage:\n"
            "  python experiments/enron_fuzzy_recall.py /path/to/enron_mail_20150507/maildir\n"
            "or set the ENRON_MAILDIR environment variable.",
            file=sys.stderr,
        )
        sys.exit(1)
    return path


def parse_mail(path: str):
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            raw = f.read()
    except OSError:
        return "", ""
    raw = raw.replace("\r\n", "\n").replace("\r", "\n")
    if "\n\n" in raw:
        head, body = raw.split("\n\n", 1)
    else:
        head, body = raw, ""
    subject = ""
    for line in head.split("\n"):
        if line.lower().startswith("subject:"):
            subject = line.split(":", 1)[1].strip()
            break
    return subject, body


def collect_docs(maildir: str, n: int):
    docs = []
    for root, _dirs, files in os.walk(maildir):
        for fn in files:
            p = os.path.join(root, fn)
            subj, body = parse_mail(p)
            text = (subj + " " + body).strip()
            if text:
                docs.append(text)
            if len(docs) >= n:
                return docs
    return docs


def preprocess(text: str, stop_words, stemmer):
    text = text.lower()
    text = re.sub(r"[^a-z\s]", " ", text)
    tokens = text.split()
    return [stemmer.stem(t) for t in tokens if t not in stop_words]


def pairs_coding(word: str):
    """Map a keyword into an L_BITS-dimensional binary Pairs-coding feature vector."""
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
    """Generate Q_TABLES independent MinHash tables, each with LSH_K random permutations."""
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
    """Compute MinHash signatures across all Q_TABLES LSH tables."""
    sigs = []
    for table in perms:
        sig = []
        for perm in table:
            m = None
            for idx in perm:
                if vec[idx] == 1:
                    m = idx
                    break
            sig.append(m if m is not None else L_BITS)
        sigs.append(tuple(sig))
    return sigs


def lsh_bands(sig):
    """Partition each table's LSH_K-element signature into BAND bands (width = LSH_K // BAND)."""
    bands = []
    for s in sig:
        sz = len(s) // BAND
        bands.append([s[i * sz : (i + 1) * sz] for i in range(BAND)])
    return bands


def edit_distance_le_1(w1: str, w2: str) -> bool:
    """Return True iff Levenshtein edit distance between w1 and w2 is <= 1."""
    if w1 == w2:
        return True
    if abs(len(w1) - len(w2)) > 1:
        return False
    if len(w1) == len(w2):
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


def main():
    maildir = get_maildir_path()
    random.seed(SEED)
    stop_words = set(stopwords.words("english"))
    stemmer = PorterStemmer()

    print(f"[1/5] Loading up to {N_DOCS} emails from {maildir} ...")
    docs = collect_docs(maildir, N_DOCS)
    print(f"      Loaded {len(docs)} documents.")

    print("[2/5] Preprocessing (lowercasing, stop-word removal, Porter stemming) ...")
    doc_tokens = [preprocess(d, stop_words, stemmer) for d in docs]
    doc_tokens = [t for t in doc_tokens if t]
    n_docs = len(doc_tokens)

    df = defaultdict(int)
    for tokens in doc_tokens:
        for term in Counter(tokens):
            df[term] += 1
    vocab = sorted(df.keys())
    print(f"      Non-empty docs: {n_docs} | Unique stemmed terms: {len(vocab)}")

    print("[3/5] Building Pairs-coding + MinHash LSH band index ...")
    perms = build_lsh_tables()
    band_index = defaultdict(set)
    for term in vocab:
        v = pairs_coding(term)
        sig = lsh_signature(v, perms)
        bands = lsh_bands(sig)
        for t in range(Q_TABLES):
            for b in bands[t]:
                band_index[(t, b)].add(term)
    print(f"      Total populated band buckets: {len(band_index)}")

    print("[4/5] Sampling query keywords ...")
    candidates = [t for t in vocab if 3 <= len(t) <= 12 and 2 <= df[t] <= int(n_docs * 0.3)]
    nq = min(N_QUERIES, len(candidates))
    query_terms = random.sample(candidates, nq)
    print(f"      Eligible mid-DF terms: {len(candidates)} | Sampled queries: {nq}")

    print("[5/5] Evaluating keyword-level fuzzy recall (ED <= 1) ...")
    recalls = []
    for term in query_terms:
        ground_truth = {t for t in vocab if edit_distance_le_1(term, t)}
        if not ground_truth:
            continue
        qsig = lsh_signature(pairs_coding(term), perms)
        qbands = lsh_bands(qsig)
        retrieved = set()
        for t in range(Q_TABLES):
            for b in qbands[t]:
                retrieved |= band_index[(t, b)]
        recalls.append(len(retrieved & ground_truth) / len(ground_truth))

    avg_recall = sum(recalls) / len(recalls) if recalls else 0.0
    print("=" * 64)
    print(f"ETLVS Keyword-Level Fuzzy Recall (l={L_BITS}, q={Q_TABLES}, k={LSH_K}, bands={BAND})")
    print(f"Dataset B (Enron, n={n_docs}) | Valid queries: {len(recalls)}")
    print(f"Average Keyword-Level Recall (ED <= 1): {avg_recall:.4f}")
    print("=" * 64)


if __name__ == "__main__":
    main()
