# ETLVS: Smart Contracts and Retrieval Evaluation Artifact

This repository provides the Solidity smart-contract reference implementations, automated security-invariant tests, and reproducible fuzzy-recall and human-judged ranking (`NDCG@k`) evaluation scripts accompanying the manuscript:

> **Blockchain-Assisted Verifiable Ranked Fuzzy Search over Encrypted Cloud Data with Edge-Assisted Decryption**  
> Mande Xie, Zhen Zhang, Haibo Hong, Anfeng Liu, Guoping Zhang, and Jiefeng Ye  
> *Submitted to IEEE Transactions on Cloud Computing (TCC)*

---

## Repository Structure

```text
.
├── contracts/
│   ├── PaymentContract.sol        # SC_PAY: Dual per-request stake & fee escrow (Supplemental Material, Appendix C, Listing 1)
│   └── VerificationContract.sol   # SC_VER: EIP-191 auth, Keccak-256 prefix chain, settlement (Supplemental Material, Appendix C, Listing 2)
├── test/
│   └── ETLVS.t.sol                # Foundry unit tests for Theorems 5 & 6 contract invariants
├── experiments/
│   ├── enron_fuzzy_recall.py      # Reproducible Dataset B (Enron) keyword-level fuzzy recall script (Section VII-B)
│   └── nfcorpus_ranking_ndcg.py   # Reproducible Dataset C (BEIR NFCorpus) human-judged NDCG@k & fuzzy recall script (Section VII-B)
├── foundry.toml                   # Solidity 0.8.20 compiler & Foundry profile
└── LICENSE                        # MIT License
```

---

## Mapping to Paper Components

| Paper Component | Artifact File | Key Mechanisms Covered |
|---|---|---|
| Section V-A (Fig. 4) & Supplemental Material Appendix C (Listing 1) | `contracts/PaymentContract.sol` | Role constructor, one-time `setVerContract()`, `depositServiceFee()`, `stakeCS()`, dual per-request `reserveFunds()`, solvent `compensateDU()` & `distributeFee()` |
| Section V-A (Fig. 4) & Supplemental Material Appendix C (Listing 2) | `contracts/VerificationContract.sol` | Role constructor, `onlyDO` `storeVT()`, EIP-191 `recoverSigner()`, `registerSearch()`, `_checkPrefix()`, C-ES-attested `commitResponse()`, `verify()`, `claimTimeout()` |
| Theorems 5 & 6 (Section VI-B; Supplemental Material Appendix B-E/F) | `test/ETLVS.t.sol` | Access control, replay resistance, false-slashing prevention, C-ES receipt enforcement, 50-query concurrent escrow solvency |
| Section VII-B (Table VIII) | `experiments/enron_fuzzy_recall.py` | Dataset B (Enron, `n=1,000`): Pairs coding (`l=256`), `q=5` MinHash LSH tables (`k=8`, `4` bands of width `2`), `200` queries (`ED <= 1`, recall `0.969`) |
| Section VII-B (Fig. 6(b), Table VIII) | `experiments/nfcorpus_ranking_ndcg.py` | Dataset C (BEIR NFCorpus, `n=3,633`): fuzzy recall (`0.971`) and human-judged `NDCG@k` ablation (`Unranked` vs. `TF-IDF` vs. `TF-IDF + WZS`) |

---

## 1. Compiling and Testing the Smart Contracts

### Option A: Foundry (Recommended)

1. Clone this repository, install [Foundry](https://book.getfoundry.sh/getting-started/installation), and initialize `forge-std`:
   ```bash
   git clone https://github.com/ETLVS-Research/ETLVS.git
   cd ETLVS
   forge install foundry-rs/forge-std --no-git
   ```
2. Compile and execute all security-invariant unit tests:
   ```bash
   forge test -vvv
   ```

The test suite (`test/ETLVS.t.sol`) validates:
- Unauthorized `storeVT()` overwrites revert (`onlyDO`).
- `registerSearch()` rejects invalid/forged `sigDO` and expired authorizations.
- Honest `verify()` pays `SERVICE_FEE = 0.002 ETH` to CS, releases `reservedStake` and `reservedFees`, and blocks replays.
- CS-signed truncated/corrupted proofs slash `PENALTY = 0.01 ETH` directly from CS's stake to DU.
- Malicious DU cannot forge an empty/malformed proof to falsely slash CS.
- CS cannot settle via `commitResponse()` without both a valid C-ES receipt (`sigCES`) and a passing `_checkPrefix()` proof.
- Up to `50` concurrent unsettled queries at `MIN_STAKE = 0.5 ETH` reserve funds cleanly and can all be slashed via `claimTimeout()` without insolvency reverts; the 51st concurrent request reverts with `"Low free stake"`.

### Option B: Remix IDE (Zero Local Setup)

1. Open [Remix IDE](https://remix.ethereum.org/).
2. Upload `contracts/PaymentContract.sol` and `contracts/VerificationContract.sol` into the same `contracts/` workspace folder.
3. Compile with **Solidity `0.8.20`** (optimization enabled, `200` runs).
4. Deploy `PaymentContract(ownerDO, serverCS)`, deploy `VerificationContract(ownerDO, serverCS, edgeCES, address(PaymentContract))`, and call `PaymentContract.setVerContract(address(VerificationContract))` from `ownerDO`.

---

## 2. Reproducing Keyword-Level Fuzzy Recall (Dataset B: Enron)

1. Install Python 3.9+ and `nltk` (with `stopwords` corpus):
   ```bash
   pip install nltk
   python -c "import nltk; nltk.download('stopwords')"
   ```
2. Download and extract the public [CMU Enron Email Dataset](https://www.cs.cmu.edu/~enron/) to obtain `maildir/`.
3. Run the evaluation script:
   ```bash
   python experiments/enron_fuzzy_recall.py /path/to/enron_mail_20150507/maildir
   ```

With the fixed random seed (`20251125`) and protocol parameters (`l=256`, `q=5`, `k=8`, `4` bands of width `2`, `1,000` emails, `200` queries), the script reproduces the keyword-level fuzzy recall (`0.969`) reported in Section VII-B and Table VIII.

---

## 3. Reproducing Human-Judged Ranking Quality (`NDCG@k`) and Fuzzy Recall (Dataset C: NFCorpus)

Run the standalone NFCorpus evaluation script (which automatically downloads and caches the public 2.3 MB BEIR NFCorpus archive when `--download` is passed):

```bash
python experiments/nfcorpus_ranking_ndcg.py --download
```

This reproduces all Dataset C numbers reported in Section VII-B, Fig. 6(b), and Table VIII (`n = 3,633` biomedical documents, `0.971` keyword-level fuzzy recall at `ED <= 1`, and human-judged `NDCG@5..25` across `Unranked`, `TF-IDF Only`, and `ETLVS TF-IDF + WZS` on both the full `526`-query human-judged pool and the official `46`-query `test.tsv` split).

---

## Scope Notes

- On-chain verification (`VerificationContract._checkPrefix()`) authenticates ciphertext-digest integrity, prefix completeness, and owner-committed ranking order over the CS-selected, request-bound keyword column (`kwId`). Off-chain LSH candidate selection over the encrypted fuzzy index is not re-executed on chain.
- Gas costs reported in Table IX of the manuscript were measured on the Ethereum Sepolia testnet at an illustrative `20 Gwei` Gas price and `1 ETH = $1,600`.

---

## License

Released under the [MIT License](LICENSE).
