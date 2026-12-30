# PhishGuard

AI-powered phishing and scam detection with a blockchain-backed threat registry.

## Structure

| Folder | Purpose |
|---|---|
| `backend/` | FastAPI app: feature extraction, model loading, API |
| `ml/` | Training scripts and saved models |
| `contracts/` | Solidity smart contract and Hardhat config |
| `frontend/` | React app (added later) |
| `data/` | Datasets (not committed) |

## Quick start (Mac)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt
cd backend
python -m pytest
python -m uvicorn app.main:app --reload
```

Open http://127.0.0.1:8000/docs and try `POST /analyze/url`.

## Train the models (run from the project folder)

Put the datasets in `data/` as `phiusiil.csv`, `kaggle.csv` and `sms.tsv`.

```bash
python ml/prepare_data.py --phiusiil data/phiusiil.csv --kaggle data/kaggle.csv
python ml/train_url_model.py --data data/urls.csv
python ml/train_message_model.py --data data/sms.tsv
```

PhiUSIIL labels legitimate links 1 and phishing 0. `prepare_data.py` flips them so 1 always means phishing.
Until a URL model exists, the API uses a simple rule-based score. Restart the API after training.

## Smart contract

```bash
cd contracts
npm install
npx hardhat test
```

Only hashes and verdicts go on-chain. Never store private emails or SMS on the chain.

## Progress

- [ ] Block 0: tools and GitHub
- [ ] Block 1: URL features
- [ ] Block 2: URL model
- [ ] Block 3: API
- [ ] Block 4: message model
- [ ] Block 5: explanations
- [ ] Block 6: smart contract
- [ ] Block 7: connect API to the contract
- [ ] Block 8: website
- [ ] Block 9: community votes and evidence
- [ ] Block 10: deploy and report
