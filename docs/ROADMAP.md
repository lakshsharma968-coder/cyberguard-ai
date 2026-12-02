# Suggested future improvements

**Detection quality**
- Replace or complement the keyword rules with a trained classifier (e.g. TF-IDF + logistic regression on a labelled phishing/SMS dataset) and report precision/recall in the README.
- Multilingual rules (Hindi/Hinglish scam wording) and homoglyph/look-alike domain detection.
- Header analysis for pasted emails (SPF/DKIM/DMARC results, Reply-To mismatch).

**Product**
- User accounts with a persistent Risk Profile and learning paths.
- Live Threat Intelligence page from CISA KEV and CERT-In advisories (cached, with timestamps).
- Report export (PDF) of an incident analysis.
- Browser extension to analyze the highlighted text.

**AI**
- Retrieval over NIST SP 800-61, CyBOK and the KEV catalog so the LLM cites document sections (the long-context approach explored in the Gemini notebook).
- Evaluation set to measure hallucination: questions whose answer must be "not in the provided data".
- Prompt-injection test suite for the chat endpoint.

**Engineering**
- Real auth, per-user rate limits, Redis-backed limiter, HTTPS and a CSP header.
- CI (GitHub Actions) running `pytest` and a headless-browser smoke test.
- Containerized deployment and a public demo.

**Research tie-ins** (from the 2022-23 AI-in-cybersecurity report): adversarial robustness of the classifier, explainability metrics for the indicators shown, and privacy-preserving LLM usage.
