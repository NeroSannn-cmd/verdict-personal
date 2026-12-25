"""End-to-end verdict-accuracy eval for the Researcher tier.

This package is the *behavioural* counterpart to the unit suite. The unit tests
prove each extractor and the LLM-chain plumbing in isolation with mocked models;
this package proves the thing that actually matters to a malware-analysis
product: **when the full Researcher pipeline labels a sample, how often is it
right — and how often does it call a malicious sample "clean"?**

Layout:
  * ``harness.py`` — drives a raw sample through the real pipeline (detect →
    extractors → LOLBAS/descriptors/known-good → ``run_analyze_chain``) and
    scores a batch into a confusion matrix + precision/recall + false-clean rate.
  * ``corpus.py``  — the labeled sample corpus (synthetic-first; each case
    carries a ground-truth disposition + the labels we accept as correct).
  * ``test_verdict_corpus.py`` — the opt-in pytest runner (one real LLM chain
    per case, ~$0.01–0.03 each; skipped unless ``RUN_EVAL_TESTS=1``).
"""
