import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from web_app import ranked_sample, render_page

def test_sample_ranked_and_labelled():
    ranked, label = ranked_sample()
    assert ranked and "SAMPLE" in label
    assert ranked[0]["score"] >= ranked[-1]["score"]

def test_page_says_demo():
    page = render_page()
    assert "Demo" in page and "CVE-" in page
