"""Run the page script under Node with a small stand-in for the browser.

``node --check`` only parses. It did not catch a runtime error that broke
every live result (review of PR 23: assignment to a constant inside
setWarnings). These tests execute the functions the page calls on a response.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

WEB = Path(__file__).resolve().parents[1] / "web"
NODE = shutil.which("node")

HARNESS = r"""
const fs = require("fs");
const vm = require("vm");
function el(tag) {
  const node = {
    tag, children: [], className: "", hidden: false, dataset: {}, value: "", _text: "",
    get textContent() { return this._text + this.children.map((c) => (typeof c === "string" ? c : c.textContent)).join(""); },
    set textContent(v) { this._text = String(v); this.children = []; },
    append(...items) { this.children.push(...items); },
    after(item) { (this.parent || this).children.push(item); },
    replaceChildren(...items) { this._text = ""; this.children = items; },
    addEventListener() {}, setAttribute() {}, focus() {}, classList: { add() {}, remove() {}, toggle() {} },
  };
  return node;
}
const byId = {};
const document = {
  getElementById(id) { return byId[id] || (byId[id] = el("#" + id)); },
  createElement(tag) { return el(tag); },
  querySelectorAll() { return []; },
  querySelector() { return el("q"); },
};
const context = { document, window: {}, console, fetch: () => { throw new Error("no network in tests"); }, URL, location: { hostname: "localhost" } };
context.window = context; context.globalThis = context;
vm.createContext(context);
vm.runInContext(fs.readFileSync(process.argv[2], "utf8"), context, { filename: "app.js" });
const input = JSON.parse(process.argv[3]);
const out = {};
try {
  vm.runInContext("setWarnings(" + JSON.stringify(input.warnings) + ", " + JSON.stringify(input.body) + ")", context);
  out.warnings = byId["warnings"] ? byId["warnings"].textContent : "";
  out.warningsChildren = byId["warnings"] ? byId["warnings"].children.map((c) => c.tag) : [];
  if (input.receipt) {
    vm.runInContext("setReceipt(" + JSON.stringify(input.receipt) + ")", context);
    out.receipt = byId["receipt-fields"].textContent;
  }
  out.display = vm.runInContext("displayValue(null)", context);
} catch (err) {
  out.error = String(err && err.stack || err);
}
process.stdout.write(JSON.stringify(out));
"""


def _run(tmp_path, **inputs):
    harness = tmp_path / "harness.js"
    harness.write_text(HARNESS)
    done = subprocess.run([NODE, str(harness), str(WEB / "app.js"), json.dumps(inputs)],
                          capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


pytestmark = pytest.mark.skipif(NODE is None, reason="node is not installed")

RECEIPT = {"claim": "Smart Money is accumulating this token.", "verdict": "NO_CLEAR_SIGNAL", "support_strength": 0,
           "challenge_strength": 14, "data_quality": 90, "observed_at": "2026-11-22T21:46:40Z",
           "observation_count": 25, "support_observation_count": 1, "challenge_observation_count": 5,
           "chain": "base", "token_symbol": "AERO", "token_address": "0x94", "tgm_timeframe": "7d",
           "receipt_id": "spr_test", "evidence_fingerprint": "ab" * 16, "attribution": "Powered by Nansen"}


def test_a_live_response_with_warnings_renders_without_error(tmp_path):
    """Every live response carries warnings. This is the case that threw."""
    out = _run(tmp_path, warnings=["TGM_EXCHANGE_WALLET_COUNT_ALWAYS_ZERO", "NETFLOW_ZERO_7D"],
               body={"support_case": [], "challenge_case": []}, receipt=RECEIPT)
    assert "error" not in out, out.get("error")
    assert "Technical details" in out["warnings"] and "NETFLOW_ZERO_7D" in out["warnings"]
    assert "NO_CLEAR_SIGNAL" in out["receipt"] and "background data neither side used" in out["receipt"]


@pytest.mark.parametrize("warnings", [[], None, ["", ""]])
def test_no_warnings_shows_no_technical_details(tmp_path, warnings):
    out = _run(tmp_path, warnings=warnings, body={})
    assert "error" not in out, out.get("error")
    assert out["warnings"] == "" and out["warningsChildren"] == []


def test_empty_values_do_not_look_like_loading(tmp_path):
    out = _run(tmp_path, warnings=[], body={})
    assert out["display"] == "n/a"
    page = (WEB / "index.html").read_text(encoding="utf-8")
    script = (WEB / "app.js").read_text(encoding="utf-8")
    for text in (page, script):
        assert chr(0x2014) not in text and chr(0x2013) not in text and "&mdash;" not in text and "&ndash;" not in text
    assert ">...<" not in page and "passed the quality check" in page and "too thin to judge" in page


SGTB_CSS = """/* The Singulant top bar. First-party markup and styles, no scripts, no remote assets. The same bar runs on every Singulant project site. */
.sgtb{box-sizing:border-box;background:#07100a;border-bottom:1px solid rgba(0,235,132,.22);color:#e7f2ec;font:13px/1 system-ui,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;letter-spacing:0}
.sgtb *{box-sizing:border-box}
.sgtb .sgtb-in{display:flex;align-items:center;justify-content:space-between;gap:12px;max-width:1240px;height:41px;margin:0 auto;padding:0 20px}
.sgtb .sgtb-brand{color:#fff;font-size:14px;font-weight:650;line-height:1;text-decoration:none;white-space:nowrap;padding:6px 0;background:none}
.sgtb .sgtb-brand:hover{color:#fff;background:none}
.sgtb .sgtb-s{color:#00eb84}
.sgtb .sgtb-links{display:flex;flex-wrap:nowrap;align-items:center;gap:2px;min-width:0;margin:0;padding:0;overflow-x:auto;scrollbar-width:none}
.sgtb .sgtb-links::-webkit-scrollbar{display:none}
.sgtb .sgtb-links a{display:inline-flex;align-items:center;height:28px;padding:0 10px;border:1px solid transparent;border-radius:999px;background:none;color:#c5d5cb;font-size:13px;line-height:1;text-decoration:none;white-space:nowrap}
.sgtb .sgtb-links a:hover{color:#fff;background:rgba(255,255,255,.07)}
.sgtb .sgtb-links a:focus-visible,.sgtb .sgtb-brand:focus-visible{outline:2px solid #00eb84;outline-offset:-2px}
.sgtb .sgtb-links a[aria-current="page"]{color:#00eb84;background:rgba(0,235,132,.12);border-color:rgba(0,235,132,.45)}
@media (max-width:700px){
  .sgtb .sgtb-in{flex-direction:column;align-items:stretch;justify-content:flex-start;gap:0;height:auto;padding:3px 8px 6px}
  .sgtb .sgtb-brand{padding:6px 4px 5px}
  .sgtb .sgtb-links{flex-wrap:wrap;gap:0;overflow:visible}
  .sgtb .sgtb-links a{height:26px;padding:0 4px;font-size:11.5px}
}
@media print{.sgtb{display:none}}
"""


def test_singulant_top_bar_links_the_project_family():
    """Shared .sgtb bar sits flush above the page and marks Proof as current."""
    page = (WEB / "index.html").read_text(encoding="utf-8")
    styles = (WEB / "styles.css").read_text(encoding="utf-8")
    for text in (page, styles):
        assert chr(0x2014) not in text and chr(0x2013) not in text
        assert "&" + "mdash;" not in text and "&" + "ndash;" not in text
    body = page.split("<body>", 1)[1]
    assert body.lstrip().startswith('<div class="sgtb" data-singulant-top-bar>')
    bar = page.index('<div class="sgtb" data-singulant-top-bar>')
    assert bar < page.index('<div class="grain"')
    assert bar < page.index('<header class="masthead">')
    assert 'class="sgtb-brand" href="https://www.thesingulant.ai/" translate="no">The <span class="sgtb-s">S</span>ingulant</a>' in page
    assert '<nav class="sgtb-links" aria-label="The Singulant sites">' in page
    labels = (
        ('<a href="https://www.thesingulant.ai/">thesingulant.ai</a>', "thesingulant.ai"),
        ('<a href="https://www.thesingulant.ai/talk/">Talk</a>', "Talk"),
        ('<a href="https://www.thesingulant.ai/proof/" aria-current="page">Proof</a>', "Proof"),
        ('<a href="https://names.thesingulant.ai/">Name Desk</a>', "Name Desk"),
        ('<a href="https://singulant.tech/rulebook/">Rulebook</a>', "Rulebook"),
        ('<a href="https://www.thesingulant.ai/cycle-index/">Cycle Index</a>', "Cycle Index"),
    )
    cursor = bar
    for snippet, _label in labels:
        found = page.index(snippet, cursor)
        assert found > cursor
        cursor = found
    assert page.count('aria-current="page"') == 1
    for gone in ("singulant-bar", "singulant-brand", "singulant-links"):
        assert gone not in page and gone not in styles
    assert SGTB_CSS in styles
    assert "position:sticky" not in styles
    assert "html,\nbody {\n  margin: 0;\n" in styles
    width_selector = styles.split("width: min(1120px", 1)[0].split("}")[-1]
    assert ".sgtb" not in width_selector
    assert ".masthead" in width_selector and "main" in width_selector and "footer" in width_selector
    for line in styles.splitlines():
        probe = line.strip()
        if probe.startswith(".sgtb") or probe.startswith("@") or probe.startswith("/*") or probe.startswith("*"):
            continue
        assert not probe.startswith("a ") and not probe.startswith("a{") and not probe.startswith("a,") and not probe.startswith("a:")
        assert not probe.startswith("nav ") and not probe.startswith("nav{") and not probe.startswith("nav,") and not probe.startswith("nav:")
        assert "body a" not in probe and "body nav" not in probe


def test_start_here_guidance_and_anomaly_note_are_on_the_page():
    page = (WEB / "index.html").read_text(encoding="utf-8")
    styles = (WEB / "styles.css").read_text(encoding="utf-8")
    script = (WEB / "app.js").read_text(encoding="utf-8")
    for text in (page, styles, script):
        assert chr(0x2014) not in text and chr(0x2013) not in text
        assert "&mdash;" not in text and "&ndash;" not in text
    assert "Start here" in page
    assert "Enter a token symbol or contract address in the asset field" in page
    assert 'placeholder="Token symbol or contract address"' in page
    assert 'id="asset-hint"' in page
    assert 'aria-describedby="asset-hint"' in page
    assert "            Asset\n" in page
    assert 'id="token"' in page
    assert "Or pick a preset ticker" in page
    assert page.index('class="start-here"') < page.index('id="verify-form"')
    assert page.index('id="verify-form"') < page.index('id="presets"')
    assert "Observed data anomaly" in page
    assert "Circular swaps can inflate Smart Money USD inflows" in page
    for token in ("GREEN", "GULD", "GIVE", "CDXR", "RALLY", "GROW", "ELEVATE", "ELMT", "WIN"):
        assert token in page
    assert "December 2026" in page
    assert "Uniswap V4" in page
    assert "$0.000048" in page
    assert "under $10k in WETH liquidity" in page
    assert "about 50,000 GREEN" in page
    assert "$0.023" in page
    assert "$1,000 to $1,500" in page
    assert "nearly 500 times the WETH price" in page
    assert "$1 to $5" in page
    assert "Raw Smart Money netflow numbers can mislead" in page
    assert "resolveAssetInput" in script
    assert "Enter a token symbol or contract address to open the hearing." in script


def test_preset_tickers_resolve_to_contract_addresses(tmp_path):
    harness = tmp_path / "resolve.js"
    harness.write_text(
        r"""
const fs = require("fs");
const vm = require("vm");
function el(tag) {
  return {
    tag, children: [], className: "", hidden: false, dataset: {}, value: "", _text: "",
    get textContent() { return this._text; },
    set textContent(v) { this._text = String(v); },
    append() {}, after() {}, replaceChildren() {}, addEventListener() {}, setAttribute() {}, focus() {},
    classList: { add() {}, remove() {}, toggle() {} },
  };
}
function presetButton(label, chain, token) {
  const node = el("button");
  node.textContent = label;
  node.dataset = { chain, token };
  return node;
}
const presets = [
  presetButton("UNI", "ethereum", "0xuni"),
  presetButton("GREEN", "ethereum", "0xgreen"),
  presetButton("BNB (wrapped)", "bnb", "0xbnb"),
];
const byId = {};
const document = {
  getElementById(id) { return byId[id] || (byId[id] = el("#" + id)); },
  createElement(tag) { return el(tag); },
  querySelectorAll(sel) { return sel === "#presets button" ? presets : []; },
  querySelector() { return el("q"); },
};
const context = { document, window: {}, console, fetch: () => { throw new Error("no network in tests"); }, URL, location: { hostname: "localhost" } };
context.window = context; context.globalThis = context;
vm.createContext(context);
vm.runInContext(fs.readFileSync(process.argv[2], "utf8"), context, { filename: "app.js" });
const out = {
  uni: vm.runInContext('resolveAssetInput("uni", "base")', context),
  green: vm.runInContext('resolveAssetInput("GREEN", "base")', context),
  bnb: vm.runInContext('resolveAssetInput("BNB", "ethereum")', context),
  addr: vm.runInContext('resolveAssetInput("0x940181a94A35A4569E4529A3CDfB74e38FD98631", "base")', context),
  empty: vm.runInContext('resolveAssetInput("  ", "base")', context),
  unknown: vm.runInContext('resolveAssetInput("NOTATOKEN", "base")', context),
};
process.stdout.write(JSON.stringify(out));
"""
    )
    done = subprocess.run(
        [NODE, str(harness), str(WEB / "app.js")],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr
    out = json.loads(done.stdout)
    assert out["uni"] == {"ok": True, "chain": "ethereum", "token": "0xuni"}
    assert out["green"] == {"ok": True, "chain": "ethereum", "token": "0xgreen"}
    assert out["bnb"] == {"ok": True, "chain": "bnb", "token": "0xbnb"}
    assert out["addr"]["ok"] is True and out["addr"]["chain"] == "base"
    assert out["empty"]["ok"] is False
    assert "token symbol or contract address" in out["empty"]["error"]
    assert out["unknown"]["ok"] is False
    assert "preset ticker" in out["unknown"]["error"]


def test_cache_stamp_matches_the_files(tmp_path):
    import hashlib
    import re
    stamp = hashlib.sha256((WEB / "app.js").read_bytes() + (WEB / "styles.css").read_bytes()).hexdigest()[:12]
    page = (WEB / "index.html").read_text(encoding="utf-8")
    assert set(re.findall(r"\?v=([0-9a-f]+)", page)) == {stamp}
