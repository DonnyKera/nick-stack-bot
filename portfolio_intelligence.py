# -*- coding: utf-8 -*-
"""
Nick Stack — Portfolio Intelligence Layer
==========================================
Read-only market analysis. NEVER executes trades. Produces intelligence_report.md
with signal-weighted recommendations that require manual approval.

Data sources (all free):
  - Coinbase Advanced Trade API   (live prices, portfolio, candles)      -- uses config.json creds
  - https://api.alternative.me/fng/                                      -- Fear & Greed Index
  - https://api.coingecko.com/api/v3/                                    -- BTC dominance, top-20 market data

Run on demand:   python3 portfolio_intelligence.py
Scheduled:       Sundays 7:00 AM local time (see schedule_intelligence.ps1 / crontab)
"""
import csv
import json
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import requests

# Reuse the existing, already-authenticated Coinbase client and helpers —
# importing does NOT start the bot loop (guarded by __main__).
from nick_stack_bot import (
    CoinbaseClient, load_config, get_mid_price, get_all_balances,
    get_portfolio_value_usd, fetch_btc_200wk_ma,
)

BASE_DIR = Path(__file__).parent
REPORT_FILE = BASE_DIR / "intelligence_report.md"
TAX_LOG = BASE_DIR / "tax_log.csv"
BOT_LOG = BASE_DIR / "nick_stack_log.txt"

# Candidate locations/names for the Robinhood equities bot's own log + config.
# We NEVER import robin_stocks or call Robinhood here — log files only.
ROBINHOOD_LOG_CANDIDATES = [
    BASE_DIR.parent / "equity_stack_bot" / "equity_stack_log.txt",
    BASE_DIR.parent / "robinhood_bot" / "robinhood_bot_log.txt",
    BASE_DIR / "equity_stack_log.txt",
    BASE_DIR / "robinhood_bot_log.txt",
    BASE_DIR / "robinhood_log.txt",
]
ROBINHOOD_CONFIG_CANDIDATES = [
    BASE_DIR.parent / "equity_stack_bot" / "config.json",
    BASE_DIR.parent / "robinhood_bot" / "config.json",
    BASE_DIR / "equity_stack_bot_config.json",
]

# Matches lines like: "Portfolio $267.53 | Cash $69.85 | SPY 0.0000 QQQ 0.0000 ASML 0.0000"
ROBINHOOD_PORTFOLIO_LINE = re.compile(r"Portfolio\s*\$([0-9,]+\.?\d*)\s*\|\s*Cash")

NOTES = []  # collects "data source unavailable" notes so the report stays honest


def note(msg):
    NOTES.append(msg)
    print(f"[NOTE] {msg}")


def safe(fn, *args, label="", **kwargs):
    try:
        return fn(*args, **kwargs)
    except Exception as e:
        note(f"{label or fn.__name__} unavailable: {e}")
        return None


# ─────────────────────────────────────────────────────────────────────────
# Data sources
# ─────────────────────────────────────────────────────────────────────────

def fetch_fear_greed():
    r = requests.get("https://api.alternative.me/fng/?limit=1", timeout=10)
    r.raise_for_status()
    d = r.json()["data"][0]
    return {"value": int(d["value"]), "label": d["value_classification"]}


def fetch_btc_dominance():
    r = requests.get("https://api.coingecko.com/api/v3/global", timeout=10)
    r.raise_for_status()
    return float(r.json()["data"]["market_cap_percentage"]["btc"])


def fetch_daily_closes(client, product_id, days):
    end = int(time.time())
    start = end - days * 86400
    resp = client.get_candles(product_id, start, end, "ONE_DAY")
    candles = resp.get("candles", [])
    closes = [float(c["close"]) for c in sorted(candles, key=lambda x: int(x["start"]))]
    return closes


def compute_rsi(closes, period=14):
    if len(closes) < period + 1:
        return None
    gains, losses = [], []
    for i in range(1, len(closes)):
        delta = closes[i] - closes[i - 1]
        gains.append(max(delta, 0))
        losses.append(max(-delta, 0))
    avg_gain = sum(gains[-period:]) / period
    avg_loss = sum(losses[-period:]) / period
    if avg_loss == 0:
        return 100.0
    rs = avg_gain / avg_loss
    return 100 - (100 / (1 + rs))


def fetch_top20_market_data():
    """CoinGecko /coins/markets — top 20 by market cap with 24h/30d/200d change."""
    url = (
        "https://api.coingecko.com/api/v3/coins/markets"
        "?vs_currency=usd&order=market_cap_desc&per_page=20&page=1"
        "&price_change_percentage=24h,30d,200d&sparkline=true"
    )
    r = requests.get(url, timeout=15)
    r.raise_for_status()
    return r.json()


def rsi_from_sparkline(prices_7d_hourly):
    """Approximate RSI-14 using the 7-day hourly sparkline CoinGecko provides
    for free. Not as accurate as true daily RSI-14, but good enough for the
    watchlist screen — flagged as approximate in the report."""
    if not prices_7d_hourly or len(prices_7d_hourly) < 15:
        return None
    return compute_rsi(prices_7d_hourly, period=14)


# ─────────────────────────────────────────────────────────────────────────
# Local file readers
# ─────────────────────────────────────────────────────────────────────────

def read_recent_tax_events(days=7):
    if not TAX_LOG.exists():
        return []
    cutoff = datetime.now(timezone.utc).timestamp() - days * 86400
    rows = []
    with open(TAX_LOG, encoding="utf-8") as f:
        for row in csv.DictReader(f):
            try:
                ts = datetime.strptime(row["Date"], "%Y-%m-%d %H:%M:%S UTC").replace(tzinfo=timezone.utc)
                if ts.timestamp() >= cutoff:
                    rows.append(row)
            except Exception:
                continue
    return rows


def read_recent_log_tail(n_lines=300):
    if not BOT_LOG.exists():
        return []
    with open(BOT_LOG, encoding="utf-8", errors="ignore") as f:
        lines = f.readlines()
    return lines[-n_lines:]


def read_robinhood_snapshot():
    """
    Read-only: find the Robinhood equities bot's own log file (and, if present,
    its config.json for starting capital) and extract the most recent reported
    portfolio value. Never imports robin_stocks or calls the Robinhood API.

    Returns a dict {current_usd, starting_usd, pct_gain, log_path} or None if
    no Robinhood log file could be found.
    """
    log_path = next((p for p in ROBINHOOD_LOG_CANDIDATES if p.exists()), None)
    if not log_path:
        return None

    try:
        with open(log_path, encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
    except Exception as e:
        note(f"Found Robinhood log at {log_path} but could not read it: {e}")
        return None

    current_usd = None
    for line in reversed(lines[-2000:]):
        m = ROBINHOOD_PORTFOLIO_LINE.search(line)
        if m:
            current_usd = float(m.group(1).replace(",", ""))
            break

    if current_usd is None:
        note(f"Robinhood log found at {log_path} but no portfolio-value line could be parsed yet")
        return None

    starting_usd = None
    cfg_path = next((p for p in ROBINHOOD_CONFIG_CANDIDATES if p.exists()), None)
    if cfg_path:
        try:
            rcfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            starting_usd = rcfg.get("portfolio", {}).get("starting_capital_usd")
        except Exception as e:
            note(f"Could not read Robinhood config at {cfg_path}: {e}")

    pct_gain = None
    if starting_usd:
        pct_gain = (current_usd - starting_usd) / starting_usd * 100

    return {
        "current_usd": current_usd,
        "starting_usd": starting_usd,
        "pct_gain": pct_gain,
        "log_path": str(log_path),
    }


# ─────────────────────────────────────────────────────────────────────────
# Signal engine
# ─────────────────────────────────────────────────────────────────────────

def sig(label):
    return {"BULLISH": 1, "NEUTRAL": 0, "BEARISH": -1, "BEARISH_MAJOR": -2}.get(label, 0)


def composite_label(score):
    if score > 60:
        return "Strong Bull — consider increasing position sizes"
    if score > 20:
        return "Mild Bull — hold, buy dips"
    if score > -20:
        return "Neutral — hold, no new buys"
    if score > -60:
        return "Mild Bear — tighten stops, increase USDC reserve"
    return "Strong Bear — reduce exposure, move to 50%+ USDC"


def build_report():
    cfg = load_config()
    client = CoinbaseClient(
        cfg["api"]["api_key"], cfg["api"]["api_secret"], cfg["api"]["portfolio_uuid"],
        dry_run=True,  # intelligence layer never trades regardless of bot's dry_run setting
    )

    # ── Live prices ──────────────────────────────────────────────────────
    prices = {}
    for sym, pid in [("BTC", "BTC-USD"), ("ETH", "ETH-USD"), ("SOL", "SOL-USD")]:
        p = safe(get_mid_price, client, pid, label=f"{sym} price")
        prices[sym] = p

    # ── Portfolio ────────────────────────────────────────────────────────
    balances = safe(get_all_balances, client, label="portfolio balances") or {}
    total_usd = None
    if balances and all(prices.values()):
        total_usd = safe(get_portfolio_value_usd, client, balances, prices, label="portfolio total")

    # ── Fear & Greed ─────────────────────────────────────────────────────
    fng = safe(fetch_fear_greed, label="Fear & Greed Index")

    # ── BTC dominance ────────────────────────────────────────────────────
    dominance = safe(fetch_btc_dominance, label="BTC dominance (CoinGecko)")

    # ── 200-week MA ──────────────────────────────────────────────────────
    ma200wk = safe(fetch_btc_200wk_ma, client, label="BTC 200-week MA")

    # ── Daily closes for RSI / 50-day MA / 7-day avg ────────────────────
    btc_closes = safe(fetch_daily_closes, client, "BTC-USD", 60, label="BTC daily closes") or []
    eth_closes = safe(fetch_daily_closes, client, "ETH-USD", 60, label="ETH daily closes") or []
    sol_closes = safe(fetch_daily_closes, client, "SOL-USD", 60, label="SOL daily closes") or []

    rsi = {
        "BTC": compute_rsi(btc_closes) if btc_closes else None,
        "ETH": compute_rsi(eth_closes) if eth_closes else None,
        "SOL": compute_rsi(sol_closes) if sol_closes else None,
    }
    ma50_btc = sum(btc_closes[-50:]) / len(btc_closes[-50:]) if len(btc_closes) >= 50 else None
    avg7_btc = sum(btc_closes[-7:]) / len(btc_closes[-7:]) if len(btc_closes) >= 7 else None

    # ETH/BTC ratio trend (rising = rotate to ETH, falling = rotate to BTC)
    ethbtc_trend = None
    if len(btc_closes) >= 14 and len(eth_closes) >= 14:
        ratio_now = eth_closes[-1] / btc_closes[-1]
        ratio_then = eth_closes[-14] / btc_closes[-14]
        ethbtc_trend = "RISING" if ratio_now > ratio_then else "FALLING"

    # ── Halving cycle ────────────────────────────────────────────────────
    last_halving = datetime(2024, 4, 20, tzinfo=timezone.utc)
    months_since_halving = (datetime.now(timezone.utc) - last_halving).days / 30.44

    # ── Recent activity ──────────────────────────────────────────────────
    recent_trades = read_recent_tax_events(7)
    log_tail = read_recent_log_tail(300)

    # ── Top-20 watchlist ─────────────────────────────────────────────────
    watchlist = []
    top20 = safe(fetch_top20_market_data, label="CoinGecko top-20 market data") or []
    for coin in top20:
        try:
            change_30d = coin.get("price_change_percentage_30d_in_currency")
            sparkline = (coin.get("sparkline_in_7d") or {}).get("price")
            rsi_approx = rsi_from_sparkline(sparkline)
            reasons = []
            if rsi_approx is not None and rsi_approx < 35:
                reasons.append(f"RSI~{rsi_approx:.0f} (oversold)")
            if change_30d is not None and change_30d < -20:
                reasons.append(f"{change_30d:.0f}% in 30d (down sharply)")
            if change_30d is not None and change_30d > 50:
                reasons.append(f"{change_30d:.0f}% in 30d (momentum)")
            if reasons:
                watchlist.append(f"{coin['symbol'].upper()} — " + ", ".join(reasons))
        except Exception:
            continue
    if not top20:
        note("Top-20 watchlist skipped — CoinGecko market data unavailable")

    # ── Signal scoring ───────────────────────────────────────────────────
    short_signals = []
    if rsi["BTC"] is not None:
        short_signals.append("BULLISH" if rsi["BTC"] < 30 else "BEARISH" if rsi["BTC"] > 70 else "NEUTRAL")
    if fng is not None:
        v = fng["value"]
        short_signals.append("BULLISH" if v < 20 else "BEARISH" if v > 80 else "NEUTRAL")
    if avg7_btc is not None and prices.get("BTC"):
        short_signals.append("BULLISH" if prices["BTC"] > avg7_btc else "BEARISH")
    short_score = (sum(sig(s) for s in short_signals) / len(short_signals) * 100) if short_signals else 0

    mid_signals = []
    if ma50_btc is not None and prices.get("BTC"):
        mid_signals.append("BULLISH" if prices["BTC"] > ma50_btc else "BEARISH")
    if dominance is not None:
        mid_signals.append("BEARISH" if dominance > 60 else "BULLISH" if dominance < 50 else "NEUTRAL")
    drift_flag = False
    if total_usd and balances:
        for asset, target in [("BTC", 0.36), ("ETH", 0.24), ("SOL", 0.10)]:
            cur = balances.get(asset, 0.0) * (prices.get(asset) or 0) / total_usd if total_usd else 0
            if abs(cur - target) > 0.05:
                drift_flag = True
    if drift_flag:
        mid_signals.append("BEARISH")
    mid_score = (sum(sig(s) for s in mid_signals) / len(mid_signals) * 100) if mid_signals else 0

    long_signals = []
    if ma200wk is not None and prices.get("BTC"):
        long_signals.append("BEARISH_MAJOR" if prices["BTC"] < ma200wk else "BULLISH")
    # past the historical 12-18mo post-halving peak window -> treat as caution, not bearish-major
    long_signals.append("BEARISH" if months_since_halving > 18 else "BULLISH")
    long_score = (sum(sig(s) for s in long_signals) / len(long_signals) * 100) if long_signals else 0
    long_score = max(-100, min(100, long_score))

    composite = short_score * 0.20 + mid_score * 0.30 + long_score * 0.50
    composite = max(-100, min(100, composite))

    # ── Recommendations ──────────────────────────────────────────────────
    def recommend(asset, target_pct):
        if not (total_usd and prices.get(asset)):
            return f"{asset}: HOLD — insufficient data for a recommendation"
        cur_val = balances.get(asset, 0.0) * prices[asset]
        cur_pct = cur_val / total_usd if total_usd else 0
        delta_usd = (target_pct - cur_pct) * total_usd
        if composite < -60:
            action, conf = "SELL", "MEDIUM"
            reasoning = "Composite signal is strongly bearish; consider trimming exposure and raising USDC reserve."
        elif abs(cur_pct - target_pct) > 0.05:
            action = "BUY" if delta_usd > 0 else "SELL"
            conf = "MEDIUM"
            reasoning = f"Allocation has drifted {abs(cur_pct-target_pct)*100:.1f} pts from target — rebalance signal."
        elif composite > 60:
            action, conf = "BUY", "LOW"
            reasoning = "Composite signal is strongly bullish; dip-buying within existing rules is reasonable."
        else:
            action, conf = "HOLD", "MEDIUM"
            reasoning = "No strong signal in either direction — stick to existing automated rules."
        return (
            f"{asset}: current {cur_pct*100:.1f}% vs target {target_pct*100:.0f}% — "
            f"{action} (~${abs(delta_usd):,.0f}) — confidence {conf}\n"
            f"  {reasoning}"
        )

    btc_rec = recommend("BTC", 0.36)
    eth_rec = recommend("ETH", 0.24)
    sol_rec = recommend("SOL", 0.10)
    usdc_target = 0.30
    usdc_cur = (balances.get("USDC", 0.0) / total_usd) if total_usd else None
    usdc_rec = (
        f"USDC Reserve: current {usdc_cur*100:.1f}% vs target {usdc_target*100:.0f}% — "
        f"{'HOLD' if composite > -60 else 'INCREASE'} — confidence MEDIUM\n"
        f"  {'Reserve level is within normal operating range.' if composite > -60 else 'Bearish composite signal — consider raising reserve above the 30% baseline.'}"
        if usdc_cur is not None else "USDC Reserve: HOLD — insufficient data"
    )

    # ── Risk flags ───────────────────────────────────────────────────────
    risk_flags = []
    if ma200wk and prices.get("BTC"):
        dist = (prices["BTC"] - ma200wk) / ma200wk * 100
        if 0 < dist < 10:
            risk_flags.append(f"BTC is only {dist:.1f}% above its 200-week MA — close to triggering the buy-pause rule.")
    if rsi["BTC"] and rsi["BTC"] > 65:
        risk_flags.append(f"BTC RSI-14 at {rsi['BTC']:.0f} — approaching overbought (70).")
    if rsi["SOL"] and prices.get("SOL"):
        if prices["SOL"] < 110:
            risk_flags.append(f"SOL at ${prices['SOL']:.2f} — getting close to the $100 trailing-stop trigger.")
    if not risk_flags:
        risk_flags.append("No rules currently close to triggering.")

    # ── Suggested rule adjustments ───────────────────────────────────────
    suggestions = []
    if months_since_halving > 18:
        suggestions.append(
            "We are now past the historical 12-18 month post-halving peak window (peak window was "
            "roughly April-October 2025). Consider tightening take-profit ladder spacing or moving "
            "the next BTC take-profit level closer to current price."
        )
    if dominance is not None and dominance < 50:
        suggestions.append("BTC dominance below 50% — historically an 'alt season' signal; consider increasing the ETH/SOL allocation_pct modestly.")
    if not suggestions:
        suggestions.append("No rule changes suggested this week.")

    # ── Unified portfolio snapshot (crypto + equities) ──────────────────
    crypto_total = total_usd
    crypto_starting = cfg.get("portfolio", {}).get("starting_capital_usd")
    rh = read_robinhood_snapshot()

    # ── Render markdown ──────────────────────────────────────────────────
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    months_since_halving_str = f"{months_since_halving:.1f}"

    lines = []
    lines.append("=" * 60)
    lines.append("NICK STACK INTELLIGENCE REPORT")
    lines.append(f"Generated: {now}")
    lines.append("=" * 60)
    lines.append("")
    lines.append("TOTAL PORTFOLIO SNAPSHOT")
    if crypto_total is not None:
        lines.append(f"Crypto total (Coinbase): ${crypto_total:,.2f}")
    else:
        lines.append("Crypto total (Coinbase): unavailable")
    if rh is not None:
        lines.append(f"Equities total (Robinhood log: {rh['log_path']}): ${rh['current_usd']:,.2f}")
    else:
        lines.append("Equities data unavailable — no Robinhood bot log file found")
    if crypto_total is not None and rh is not None:
        combined_total = crypto_total + rh["current_usd"]
        lines.append(f"Combined total: ${combined_total:,.2f}")
        if crypto_starting and rh.get("starting_usd"):
            combined_start = crypto_starting + rh["starting_usd"]
            combined_pct = (combined_total - combined_start) / combined_start * 100
            lines.append(f"Combined % gain/loss since bot start: {combined_pct:+.1f}%")
        else:
            lines.append("Combined % gain/loss since bot start: unavailable (missing starting capital for one or both bots)")
        lines.append(f"Asset class allocation: {crypto_total/combined_total*100:.1f}% crypto / {rh['current_usd']/combined_total*100:.1f}% equities")
    elif crypto_total is not None:
        lines.append(f"Combined total: ${crypto_total:,.2f} (crypto only — equities unavailable)")
        if crypto_starting:
            crypto_pct = (crypto_total - crypto_starting) / crypto_starting * 100
            lines.append(f"Crypto % gain/loss since bot start: {crypto_pct:+.1f}% (equities not included)")
        lines.append("Asset class allocation: 100.0% crypto / 0.0% equities (equities unavailable)")
    else:
        lines.append("Combined total: unavailable")
    lines.append("")
    lines.append("MARKET SNAPSHOT")
    lines.append(f"BTC: ${prices.get('BTC') or 0:,.2f} | ETH: ${prices.get('ETH') or 0:,.2f} | SOL: ${prices.get('SOL') or 0:,.2f}")
    if fng:
        lines.append(f"Fear & Greed: {fng['value']} ({fng['label']})")
    else:
        lines.append("Fear & Greed: unavailable")
    lines.append(f"BTC Dominance: {dominance:.1f}%" if dominance is not None else "BTC Dominance: unavailable")
    lines.append(f"BTC RSI 14d: {rsi['BTC']:.1f}" if rsi["BTC"] is not None else "BTC RSI 14d: unavailable")
    lines.append(f"ETH RSI 14d: {rsi['ETH']:.1f}" if rsi["ETH"] is not None else "ETH RSI 14d: unavailable")
    lines.append(f"SOL RSI 14d: {rsi['SOL']:.1f}" if rsi["SOL"] is not None else "SOL RSI 14d: unavailable")
    lines.append(f"Months since halving: {months_since_halving_str}")
    lines.append("")
    lines.append(f"COMPOSITE SIGNAL: {composite:.0f} — {composite_label(composite)}")
    lines.append("")
    lines.append(f"SHORT-TERM OUTLOOK: {'/'.join(short_signals) if short_signals else 'unavailable'}")
    lines.append(f"Score {short_score:.0f}/100 weighted at 20%. Based on RSI, Fear & Greed, and 7-day BTC trend.")
    lines.append("")
    lines.append(f"MID-TERM OUTLOOK: {'/'.join(mid_signals) if mid_signals else 'unavailable'}")
    lines.append(f"Score {mid_score:.0f}/100 weighted at 30%. Based on 50-day MA, BTC dominance, and portfolio drift.")
    lines.append("")
    lines.append(f"LONG-TERM OUTLOOK: {'/'.join(long_signals) if long_signals else 'unavailable'}")
    lines.append(f"Score {long_score:.0f}/100 weighted at 50%. Based on 200-week MA and halving-cycle timing.")
    lines.append("")
    lines.append("PORTFOLIO RECOMMENDATIONS")
    lines.append(btc_rec)
    lines.append(eth_rec)
    lines.append(sol_rec)
    lines.append(usdc_rec)
    lines.append("")
    lines.append("WATCHLIST")
    if watchlist:
        lines.extend(f"  {w}" for w in watchlist)
    else:
        lines.append("  No assets currently flagged.")
    lines.append(f"  BTC dominance trend: {'rising' if dominance and dominance > 55 else 'flat/falling'}")
    lines.append("  SOL ETF momentum: manual input required (no free data source available)")
    lines.append("")
    lines.append("RISK FLAGS")
    lines.extend(f"  {r}" for r in risk_flags)
    lines.append("")
    lines.append("SUGGESTED RULE ADJUSTMENTS")
    lines.extend(f"  {s}" for s in suggestions)
    lines.append("")
    lines.append(f"Recent trades (7d): {len(recent_trades)} | Bot log lines reviewed: {len(log_tail)}")
    if NOTES:
        lines.append("")
        lines.append("DATA SOURCE NOTES")
        lines.extend(f"  - {n}" for n in NOTES)
    lines.append("")
    lines.append("DISCLAIMER: These are recommendations only. No trades will execute without manual approval.")
    lines.append("=" * 60)

    report = "\n".join(lines)
    REPORT_FILE.write_text(report, encoding="utf-8")
    print(report)
    return report


if __name__ == "__main__":
    build_report()
