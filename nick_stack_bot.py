# -*- coding: utf-8 -*-
"""
Nick Stack Bot
==============
Autonomous crypto trading bot for Coinbase Advanced Trade.

Strategy: The Nick Stack
  Layer 1 (60%) — Core BTC/ETH position, hold forever unless BTC < 200-wk MA
  Layer 2 (30%) — Dip buyer, USDC deployed in tranches on BTC drops
  Layer 3 (10%) — SOL with hard -30% stop loss

All parameters live in config.json. Set "dry_run": true to test without
real trades executing.

Run directly:   python nick_stack_bot.py
Run via cron:   see run_bot.sh
"""

import json
import logging
import math
import os
import smtplib
import sys
import time
import uuid
from datetime import datetime, timezone
from email.mime.text import MIMEText
from pathlib import Path
from typing import Optional

import base64

import jwt                          # PyJWT
import requests
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

# ─────────────────────────────────────────────────────────────────────────────
# Paths
# ─────────────────────────────────────────────────────────────────────────────
BASE_DIR    = Path(__file__).parent
CONFIG_FILE = BASE_DIR / "config.json"
STATE_FILE  = BASE_DIR / "nick_stack_state.json"
LOG_FILE    = BASE_DIR / "nick_stack_log.txt"
TAX_LOG     = BASE_DIR / "tax_log.csv"


# ─────────────────────────────────────────────────────────────────────────────
# Logging — writes to both nick_stack_log.txt and stdout
# ─────────────────────────────────────────────────────────────────────────────
def setup_logging():
    fmt = "%(asctime)s [%(levelname)-8s] %(message)s"
    datefmt = "%Y-%m-%d %H:%M:%S UTC"
    # Windows consoles default stdout to cp1252, which can't encode the box-drawing
    # and arrow characters used in some log lines (-> UnicodeEncodeError on every
    # such line). Force utf-8 with a safe fallback so logging never crashes a tick.
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    logging.basicConfig(
        level=logging.INFO,
        format=fmt,
        datefmt=datefmt,
        handlers=[
            logging.FileHandler(LOG_FILE, encoding="utf-8"),
            logging.StreamHandler(sys.stdout),
        ],
    )

setup_logging()
log = logging.getLogger("NickStack")


# ─────────────────────────────────────────────────────────────────────────────
# Config + State helpers
# ─────────────────────────────────────────────────────────────────────────────

def load_config() -> dict:
    if not CONFIG_FILE.exists():
        log.error("config.json not found at %s — cannot start.", CONFIG_FILE)
        sys.exit(1)
    with open(CONFIG_FILE, encoding="utf-8") as f:
        return json.load(f)


def load_state() -> dict:
    """
    Persistent state across restarts. Stores things like entry prices,
    which take-profit levels have already fired, open order IDs, etc.
    """
    defaults = {
        "initialized": False,
        "frozen": False,
        "last_rebalance_ts": 0,
        "btc_200wk_ma": None,
        "btc_200wk_ma_ts": 0,
        "btc_ath_since_start": None,
        "btc_24h_open": None,
        "btc_24h_open_ts": 0,
        # Layer 2
        "layer2_open_buys": [],
        "layer2_triggered_rule_ids": [],
        # Layer 3
        "layer3_entry_price_avg": None,
        "layer3_qty": 0.0,
        "layer3_trailing_stop_usd": None,   # absolute stop price, updated by trailing logic
        # Take-profit
        "take_profit_fired": [],
        # Pending orders
        "pending_limit_orders": [],
        # Initial setup
        "layer1_setup_done": False,
        "layer3_setup_done": False,
        # 200-week MA guard state
        "btc_below_ma": False,
        "btc_below_ma_alerted": False,
        # Deposit detection
        "last_known_usdc_balance": 0.0,
        # Weekly report
        "last_weekly_report_ts": 0,
        "last_weekly_portfolio_usd": None,
        "last_weekly_trades": [],
        "last_weekly_alerts": [],
        # Rolling activity log (Change 6/7) — pruned to last 14 days
        "trade_log": [],
        "alert_log": [],
        # Estimated cost basis per asset, fed by every buy (Change 7)
        "cost_basis": {},
        # Layer 2 sell-target reconciliation guard (Change 2)
        "layer2_sells_reconciled_v2": False,
    }
    if STATE_FILE.exists():
        with open(STATE_FILE, encoding="utf-8") as f:
            saved = json.load(f)
        # Merge: keep saved values, fill any new keys from defaults
        for k, v in defaults.items():
            saved.setdefault(k, v)
        return saved
    return defaults


def save_state(state: dict):
    with open(STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2, default=str)


# ─────────────────────────────────────────────────────────────────────────────
# Coinbase Advanced Trade API client
# CDP Ed25519 key authentication (portal.cdp.coinbase.com):
#   JWT Header:  { "alg": "EdDSA", "kid": <key_id>, "nonce": <hex> }
#   JWT Payload: { "sub": <key_id>, "iss": "cdp",
#                  "nbf": now, "exp": now+120,
#                  "uri": "METHOD api.coinbase.com/path" (no query string) }
# Secret from the portal is base64-encoded 64 bytes; first 32 = Ed25519 seed.
# ─────────────────────────────────────────────────────────────────────────────

class CoinbaseClient:
    BASE = "https://api.coinbase.com/api/v3/brokerage"

    def __init__(self, api_key: str, api_secret: str, portfolio_uuid: str, dry_run: bool = True):
        self.api_key        = api_key
        self.portfolio_uuid = portfolio_uuid
        self.dry_run        = dry_run

        # Ed25519 private key — first 32 bytes of the base64-decoded secret
        try:
            raw           = base64.b64decode(api_secret)
            self._ed_key  = Ed25519PrivateKey.from_private_bytes(raw[:32])
        except Exception as e:
            log.error("Failed to load Ed25519 key: %s", e)
            log.error("Check api.api_secret in config.json.")
            sys.exit(1)

    def _make_jwt(self, method: str, path: str) -> str:
        """
        Build a short-lived EdDSA JWT for a single API call.
        Coinbase requires the uri to use path only — no query string.
        """
        now      = int(time.time())
        uri_path = path.split("?")[0]   # strip query string from uri field
        payload  = {
            "sub": self.api_key,
            "iss": "cdp",
            "nbf": now,
            "exp": now + 120,
            "uri": f"{method.upper()} api.coinbase.com{uri_path}",
        }
        headers = {
            "alg":   "EdDSA",
            "kid":   self.api_key,
            "nonce": uuid.uuid4().hex,
        }
        return jwt.encode(payload, self._ed_key, algorithm="EdDSA", headers=headers)

    def _request(self, method: str, path: str, **kwargs) -> dict:
        """
        Make an authenticated request to the Coinbase Advanced Trade API.
        Retries once on 5xx errors. Returns parsed JSON.
        """
        url      = self.BASE + path
        jwt_path = "/api/v3/brokerage" + path
        headers  = {
            "Authorization": f"Bearer {self._make_jwt(method, jwt_path)}",
            "Content-Type":  "application/json",
        }

        for attempt in range(2):
            try:
                resp = requests.request(
                    method, url, headers=headers, timeout=15, **kwargs
                )
                if resp.status_code >= 500 and attempt == 0:
                    log.warning("5xx from Coinbase (%d), retrying in 5s…", resp.status_code)
                    time.sleep(5)
                    continue
                resp.raise_for_status()
                return resp.json()
            except requests.exceptions.ConnectionError:
                if attempt == 0:
                    log.warning("Connection error, retrying in 10s…")
                    time.sleep(10)
                    continue
                log.error("Coinbase API unreachable after retry.")
                raise
            except requests.exceptions.HTTPError as e:
                log.error("HTTP %d from Coinbase: %s", resp.status_code, resp.text[:200])
                raise
        return {}

    # ── Market data (no auth scope needed) ──────────────────────────────────

    def get_best_bid_ask(self, product_id: str) -> dict:
        return self._request("GET", f"/best_bid_ask?product_ids={product_id}")

    def get_candles(self, product_id: str, start: int, end: int, granularity: str) -> dict:
        return self._request(
            "GET",
            f"/products/{product_id}/candles"
            f"?start={start}&end={end}&granularity={granularity}",
        )

    def get_product(self, product_id: str) -> dict:
        return self._request("GET", f"/products/{product_id}")

    # ── Portfolio / account data ─────────────────────────────────────────────

    def get_portfolio_breakdown(self) -> dict:
        """Return full breakdown of the scoped portfolio (balances + positions)."""
        return self._request("GET", f"/portfolios/{self.portfolio_uuid}")

    # ── Order management ─────────────────────────────────────────────────────

    def create_order(self, body: dict) -> dict:
        """
        Place an order. In dry-run mode, logs the intent and returns a
        fake success response so the rest of the bot logic runs normally.
        """
        if self.dry_run:
            fake_id = f"DRY-RUN-{uuid.uuid4().hex[:8].upper()}"
            log.info("[DRY RUN] Would place order: %s", json.dumps(body, indent=2))
            return {
                "success": True,
                "order_id": fake_id,
                "dry_run":  True,
            }
        resp = self._request("POST", "/orders", json=body)
        # Coinbase returns HTTP 200 even for rejected orders — check body
        if not resp.get("success", True):
            err = resp.get("error_response", resp.get("failure_reason", resp))
            raise ValueError(f"Order rejected by Coinbase: {err}")
        return resp

    def cancel_orders(self, order_ids: list[str]) -> dict:
        if self.dry_run:
            log.info("[DRY RUN] Would cancel orders: %s", order_ids)
            return {"results": [{"order_id": oid, "success": True} for oid in order_ids]}
        return self._request("POST", "/orders/batch_cancel", json={"order_ids": order_ids})

    def get_order(self, order_id: str) -> dict:
        if order_id.startswith("DRY-RUN-"):
            # Fake a FILLED response in dry-run mode so sell logic advances
            return {"order": {"order_id": order_id, "status": "FILLED",
                               "filled_size": "0", "filled_value": "0"}}
        return self._request("GET", f"/orders/historical/{order_id}")

    def list_orders(self, status: str = "OPEN") -> dict:
        return self._request("GET", f"/orders/historical/batch?order_status={status}")


# ─────────────────────────────────────────────────────────────────────────────
# Alert system
# ─────────────────────────────────────────────────────────────────────────────

def send_alert(cfg: dict, subject: str, body: str, level: str = "INFO", state: dict = None):
    """
    Print a highlighted terminal alert and optionally send an email.
    level: INFO | WARNING | CRITICAL
    If state is provided, the alert is recorded in state['alert_log'] for the
    Sunday weekly report (Change 6).
    """
    border = "=" * 60
    log.info("\n%s\n[ALERT %s] %s\n%s\n%s\n%s",
             border, level, subject, border, body, border)

    if state is not None:
        state.setdefault("alert_log", []).append({
            "ts": time.time(), "subject": subject, "level": level,
        })

    alert_cfg = cfg.get("alerts", {})

    if not alert_cfg.get("email_enabled", False):
        return

    try:
        msg = MIMEText(f"{body}\n\n-- Nick Stack Bot\n{datetime.now(timezone.utc).isoformat()}")
        msg["Subject"] = f"[NickStackBot] {subject}"
        msg["From"]    = alert_cfg["email_from"]
        msg["To"]      = alert_cfg["email_to"]

        with smtplib.SMTP(alert_cfg["smtp_host"], alert_cfg["smtp_port"]) as server:
            server.starttls()
            server.login(alert_cfg["smtp_user"], alert_cfg["smtp_password"])
            server.sendmail(alert_cfg["email_from"], alert_cfg["email_to"], msg.as_string())
        log.info("Email alert sent to %s", alert_cfg["email_to"])
    except Exception as e:
        log.warning("Email alert failed: %s", e)


# ─────────────────────────────────────────────────────────────────────────────
# Tax event logger (Change 7)
# ─────────────────────────────────────────────────────────────────────────────

def log_tax_event(asset: str, qty: float, sale_price: float, cost_basis: float, label: str = ""):
    """Append a sell event to tax_log.csv. Never deletes entries."""
    import csv
    sale_value = qty * sale_price
    gain_loss  = sale_value - cost_basis
    write_header = not TAX_LOG.exists()
    with open(TAX_LOG, "a", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        if write_header:
            w.writerow(["Date", "Asset", "Amount Sold", "Sale Price", "Sale Value USD",
                        "Estimated Cost Basis", "Estimated Gain/Loss", "Label"])
        w.writerow([
            datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            asset, f"{qty:.8f}", f"{sale_price:.2f}",
            f"{sale_value:.2f}", f"{cost_basis:.2f}", f"{gain_loss:.2f}", label,
        ])
    log.info("Tax event logged: sold %.6f %s @ $%.2f | gain/loss $%.2f", qty, asset, sale_price, gain_loss)


def record_buy_cost_basis(state: dict, asset: str, qty: float, price: float):
    """Weighted-average cost basis tracker, fed by every buy. Used to estimate
    gain/loss in tax_log.csv at sell time (Change 7)."""
    cb = state.setdefault("cost_basis", {})
    rec = cb.get(asset, {"qty": 0.0, "avg_price": 0.0})
    new_qty = rec["qty"] + qty
    if new_qty > 0:
        rec["avg_price"] = (rec["qty"] * rec["avg_price"] + qty * price) / new_qty
    rec["qty"] = new_qty
    cb[asset] = rec


def cost_basis_for_sale(state: dict, asset: str, qty: float) -> float:
    """Returns estimated total cost basis for a sale of qty, and reduces the
    tracked remaining quantity. Falls back to qty*0 (unknown) if no buys were
    ever recorded for this asset — log_tax_event will then show full proceeds
    as gain, which is clearly visible/flaggable in the CSV."""
    cb = state.setdefault("cost_basis", {})
    rec = cb.get(asset, {"qty": 0.0, "avg_price": 0.0})
    basis_total = rec["avg_price"] * qty
    rec["qty"] = max(0.0, rec["qty"] - qty)
    cb[asset] = rec
    return basis_total


def record_trade(state: dict, desc: str):
    """Append a one-line trade description to the rolling activity log used
    by the Sunday weekly report (Change 6)."""
    state.setdefault("trade_log", []).append({"ts": time.time(), "desc": desc})


def prune_activity_logs(state: dict, max_age_days: int = 14):
    cutoff = time.time() - max_age_days * 86400
    state["trade_log"] = [t for t in state.get("trade_log", []) if t["ts"] >= cutoff]
    state["alert_log"] = [a for a in state.get("alert_log", []) if a["ts"] >= cutoff]


# ─────────────────────────────────────────────────────────────────────────────
# Market data helpers
# ─────────────────────────────────────────────────────────────────────────────

def get_mid_price(client: CoinbaseClient, product_id: str) -> float:
    """Return the current mid price (average of best bid and ask)."""
    try:
        resp = client.get_best_bid_ask(product_id)
        books = resp.get("pricebooks", [{}])
        book  = books[0] if books else {}
        bid   = float(book["bids"][0]["price"]) if book.get("bids") else 0.0
        ask   = float(book["asks"][0]["price"]) if book.get("asks") else 0.0
        if bid and ask:
            return (bid + ask) / 2.0
        # Fall back to product endpoint if bid/ask unavailable
        prod = client.get_product(product_id)
        return float(prod.get("price", 0))
    except Exception as e:
        log.error("Could not fetch price for %s: %s", product_id, e)
        raise


def get_all_balances(client: CoinbaseClient) -> dict[str, float]:
    """
    Return {currency: qty} for the scoped portfolio.
    Reads ONLY from spot_positions — never from portfolio_balances aggregate
    fields (e.g. total_cash_equivalent_balance), which are USD-equivalent
    totals for the whole portfolio and cause double-counting with USD/USDC
    spot entries.
    """
    resp     = client.get_portfolio_breakdown()
    balances: dict[str, float] = {}
    bd = resp.get("breakdown", {})
    for pos in bd.get("spot_positions", []):
        asset = pos.get("asset", "")
        qty   = float(pos.get("total_balance_crypto") or 0)
        if asset and qty > 0:
            balances[asset] = balances.get(asset, 0.0) + qty
    return balances


def get_coinbase_portfolio_total(client: CoinbaseClient) -> Optional[float]:
    """
    Return Coinbase's own computed total portfolio value from the breakdown.
    Used as a cross-check against our manual sum to catch parsing bugs.
    """
    try:
        resp = client.get_portfolio_breakdown()
        val  = resp.get("breakdown", {}).get("portfolio_balances", {}) \
                   .get("total_balance", {}).get("value")
        return float(val) if val else None
    except Exception:
        return None


def reconcile_balances(
    client:   CoinbaseClient,
    cfg:      dict,
    state:    dict,
    balances: dict[str, float],
    prices:   dict[str, float],
    computed_total: float,
):
    """
    On startup and in the Sunday report: compare our computed portfolio value
    against Coinbase's own total, and compare state-file strategy quantities
    against live Coinbase balances. Log a WARNING and alert if anything is
    off by more than 1%.
    """
    warnings = []

    # 1. Compare computed total vs Coinbase's own total
    cb_total = get_coinbase_portfolio_total(client)
    if cb_total is not None:
        diff_pct = abs(computed_total - cb_total) / cb_total * 100 if cb_total else 0
        if diff_pct > 1.0:
            warnings.append(
                f"Portfolio value mismatch: bot computed ${computed_total:.2f} vs "
                f"Coinbase total ${cb_total:.2f} (diff {diff_pct:.1f}%)"
            )
        else:
            log.info("Balance reconciliation OK: bot $%.2f vs Coinbase $%.2f (%.2f%% diff)",
                     computed_total, cb_total, diff_pct)

    # 2. Compare state-file Layer 3 SOL qty vs live Coinbase SOL balance
    state_sol = state.get("layer3_qty", 0.0)
    live_sol  = balances.get("SOL", 0.0)
    if state_sol > 0.001 and live_sol > 0.001:
        sol_diff_pct = abs(state_sol - live_sol) / live_sol * 100
        if sol_diff_pct > 1.0:
            warnings.append(
                f"SOL quantity mismatch: state file says {state_sol:.6f} SOL, "
                f"Coinbase shows {live_sol:.6f} SOL (diff {sol_diff_pct:.1f}%)"
            )

    for msg in warnings:
        log.warning("RECONCILIATION WARNING: %s", msg)
        send_alert(cfg, "Balance Reconciliation Warning", msg, level="WARNING", state=state)


def get_portfolio_value_usd(
    client: CoinbaseClient,
    balances: dict[str, float],
    prices: dict[str, float],
) -> float:
    """Sum all asset values in USD using pre-fetched prices."""
    total  = balances.get("USD", 0.0) + balances.get("USDC", 0.0)
    total += balances.get("BTC", 0.0) * prices.get("BTC", 0.0)
    total += balances.get("ETH", 0.0) * prices.get("ETH", 0.0)
    total += balances.get("SOL", 0.0) * prices.get("SOL", 0.0)
    return total


def fetch_btc_200wk_ma(client: CoinbaseClient) -> Optional[float]:
    """
    Download the last 210 weeks of BTC weekly candles and calculate
    the 200-week simple moving average. Expensive — called once per day.
    """
    try:
        end_ts   = int(time.time())
        start_ts = end_ts - 210 * 7 * 86400
        resp     = client.get_candles("BTC-USD", start_ts, end_ts, "ONE_WEEK")
        candles  = resp.get("candles", [])
        if not candles:
            log.warning("No weekly candles returned for BTC-USD")
            return None
        # Sort oldest-first and extract closes
        closes = [float(c["close"])
                  for c in sorted(candles, key=lambda x: int(x["start"]))]
        if len(closes) < 200:
            log.warning("Only %d weekly candles available (need 200)", len(closes))
            return None
        ma = sum(closes[-200:]) / 200
        log.info("BTC 200-week MA: $%.2f (from %d weekly candles)", ma, len(closes))
        return ma
    except Exception as e:
        log.error("Could not fetch 200-week MA: %s", e)
        return None


# ─────────────────────────────────────────────────────────────────────────────
# Order placement helpers
# ─────────────────────────────────────────────────────────────────────────────

def _price_str(price: float, quote_inc: float) -> str:
    """Format price to the correct decimal places for a product."""
    decimals = max(0, -int(math.floor(math.log10(quote_inc)))) if 0 < quote_inc < 1 else 2
    return f"{price:.{decimals}f}"


def _size_str(qty: float, base_inc: float) -> str:
    """Round base qty DOWN to the product's base increment."""
    if base_inc <= 0:
        return f"{qty:.8f}"
    factor  = 1.0 / base_inc
    rounded = math.floor(qty * factor) / factor
    decimals = max(0, -int(math.floor(math.log10(base_inc)))) if 0 < base_inc < 1 else 0
    return f"{rounded:.{decimals}f}"


def _get_increments(client: CoinbaseClient, product_id: str) -> tuple[float, float]:
    """Return (base_increment, quote_increment) for a product."""
    prod = client.get_product(product_id)
    return float(prod.get("base_increment", "0.00000001")), \
           float(prod.get("quote_increment", "0.01"))


def place_limit_buy(
    client:     CoinbaseClient,
    cfg:        dict,
    state:      dict,
    product_id: str,
    usd_amount: float,
    ref_price:  float,
    label:      str = "",
) -> Optional[str]:
    """
    Place a GTC limit buy for ~usd_amount.
    Limit price = ref_price * (1 + slippage) so it sits just above mid and
    fills quickly without being a market order.
    Also registers the order in state['pending_limit_orders'] for the
    24-hour timeout check.
    """
    slippage   = cfg["orders"]["limit_slippage_pct"]
    limit_price = ref_price * (1 + slippage)
    base_inc, quote_inc = _get_increments(client, product_id)

    base_qty_str  = _size_str(usd_amount / limit_price, base_inc)
    limit_price_str = _price_str(limit_price, quote_inc)

    if usd_amount > cfg["portfolio"]["max_single_trade_usd_before_log"]:
        log.warning("LARGE TRADE: $%.2f %s — logging per policy", usd_amount, product_id)

    body = {
        "client_order_id": uuid.uuid4().hex,
        "retail_portfolio_id": client.portfolio_uuid,
        "product_id":      product_id,
        "side":            "BUY",
        "order_configuration": {
            "limit_limit_gtc": {
                "base_size":   base_qty_str,
                "limit_price": limit_price_str,
                "post_only":   False,
            }
        },
    }

    try:
        resp     = client.create_order(body)
        order_id = resp.get("order_id") or resp.get("success_response", {}).get("order_id")
        mode_tag = "[DRY RUN] " if cfg["dry_run"] else ""
        log.info("%sLIMIT BUY | %s | qty %s @ $%s | $%.2f | %s",
                 mode_tag, product_id, base_qty_str, limit_price_str, usd_amount, label)
        send_alert(cfg, f"Trade Placed: BUY {product_id}",
                   f"{mode_tag}Limit buy: {base_qty_str} {product_id} @ ${limit_price_str}\n"
                   f"USD amount: ${usd_amount:.2f}\nLabel: {label}", state=state)
        record_buy_cost_basis(state, product_id.split("-")[0], float(base_qty_str), float(limit_price_str))
        record_trade(state, f"BUY {base_qty_str} {product_id} @ ${limit_price_str} (${usd_amount:.2f}) [{label}]")
        # Register for timeout monitoring
        state["pending_limit_orders"].append({
            "order_id":    order_id,
            "product_id":  product_id,
            "side":        "BUY",
            "placed_ts":   time.time(),
            "label":       label,
            "usd_amount":  usd_amount,
            "ref_price":   ref_price,
        })
        return order_id
    except Exception as e:
        log.error("place_limit_buy failed for %s: %s", product_id, e)
        return None


def place_limit_sell(
    client:     CoinbaseClient,
    cfg:        dict,
    state:      dict,
    product_id: str,
    base_qty:   float,
    limit_price: float,
    label:      str = "",
) -> Optional[str]:
    """Place a GTC limit sell. Registers for timeout monitoring."""
    base_inc, quote_inc = _get_increments(client, product_id)
    base_qty_str    = _size_str(base_qty, base_inc)
    limit_price_str = _price_str(limit_price, quote_inc)

    usd_value = base_qty * limit_price
    if usd_value > cfg["portfolio"]["max_single_trade_usd_before_log"]:
        log.warning("LARGE TRADE: $%.2f %s SELL — logging per policy", usd_value, product_id)

    body = {
        "client_order_id": uuid.uuid4().hex,
        "retail_portfolio_id": client.portfolio_uuid,
        "product_id":      product_id,
        "side":            "SELL",
        "order_configuration": {
            "limit_limit_gtc": {
                "base_size":   base_qty_str,
                "limit_price": limit_price_str,
                "post_only":   False,
            }
        },
    }

    try:
        resp     = client.create_order(body)
        order_id = resp.get("order_id") or resp.get("success_response", {}).get("order_id")
        mode_tag = "[DRY RUN] " if cfg["dry_run"] else ""
        log.info("%sLIMIT SELL | %s | qty %s @ $%s | label: %s",
                 mode_tag, product_id, base_qty_str, limit_price_str, label)
        send_alert(cfg, f"Trade Placed: SELL {product_id}",
                   f"{mode_tag}Limit sell: {base_qty_str} {product_id} @ ${limit_price_str}\n"
                   f"Label: {label}", state=state)
        asset = product_id.split("-")[0]
        sold_qty = float(base_qty_str)
        cost_basis = cost_basis_for_sale(state, asset, sold_qty)
        log_tax_event(asset, sold_qty, float(limit_price_str), cost_basis, label=label)
        record_trade(state, f"SELL {base_qty_str} {product_id} @ ${limit_price_str} [{label}]")
        state["pending_limit_orders"].append({
            "order_id":    order_id,
            "product_id":  product_id,
            "side":        "SELL",
            "placed_ts":   time.time(),
            "label":       label,
            "base_qty":    base_qty,
            "ref_price":   limit_price,
        })
        return order_id
    except Exception as e:
        log.error("place_limit_sell failed for %s: %s", product_id, e)
        return None


def place_market_sell(
    client:     CoinbaseClient,
    cfg:        dict,
    product_id: str,
    base_qty:   float,
    label:      str = "",
    state:      dict = None,
    ref_price:  float = None,
) -> Optional[str]:
    """
    Market sell — used ONLY when a limit order has sat unfilled for 24 hours,
    or for the Layer 3 stop-loss exit. ref_price (last known quote) is used
    only to estimate the tax-log sale value since a market IOC fill price
    isn't known until after execution.
    """
    base_inc, _ = _get_increments(client, product_id)
    base_qty_str = _size_str(base_qty, base_inc)

    body = {
        "client_order_id": uuid.uuid4().hex,
        "retail_portfolio_id": client.portfolio_uuid,
        "product_id":      product_id,
        "side":            "SELL",
        "order_configuration": {
            "market_market_ioc": {
                "base_size": base_qty_str,
            }
        },
    }

    try:
        resp     = client.create_order(body)
        order_id = resp.get("order_id") or resp.get("success_response", {}).get("order_id")
        mode_tag = "[DRY RUN] " if cfg["dry_run"] else ""
        log.warning("%sMARKET SELL | %s | qty %s | label: %s",
                    mode_tag, product_id, base_qty_str, label)
        send_alert(cfg, f"MARKET SELL Executed: {product_id}",
                   f"{mode_tag}Market sell: {base_qty_str} {product_id}\nLabel: {label}",
                   level="WARNING", state=state)
        if state is not None and ref_price:
            asset = product_id.split("-")[0]
            sold_qty = float(base_qty_str)
            cost_basis = cost_basis_for_sale(state, asset, sold_qty)
            log_tax_event(asset, sold_qty, ref_price, cost_basis, label=label)
            record_trade(state, f"MARKET SELL {base_qty_str} {product_id} ~${ref_price:.2f} [{label}]")
        return order_id
    except Exception as e:
        log.error("place_market_sell failed for %s: %s", product_id, e)
        return None


# ─────────────────────────────────────────────────────────────────────────────
# Limit-order timeout: convert stale limits to market orders
# ─────────────────────────────────────────────────────────────────────────────

def check_limit_order_timeouts(client: CoinbaseClient, cfg: dict, state: dict):
    """
    For any open limit order placed more than limit_order_timeout_hours ago,
    cancel it and re-submit as a market order (sells only — buys re-try at market).
    """
    timeout_secs = cfg["rebalancing"]["limit_order_timeout_hours"] * 3600
    now   = time.time()
    still_pending = []

    for order in state.get("pending_limit_orders", []):
        order_id   = order["order_id"]
        age_secs   = now - order["placed_ts"]

        # Check if already filled
        try:
            info   = client.get_order(order_id)
            status = info.get("order", {}).get("status", "")
        except Exception:
            still_pending.append(order)
            continue

        if status == "FILLED":
            log.info("Limit order %s (%s) confirmed FILLED", order_id, order["label"])
            continue  # drop from pending list
        if status == "CANCELLED":
            log.info("Limit order %s (%s) was CANCELLED externally", order_id, order["label"])
            continue

        if age_secs >= timeout_secs:
            log.warning(
                "Limit order %s (%s) unfilled after %.1fh — converting to market order",
                order_id, order["label"], age_secs / 3600,
            )
            client.cancel_orders([order_id])
            if order["side"] == "SELL":
                place_market_sell(
                    client, cfg, order["product_id"],
                    order.get("base_qty", 0),
                    label=f"timeout-from-{order_id}",
                    state=state,
                    ref_price=order.get("ref_price"),
                )
            # For stale BUY limits we simply let go — dip-buying stale price
            # is worse than missing the trade.
        else:
            still_pending.append(order)

    state["pending_limit_orders"] = still_pending


# ─────────────────────────────────────────────────────────────────────────────
# Hard stop — portfolio floor
# ─────────────────────────────────────────────────────────────────────────────

def check_hard_stop(
    client:        CoinbaseClient,
    cfg:           dict,
    state:         dict,
    portfolio_usd: float,
) -> bool:
    """
    If portfolio value drops below the configured floor, freeze trading
    and fire a critical alert. Returns True if the bot should halt this tick.
    """
    floor = cfg["portfolio"]["hard_stop_portfolio_floor_usd"]
    if portfolio_usd < floor:
        if not state["frozen"]:
            state["frozen"] = True
            save_state(state)
            msg = (
                f"Portfolio value ${portfolio_usd:.2f} has dropped below "
                f"the hard-stop floor of ${floor:.2f}.\n"
                f"ALL TRADING FROZEN. Human review required.\n"
                f"To resume, set 'frozen': false in {STATE_FILE}"
            )
            log.critical(msg)
            send_alert(cfg, "HARD STOP TRIGGERED — Trading Frozen", msg, level="CRITICAL", state=state)
        return True

    if state["frozen"]:
        log.warning("Bot is frozen by hard stop. Unfreeze via state file to resume.")
        return True

    return False


# ─────────────────────────────────────────────────────────────────────────────
# Initial capital deployment
# ─────────────────────────────────────────────────────────────────────────────

def initial_setup(
    client: CoinbaseClient,
    cfg:    dict,
    state:  dict,
    prices: dict[str, float],
):
    """
    Deploy starting capital to initial positions. Runs once.
    Layer 2 stays as USDC — no trade needed (assumed already in USDC/USD).
    """
    capital = cfg["portfolio"]["starting_capital_usd"]
    log.info("=== INITIAL SETUP: deploying $%.2f ===", capital)

    # Layer 1 allocations
    l1_total = capital * cfg["layer1"]["allocation_pct"]
    l1_btc   = l1_total * cfg["layer1"]["btc_pct"]
    l1_eth   = l1_total * cfg["layer1"]["eth_pct"]

    # Layer 3 allocation
    l3_total = capital * cfg["layer3"]["allocation_pct"]

    log.info("Layer 1: $%.2f BTC + $%.2f ETH", l1_btc, l1_eth)
    log.info("Layer 2: $%.2f USDC — holding for dip buys", capital * cfg["layer2"]["allocation_pct"])
    log.info("Layer 3: $%.2f SOL", l3_total)

    if not state["layer1_setup_done"]:
        place_limit_buy(client, cfg, state, "BTC-USD", l1_btc, prices["BTC"], label="layer1-init-btc")
        time.sleep(1)
        place_limit_buy(client, cfg, state, "ETH-USD", l1_eth, prices["ETH"], label="layer1-init-eth")
        state["layer1_setup_done"] = True

    if not state["layer3_setup_done"]:
        place_limit_buy(client, cfg, state, "SOL-USD", l3_total, prices["SOL"], label="layer3-init-sol")
        state["layer3_entry_price_avg"] = prices["SOL"]
        state["layer3_qty"]             = l3_total / prices["SOL"]
        state["layer3_setup_done"]      = True

    state["btc_ath_since_start"] = prices["BTC"]
    state["initialized"]         = True
    save_state(state)
    log.info("Initial setup complete.")


# ─────────────────────────────────────────────────────────────────────────────
# Layer 2 — Dip buyer
# ─────────────────────────────────────────────────────────────────────────────

def update_btc_24h_tracking(state: dict, btc_price: float):
    """Reset the 24h open price once per day."""
    now = time.time()
    if now - state["btc_24h_open_ts"] >= 86400:
        state["btc_24h_open"]    = btc_price
        state["btc_24h_open_ts"] = now
        log.info("24h BTC open reset: $%.2f", btc_price)


def check_layer2_dips(
    client: CoinbaseClient,
    cfg:    dict,
    state:  dict,
    btc_price: float,
):
    """
    Evaluate each dip rule. If triggered and not already fired this cycle,
    buy BTC and immediately place a limit-sell at cfg["layer2"]["sell_above_entry_pct"]
    above entry (currently 7% — Change 2).
    """
    triggered_ids = state.get("layer2_triggered_rule_ids", [])

    for rule in cfg["layer2"]["dip_rules"]:
        rule_id   = rule["rule_id"]
        drop_type = rule["drop_type"]
        threshold = rule["threshold"]
        buy_usd   = rule["buy_usd"]

        if rule_id in triggered_ids:
            continue  # already fired this dip cycle

        # Evaluate drop condition
        if drop_type == "24h_pct":
            open24 = state.get("btc_24h_open")
            if not open24:
                continue
            change = (btc_price - open24) / open24
            fired  = change <= threshold

        elif drop_type == "from_high_pct":
            ath = state.get("btc_ath_since_start")
            if not ath:
                continue
            change = (btc_price - ath) / ath
            fired  = change <= threshold
        else:
            continue

        if not fired:
            continue

        log.info(
            "Layer 2 dip rule '%s' triggered: BTC $%.2f (%.1f%% %s)",
            rule_id, btc_price, change * 100, drop_type,
        )

        # Buy BTC
        buy_order_id = place_limit_buy(
            client, cfg, state, "BTC-USD", buy_usd, btc_price,
            label=f"l2-dip-{rule_id}",
        )
        if not buy_order_id:
            continue

        # Place limit sell 20% above entry immediately
        sell_price    = btc_price * (1 + cfg["layer2"]["sell_above_entry_pct"])
        btc_qty_est   = buy_usd / btc_price
        sell_order_id = place_limit_sell(
            client, cfg, state, "BTC-USD", btc_qty_est, sell_price,
            label=f"l2-sell-{rule_id}",
        )

        # Track this dip buy so we can clean up when the sell fills
        state["layer2_open_buys"].append({
            "rule_id":      rule_id,
            "entry_price":  btc_price,
            "qty_btc":      btc_qty_est,
            "buy_order_id": buy_order_id,
            "sell_order_id":sell_order_id,
            "sell_price":   sell_price,
            "ts":           time.time(),
        })
        triggered_ids.append(rule_id)
        state["layer2_triggered_rule_ids"] = triggered_ids
        save_state(state)


def reconcile_layer2_sell_targets(client: CoinbaseClient, cfg: dict, state: dict):
    """
    Change 2: if any open dip-buy limit sells were placed under an older
    sell_above_entry_pct (e.g. a stale 20% target), reprice them to the
    current config value (7%). Runs once per state-file lifetime, guarded by
    layer2_sells_reconciled_v2, so it doesn't fight with normal sell-fill
    tracking on every tick.
    """
    if state.get("layer2_sells_reconciled_v2"):
        return
    target_pct = cfg["layer2"]["sell_above_entry_pct"]
    for buy in state.get("layer2_open_buys", []):
        desired_price = buy["entry_price"] * (1 + target_pct)
        if abs(buy["sell_price"] - desired_price) < 0.01:
            continue
        log.info(
            "Reconciling stale layer2 sell target for %s: $%.2f -> $%.2f",
            buy["rule_id"], buy["sell_price"], desired_price,
        )
        old_sell_id = buy.get("sell_order_id")
        if old_sell_id:
            try:
                client.cancel_orders([old_sell_id])
            except Exception as e:
                log.warning("Could not cancel stale sell order %s: %s", old_sell_id, e)
        new_sell_id = place_limit_sell(
            client, cfg, state, "BTC-USD", buy["qty_btc"], desired_price,
            label=f"l2-sell-reconciled-{buy['rule_id']}",
        )
        buy["sell_order_id"] = new_sell_id
        buy["sell_price"]    = desired_price
    state["layer2_sells_reconciled_v2"] = True
    save_state(state)


def check_layer2_sell_fills(client: CoinbaseClient, state: dict):
    """
    Check if any Layer 2 sell limits have filled.
    When they do, remove the rule from triggered_ids so it can fire again next dip.
    """
    remaining = []
    for buy in state.get("layer2_open_buys", []):
        sell_id = buy.get("sell_order_id")
        filled  = False
        try:
            info   = client.get_order(sell_id)
            filled = info.get("order", {}).get("status") == "FILLED"
        except Exception:
            pass

        if filled:
            pct = (buy["sell_price"] / buy["entry_price"] - 1) * 100
            log.info(
                "Layer 2 sell filled: %.6f BTC @ $%.2f (entry $%.2f, +%.1f%%)",
                buy["qty_btc"], buy["sell_price"], buy["entry_price"], pct,
            )
            # Un-trigger the rule so it can fire again next dip cycle
            rule_id = buy["rule_id"]
            if rule_id in state["layer2_triggered_rule_ids"]:
                state["layer2_triggered_rule_ids"].remove(rule_id)
        else:
            remaining.append(buy)

    state["layer2_open_buys"] = remaining


def reset_dip_triggers_if_recovered(state: dict, btc_price: float):
    """
    If BTC climbs back above its 24h open, reset the triggered-rule list
    so rules can fire again on the next dip.
    """
    open24 = state.get("btc_24h_open")
    if open24 and btc_price >= open24 and state.get("layer2_triggered_rule_ids"):
        log.info("BTC recovered above 24h open ($%.2f) — resetting dip triggers", open24)
        state["layer2_triggered_rule_ids"] = []


# ─────────────────────────────────────────────────────────────────────────────
# Layer 3 — SOL stop-loss
# ─────────────────────────────────────────────────────────────────────────────

def check_layer3_stop_loss(
    client: CoinbaseClient,
    cfg:    dict,
    state:  dict,
    sol_price: float,
):
    """
    Change 4: Hard stop-loss at -30% from entry PLUS trailing stop.
    Trailing rules: SOL >= $100 → stop moves to $75; SOL >= $130 → stop moves to $100.
    """
    entry = state.get("layer3_entry_price_avg")
    qty   = state.get("layer3_qty", 0.0)

    if not entry or qty <= 0:
        return

    # --- Trailing stop adjustment ---
    trailing_stop = state.get("layer3_trailing_stop_usd")
    hard_stop_usd = entry * (1 + cfg["layer3"]["stop_loss_pct"])  # e.g. entry * 0.70

    new_trailing = trailing_stop
    if sol_price >= 130 and (new_trailing is None or new_trailing < 100):
        new_trailing = 100.0
    elif sol_price >= 100 and (new_trailing is None or new_trailing < 75):
        new_trailing = 75.0

    if new_trailing != trailing_stop:
        state["layer3_trailing_stop_usd"] = new_trailing
        msg = (f"SOL trailing stop moved to ${new_trailing:.2f} "
               f"(SOL price: ${sol_price:.2f}, entry: ${entry:.2f})")
        log.info(msg)
        send_alert(cfg, "SOL Trailing Stop Updated", msg, state=state)
        save_state(state)

    # Effective stop is the higher of hard stop and trailing stop
    effective_stop = hard_stop_usd
    if trailing_stop is not None:
        effective_stop = max(hard_stop_usd, trailing_stop)

    if sol_price <= effective_stop:
        msg = (
            f"Layer 3 STOP LOSS triggered!\n"
            f"SOL entry: ${entry:.2f}  |  Current: ${sol_price:.2f}  "
            f"|  Stop: ${effective_stop:.2f}\n"
            f"Selling {qty:.4f} SOL"
        )
        log.warning(msg)
        send_alert(cfg, "Layer 3 Stop Loss — SOL", msg, level="WARNING", state=state)

        sell_price = sol_price * 0.999
        sell_id = place_limit_sell(
            client, cfg, state, "SOL-USDC", qty, sell_price,
            label="l3-stop-loss",
        )
        if sell_id:
            state["layer3_qty"]             = 0.0
            state["layer3_entry_price_avg"] = None
            state["layer3_trailing_stop_usd"] = None
            save_state(state)


# ─────────────────────────────────────────────────────────────────────────────
# Layer 1 — 200-week MA guard
# ─────────────────────────────────────────────────────────────────────────────

def check_layer1_200wk_guard(
    client: CoinbaseClient,
    cfg:    dict,
    state:  dict,
    balances: dict[str, float],
    prices:   dict[str, float],
) -> bool:
    """
    Change 1: Do NOT sell when BTC is below 200-week MA.
    Pause all new buys and alert. Resume when BTC recovers above MA.
    Returns True if buys should be paused.
    """
    ma = state.get("btc_200wk_ma")
    if not ma:
        return False

    btc_price = prices["BTC"]

    if btc_price < ma:
        if not state.get("btc_below_ma_alerted"):
            pct_below = (ma - btc_price) / ma * 100
            msg = (
                f"WARNING: BTC (${btc_price:,.2f}) is approaching / below the "
                f"200-week MA at ${ma:,.2f} ({pct_below:.1f}% below).\n"
                f"All new buy orders paused. Manual review required.\n"
                f"Bot will resume automatically when BTC recovers above ${ma:,.2f}."
            )
            log.warning(msg)
            send_alert(cfg, "BTC Near 200-Week MA — Buys Paused", msg, level="WARNING", state=state)
            state["btc_below_ma"]         = True
            state["btc_below_ma_alerted"] = True
            save_state(state)
        return True

    if state.get("btc_below_ma"):
        msg = (f"BTC (${btc_price:,.2f}) has recovered above 200-week MA (${ma:,.2f}). "
               f"Resuming normal buy operations.")
        log.info(msg)
        send_alert(cfg, "BTC Recovered Above 200-Week MA — Buys Resumed", msg, state=state)
        state["btc_below_ma"]         = False
        state["btc_below_ma_alerted"] = False
        save_state(state)

    return False


# ─────────────────────────────────────────────────────────────────────────────
# Take-profit rules
# ─────────────────────────────────────────────────────────────────────────────

def check_take_profits(
    client:   CoinbaseClient,
    cfg:      dict,
    state:    dict,
    balances: dict[str, float],
    prices:   dict[str, float],
):
    """
    Check each take-profit level. When BTC/ETH hits the target, sell
    the configured % of that position. Each level fires only once.
    """
    fired = state.get("take_profit_fired", [])

    for rule in cfg["take_profit_rules"]:
        asset       = rule["asset"]
        target_usd  = rule["price_usd"]
        sell_pct    = rule["sell_pct_of_position"]
        rule_key    = f"{asset}-{target_usd}"

        if rule_key in fired:
            continue

        current_price = prices.get(asset, 0.0)
        if current_price < target_usd:
            continue

        qty_held  = balances.get(asset, 0.0)
        qty_sell  = qty_held * sell_pct
        product   = f"{asset}-USD"

        if qty_sell < 0.0001:
            log.info("Take-profit %s skipped — position too small (%.6f)", rule_key, qty_held)
            fired.append(rule_key)
            state["take_profit_fired"] = fired
            continue

        usd_value = qty_sell * current_price
        msg = (
            f"Take-profit fired: {asset} at ${current_price:.2f} (target ${target_usd:,.0f})\n"
            f"Selling {sell_pct*100:.0f}% of position: {qty_sell:.6f} {asset} (~${usd_value:.2f})"
        )
        log.info(msg)
        send_alert(cfg, f"Take Profit: {asset} @ ${target_usd:,.0f}", msg, state=state)

        place_limit_sell(
            client, cfg, state, product, qty_sell,
            current_price * (1 - cfg["orders"]["limit_slippage_pct"]),
            label=f"take-profit-{rule_key}",
        )

        fired.append(rule_key)
        state["take_profit_fired"] = fired
        save_state(state)


# ─────────────────────────────────────────────────────────────────────────────
# Weekly rebalance
# ─────────────────────────────────────────────────────────────────────────────

def rebalance_if_needed(
    client:   CoinbaseClient,
    cfg:      dict,
    state:    dict,
    balances: dict[str, float],
    prices:   dict[str, float],
    total_usd: float,
):
    """
    Weekly drift check. If any asset deviates more than drift_threshold from
    its target allocation, rebalance using limit orders only.
    Layer 1 (BTC/ETH) sells are skipped if BTC is below its 200-wk MA.
    """
    now = time.time()
    interval_secs = cfg["rebalancing"]["check_interval_hours"] * 3600
    if now - state["last_rebalance_ts"] < interval_secs:
        return

    log.info("=== WEEKLY REBALANCE CHECK ===")
    state["last_rebalance_ts"] = now

    if total_usd < 5.0:
        log.warning("Portfolio too small to rebalance ($%.2f)", total_usd)
        save_state(state)
        return

    targets = {
        "BTC":  cfg["layer1"]["allocation_pct"] * cfg["layer1"]["btc_pct"],
        "ETH":  cfg["layer1"]["allocation_pct"] * cfg["layer1"]["eth_pct"],
        "SOL":  cfg["layer3"]["allocation_pct"],
        "USDC": cfg["layer2"]["allocation_pct"],
    }

    drift = cfg["rebalancing"]["drift_threshold_pct"]
    slippage = cfg["orders"]["limit_slippage_pct"]
    below_ma = (
        state.get("btc_200wk_ma") is not None
        and prices.get("BTC", 0) < state["btc_200wk_ma"]
    )

    for asset, target_pct in targets.items():
        if asset == "USDC":
            continue  # USDC naturally adjusts as other assets rebalance
        product_id   = f"{asset}-USD"
        current_qty  = balances.get(asset, 0.0)
        current_val  = current_qty * prices.get(asset, 0.0)
        current_pct  = current_val / total_usd
        delta_pct    = current_pct - target_pct

        log.info("  %s: actual %.1f%% vs target %.1f%% (delta %.1f%%)",
                 asset, current_pct*100, target_pct*100, delta_pct*100)

        if abs(delta_pct) < drift:
            continue

        delta_usd = (target_pct - current_pct) * total_usd

        if delta_usd > 1.0:
            # Need to buy more
            log.info("Rebalance BUY $%.2f %s", delta_usd, asset)
            place_limit_buy(
                client, cfg, state, product_id, delta_usd,
                prices[asset], label=f"rebalance-buy-{asset}",
            )

        elif delta_usd < -1.0:
            # Need to sell excess
            if asset in ("BTC", "ETH") and below_ma:
                log.warning("Skipping %s rebalance-sell: BTC below 200-wk MA", asset)
                continue
            sell_qty = abs(delta_usd) / prices[asset]
            log.info("Rebalance SELL %.6f %s ($%.2f)", sell_qty, asset, abs(delta_usd))
            place_limit_sell(
                client, cfg, state, product_id, sell_qty,
                prices[asset] * (1 - slippage), label=f"rebalance-sell-{asset}",
            )

    save_state(state)


# ─────────────────────────────────────────────────────────────────────────────
# Change 5 — Automatic deposit detection
# ─────────────────────────────────────────────────────────────────────────────

def check_for_deposit(
    client:    CoinbaseClient,
    cfg:       dict,
    state:     dict,
    balances:  dict[str, float],
    prices:    dict[str, float],
    buys_paused: bool,
):
    """Detect USDC increases > $1 vs last known balance and auto-allocate."""
    usdc_now  = balances.get("USDC", 0.0) + balances.get("USD", 0.0)
    usdc_last = state.get("last_known_usdc_balance", 0.0)
    deposit   = usdc_now - usdc_last

    if deposit < 1.0:
        state["last_known_usdc_balance"] = usdc_now
        return

    log.info("Deposit detected: +$%.2f USDC (balance $%.2f → $%.2f)",
             deposit, usdc_last, usdc_now)
    state["last_known_usdc_balance"] = usdc_now

    l1_usd  = deposit * 0.60
    l2_usd  = deposit * 0.30
    l3_usd  = deposit * 0.10
    btc_usd = l1_usd * 0.60
    eth_usd = l1_usd * 0.40

    msg = (
        f"New deposit of ${deposit:.2f} detected.\n"
        f"Allocation plan:\n"
        f"  Layer 1: ${btc_usd:.2f} BTC + ${eth_usd:.2f} ETH\n"
        f"  Layer 2: ${l2_usd:.2f} added to USDC reserve\n"
        f"  Layer 3: ${l3_usd:.2f} SOL\n"
        + ("  NOTE: Buys paused (BTC near 200-week MA) — orders queued when resumed." if buys_paused else "")
    )
    send_alert(cfg, f"Deposit Detected: +${deposit:.2f}", msg, state=state)
    log.info("Deposit allocation ratios: 36 pct BTC / 24 pct ETH / 30 pct USDC reserve / 10 pct SOL")

    if not buys_paused:
        place_limit_buy(client, cfg, state, "BTC-USDC", btc_usd, prices["BTC"], label="deposit-btc")
        place_limit_buy(client, cfg, state, "ETH-USDC", eth_usd, prices["ETH"], label="deposit-eth")
        place_limit_buy(client, cfg, state, "SOL-USDC", l3_usd,  prices["SOL"], label="deposit-sol")

    save_state(state)


# ─────────────────────────────────────────────────────────────────────────────
# Change 6 — Sunday weekly report
# ─────────────────────────────────────────────────────────────────────────────

def maybe_generate_weekly_report(
    client:    CoinbaseClient,
    cfg:       dict,
    state:     dict,
    balances:  dict[str, float],
    prices:    dict[str, float],
    total_usd: float,
):
    """Generate a Sunday 8 AM local time summary report."""
    now_local = datetime.now()
    # Sunday = weekday 6, after 08:00
    if now_local.weekday() != 6 or now_local.hour < 8:
        return
    # Only once per week
    if time.time() - state.get("last_weekly_report_ts", 0) < 6 * 86400:
        return

    last_val = state.get("last_weekly_portfolio_usd") or total_usd
    pct_chg  = (total_usd - last_val) / last_val * 100 if last_val else 0

    btc_qty  = balances.get("BTC", 0.0)
    eth_qty  = balances.get("ETH", 0.0)
    sol_qty  = balances.get("SOL", 0.0)
    usdc     = balances.get("USDC", 0.0)
    ma       = state.get("btc_200wk_ma", 0)
    btc_p    = prices.get("BTC", 0)
    ma_dist  = (btc_p - ma) / ma * 100 if ma else 0

    lines = [
        "=" * 60,
        "NICK STACK BOT — WEEKLY REPORT",
        f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
        "=" * 60,
        f"Portfolio value : ${total_usd:,.2f}  (last week: ${last_val:,.2f}, {pct_chg:+.1f}%)",
        "",
        "POSITIONS",
        f"  BTC  {btc_qty:.6f} @ ${btc_p:,.2f} = ${btc_qty*btc_p:,.2f} ({btc_qty*btc_p/total_usd*100:.1f}%)",
        f"  ETH  {eth_qty:.4f} @ ${prices.get('ETH',0):,.2f} = ${eth_qty*prices.get('ETH',0):,.2f} ({eth_qty*prices.get('ETH',0)/total_usd*100:.1f}%)",
        f"  SOL  {sol_qty:.4f} @ ${prices.get('SOL',0):,.2f} = ${sol_qty*prices.get('SOL',0):,.2f} ({sol_qty*prices.get('SOL',0)/total_usd*100:.1f}%)",
        f"  USDC ${usdc:,.2f} ({usdc/total_usd*100:.1f}%)",
        "",
        f"BTC 200-week MA : ${ma:,.2f}  ({ma_dist:+.1f}% from current price)",
    ]

    # Proximity warnings
    if abs(ma_dist) < 5:
        lines.append(f"  ⚠ BTC is within 5% of 200-week MA — monitor closely")
    if state.get("btc_below_ma"):
        lines.append(f"  ⚠ BUYS CURRENTLY PAUSED — BTC below 200-week MA")

    # SOL stop
    sol_entry = state.get("layer3_entry_price_avg")
    sol_stop  = state.get("layer3_trailing_stop_usd")
    if sol_entry:
        hard_stop = sol_entry * (1 + cfg["layer3"]["stop_loss_pct"])
        eff_stop  = max(hard_stop, sol_stop or 0)
        sol_pnl   = (prices.get("SOL", 0) - sol_entry) / sol_entry * 100
        lines.append(f"\nSOL entry: ${sol_entry:.2f}  P&L: {sol_pnl:+.1f}%  Stop: ${eff_stop:.2f}")

    lines.append("\nTAKE-PROFIT LEVELS (remaining)")
    fired = state.get("take_profit_fired", [])
    for rule in cfg.get("take_profit_rules", []):
        key = f"{rule['asset']}-{rule['price_usd']}"
        status = "FIRED" if key in fired else "pending"
        lines.append(f"  {rule['asset']} @ ${rule['price_usd']:,} → sell {rule['sell_pct_of_position']*100:.0f}%  [{status}]")

    # Change 6 — trades and alerts from the past 7 days
    cutoff = time.time() - 7 * 86400
    trades_7d = [t for t in state.get("trade_log", []) if t["ts"] >= cutoff]
    alerts_7d = [a for a in state.get("alert_log", []) if a["ts"] >= cutoff]

    lines.append(f"\nTRADES EXECUTED (past 7 days): {len(trades_7d)}")
    for t in trades_7d:
        ts = datetime.fromtimestamp(t["ts"], tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        lines.append(f"  [{ts}] {t['desc']}")

    lines.append(f"\nALERTS TRIGGERED (past 7 days): {len(alerts_7d)}")
    for a in alerts_7d:
        ts = datetime.fromtimestamp(a["ts"], tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        lines.append(f"  [{ts}] ({a['level']}) {a['subject']}")

    lines.append("=" * 60)
    report = "\n".join(lines)
    log.info("\n%s", report)
    send_alert(cfg, "Nick Stack Bot — Weekly Report", report, state=state)

    state["last_weekly_report_ts"]     = time.time()
    state["last_weekly_portfolio_usd"] = total_usd

    # Run balance reconciliation as part of every Sunday report
    reconcile_balances(client, cfg, state, balances, prices, total_usd)
    prune_activity_logs(state)
    save_state(state)


# ─────────────────────────────────────────────────────────────────────────────
# Main loop
# ─────────────────────────────────────────────────────────────────────────────

def run():
    cfg   = load_config()
    state = load_state()

    dry_run_tag = " [DRY RUN MODE]" if cfg["dry_run"] else " [LIVE TRADING]"
    log.info("=" * 60)
    log.info("Nick Stack Bot starting%s", dry_run_tag)
    log.info("Portfolio: %s | Capital: $%.2f",
             cfg["portfolio"]["name"], cfg["portfolio"]["starting_capital_usd"])
    log.info("=" * 60)

    if cfg["dry_run"]:
        log.info("DRY RUN is ON — no real orders will be placed. "
                 "Set 'dry_run': false in config.json to trade live.")

    # Build API client
    client = CoinbaseClient(
        api_key        = cfg["api"]["api_key"],
        api_secret     = cfg["api"]["api_secret"],
        portfolio_uuid = cfg["api"]["portfolio_uuid"],
        dry_run        = cfg["dry_run"],
    )

    # Smoke test — verify we can reach the API
    try:
        balances = get_all_balances(client)
        prices   = {
            "BTC": get_mid_price(client, "BTC-USD"),
            "ETH": get_mid_price(client, "ETH-USD"),
            "SOL": get_mid_price(client, "SOL-USD"),
        }
        total_usd = get_portfolio_value_usd(client, balances, prices)
        log.info("API connection OK. Estimated portfolio: $%.2f", total_usd)
        log.info("Prices — BTC: $%.2f  ETH: $%.2f  SOL: $%.2f",
                 prices["BTC"], prices["ETH"], prices["SOL"])
    except Exception as e:
        log.error("Startup connectivity check failed: %s", e)
        log.error("Check your API keys in config.json and ensure Coinbase is reachable.")
        sys.exit(1)

    # Pre-fetch 200-week MA (expensive call — cache it daily)
    def maybe_refresh_200wk_ma():
        age = time.time() - state.get("btc_200wk_ma_ts", 0)
        if state.get("btc_200wk_ma") is None or age > 86400:
            ma = fetch_btc_200wk_ma(client)
            if ma:
                state["btc_200wk_ma"]    = ma
                state["btc_200wk_ma_ts"] = time.time()
            save_state(state)

    maybe_refresh_200wk_ma()

    # Startup balance reconciliation — compare computed total vs Coinbase's own total
    reconcile_balances(client, cfg, state, balances, prices, total_usd)

    # One-time reconciliation of any stale layer2 sell targets (Change 2)
    reconcile_layer2_sell_targets(client, cfg, state)

    # ── Main loop ────────────────────────────────────────────────────────────
    tick = 0
    while True:
        tick += 1
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        log.info("─" * 60)
        log.info("Tick #%d  |  %s%s", tick, now_str, dry_run_tag)

        try:
            # 1. Fetch current prices
            prices = {
                "BTC": get_mid_price(client, "BTC-USD"),
                "ETH": get_mid_price(client, "ETH-USD"),
                "SOL": get_mid_price(client, "SOL-USD"),
            }
            log.info("Prices — BTC: $%.2f  ETH: $%.2f  SOL: $%.2f",
                     prices["BTC"], prices["ETH"], prices["SOL"])

            # 2. Fetch account balances + portfolio value from live Coinbase API
            balances  = get_all_balances(client)
            total_usd = get_portfolio_value_usd(client, balances, prices)
            cash_usd  = balances.get("USD", 0.0) + balances.get("USDC", 0.0)
            log.info("Portfolio value: $%.2f | BTC: %.6f  ETH: %.4f  SOL: %.4f  Cash: $%.2f",
                     total_usd,
                     balances.get("BTC", 0), balances.get("ETH", 0),
                     balances.get("SOL", 0), cash_usd)

            # 3. Hard stop check — halt everything if portfolio is too low
            if check_hard_stop(client, cfg, state, total_usd):
                log.info("Bot is frozen — sleeping until unfrozen.")
                time.sleep(cfg["loop_interval_seconds"])
                continue

            # 4. One-time initial setup (runs only on first ever start)
            if not state["initialized"]:
                initial_setup(client, cfg, state, prices)

            # 5. Update BTC rolling ATH and 24h open
            btc_price = prices["BTC"]
            if state.get("btc_ath_since_start") is None or btc_price > state["btc_ath_since_start"]:
                state["btc_ath_since_start"] = btc_price
            update_btc_24h_tracking(state, btc_price)

            # 6. Layer 1 — check 200-week MA guard (returns True if buys paused)
            buys_paused = check_layer1_200wk_guard(client, cfg, state, balances, prices)

            # 7. Layer 2 — check dip triggers and pending sell fills
            check_layer2_sell_fills(client, state)
            reset_dip_triggers_if_recovered(state, btc_price)
            if not buys_paused:
                check_layer2_dips(client, cfg, state, btc_price)

            # 8. Layer 3 — SOL stop-loss + trailing stop
            check_layer3_stop_loss(client, cfg, state, prices["SOL"])

            # 9. Take-profit rules
            check_take_profits(client, cfg, state, balances, prices)

            # 10. Weekly rebalance (skip buys if paused)
            if not buys_paused:
                rebalance_if_needed(client, cfg, state, balances, prices, total_usd)

            # 11. Monitor pending limit orders for 24h timeout → market conversion
            check_limit_order_timeouts(client, cfg, state)

            # 12. Deposit detection (Change 5)
            check_for_deposit(client, cfg, state, balances, prices, buys_paused)

            # 13. Sunday weekly report (Change 6)
            maybe_generate_weekly_report(client, cfg, state, balances, prices, total_usd)

            # 14. Refresh 200-wk MA daily
            maybe_refresh_200wk_ma()

            save_state(state)

        except KeyboardInterrupt:
            log.info("Interrupted by user — saving state and exiting.")
            save_state(state)
            break
        except Exception as e:
            log.error("Unhandled error in main loop: %s", e, exc_info=True)
            log.info("Sleeping %ds before retry…", cfg["loop_interval_seconds"])

        log.info("Sleeping %ds until next tick…", cfg["loop_interval_seconds"])
        time.sleep(cfg["loop_interval_seconds"])


if __name__ == "__main__":
    run()
