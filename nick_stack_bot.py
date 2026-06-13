# -*- coding: utf-8 -*-
import base64, json, logging, math, smtplib, sys, time, uuid
from datetime import datetime, timezone
from email.mime.text import MIMEText
from pathlib import Path
from typing import Optional
import jwt, requests
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

BASE_DIR    = Path(__file__).parent
CONFIG_FILE = BASE_DIR / "config.json"
STATE_FILE  = BASE_DIR / "nick_stack_state.json"
LOG_FILE    = BASE_DIR / "nick_stack_log.txt"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)-8s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S UTC",
    handlers=[logging.FileHandler(LOG_FILE, encoding="utf-8"), logging.StreamHandler(sys.stdout)],
)
log = logging.getLogger("NickStack")

def load_config():
    with open(CONFIG_FILE, encoding="utf-8") as f: return json.load(f)

def load_state():
    d = {"initialized":False,"frozen":False,"last_rebalance_ts":0,"btc_200wk_ma":None,
         "btc_200wk_ma_ts":0,"btc_ath_since_start":None,"btc_24h_open":None,"btc_24h_open_ts":0,
         "layer2_open_buys":[],"layer2_triggered_rule_ids":[],"layer3_entry_price_avg":None,
         "layer3_qty":0.0,"take_profit_fired":[],"pending_limit_orders":[],
         "layer1_setup_done":False,"layer3_setup_done":False}
    if STATE_FILE.exists():
        with open(STATE_FILE, encoding="utf-8") as f: s = json.load(f)
        for k,v in d.items(): s.setdefault(k,v)
        return s
    return d

def save_state(s):
    with open(STATE_FILE,"w",encoding="utf-8") as f: json.dump(s,f,indent=2,default=str)

class CoinbaseClient:
    BASE = "https://api.coinbase.com/api/v3/brokerage"
    def __init__(self, api_key, api_secret, portfolio_uuid, dry_run=True):
        self.api_key=api_key; self.portfolio_uuid=portfolio_uuid; self.dry_run=dry_run
        raw=base64.b64decode(api_secret)
        self._ed_key=Ed25519PrivateKey.from_private_bytes(raw[:32])
    def _make_jwt(self, method, path):
        now=int(time.time()); uri_path=path.split("?")[0]
        p={"sub":self.api_key,"iss":"cdp","nbf":now,"exp":now+120,"uri":f"{method.upper()} api.coinbase.com{uri_path}"}
        h={"alg":"EdDSA","kid":self.api_key,"nonce":uuid.uuid4().hex}
        return jwt.encode(p,self._ed_key,algorithm="EdDSA",headers=h)
    def _request(self, method, path, **kw):
        url=self.BASE+path
        hdrs={"Authorization":f"Bearer {self._make_jwt(method,'/api/v3/brokerage'+path)}","Content-Type":"application/json"}
        for attempt in range(2):
            try:
                r=requests.request(method,url,headers=hdrs,timeout=15,**kw)
                if r.status_code>=500 and attempt==0: time.sleep(5); continue
                r.raise_for_status()
                return r.json() if r.text else {}
            except requests.exceptions.ConnectionError:
                if attempt==0: time.sleep(10); continue
                raise
            except requests.exceptions.HTTPError:
                log.error("HTTP %d: %s",r.status_code,r.text[:200]); raise
        return {}
    def get_portfolio_breakdown(self): return self._request("GET",f"/portfolios/{self.portfolio_uuid}")
    def get_product(self,pid): return self._request("GET",f"/products/{pid}")
    def get_candles(self,pid,start,end,gran): return self._request("GET",f"/products/{pid}/candles?start={start}&end={end}&granularity={gran}")
    def create_order(self,body):
        if self.dry_run:
            fid=f"DRY-{uuid.uuid4().hex[:8].upper()}"; log.info("[DRY RUN] Would place: %s",json.dumps(body,indent=2)); return {"order_id":fid}
        resp = self._request("POST","/orders",json=body)
        if not resp.get("success", True):
            err = resp.get("error_response", resp.get("failure_reason", resp))
            raise ValueError(f"Order rejected by Coinbase: {err}")
        return resp
    def cancel_orders(self,ids):
        if self.dry_run: return {}
        return self._request("POST","/orders/batch_cancel",json={"order_ids":ids})
    def get_order(self,oid):
        if oid.startswith("DRY-"): return {"order":{"order_id":oid,"status":"OPEN"}}
        return self._request("GET",f"/orders/historical/{oid}")

def send_alert(cfg,subject,body,level="INFO"):
    log.info("\n%s\n[ALERT %s] %s\n%s\n%s","="*60,level,subject,"="*60,body)
    ac=cfg.get("alerts",{})
    if not ac.get("email_enabled"): return
    try:
        msg=MIMEText(f"{body}\n\n-- Nick Stack Bot\n{datetime.now(timezone.utc).isoformat()}")
        msg["Subject"]=f"[NickStackBot] {subject}"; msg["From"]=ac["email_from"]; msg["To"]=ac["email_to"]
        with smtplib.SMTP(ac["smtp_host"],ac["smtp_port"]) as s:
            s.starttls(); s.login(ac["smtp_user"],ac["smtp_password"]); s.sendmail(ac["email_from"],ac["email_to"],msg.as_string())
    except Exception as e: log.warning("Email failed: %s",e)

def get_mid_price(client,pid): return float(client.get_product(pid).get("price",0))

def get_all_balances(client):
    resp=client.get_portfolio_breakdown(); bd=resp.get("breakdown",{}); pb=bd.get("portfolio_balances",{})
    bal={"USDC":float(pb.get("total_cash_equivalent_balance",{}).get("value",0))}
    for pos in bd.get("spot_positions",[]):
        a=pos.get("asset",""); q=float(pos.get("total_balance_crypto") or 0)
        if a and q>0: bal[a]=bal.get(a,0.0)+q
    return bal

def get_total_usd(balances,prices):
    return (balances.get("USDC",0)+balances.get("USD",0)
            +balances.get("BTC",0)*prices.get("BTC",0)
            +balances.get("ETH",0)*prices.get("ETH",0)
            +balances.get("SOL",0)*prices.get("SOL",0))

def fetch_btc_200wk_ma(client):
    try:
        end=int(time.time()); start=end-210*7*86400
        candles=client.get_candles("BTC-USDC",start,end,"ONE_WEEK").get("candles",[])
        closes=[float(c["close"]) for c in sorted(candles,key=lambda x:int(x["start"]))]
        if len(closes)<200: return None
        ma=sum(closes[-200:])/200; log.info("BTC 200-week MA: $%.2f",ma); return ma
    except Exception as e: log.error("200wk MA failed: %s",e); return None

def _pdec(q,inc): return max(0,-int(math.floor(math.log10(inc)))) if 0<inc<1 else 2
def _pstr(price,inc): return f"{price:.{_pdec(price,inc)}f}"
def _sstr(qty,inc):
    if inc<=0: return f"{qty:.8f}"
    r=math.floor(qty/inc)*inc; d=max(0,-int(math.floor(math.log10(inc)))) if 0<inc<1 else 0; return f"{r:.{d}f}"
def _incs(client,pid):
    p=client.get_product(pid); return float(p.get("base_increment","0.00000001")),float(p.get("quote_increment","0.01"))

def _order_body(client,pid,side,size_str,price_str=None,market=False):
    body={"client_order_id":uuid.uuid4().hex,"retail_portfolio_id":client.portfolio_uuid,"product_id":pid,"side":side}
    if market: body["order_configuration"]={"market_market_ioc":{"base_size":size_str}}
    else:       body["order_configuration"]={"limit_limit_gtc":{"base_size":size_str,"limit_price":price_str,"post_only":False}}
    return body

def buy(client,cfg,state,pid,usd,ref,label=""):
    slp=cfg["orders"]["limit_slippage_pct"]; lp=ref*(1+slp)
    bi,qi=_incs(client,pid); ss=_sstr(usd/lp,bi); ps=_pstr(lp,qi)
    if usd>cfg["portfolio"]["max_single_trade_usd_before_log"]: log.warning("LARGE TRADE $%.2f %s",usd,pid)
    try:
        r=client.create_order(_order_body(client,pid,"BUY",ss,ps)); oid=r.get("order_id")
        tag="[DRY RUN] " if cfg["dry_run"] else ""
        log.info("%sLIMIT BUY %s %s@$%s $%.2f %s",tag,pid,ss,ps,usd,label)
        send_alert(cfg,f"BUY {pid}",f"{tag}{ss} {pid} @ ${ps} (~${usd:.2f})\n{label}")
        state["pending_limit_orders"].append({"order_id":oid,"product_id":pid,"side":"BUY","placed_ts":time.time(),"label":label,"usd_amount":usd,"ref_price":ref})
        return oid
    except Exception as e: log.error("buy failed: %s",e); return None

def sell(client,cfg,state,pid,qty,lp,label=""):
    bi,qi=_incs(client,pid); ss=_sstr(qty,bi); ps=_pstr(lp,qi)
    if qty*lp>cfg["portfolio"]["max_single_trade_usd_before_log"]: log.warning("LARGE TRADE $%.2f %s SELL",qty*lp,pid)
    try:
        r=client.create_order(_order_body(client,pid,"SELL",ss,ps)); oid=r.get("order_id")
        tag="[DRY RUN] " if cfg["dry_run"] else ""
        log.info("%sLIMIT SELL %s %s@$%s %s",tag,pid,ss,ps,label)
        send_alert(cfg,f"SELL {pid}",f"{tag}{ss} {pid} @ ${ps}\n{label}")
        state["pending_limit_orders"].append({"order_id":oid,"product_id":pid,"side":"SELL","placed_ts":time.time(),"label":label,"base_qty":qty,"ref_price":lp})
        return oid
    except Exception as e: log.error("sell failed: %s",e); return None

def mkt_sell(client,cfg,pid,qty,label=""):
    bi,_=_incs(client,pid); ss=_sstr(qty,bi)
    try:
        r=client.create_order(_order_body(client,pid,"SELL",ss,market=True)); oid=r.get("order_id")
        tag="[DRY RUN] " if cfg["dry_run"] else ""
        log.warning("%sMARKET SELL %s %s %s",tag,pid,ss,label)
        send_alert(cfg,f"MARKET SELL {pid}",f"{tag}{ss} {pid}\n{label}",level="WARNING"); return oid
    except Exception as e: log.error("mkt_sell failed: %s",e); return None

def check_timeouts(client,cfg,state):
    timeout=cfg["rebalancing"]["limit_order_timeout_hours"]*3600; now=time.time(); keep=[]
    for o in state.get("pending_limit_orders",[]):
        try: status=client.get_order(o["order_id"]).get("order",{}).get("status","")
        except: keep.append(o); continue
        if status in ("FILLED","CANCELLED"): log.info("Order %s %s (%s)",o["order_id"],status,o["label"]); continue
        if now-o["placed_ts"]>=timeout:
            log.warning("Order %s unfilled 24h — converting to market",o["order_id"])
            client.cancel_orders([o["order_id"]])
            if o["side"]=="SELL": mkt_sell(client,cfg,o["product_id"],o.get("base_qty",0),label=f"timeout-{o['order_id']}")
        else: keep.append(o)
    state["pending_limit_orders"]=keep

def hard_stop(client,cfg,state,total):
    floor=cfg["portfolio"]["hard_stop_portfolio_floor_usd"]
    if total<floor:
        if not state["frozen"]:
            state["frozen"]=True; save_state(state)
            msg=f"Portfolio ${total:.2f} below floor ${floor:.2f}. TRADING FROZEN.\nEdit nick_stack_state.json -> frozen: false to resume."
            log.critical(msg); send_alert(cfg,"HARD STOP",msg,level="CRITICAL")
        return True
    if state["frozen"]: log.warning("Bot frozen. Edit nick_stack_state.json to unfreeze."); return True
    return False

def initial_setup(client,cfg,state,prices):
    cap=cfg["portfolio"]["starting_capital_usd"]
    log.info("=== INITIAL SETUP: deploying $%.2f ===",cap)
    l1=cap*cfg["layer1"]["allocation_pct"]
    if not state["layer1_setup_done"]:
        buy(client,cfg,state,"BTC-USDC",l1*cfg["layer1"]["btc_pct"],prices["BTC"],label="l1-init-btc")
        time.sleep(1)
        buy(client,cfg,state,"ETH-USDC",l1*cfg["layer1"]["eth_pct"],prices["ETH"],label="l1-init-eth")
        state["layer1_setup_done"]=True
    if not state["layer3_setup_done"]:
        l3=cap*cfg["layer3"]["allocation_pct"]
        buy(client,cfg,state,"SOL-USDC",l3,prices["SOL"],label="l3-init-sol")
        state["layer3_entry_price_avg"]=prices["SOL"]; state["layer3_qty"]=l3/prices["SOL"]; state["layer3_setup_done"]=True
    state["btc_ath_since_start"]=prices["BTC"]; state["initialized"]=True; save_state(state)
    log.info("Initial setup complete.")

def upd_24h(state,btc):
    if time.time()-state["btc_24h_open_ts"]>=86400:
        state["btc_24h_open"]=btc; state["btc_24h_open_ts"]=time.time(); log.info("24h open reset: $%.2f",btc)

def l2_dips(client,cfg,state,btc):
    triggered=state.get("layer2_triggered_rule_ids",[])
    for rule in cfg["layer2"]["dip_rules"]:
        rid=rule["rule_id"]
        if rid in triggered: continue
        if rule["drop_type"]=="24h_pct":
            o=state.get("btc_24h_open");
            if not o: continue
            fired=(btc-o)/o<=rule["threshold"]
        elif rule["drop_type"]=="from_high_pct":
            ath=state.get("btc_ath_since_start")
            if not ath: continue
            fired=(btc-ath)/ath<=rule["threshold"]
        else: continue
        if not fired: continue
        log.info("Layer2 dip '%s' @ BTC $%.2f",rid,btc)
        bid=buy(client,cfg,state,"BTC-USDC",rule["buy_usd"],btc,label=f"l2-{rid}")
        if not bid: continue
        sp=btc*(1+cfg["layer2"]["sell_above_entry_pct"])
        sid=sell(client,cfg,state,"BTC-USDC",rule["buy_usd"]/btc,sp,label=f"l2-sell-{rid}")
        state["layer2_open_buys"].append({"rule_id":rid,"entry_price":btc,"qty_btc":rule["buy_usd"]/btc,"sell_order_id":sid,"sell_price":sp,"ts":time.time()})
        triggered.append(rid); state["layer2_triggered_rule_ids"]=triggered; save_state(state)

def l2_fills(client,state):
    rem=[]
    for b in state.get("layer2_open_buys",[]):
        try: filled=client.get_order(b["sell_order_id"]).get("order",{}).get("status")=="FILLED"
        except: filled=False
        if filled:
            log.info("L2 sell filled: BTC @ $%.2f (entry $%.2f, +%.1f%%)",b["sell_price"],b["entry_price"],(b["sell_price"]/b["entry_price"]-1)*100)
            rid=b["rule_id"]
            if rid in state["layer2_triggered_rule_ids"]: state["layer2_triggered_rule_ids"].remove(rid)
        else: rem.append(b)
    state["layer2_open_buys"]=rem

def l2_reset(state,btc):
    o=state.get("btc_24h_open")
    if o and btc>=o and state.get("layer2_triggered_rule_ids"):
        log.info("BTC recovered above 24h open — resetting dip triggers"); state["layer2_triggered_rule_ids"]=[]

def l3_stop(client,cfg,state,sol):
    e=state.get("layer3_entry_price_avg"); q=state.get("layer3_qty",0.0)
    if not e or q<=0: return
    trailing=state.get("layer3_trailing_stop_usd")
    hard_stop=e*(1+cfg["layer3"]["stop_loss_pct"])
    new_t=trailing
    if sol>=130 and (new_t is None or new_t<100): new_t=100.0
    elif sol>=100 and (new_t is None or new_t<75): new_t=75.0
    if new_t!=trailing:
        state["layer3_trailing_stop_usd"]=new_t
        msg=f"SOL trailing stop moved to ${new_t:.2f} (price ${sol:.2f}, entry ${e:.2f})"
        log.info(msg); send_alert(cfg,"SOL Trailing Stop Updated",msg); save_state(state)
    eff=max(hard_stop, trailing or 0)
    if sol<=eff:
        msg=f"SOL stop-loss: entry ${e:.2f} now ${sol:.2f} stop ${eff:.2f}"
        log.warning(msg); send_alert(cfg,"Layer3 Stop Loss",msg,level="WARNING")
        sid=sell(client,cfg,state,"SOL-USDC",q,sol*0.999,label="l3-stop")
        if sid:
            state["layer3_qty"]=0.0; state["layer3_entry_price_avg"]=None
            state["layer3_trailing_stop_usd"]=None; save_state(state)
def l1_200wk(client,cfg,state,bal,prices):
    ma=state.get("btc_200wk_ma")
    if not ma: return False
    bp=prices["BTC"]
    if bp<ma:
        if not state.get("btc_below_ma_alerted"):
            pct=(ma-bp)/ma*100
            msg=(f"WARNING: BTC (${bp:,.2f}) approaching/below 200-week MA ${ma:,.2f} ({pct:.1f}% below).\n"
                 "All new buys paused. Manual review required.\n"
                 f"Will resume when BTC recovers above ${ma:,.2f}.")
            log.warning(msg); send_alert(cfg,"BTC Near 200-Week MA — Buys Paused",msg,level="WARNING")
            state["btc_below_ma"]=True; state["btc_below_ma_alerted"]=True; save_state(state)
        return True
    if state.get("btc_below_ma"):
        msg=f"BTC (${bp:,.2f}) recovered above 200-week MA (${ma:,.2f}). Resuming buys."
        log.info(msg); send_alert(cfg,"BTC Recovered Above 200-Week MA — Buys Resumed",msg)
        state["btc_below_ma"]=False; state["btc_below_ma_alerted"]=False; save_state(state)
    return False
def take_profits(client,cfg,state,bal,prices):
    fired=state.get("take_profit_fired",[])
    for r in cfg["take_profit_rules"]:
        a=r["asset"]; t=r["price_usd"]; k=f"{a}-{t}"
        if k in fired or prices.get(a,0)<t: continue
        q=bal.get(a,0.0)*r["sell_pct_of_position"]
        if q<0.0001: fired.append(k); state["take_profit_fired"]=fired; continue
        msg=f"Take-profit: {a} @ ${prices[a]:,.2f} (target ${t:,.0f}) selling {r['sell_pct_of_position']*100:.0f}%: {q:.6f}"
        log.info(msg); send_alert(cfg,f"Take Profit {a} ${t:,.0f}",msg)
        sell(client,cfg,state,f"{a}-USD",q,prices[a]*(1-cfg["orders"]["limit_slippage_pct"]),label=f"tp-{k}")
        fired.append(k); state["take_profit_fired"]=fired; save_state(state)

def rebalance(client,cfg,state,bal,prices,total):
    if time.time()-state["last_rebalance_ts"]<cfg["rebalancing"]["check_interval_hours"]*3600: return
    if state.get("pending_limit_orders"): log.info("Skipping rebalance — pending orders still open"); return
    log.info("=== WEEKLY REBALANCE ==="); state["last_rebalance_ts"]=time.time()
    if total<5: save_state(state); return
    targets={"BTC":cfg["layer1"]["allocation_pct"]*cfg["layer1"]["btc_pct"],
              "ETH":cfg["layer1"]["allocation_pct"]*cfg["layer1"]["eth_pct"],
              "SOL":cfg["layer3"]["allocation_pct"]}
    drift=cfg["rebalancing"]["drift_threshold_pct"]; slp=cfg["orders"]["limit_slippage_pct"]
    below_ma=state.get("btc_200wk_ma") and prices.get("BTC",0)<state["btc_200wk_ma"]
    for a,tgt in targets.items():
        cur=bal.get(a,0.0)*prices.get(a,0.0)/total; d=(tgt-cur)*total
        log.info("  %s: %.1f%% vs %.1f%%",a,cur*100,tgt*100)
        if abs(d)<1 or abs(cur-tgt)<drift: continue
        pid=f"{a}-USD"
        if d>0: buy(client,cfg,state,pid,d,prices[a],label=f"rebal-{a}")
        else:
            if a in ("BTC","ETH") and below_ma: log.warning("Skip %s rebal-sell: below 200wk MA",a); continue
            sell(client,cfg,state,pid,abs(d)/prices[a],prices[a]*(1-slp),label=f"rebal-{a}")
    save_state(state)


def check_for_deposit(client,cfg,state,balances,prices,buys_paused):
    usdc_now=balances.get("USDC",0.0)+balances.get("USD",0.0)
    usdc_last=state.get("last_known_usdc_balance",0.0)
    deposit=usdc_now-usdc_last
    if deposit<1.0:
        state["last_known_usdc_balance"]=usdc_now; return
    log.info("Deposit detected: +$%.2f USDC",deposit)
    state["last_known_usdc_balance"]=usdc_now
    btc_usd=deposit*0.60*0.60; eth_usd=deposit*0.60*0.40; l3_usd=deposit*0.10
    msg=(f"New deposit of ${deposit:.2f} detected.\n"
         f"  Layer 1: ${btc_usd:.2f} BTC + ${eth_usd:.2f} ETH\n"
         f"  Layer 2: ${deposit*0.30:.2f} USDC reserve\n"
         f"  Layer 3: ${l3_usd:.2f} SOL"
         +("\n  NOTE: Buys paused — will execute when BTC recovers above 200-week MA." if buys_paused else ""))
    send_alert(cfg,f"Deposit Detected: +${deposit:.2f}",msg)
    if not buys_paused:
        place_limit_buy(client,cfg,state,"BTC-USDC",btc_usd,prices["BTC"],label="deposit-btc")
        place_limit_buy(client,cfg,state,"ETH-USDC",eth_usd,prices["ETH"],label="deposit-eth")
        place_limit_buy(client,cfg,state,"SOL-USDC",l3_usd,prices["SOL"],label="deposit-sol")
    save_state(state)

def maybe_generate_weekly_report(cfg,state,balances,prices,total_usd):
    import datetime as dt
    now_local=dt.datetime.now()
    if now_local.weekday()!=6 or now_local.hour<8: return
    if time.time()-state.get("last_weekly_report_ts",0)<6*86400: return
    last_val=state.get("last_weekly_portfolio_usd") or total_usd
    pct_chg=(total_usd-last_val)/last_val*100 if last_val else 0
    btc_p=prices.get("BTC",0); eth_p=prices.get("ETH",0); sol_p=prices.get("SOL",0)
    btc_q=balances.get("BTC",0); eth_q=balances.get("ETH",0); sol_q=balances.get("SOL",0)
    usdc=balances.get("USDC",0); ma=state.get("btc_200wk_ma",0)
    ma_dist=(btc_p-ma)/ma*100 if ma else 0
    fired=state.get("take_profit_fired",[])
    lines=["="*60,"NICK STACK BOT — WEEKLY REPORT",
           f"Portfolio: ${total_usd:,.2f}  (last week: ${last_val:,.2f}, {pct_chg:+.1f}%)",
           f"  BTC  {btc_q:.6f} = ${btc_q*btc_p:,.2f} ({btc_q*btc_p/total_usd*100:.1f}%)",
           f"  ETH  {eth_q:.4f} = ${eth_q*eth_p:,.2f} ({eth_q*eth_p/total_usd*100:.1f}%)",
           f"  SOL  {sol_q:.4f} = ${sol_q*sol_p:,.2f} ({sol_q*sol_p/total_usd*100:.1f}%)",
           f"  USDC ${usdc:,.2f} ({usdc/total_usd*100:.1f}%)",
           f"BTC 200-week MA: ${ma:,.2f} ({ma_dist:+.1f}% from price)"]
    if abs(ma_dist)<5: lines.append("  ⚠ BTC within 5% of 200-week MA")
    if state.get("btc_below_ma"): lines.append("  ⚠ BUYS PAUSED — BTC below 200-week MA")
    lines.append("Take-profit levels:")
    for rule in cfg.get("take_profit_rules",[]):
        key=f"{rule['asset']}-{rule['price_usd']}"; status="FIRED" if key in fired else "pending"
        lines.append(f"  {rule['asset']} @ ${rule['price_usd']:,} sell {rule['sell_pct_of_position']*100:.0f}% [{status}]")
    lines.append("="*60)
    report="\n".join(lines)
    log.info("\n%s",report); send_alert(cfg,"Nick Stack Bot — Weekly Report",report)
    state["last_weekly_report_ts"]=time.time(); state["last_weekly_portfolio_usd"]=total_usd; save_state(state)

def log_tax_event(asset,qty,sale_price,cost_basis,label=""):
    import csv
    sale_value=qty*sale_price; gain_loss=sale_value-cost_basis
    tax_log=Path(__file__).parent/"tax_log.csv"
    write_header=not tax_log.exists()
    with open(tax_log,"a",newline="",encoding="utf-8") as f:
        w=csv.writer(f)
        if write_header: w.writerow(["Date","Asset","Amount Sold","Sale Price","Sale Value USD","Estimated Cost Basis","Estimated Gain/Loss","Label"])
        w.writerow([datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),asset,f"{qty:.8f}",f"{sale_price:.2f}",f"{sale_value:.2f}",f"{cost_basis:.2f}",f"{gain_loss:.2f}",label])
    log.info("Tax event logged: sold %.6f %s @ $%.2f | gain/loss $%.2f",qty,asset,sale_price,gain_loss)

def run():
    cfg=load_config(); state=load_state()
    tag=" [DRY RUN]" if cfg["dry_run"] else " [LIVE TRADING]"
    log.info("="*60); log.info("Nick Stack Bot%s",tag)
    log.info("Portfolio: %s | $%.2f",cfg["portfolio"]["name"],cfg["portfolio"]["starting_capital_usd"])
    log.info("="*60)
    if cfg["dry_run"]: log.info("DRY RUN ON — set dry_run: false in config.json to trade live.")
    client=CoinbaseClient(cfg["api"]["api_key"],cfg["api"]["api_secret"],cfg["api"]["portfolio_uuid"],cfg["dry_run"])
    try:
        prices={a:get_mid_price(client,f"{a}-USD") for a in ["BTC","ETH","SOL"]}
        bal=get_all_balances(client); total=get_total_usd(bal,prices)
        log.info("Connected. Portfolio: $%.2f | BTC $%.2f ETH $%.2f SOL $%.2f",total,prices["BTC"],prices["ETH"],prices["SOL"])
    except Exception as e: log.error("Startup failed: %s",e); sys.exit(1)

    def refresh_ma():
        if time.time()-state.get("btc_200wk_ma_ts",0)>86400:
            ma=fetch_btc_200wk_ma(client)
            if ma: state["btc_200wk_ma"]=ma; state["btc_200wk_ma_ts"]=time.time()
            save_state(state)
    refresh_ma()

    tick=0
    while True:
        tick+=1
        log.info("-"*60)
        log.info("Tick #%d | %s%s",tick,datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),tag)
        try:
            prices={a:get_mid_price(client,f"{a}-USD") for a in ["BTC","ETH","SOL"]}
            bal=get_all_balances(client); total=get_total_usd(bal,prices)
            log.info("Portfolio $%.2f | BTC $%.2f ETH $%.2f SOL $%.2f",total,prices["BTC"],prices["ETH"],prices["SOL"])
            log.info("Holdings: BTC %.6f ETH %.4f SOL %.4f USDC %.2f",bal.get("BTC",0),bal.get("ETH",0),bal.get("SOL",0),bal.get("USDC",0))
            if hard_stop(client,cfg,state,total): time.sleep(cfg["loop_interval_seconds"]); continue
            if not state["initialized"]:
                initial_setup(client,cfg,state,prices)
                time.sleep(2); continue
            btc=prices["BTC"]
            if not state.get("btc_ath_since_start") or btc>state["btc_ath_since_start"]: state["btc_ath_since_start"]=btc
            upd_24h(state,btc)
            l1_200wk(client,cfg,state,bal,prices)
            l2_fills(client,state); l2_reset(state,btc); l2_dips(client,cfg,state,btc)
            l3_stop(client,cfg,state,prices["SOL"])
            take_profits(client,cfg,state,bal,prices)
            rebalance(client,cfg,state,bal,prices,total)
            check_timeouts(client,cfg,state)
            refresh_ma(); save_state(state)
        except KeyboardInterrupt:
            log.info("Stopped."); save_state(state); break
        except Exception as e:
            log.error("Tick error: %s",e,exc_info=True)
        log.info("Sleeping %ds...",cfg["loop_interval_seconds"])
        time.sleep(cfg["loop_interval_seconds"])

if __name__=="__main__": run()
