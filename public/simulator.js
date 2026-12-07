(() => {
"use strict";
const $=id=>document.getElementById(id);
const Engine=window.LTASimulatorEngine;
if(!Engine) { $("interpretation").textContent="Simulation engine failed to load. Reload the page or contact the administrator."; return; }
const money=n=>new Intl.NumberFormat("en-US",{style:"currency",currency:"USD",maximumFractionDigits:0}).format(Number.isFinite(n)?n:0);
const number=n=>new Intl.NumberFormat("en-US",{maximumFractionDigits:1}).format(Number.isFinite(n)?n:0);
const pct=n=>(Number.isFinite(n)?n:0).toFixed(1)+"%";
let selected="saas",lastReceipt=null;
function readInputs() {
 const raw={};
 for(const [key] of Engine.definitions[selected].fields) raw[key]=$(key).value;
 const values=Engine.normalize(selected,raw);
 for(const [key,value] of Object.entries(values)) $(key).value=String(value);
 return values;
}
function renderFields() {
 const d=Engine.definitions[selected];
 $("modelTitle").textContent=d.title;
 $("modelDescription").textContent=d.description+(d.extra?" "+d.extra:"");
 const host=$("assumptionFields");host.replaceChildren();
 for(const [key,label,value,min,max,step] of d.fields) {
  const wrap=document.createElement("div"),lab=document.createElement("label"),input=document.createElement("input");
  lab.htmlFor=key;lab.textContent=label;input.id=key;input.type="number";input.inputMode="decimal";input.min=String(min);input.max=String(max);input.step=String(step);input.value=String(value);
  wrap.append(lab,input);host.append(wrap);
 }
 document.querySelectorAll("[data-model]").forEach(b=>b.setAttribute("aria-pressed",String(b.dataset.model===selected)));
 run();
}
function barRow(label,value,max,kind) {
 const row=document.createElement("div");row.className="barrow";
 const name=document.createElement("span");name.textContent=label;
 const track=document.createElement("div");track.className="track";
 const fill=document.createElement("div");fill.className="fill "+(kind||"");fill.style.width=Math.min(100,Math.abs(value)/Math.max(1,max)*100)+"%";track.append(fill);
 const amount=document.createElement("strong");amount.textContent=money(value);
 row.append(name,track,amount);return row;
}
function run() {
 const values=readInputs(),scenario=$("scenario").value,result=Engine.calculate(selected,values,scenario);
 $("revenue").textContent=money(result.revenue);$("costs").textContent=money(result.costs);
 $("profit").textContent=money(result.profit);$("profit").className=result.profit>=0?"positive":"negative";
 $("margin").textContent=pct(result.margin);$("margin").className=result.margin>=0?"positive":"negative";
 $("grossMargin").textContent=pct(result.gross_margin);
 $("breakEven").textContent=result.break_even_volume===null?"N/A":number(result.break_even_volume)+" "+result.unit;
 $("runway").textContent=result.runway_months===null?">12 months":"~"+number(result.runway_months)+" months";
 $("annualRevenue").textContent=money(result.twelve_month_revenue);
 $("annualProfit").textContent=money(result.twelve_month_operating_profit);
 $("cashEnd").textContent=money(result.cash_end_12m);
 $("minimumCash").textContent=money(result.minimum_cash_12m);
 const composition=$("composition");composition.replaceChildren();
 const max=Math.max(1,result.revenue,result.variable_cost,result.fixed,Math.abs(result.profit));
 composition.append(barRow("Revenue",result.revenue,max,""),barRow("Variable costs",result.variable_cost,max,"cost"),barRow("Fixed costs",result.fixed,max,"cost"),barRow("Operating profit",result.profit,max,result.profit<0?"loss":""));
 const comparisons=Object.keys(Engine.scenarios).map(s=>Engine.calculate(selected,values,s));
 const sensitivity=$("sensitivity");sensitivity.replaceChildren();
 const maxProfit=Math.max(1,...comparisons.map(x=>Math.abs(x.profit)));
 for(const x of comparisons) sensitivity.append(barRow(({base:"Base",upside:"Upside",downside:"Downside",shock:"Severe stress"})[x.scenario],x.profit,maxProfit,x.profit<0?"loss":""));
 const projection=$("projectionRows");projection.replaceChildren();
 for(const p of result.projection) {
  const tr=document.createElement("tr");
  for(const value of [p.month,money(p.revenue),money(p.total_cost),money(p.operating_profit),money(p.closing_cash)]) {
   const td=document.createElement("td");td.textContent=String(value);tr.append(td);
  }
  projection.append(tr);
 }
 let message=result.profit>=0?"Current monthly operating result is positive.":"Current monthly operating result is negative.";
 if(result.break_even_volume===null) message+=" Unit contribution is zero or negative; no finite break-even volume is calculated.";
 if(result.runway_months!==null) message+=" Projected cash depletion occurs at approximately "+number(result.runway_months)+" months.";
 else message+=" Starting cash is not depleted within the 12-month projection.";
 message+=" Cash projection uses operating profit as a simplified cash-flow proxy; it excludes taxes, capital expenditure, working capital, financing, debt service, and timing differences.";
 $("interpretation").textContent=message+" All figures are deterministic outputs from synthetic assumptions.";
 lastReceipt={
  receipt_type:"LTA_SYNTHETIC_BUSINESS_SIMULATION",receipt_version:2,engine_version:Engine.ENGINE_VERSION,
  generated_at:new Date().toISOString(),production_evidence:false,cryptographically_signed:false,
  model:result.model,model_name:Engine.definitions[selected].title,scenario,
  assumptions:values,scenario_result:result,scenario_comparison:comparisons,
  methodology:{projection_months:12,revenue_growth_applies_to_volume:true,fixed_cost_inflation_applies_monthly:true,cash_runway_method:"Monthly operating profit is used as a simplified cash-flow proxy; first projected zero-cash crossing is linearly interpolated.",excluded_items:["taxes","capital expenditure","working capital","financing","debt service","payment timing","seasonality","bad debt","regulatory capital where applicable"]},
  limitations:["Synthetic data only; not real transactions or business records.","Not a forecast, valuation, credit decision, investment recommendation, or legal conclusion.","Not written to the LTA audit ledger and not cryptographically signed.","Model outputs depend entirely on user-supplied assumptions and simplified formulas."]
 };
 $("receiptOutput").textContent=JSON.stringify(lastReceipt,null,2);
 $("receiptState").textContent="Local synthetic receipt v2 generated; unsigned and not production evidence.";
}
document.querySelectorAll("[data-model]").forEach(b=>b.addEventListener("click",()=>{selected=b.dataset.model;renderFields();}));
$("runSimulation").addEventListener("click",run);
$("resetModel").addEventListener("click",renderFields);
$("scenario").addEventListener("change",run);
$("exportReceipt").addEventListener("click",()=>{
 if(!lastReceipt){$("receiptState").textContent="Run a simulation first.";return;}
 const blob=new Blob([JSON.stringify(lastReceipt,null,2)],{type:"application/json"}),url=URL.createObjectURL(blob),a=document.createElement("a");
 a.href=url;a.download="lta-synthetic-simulation-"+selected+"-v2.json";document.body.appendChild(a);a.click();a.remove();
 window.setTimeout(()=>URL.revokeObjectURL(url),1000);
 $("receiptState").textContent="Synthetic JSON receipt exported locally from this browser.";
});
renderFields();
})();