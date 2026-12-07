(() => {
"use strict";
const $=id=>document.getElementById(id);
const Engine=window.LTASimulatorEngine;
if(!Engine) { $("interpretation").textContent="Simulation engine failed to load. Reload the page or contact the administrator."; return; }
const money=n=>new Intl.NumberFormat("en-US",{style:"currency",currency:"USD",maximumFractionDigits:0}).format(Number.isFinite(n)?n:0);
const number=n=>new Intl.NumberFormat("en-US",{maximumFractionDigits:1}).format(Number.isFinite(n)?n:0);
const pct=n=>(Number.isFinite(n)?n:0).toFixed(1)+"%";
const scenarioNames={base:"Base",upside:"Upside",downside:"Downside",shock:"Severe stress"};
function addFrameworkMetric(label,value) {
 const card=document.createElement("div"),name=document.createElement("span"),amount=document.createElement("strong");
 card.className="metric";name.textContent=label;amount.textContent=String(value);card.append(name,amount);return card;
}
async function loadFrameworkInventory() {
 const state=$("frameworkState"),summary=$("frameworkSummary"),rows=$("frameworkRows");
 if(!state||!summary||!rows)return;
 try {
  const response=await fetch("/simulator-capabilities.json",{credentials:"same-origin",cache:"no-store",redirect:"error"});
  if(!response.ok)throw new Error("HTTP "+response.status);
  const inventory=await response.json();
  if(!Array.isArray(inventory.capabilities))throw new Error("Capability inventory schema is invalid");
  const capabilities=inventory.capabilities;
  const count=status=>capabilities.filter(item=>item.status===status).length;
  summary.replaceChildren(
   addFrameworkMetric("Capabilities inventoried",capabilities.length),
   addFrameworkMetric("Implemented and tested",count("implemented_and_tested")),
   addFrameworkMetric("Source reviewed",count("implemented_source_reviewed")),
   addFrameworkMetric("Planned / not present",count("documented_or_planned")+count("not_present"))
  );
  rows.replaceChildren();
  for(const item of capabilities) {
   const tr=document.createElement("tr");
   const name=document.createElement("td"),module=document.createElement("td"),statusCell=document.createElement("td"),pill=document.createElement("span");
   name.textContent=item.name;module.textContent=String(item.lab_module||"unassigned").replaceAll("_"," ");
   pill.className="framework-status";
   const labels={
    implemented_and_tested:"Implemented · tests present",
    implemented_source_reviewed:"Implemented · review required",
    documented_or_planned:"Planned / documented",
    not_present:"Not implemented"
   };
   pill.textContent=labels[item.status]||"Unknown status";statusCell.append(pill);
   tr.append(name,module,statusCell);rows.append(tr);
  }
  state.textContent="Inventory "+inventory.inventory_version+" · source baseline "+inventory.production_source_commit.slice(0,7)+" · status describes production source, not Lab test coverage. Synthetic-only boundary is active.";
 } catch(error) {
  summary.replaceChildren(addFrameworkMetric("Capability inventory","Unavailable"));
  rows.replaceChildren();
  state.textContent="Could not load the source-reviewed capability inventory: "+error.message;
 }
}
let selected="saas",lastReceipt=null,lastReport=null;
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
function svgNode(tag,attrs,text) {
 const node=document.createElementNS("http://www.w3.org/2000/svg",tag);
 for(const [key,value] of Object.entries(attrs||{})) node.setAttribute(key,String(value));
 if(text!==undefined) node.textContent=String(text);
 return node;
}
function clearSvg(id) { const svg=$(id);while(svg.firstChild)svg.removeChild(svg.firstChild);return svg; }
function chartText(svg,x,y,text,anchor) { svg.append(svgNode("text",{x,y,"text-anchor":anchor||"middle"},text)); }
function renderPerformanceChart(projection) {
 const svg=clearSvg("performanceChart"),W=900,H=300,L=66,R=18,T=18,B=42,plotW=W-L-R,plotH=H-T-B;
 const series=[{key:"revenue",label:"Revenue",color:"#b6f36a"},{key:"total_cost",label:"Operating costs",color:"#f0c674"},{key:"operating_profit",label:"Operating profit",color:"#7fc7ff"}];
 const values=projection.flatMap(p=>[p.revenue,p.total_cost,p.operating_profit]),lo=Math.min(0,...values),hi=Math.max(1,...values),pad=(hi-lo)*.1||1,min=lo-pad,max=hi+pad;
 const x=i=>L+(i/(projection.length-1))*plotW,y=v=>T+(max-v)/(max-min)*plotH;
 for(let i=0;i<=4;i++){const v=min+(max-min)*i/4,yy=y(v);svg.append(svgNode("line",{x1:L,y1:yy,x2:W-R,y2:yy,class:"gridline"}));chartText(svg,L-9,yy+4,money(v),"end");}
 for(let i=0;i<projection.length;i+=2)chartText(svg,x(i),H-13,"M"+projection[i].month);
 series.forEach(s=>{
  const d=projection.map((p,i)=>(i?"L":"M")+x(i)+","+y(p[s.key])).join(" ");
  svg.append(svgNode("path",{d,class:"series",stroke:s.color}));
  projection.forEach((p,i)=>svg.append(svgNode("circle",{cx:x(i),cy:y(p[s.key]),r:3.5,fill:s.color,class:"point"})));
 });
 svg.append(svgNode("line",{x1:L,y1:y(0),x2:W-R,y2:y(0),class:"axis","stroke-dasharray":"4 4"}));
}
function renderCashChart(result) {
 const svg=clearSvg("cashChart"),W=560,H=260,L=66,R=14,T=18,B=38,vals=[result.cash_start,...result.projection.map(p=>p.closing_cash)],lo=Math.min(0,...vals),hi=Math.max(1,...vals),pad=(hi-lo)*.1||1,min=lo-pad,max=hi+pad;
 const x=i=>L+(i/(vals.length-1))*(W-L-R),y=v=>T+(max-v)/(max-min)*(H-T-B);
 for(let i=0;i<=4;i++){const v=min+(max-min)*i/4,yy=y(v);svg.append(svgNode("line",{x1:L,y1:yy,x2:W-R,y2:yy,class:"gridline"}));chartText(svg,L-8,yy+4,money(v),"end");}
 const d=vals.map((v,i)=>(i?"L":"M")+x(i)+","+y(v)).join(" ");
 const area=d+" L"+x(vals.length-1)+","+(H-B)+" L"+x(0)+","+(H-B)+" Z";
 svg.append(svgNode("path",{d:area,fill:"#b6f36a",opacity:".12"}));
 svg.append(svgNode("path",{d,class:"series",stroke:"#b6f36a"}));
 vals.forEach((v,i)=>svg.append(svgNode("circle",{cx:x(i),cy:y(v),r:3.5,fill:"#b6f36a",class:"point"})));
 for(let i=0;i<vals.length;i+=3)chartText(svg,x(i),H-12,i===0?"Start":"M"+i);
 svg.append(svgNode("line",{x1:L,y1:y(0),x2:W-R,y2:y(0),class:"axis","stroke-dasharray":"4 4"}));
}
function renderScenarioChart(comparisons) {
 const svg=clearSvg("scenarioChart"),W=560,H=260,L=112,R=22,T=16,B=22,vals=comparisons.map(x=>x.twelve_month_operating_profit),lo=Math.min(0,...vals),hi=Math.max(0,...vals),range=Math.max(1,hi-lo),x0=L+(0-lo)/range*(W-L-R),usable=W-L-R;
 svg.append(svgNode("line",{x1:x0,y1:T,x2:x0,y2:H-B,class:"axis"}));
 comparisons.forEach((r,i)=>{
  const yy=T+20+i*54,w=Math.abs(r.twelve_month_operating_profit)/range*usable;
  chartText(svg,L-10,yy+14,scenarioNames[r.scenario],"end");
  svg.append(svgNode("rect",{x:r.twelve_month_operating_profit>=0?x0:x0-w,y:yy,width:Math.max(1,w),height:25,rx:4,fill:r.twelve_month_operating_profit>=0?"#b6f36a":"#ff8b82"}));
  chartText(svg,r.twelve_month_operating_profit>=0?Math.min(W-R-2,x0+w+5):Math.max(L+2,x0-w-5),yy+17,money(r.twelve_month_operating_profit),r.twelve_month_operating_profit>=0?"start":"end");
 });
}
function reportText(id,text){$(id).textContent=text;}
function makeReport(result,comparisons,values) {
 const worst=comparisons.find(x=>x.scenario==="shock"),best=comparisons.find(x=>x.scenario==="upside"),base=comparisons.find(x=>x.scenario==="base");
 const downsideGap=base.twelve_month_operating_profit-worst.twelve_month_operating_profit;
 const contribution=result.revenue===0?null:(result.revenue-result.variable_cost)/Math.max(1,result.volume);
 const risks=[],actions=[];
 const d=Engine.definitions[selected];
 let outlook=result.twelve_month_operating_profit>=0?"positive cumulative operating profit":"negative cumulative operating profit";
 let liquidity=result.minimum_cash_12m<0?"cash turns negative within the projection":result.runway_months!==null?"cash depletion is projected during the 12-month horizon":"cash remains above zero in the 12-month model";
 let executive=d.title+" under the "+scenarioNames[result.scenario].toLowerCase()+" scenario produces "+money(result.profit)+" monthly operating profit ("+pct(result.margin)+" operating margin) and "+money(result.twelve_month_operating_profit)+" over 12 months. The model indicates "+outlook+"; "+liquidity+".";
 if(result.profit<0) risks.push("The selected scenario is currently loss-making at the modeled monthly run rate. Confirm whether the shortfall is temporary, structural, or caused by conservative inputs.");
 if(result.break_even_volume===null) risks.push("Unit contribution is non-positive, so the model cannot calculate a finite break-even volume. Pricing, variable cost, or monetization design needs review.");
 else if(result.break_even_volume>result.volume) risks.push("Break-even volume ("+number(result.break_even_volume)+") exceeds modeled scenario volume ("+number(result.volume)+"). Current activity is below the modeled break-even threshold.");
 if(result.runway_months!==null) risks.push("The simplified cash proxy crosses zero at approximately "+number(result.runway_months)+" months. This is a warning indicator, not a treasury forecast.");
 if(result.minimum_cash_12m<0) risks.push("Minimum projected cash is negative ("+money(result.minimum_cash_12m)+"), indicating a modeled funding gap.");
 if(worst.twelve_month_operating_profit<0) risks.push("The severe-stress case produces a 12-month operating loss of "+money(worst.twelve_month_operating_profit)+". The operating model is exposed to the combined stress assumptions.");
 if(values.growth>5) risks.push("Monthly volume growth is set above 5%. Sustained compounding at this rate should be validated against acquisition capacity, churn, throughput, and market constraints.");
 if(values.costInflation>1) risks.push("Fixed-cost inflation exceeds 1% per month. Validate wage, vendor, rent, energy, and infrastructure assumptions.");
 if(result.margin>60) risks.push("The modeled operating margin is above 60%. Confirm that all material delivery, support, payment, compliance, and overhead costs are represented.");
 if(!risks.length) risks.push("No threshold-based warning was triggered by the current rules. This does not establish that the assumptions are complete or that the business is low-risk.");
 actions.push("Validate each material input against dated source records, and record the owner, period, unit, and confidence level for each assumption.");
 actions.push("Run a controlled sensitivity review on price, volume, variable cost, fixed cost, and growth; document which assumptions drive the largest change in operating profit.");
 actions.push("Replace the operating-profit cash proxy with a monthly cash-flow model including receivables, payables, taxes, capex, financing, debt service, and working-capital timing before making funding decisions.");
 if(result.break_even_volume!==null) actions.push("Compare modeled break-even volume with actual capacity and demand; test whether the required volume is commercially and operationally achievable.");
 actions.push("Have finance and operational owners review model definitions, exclusions, and scenario ranges before using results in a business plan or external decision.");
 reportText("reportExecutive",executive);
 reportText("reportUnit",result.break_even_volume===null?"The modeled per-unit contribution is non-positive. A finite break-even volume is therefore not meaningful under the current assumptions. Review price realization, variable delivery costs, and any omitted revenue streams.": "Break-even is approximately "+number(result.break_even_volume)+" "+d.unit+" per month under the selected scenario, compared with modeled volume of "+number(result.volume)+". The current monthly gross margin is "+pct(result.gross_margin)+" and operating margin is "+pct(result.margin)+". This calculation assumes linear unit economics and fixed monthly overhead.");
 reportText("reportCash","Starting modeled cash is "+money(result.cash_start)+", ending cash after 12 months is "+money(result.cash_end_12m)+", and the minimum projected balance is "+money(result.minimum_cash_12m)+". "+(result.runway_months===null?"No zero-cash crossing is detected in the 12-month projection.":"The simplified model estimates a zero-cash crossing at "+number(result.runway_months)+" months.")+" Cash runway is calculated by adding operating profit to cash; it is not a cash-flow statement.");
 reportText("reportSensitivity","The upside case yields "+money(best.twelve_month_operating_profit)+" 12-month operating profit; the base case yields "+money(base.twelve_month_operating_profit)+"; and severe stress yields "+money(worst.twelve_month_operating_profit)+". The base-to-stress deterioration is "+money(downsideGap)+". These outcomes are driven by the engine's fixed scenario multipliers, not probability-weighted forecasts.");
 const riskList=$("reportRisks");riskList.replaceChildren();risks.forEach(t=>{const li=document.createElement("li");li.textContent=t;riskList.append(li);});
 const actionList=$("reportActions");actionList.replaceChildren();actions.forEach(t=>{const li=document.createElement("li");li.textContent=t;actionList.append(li);});
 $("reportMeta").replaceChildren();
 [d.title,scenarioNames[result.scenario]+" scenario","Engine "+Engine.ENGINE_VERSION,"Generated "+new Date().toLocaleString()].forEach(t=>{const span=document.createElement("span");span.textContent=t;$("reportMeta").append(span);});
 const metricRows=[["Monthly revenue",money(result.revenue)],["Monthly operating costs",money(result.costs)],["Monthly operating profit",money(result.profit)],["Operating margin",pct(result.margin)],["Gross margin",pct(result.gross_margin)],["Break-even volume",result.break_even_volume===null?"Not calculable":number(result.break_even_volume)+" "+d.unit],["12-month revenue",money(result.twelve_month_revenue)],["12-month operating profit",money(result.twelve_month_operating_profit)],["12-month ending cash",money(result.cash_end_12m)],["Minimum projected cash",money(result.minimum_cash_12m)],["Cash depletion estimate",result.runway_months===null?"Not within 12 months":number(result.runway_months)+" months"]];
 const metricsBody=$("reportMetrics");metricsBody.replaceChildren();metricRows.forEach(([label,value])=>{const tr=document.createElement("tr"),a=document.createElement("td"),b=document.createElement("td");a.textContent=label;b.textContent=value;tr.append(a,b);metricsBody.append(tr);});
 reportText("reportLimitations","Scope and limitations: synthetic assumptions only; rule-based analysis; no external source validation, probability model, tax treatment, working-capital schedule, capex, financing, debt service, seasonality, bad debt, or sector-specific regulatory capital. This report is not an audit, investment recommendation, credit decision, legal opinion, or EU AI Act conformity assessment.");
 lastReport={title:"Business Simulation Lab — Analytical Report",generated_at:new Date().toISOString(),model:d.title,scenario:scenarioNames[result.scenario],engine_version:Engine.ENGINE_VERSION,executive_assessment:executive,unit_economics:$("reportUnit").textContent,liquidity:$("reportCash").textContent,sensitivity:$("reportSensitivity").textContent,risks,decision_points:actions,limitations:$("reportLimitations").textContent,metrics:{monthly_revenue:result.revenue,monthly_costs:result.costs,monthly_operating_profit:result.profit,operating_margin_pct:result.margin,break_even_volume:result.break_even_volume,runway_months:result.runway_months,twelve_month_revenue:result.twelve_month_revenue,twelve_month_operating_profit:result.twelve_month_operating_profit,ending_cash:result.cash_end_12m,minimum_cash:result.minimum_cash_12m},production_evidence:false,cryptographically_signed:false};
 $("reportState").textContent="Rule-based analytical report generated locally; not independently verified.";
}

function renderMonteCarlo(result) {
 const m=result.metrics;
 reportText("mcP10",money(m.operating_profit_usd.p10));
 reportText("mcP50",money(m.operating_profit_usd.p50));
 reportText("mcP90",money(m.operating_profit_usd.p90));
 reportText("mcLoss",pct(m.probability_of_operating_loss_pct));
 reportText("mcCashBreach",pct(m.probability_of_cash_breach_pct));
 reportText("mcMeta",result.iterations+" trials · seed "+result.seed+" · independent uniform bounded inputs");
 reportText("mcCaveat",result.independence_assumption+" Percentiles describe the specified synthetic input ranges, not real-world confidence intervals or calibrated probabilities.");
}
function renderSensitivityTable(result) {
 const body=$("sensitivityRows");body.replaceChildren();
 result.drivers.forEach(row=>{
  const tr=document.createElement("tr");
  const label=document.createElement("td");label.textContent=row.driver.replace(/[A-Z]/g,m=>" "+m.toLowerCase()).replace(/^./,m=>m.toUpperCase());
  const low=document.createElement("td");low.textContent=money(row.low_delta);
  const high=document.createElement("td");high.textContent=money(row.high_delta);
  const impact=document.createElement("td");impact.textContent=money(row.impact);
  tr.append(label,low,high,impact);body.append(tr);
 });
}

function readAssumptionMetadata() {
 const raw=$("assumptionMetadata").value.trim();
 if(!raw) { reportText("assumptionMetadataState","No source metadata supplied; all assumptions remain unverified.");return {}; }
 try {
  const value=JSON.parse(raw);
  if(!value||typeof value!=="object"||Array.isArray(value)) throw new Error("Metadata must be a JSON object keyed by assumption name.");
  reportText("assumptionMetadataState","Metadata parsed locally. A field is documented only when source, as_of (YYYY-MM-DD), and owner are all present.");
  return value;
 } catch(error) {
  reportText("assumptionMetadataState","Metadata JSON is invalid: "+error.message+" All assumptions remain unverified.");
  return {};
 }
}

function renderAssumptionQuality(result) {
 reportText("assumptionQualitySummary",result.documented_count+" of "+result.field_count+" assumptions have source, date, and owner metadata recorded ("+pct(result.documentation_coverage_pct)+"). "+result.defaulted_count+" fields are absent from the input object.");
 reportText("assumptionQualityCaveat",result.interpretation+" Inputs without complete metadata remain unverified; this interface does not validate the source record.");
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
 const mc=Engine.monteCarlo(selected,values,scenario,{iterations:Number($("mcIterations").value),seed:Number($("mcSeed").value)});
 const sensitivityAnalysis=Engine.sensitivity(selected,values,scenario);
 const assumptionMetadata=readAssumptionMetadata();
 const quality=Engine.assumptionQuality(selected,values,assumptionMetadata);
 renderMonteCarlo(mc);renderSensitivityTable(sensitivityAnalysis);renderAssumptionQuality(quality);
 const sensitivity=$("sensitivity");sensitivity.replaceChildren();
 const maxProfit=Math.max(1,...comparisons.map(x=>Math.abs(x.profit)));
 for(const x of comparisons) sensitivity.append(barRow(scenarioNames[x.scenario],x.profit,maxProfit,x.profit<0?"loss":""));
 const projection=$("projectionRows");projection.replaceChildren();
 for(const p of result.projection) {
  const tr=document.createElement("tr");
  for(const value of [p.month,money(p.revenue),money(p.total_cost),money(p.operating_profit),money(p.closing_cash)]) {
   const td=document.createElement("td");td.textContent=String(value);tr.append(td);
  }
  projection.append(tr);
 }
 renderPerformanceChart(result.projection);renderCashChart(result);renderScenarioChart(comparisons);makeReport(result,comparisons,values);
 reportText("reportSensitivity",$("reportSensitivity").textContent+" Monte Carlo annual operating-profit P10/P50/P90: "+money(mc.metrics.operating_profit_usd.p10)+" / "+money(mc.metrics.operating_profit_usd.p50)+" / "+money(mc.metrics.operating_profit_usd.p90)+". Simulated loss frequency: "+pct(mc.metrics.probability_of_operating_loss_pct)+"; cash-breach frequency: "+pct(mc.metrics.probability_of_cash_breach_pct)+". These are conditional on the stated independent uniform input shocks, not calibrated real-world probabilities.");
 if(lastReport) lastReport.sensitivity=$("reportSensitivity").textContent;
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
  assumptions:values,scenario_result:result,scenario_comparison:comparisons,monte_carlo:mc,sensitivity_analysis:sensitivityAnalysis,assumption_metadata:assumptionMetadata,assumption_quality:quality,analytical_report:lastReport,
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
$("mcIterations").addEventListener("change",run);
$("mcSeed").addEventListener("change",run);
$("exportReceipt").addEventListener("click",()=>{
 if(!lastReceipt){$("receiptState").textContent="Run a simulation first.";return;}
 const blob=new Blob([JSON.stringify(lastReceipt,null,2)],{type:"application/json"}),url=URL.createObjectURL(blob),a=document.createElement("a");
 a.href=url;a.download="lta-synthetic-simulation-"+selected+"-v2.json";document.body.appendChild(a);a.click();a.remove();
 window.setTimeout(()=>URL.revokeObjectURL(url),1000);
 $("receiptState").textContent="Synthetic JSON receipt exported locally from this browser.";
});
$("exportReport").addEventListener("click",()=>{
 if(!lastReport){$("reportState").textContent="Run a simulation first.";return;}
 const escapeHtml=s=>String(s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
 const list=a=>a.map(x=>"<li>"+escapeHtml(x)+"</li>").join("");
 const metricRows=Object.entries(lastReport.metrics).map(([k,v])=>"<tr><th>"+escapeHtml(k.replaceAll("_"," "))+"</th><td>"+escapeHtml(v===null?"Not calculable":typeof v==="number"?number(v):v)+"</td></tr>").join("");
 const html="<!doctype html><html lang='en'><meta charset='utf-8'><title>"+escapeHtml(lastReport.title)+"</title><style>body{font:15px/1.6 system-ui;max-width:900px;margin:40px auto;padding:0 20px;color:#18221b}h1,h2{color:#24442b}li{margin:6px 0}table{border-collapse:collapse;width:100%}td,th{text-align:left;padding:7px;border-bottom:1px solid #ddd}.note{background:#f3f5ef;padding:14px;border-left:4px solid #829b55}</style><h1>"+escapeHtml(lastReport.title)+"</h1><p>"+escapeHtml(lastReport.model)+" · "+escapeHtml(lastReport.scenario)+" · "+escapeHtml(lastReport.generated_at)+"</p><h2>Key metrics</h2><table>"+metricRows+"</table><h2>Executive assessment</h2><p>"+escapeHtml(lastReport.executive_assessment)+"</p><h2>Unit economics and break-even</h2><p>"+escapeHtml(lastReport.unit_economics)+"</p><h2>Liquidity and cash resilience</h2><p>"+escapeHtml(lastReport.liquidity)+"</p><h2>Scenario sensitivity</h2><p>"+escapeHtml(lastReport.sensitivity)+"</p><h2>Risk indicators</h2><ul>"+list(lastReport.risks)+"</ul><h2>Decision points</h2><ol>"+list(lastReport.decision_points)+"</ol><p class='note'>"+escapeHtml(lastReport.limitations)+"</p></html>";
 const blob=new Blob([html],{type:"text/html"}),url=URL.createObjectURL(blob),a=document.createElement("a");a.href=url;a.download="lta-analytical-report-"+selected+".html";document.body.appendChild(a);a.click();a.remove();window.setTimeout(()=>URL.revokeObjectURL(url),1000);
 $("reportState").textContent="Analytical report exported locally as HTML.";
});
renderFields();
loadFrameworkInventory();
})();