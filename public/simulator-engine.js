const LTASimulatorEngine = (() => {
"use strict";
const definitions = {
  saas: { title:"Enterprise SaaS", description:"Subscriptions plus enterprise licensing.", fields:[
    ["volume","Paid customer accounts",1200,0,10000000,1],
    ["price","Average monthly subscription (USD)",79,0,100000,1],
    ["variable","Monthly service cost per account (USD)",13,0,10000,1],
    ["fixed","Monthly payroll and overhead (USD)",48000,0,100000000,100],
    ["growth","Monthly customer growth (%)",3,-100,300,.1],
    ["costInflation","Monthly fixed-cost inflation (%)",.5,-50,100,.1],
    ["cash","Available operating cash (USD)",420000,0,1000000000,1000],
    ["enterprise","Monthly enterprise license revenue (USD)",18000,0,100000000,100]
  ], unit:"customer accounts"},
  api: { title:"AI API provider", description:"Usage-based inference revenue plus enterprise contracts.", fields:[
    ["volume","Monthly API requests",18000000,0,10000000000,1000],
    ["price","Revenue per 1,000 requests (USD)",1.8,0,100000,.1],
    ["variable","Compute cost per 1,000 requests (USD)",.92,0,100000,.01],
    ["fixed","Monthly platform, staff and overhead (USD)",125000,0,100000000,100],
    ["growth","Monthly request growth (%)",7,-100,300,.1],
    ["costInflation","Monthly fixed-cost inflation (%)",.5,-50,100,.1],
    ["cash","Available operating cash (USD)",1100000,0,1000000000,1000],
    ["enterprise","Monthly enterprise contract revenue (USD)",45000,0,100000000,100]
  ], unit:"requests"},
  marketplace: { title:"Marketplace", description:"Order volume, gross merchandise value, platform take rate, and servicing costs.", fields:[
    ["volume","Monthly orders",42000,0,100000000,1],
    ["price","Average order value (USD)",68,0,100000,1],
    ["variable","Variable cost per order (USD)",1.25,0,10000,.05],
    ["fixed","Monthly operations and overhead (USD)",95000,0,100000000,100],
    ["growth","Monthly order growth (%)",4,-100,300,.1],
    ["costInflation","Monthly fixed-cost inflation (%)",.5,-50,100,.1],
    ["cash","Available operating cash (USD)",850000,0,1000000000,1000],
    ["takeRate","Marketplace take rate (%)",14,0,100,.1]
  ], unit:"orders"},
  fintech: { title:"Fintech", description:"Active-account fees plus transaction yield, net of servicing costs.", fields:[
    ["volume","Monthly active accounts",85000,0,100000000,1],
    ["price","Monthly account fee (USD)",3.2,0,100000,.1],
    ["variable","Monthly servicing cost per account (USD)",1.15,0,10000,.05],
    ["fixed","Monthly compliance, staff and overhead (USD)",210000,0,100000000,100],
    ["growth","Monthly active-account growth (%)",3.5,-100,300,.1],
    ["costInflation","Monthly fixed-cost inflation (%)",.5,-50,100,.1],
    ["cash","Available operating cash (USD)",2400000,0,1000000000,1000],
    ["paymentPerAccount","Average monthly payment volume per active account (USD)",147.06,0,10000000,1],
    ["interchangeBps","Net transaction yield (basis points)",18,0,1000,1]
  ], unit:"active accounts", extra:"Simplified account-fee and transaction-yield economics; excludes regulatory capital, liquidity, fraud losses, and compliance obligations."},
  healthcare: { title:"Healthcare operations", description:"Encounter volume and reimbursement less clinical delivery and administrative costs.", fields:[
    ["volume","Monthly patient encounters",9600,0,10000000,1],
    ["price","Average net reimbursement per encounter (USD)",185,0,100000,1],
    ["variable","Clinical delivery cost per encounter (USD)",112,0,10000,1],
    ["fixed","Monthly facility, staffing and admin overhead (USD)",390000,0,100000000,100],
    ["growth","Monthly encounter growth (%)",1.8,-100,300,.1],
    ["costInflation","Monthly fixed-cost inflation (%)",.5,-50,100,.1],
    ["cash","Available operating cash (USD)",1800000,0,1000000000,1000]
  ], unit:"encounters", extra:"Synthetic operational economics only; no patient data, clinical decisions, reimbursement advice, or HIPAA assessment."},
  logistics: { title:"Logistics", description:"Shipment revenue, variable handling/fuel costs, and fixed fleet/dispatch overhead.", fields:[
    ["volume","Monthly shipments",76000,0,100000000,1],
    ["price","Revenue per shipment (USD)",24,0,100000,0.1],
    ["variable","Variable cost per shipment (USD)",17.5,0,10000,.1],
    ["fixed","Monthly fleet, dispatch and overhead (USD)",260000,0,100000000,100],
    ["growth","Monthly shipment growth (%)",2.7,-100,300,.1],
    ["costInflation","Monthly fixed-cost inflation (%)",.5,-50,100,.1],
    ["cash","Available operating cash (USD)",1500000,0,1000000000,1000]
  ], unit:"shipments"}
};
const scenarios = {
  base:{volume:1,price:1,cost:1,fixed:1},
  upside:{volume:1.18,price:1.03,cost:.98,fixed:1.02},
  downside:{volume:.82,price:.98,cost:1.06,fixed:1.04},
  shock:{volume:.58,price:.92,cost:1.2,fixed:1.12}
};
const ENGINE_VERSION = "3.0.0";
function normalize(model, input) {
  const d=definitions[model];
  if(!d) throw new RangeError("Unknown simulation model");
  const out={};
  for(const [key,,fallback,min,max] of d.fields) {
    const raw=Number(input && input[key]!=="" ? input[key] : NaN);
    const n=Number.isFinite(raw)?raw:fallback;
    out[key]=Math.min(max,Math.max(min,n));
  }
  return out;
}
function unitEconomics(model,v,price,variable,priceFactor) {
  if(model==="marketplace") {
    const revenuePerOrder=price*(v.takeRate/100);
    return {revenuePerUnit:revenuePerOrder,costPerUnit:variable,enterpriseRevenue:0,volumeDivisor:1};
  }
  if(model==="api") return {revenuePerUnit:price,costPerUnit:variable,enterpriseRevenue:v.enterprise,volumeDivisor:1000};
  if(model==="fintech") {
    const transactionYield=(v.paymentPerAccount*v.interchangeBps/10000)*priceFactor;
    return {revenuePerUnit:price+transactionYield,costPerUnit:variable,enterpriseRevenue:0,volumeDivisor:1};
  }
  return {revenuePerUnit:price,costPerUnit:variable,enterpriseRevenue:model==="saas"?v.enterprise:0,volumeDivisor:1};
}
function calculate(model, input, scenario) {
  const d=definitions[model], v=normalize(model,input), f=scenarios[scenario];
  if(!f) throw new RangeError("Unknown simulation scenario");
  const volume=v.volume*f.volume, price=v.price*f.price, variable=v.variable*f.cost, fixed=v.fixed*f.fixed;
  const e=unitEconomics(model,v,price,variable,f.price);
  const revenue=(volume/e.volumeDivisor)*e.revenuePerUnit+e.enterpriseRevenue;
  const variableCost=(volume/e.volumeDivisor)*e.costPerUnit;
  const costs=variableCost+fixed, profit=revenue-costs;
  const grossProfit=revenue-variableCost;
  const margin=revenue===0?0:(profit/revenue)*100;
  const grossMargin=revenue===0?0:(grossProfit/revenue)*100;
  const contribution=e.revenuePerUnit-e.costPerUnit;
  const breakEvenUnits=contribution>0?Math.max(0,(fixed-e.enterpriseRevenue)/contribution):null;
  const breakEvenVolume=breakEvenUnits===null?null:breakEvenUnits*e.volumeDivisor;
  const growth=Math.max(-100,Math.min(300,v.growth))/100;
  const fixedInflation=Math.max(-50,Math.min(100,v.costInflation))/100;
  const projection=[];
  let cashBalance=v.cash, minimumCash=cashBalance, runwayMonths=null;
  let twelveMonthRevenue=0,twelveMonthCosts=0,twelveMonthProfit=0;
  for(let month=1;month<=12;month++) {
    const growthFactor=Math.pow(1+growth,month-1);
    const monthVolume=volume*growthFactor;
    const monthFixed=fixed*Math.pow(1+fixedInflation,month-1);
    const monthRevenue=(monthVolume/e.volumeDivisor)*e.revenuePerUnit+e.enterpriseRevenue;
    const monthVariableCost=(monthVolume/e.volumeDivisor)*e.costPerUnit;
    const monthCosts=monthVariableCost+monthFixed;
    const monthProfit=monthRevenue-monthCosts;
    const cashBefore=cashBalance;
    cashBalance+=monthProfit;
    if(runwayMonths===null && cashBefore>0 && cashBalance<=0 && monthProfit<0) {
      runwayMonths=(month-1)+(cashBefore/Math.abs(monthProfit));
    } else if(runwayMonths===null && cashBefore===0 && monthProfit<0) {
      runwayMonths=month-1;
    }
    minimumCash=Math.min(minimumCash,cashBalance);
    twelveMonthRevenue+=monthRevenue;
    twelveMonthCosts+=monthCosts;
    twelveMonthProfit+=monthProfit;
    projection.push({month,revenue:monthRevenue,variable_cost:monthVariableCost,fixed_cost:monthFixed,total_cost:monthCosts,operating_profit:monthProfit,closing_cash:cashBalance});
  }
  const numeric=[volume,price,variable,fixed,revenue,variableCost,costs,profit,grossProfit,margin,grossMargin,breakEvenVolume,twelveMonthRevenue,twelveMonthCosts,twelveMonthProfit,cashBalance,minimumCash,...projection.flatMap(p=>[p.revenue,p.total_cost,p.operating_profit,p.closing_cash])];
  if(numeric.some(n=>n!==null && !Number.isFinite(n))) throw new RangeError("Simulation result exceeded safe numeric bounds");
  return {
    model,scenario,unit:d.unit,volume,price,variable,fixed,revenue,variable_cost:variableCost,costs,profit,gross_profit:grossProfit,margin,gross_margin:grossMargin,
    break_even_volume:breakEvenVolume,break_even_unit:breakEvenVolume===null?null:breakEvenVolume,
    cash_start:v.cash,cash_end_12m:cashBalance,minimum_cash_12m:minimumCash,runway_months:runwayMonths,
    twelve_month_revenue:twelveMonthRevenue,twelve_month_costs:twelveMonthCosts,twelve_month_operating_profit:twelveMonthProfit,
    monthly_growth_pct:v.growth,fixed_cost_inflation_pct:v.costInflation,projection
  };
}

function mulberry32(seed) {
  let state=seed>>>0;
  return function() {
    state=(state+0x6D2B79F5)>>>0;
    let t=state;
    t=Math.imul(t^(t>>>15),t|1);
    t^=t+Math.imul(t^(t>>>7),t|61);
    return ((t^(t>>>14))>>>0)/4294967296;
  };
}
function quantile(sorted,q) {
  if(!sorted.length) return null;
  const pos=(sorted.length-1)*q,lo=Math.floor(pos),hi=Math.ceil(pos);
  return sorted[lo]+(sorted[hi]-sorted[lo])*(pos-lo);
}
function monteCarlo(model,input,scenario="base",options={}) {
  if(!definitions[model]) throw new RangeError("Unknown simulation model");
  if(!scenarios[scenario]) throw new RangeError("Unknown simulation scenario");
  const base=normalize(model,input);
  const iterations=Math.min(10000,Math.max(100,Math.floor(Number(options.iterations)||1000)));
  const seed=(Number.isFinite(Number(options.seed))?Math.floor(Number(options.seed)):20261206)>>>0;
  const volatility={
    volume:Math.min(.5,Math.max(0,Number(options.volatility?.volume??.15))),
    price:Math.min(.3,Math.max(0,Number(options.volatility?.price??.05))),
    variable:Math.min(.5,Math.max(0,Number(options.volatility?.variable??.08))),
    fixed:Math.min(.3,Math.max(0,Number(options.volatility?.fixed??.05))),
    growthPct:Math.min(20,Math.max(0,Number(options.volatility?.growthPct??2)))
  };
  const random=mulberry32(seed),profits=[],endingCash=[],minimumCash=[];
  let lossCount=0,cashDepletionCount=0;
  for(let i=0;i<iterations;i++) {
    const sampled={...base};
    for(const key of ["volume","price","variable","fixed"]) {
      const spread=volatility[key];
      sampled[key]=base[key]*(1+(random()*2-1)*spread);
    }
    sampled.growth=base.growth+(random()*2-1)*volatility.growthPct;
    const result=calculate(model,normalize(model,sampled),scenario);
    profits.push(result.twelve_month_operating_profit);
    endingCash.push(result.cash_end_12m);
    minimumCash.push(result.minimum_cash_12m);
    if(result.twelve_month_operating_profit<0) lossCount++;
    if(result.minimum_cash_12m<0) cashDepletionCount++;
  }
  profits.sort((a,b)=>a-b);endingCash.sort((a,b)=>a-b);minimumCash.sort((a,b)=>a-b);
  return {
    model,scenario,iterations,seed,distribution:"independent_uniform_bounded",
    independence_assumption:"Input drivers are sampled independently; correlations and causal dependencies are not modeled.",
    volatility,metrics:{
      operating_profit_usd:{p10:quantile(profits,.10),p50:quantile(profits,.50),p90:quantile(profits,.90)},
      ending_cash_usd:{p10:quantile(endingCash,.10),p50:quantile(endingCash,.50),p90:quantile(endingCash,.90)},
      minimum_cash_usd:{p10:quantile(minimumCash,.10),p50:quantile(minimumCash,.50),p90:quantile(minimumCash,.90)},
      probability_of_operating_loss_pct:lossCount/iterations*100,
      probability_of_cash_breach_pct:cashDepletionCount/iterations*100
    }
  };
}
function sensitivity(model,input,scenario="base",relativeShock=.10) {
  if(!definitions[model]) throw new RangeError("Unknown simulation model");
  if(!scenarios[scenario]) throw new RangeError("Unknown simulation scenario");
  const base=normalize(model,input),shock=Math.min(.5,Math.max(.01,Number(relativeShock)||.10));
  const baseline=calculate(model,base,scenario).twelve_month_operating_profit;
  const drivers=["volume","price","variable","fixed","growth","costInflation","enterprise","takeRate","paymentPerAccount","interchangeBps"]
    .filter(key=>definitions[model].fields.some(field=>field[0]===key));
  const rows=drivers.map(key=>{
    const field=definitions[model].fields.find(item=>item[0]===key);
    const step=key==="growth"||key==="costInflation"?2:Math.max(Math.abs(base[key])*shock,field[5]||.01);
    const low=normalize(model,{...base,[key]:base[key]-step});
    const high=normalize(model,{...base,[key]:base[key]+step});
    const lowProfit=calculate(model,low,scenario).twelve_month_operating_profit;
    const highProfit=calculate(model,high,scenario).twelve_month_operating_profit;
    return {driver:key,baseline_profit:baseline,low_value:low[key],high_value:high[key],low_profit:lowProfit,high_profit:highProfit,low_delta:lowProfit-baseline,high_delta:highProfit-baseline,impact:Math.max(Math.abs(lowProfit-baseline),Math.abs(highProfit-baseline))};
  });
  rows.sort((a,b)=>b.impact-a.impact);
  return {model,scenario,baseline_profit:baseline,relative_shock:shock,method:"one_factor_at_a_time",drivers:rows};
}
function assumptionQuality(model,input,metadata={}) {
  if(!definitions[model]) throw new RangeError("Unknown simulation model");
  const normalized=normalize(model,input),fields=definitions[model].fields;
  const rows=fields.map(([key,label])=>{
    const meta=metadata[key]||{},provided=input&&input[key]!==undefined&&input[key]!==null&&input[key]!=="";
    const source=typeof meta.source==="string"&&meta.source.trim().length>0;
    const asOf=typeof meta.as_of==="string"&&/^\\d{4}-\\d{2}-\\d{2}$/.test(meta.as_of)&&Number.isFinite(Date.parse(meta.as_of));
    const owner=typeof meta.owner==="string"&&meta.owner.trim().length>0;
    return {key,label,value:normalized[key],status:!provided?"defaulted":(source&&asOf&&owner?"documented":"unverified_input"),source_recorded:source,as_of_recorded:asOf,owner_recorded:owner};
  });
  const documented=rows.filter(x=>x.status==="documented").length;
  const supplied=rows.filter(x=>x.status!=="defaulted").length;
  return {model,field_count:fields.length,documented_count:documented,present_count:supplied,defaulted_count:fields.length-supplied,documentation_coverage_pct:fields.length?documented/fields.length*100:0,interpretation:"Metadata completeness only. This is not an accuracy, truth, reliability, or evidence-verification score.",fields:rows};
}

return Object.freeze({definitions,scenarios,ENGINE_VERSION,normalize,calculate,monteCarlo,sensitivity,assumptionQuality});
})();
if(typeof module!=="undefined" && module.exports) module.exports=LTASimulatorEngine;
if(typeof window!=="undefined") window.LTASimulatorEngine=LTASimulatorEngine;
