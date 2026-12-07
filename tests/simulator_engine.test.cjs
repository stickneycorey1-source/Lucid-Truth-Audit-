"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const Engine=require("../public/simulator-engine.js");
const models=Object.keys(Engine.definitions);
const scenarios=Object.keys(Engine.scenarios);

test("all six models produce finite, internally consistent 12-month projections",()=>{
 for(const model of models) {
  const values=Object.fromEntries(Engine.definitions[model].fields.map(([key,,value])=>[key,value]));
  const r=Engine.calculate(model,values,"base");
  assert.equal(r.projection.length,12,model);
  assert.ok(Number.isFinite(r.revenue)&&Number.isFinite(r.costs)&&Number.isFinite(r.profit),model);
  assert.ok(Math.abs(r.profit-(r.revenue-r.costs))<1e-7,model);
  assert.ok(Math.abs(r.twelve_month_revenue-r.projection.reduce((s,p)=>s+p.revenue,0))<1e-6,model);
  assert.ok(Math.abs(r.twelve_month_operating_profit-r.projection.reduce((s,p)=>s+p.operating_profit,0))<1e-6,model);
  assert.equal(r.model,model);
 }
});

test("each model supports every scenario without non-finite output",()=>{
 for(const model of models) for(const scenario of scenarios) {
  const values=Object.fromEntries(Engine.definitions[model].fields.map(([key,,value])=>[key,value]));
  const r=Engine.calculate(model,values,scenario);
  for(const key of ["revenue","costs","profit","margin","gross_margin","twelve_month_revenue","cash_end_12m"])
   assert.ok(Number.isFinite(r[key]),model+" / "+scenario+" / "+key);
 }
});

test("fintech transaction yield is included in per-account revenue and break-even",()=>{
 const values=Object.fromEntries(Engine.definitions.fintech.fields.map(([key,,value])=>[key,value]));
 const r=Engine.calculate("fintech",values,"base");
 const yieldPerAccount=values.paymentPerAccount*values.interchangeBps/10000;
 const expectedRevenue=values.volume*(values.price+yieldPerAccount);
 assert.ok(Math.abs(r.revenue-expectedRevenue)<1e-7);
 const contribution=values.price+yieldPerAccount-values.variable;
 const expectedBreakEven=values.fixed/contribution;
 assert.ok(Math.abs(r.break_even_volume-expectedBreakEven)<1e-7);
});

test("break-even is unavailable when unit contribution is non-positive",()=>{
 const values=Object.fromEntries(Engine.definitions.logistics.fields.map(([key,,value])=>[key,value]));
 values.price=1;values.variable=10;
 const r=Engine.calculate("logistics",values,"base");
 assert.equal(r.break_even_volume,null);
});

test("inputs are clamped and unknown models/scenarios fail closed",()=>{
 const values=Object.fromEntries(Engine.definitions.saas.fields.map(([key,,value])=>[key,value]));
 values.volume=-500;values.price=1e99;
 const safe=Engine.normalize("saas",values);
 assert.equal(safe.volume,0);assert.equal(safe.price,100000);
 assert.throws(()=>Engine.calculate("unknown",{},"base"),RangeError);
 assert.throws(()=>Engine.calculate("saas",safe,"unknown"),RangeError);
});

test("cash depletion is estimated from the monthly cash-flow proxy",()=>{
 const values=Object.fromEntries(Engine.definitions.logistics.fields.map(([key,,value])=>[key,value]));
 values.cash=1000;values.volume=0;values.fixed=1000;values.costInflation=0;
 const r=Engine.calculate("logistics",values,"base");
 assert.equal(r.runway_months,1);
 assert.equal(r.projection.length,12);
});


test("Monte Carlo output is reproducible for a fixed seed and reports explicit distribution assumptions",()=>{
 const values=Object.fromEntries(Engine.definitions.saas.fields.map(([key,,value])=>[key,value]));
 const a=Engine.monteCarlo("saas",values,"base",{iterations:500,seed:42});
 const b=Engine.monteCarlo("saas",values,"base",{iterations:500,seed:42});
 assert.deepEqual(a,b);
 assert.equal(a.iterations,500);
 assert.equal(a.seed,42);
 assert.equal(a.distribution,"independent_uniform_bounded");
 assert.match(a.independence_assumption,/independently/);
 assert.ok(a.metrics.probability_of_operating_loss_pct>=0&&a.metrics.probability_of_operating_loss_pct<=100);
 assert.ok(a.metrics.operating_profit_usd.p10<=a.metrics.operating_profit_usd.p50);
 assert.ok(a.metrics.operating_profit_usd.p50<=a.metrics.operating_profit_usd.p90);
});

test("Monte Carlo rejects unknown model or scenario and clamps iteration and volatility bounds",()=>{
 assert.throws(()=>Engine.monteCarlo("unknown",{}),RangeError);
 assert.throws(()=>Engine.monteCarlo("saas",{},"unknown"),RangeError);
 const values=Object.fromEntries(Engine.definitions.saas.fields.map(([key,,value])=>[key,value]));
 const r=Engine.monteCarlo("saas",values,"base",{iterations:1,seed:-1,volatility:{volume:9,price:9}});
 assert.equal(r.iterations,100);
 assert.equal(r.seed,4294967295);
 assert.equal(r.volatility.volume,.5);
 assert.equal(r.volatility.price,.3);
});

test("one-factor sensitivity is ordered by impact and baseline matches the core engine",()=>{
 const values=Object.fromEntries(Engine.definitions.fintech.fields.map(([key,,value])=>[key,value]));
 const r=Engine.sensitivity("fintech",values,"base");
 assert.equal(r.baseline_profit,Engine.calculate("fintech",values,"base").twelve_month_operating_profit);
 assert.ok(r.drivers.length>0);
 assert.ok(r.drivers.every(x=>Number.isFinite(x.impact)));
 for(let i=1;i<r.drivers.length;i++) assert.ok(r.drivers[i-1].impact>=r.drivers[i].impact);
});

test("assumption quality distinguishes defaults, user inputs, and documented metadata without claiming truth",()=>{
 const values=Object.fromEntries(Engine.definitions.saas.fields.map(([key,,value])=>[key,value]));
 delete values.enterprise;
 const quality=Engine.assumptionQuality("saas",values,{volume:{source:"ERP export",as_of:"2026-12-01",owner:"Finance"}});
 assert.equal(quality.field_count,8);
 assert.equal(quality.fields.find(x=>x.key==="volume").status,"documented");
 assert.equal(quality.fields.find(x=>x.key==="price").status,"unverified_input");
 assert.equal(quality.fields.find(x=>x.key==="enterprise").status,"defaulted");
 assert.match(quality.interpretation,/not an accuracy/);
});


test("assumption metadata requires a valid ISO calendar date",()=>{
 const values=Object.fromEntries(Engine.definitions.saas.fields.map(([key,,value])=>[key,value]));
 const invalid=Engine.assumptionQuality("saas",values,{volume:{source:"Ledger",as_of:"2026-99-99",owner:"Finance"}});
 assert.equal(invalid.fields.find(x=>x.key==="volume").status,"unverified_input");
 const valid=Engine.assumptionQuality("saas",values,{volume:{source:"Ledger",as_of:"2026-12-01",owner:"Finance"}});
 assert.equal(valid.fields.find(x=>x.key==="volume").status,"documented");
});
