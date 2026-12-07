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
