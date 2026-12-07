"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const fs=require("node:fs");
const vm=require("node:vm");

test("simulation UI script parses as valid JavaScript",()=>{
 const source=fs.readFileSync("public/simulator.js","utf8");
 assert.doesNotThrow(()=>new vm.Script(source,{filename:"public/simulator.js"}));
});

test("simulation page exposes chart, report, and export regions",()=>{
 const html=fs.readFileSync("public/simulator.html","utf8");
 for(const id of ["performanceChart","cashChart","scenarioChart","reportMetrics","reportExecutive","reportUnit","reportCash","reportSensitivity","reportRisks","reportActions","exportReport"])
  assert.match(html,new RegExp('id="'+id+'"'),"missing UI region: "+id);
 assert.match(html,/role="img"/);
 assert.match(html,/expert-style analytical report/i);
});

test("UI analysis and charts remain local and synthetic-only",()=>{
 const source=fs.readFileSync("public/simulator.js","utf8");
 assert.match(source,/production_evidence:false/);
 assert.match(source,/cryptographically_signed:false/);
 assert.match(source,/createObjectURL/);
 assert.match(source,/renderPerformanceChart/);
 assert.match(source,/renderCashChart/);
 assert.match(source,/renderScenarioChart/);
});
