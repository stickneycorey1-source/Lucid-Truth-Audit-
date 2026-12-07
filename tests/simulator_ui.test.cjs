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
 for(const id of ["performanceChart","cashChart","scenarioChart","mcP10","mcP50","mcP90","mcLoss","mcCashBreach","sensitivityRows","assumptionQualitySummary","assumptionMetadata","assumptionMetadataState","reportMetrics","reportExecutive","reportUnit","reportCash","reportSensitivity","reportRisks","reportActions","exportReport"])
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


test("simulation UI exposes Monte Carlo, sensitivity, and assumption quality outputs",()=>{
 const html=fs.readFileSync("public/simulator.html","utf8");
 const source=fs.readFileSync("public/simulator.js","utf8");
 assert.match(html,/Monte Carlo stress analysis/);
 assert.match(html,/One-factor sensitivity analysis/);
 assert.match(source,/Engine\.monteCarlo/);
 assert.match(source,/Engine\.sensitivity/);
 assert.match(source,/Engine\.assumptionQuality/);
 assert.match(source,/readAssumptionMetadata/);
 assert.match(source,/assumption_metadata:assumptionMetadata/);
 assert.match(source,/independent uniform bounded/);
});

test("framework digital-twin panel loads the source-reviewed capability inventory",()=>{
 const html=fs.readFileSync("public/simulator.html","utf8");
 const source=fs.readFileSync("public/simulator.js","utf8");
 const app=fs.readFileSync("lta/app.py","utf8");
 assert.match(html,/<h1>LTA Framework Digital Twin<\/h1>/);\n for(const id of ["frameworkCoverage","frameworkSummary","frameworkRows","frameworkState"])
  assert.match(html,new RegExp('id="'+id+'"'),"missing framework inventory region: "+id);
 assert.match(source,/fetch\("\/simulator-capabilities\.json"/);
 assert.match(source,/loadFrameworkInventory\(\)/);
 assert.match(source,/Not implemented/);
 assert.match(app,/@fastapi_app\.get\("\/simulator-capabilities\.json"/);
});
