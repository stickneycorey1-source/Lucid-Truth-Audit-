"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const fs=require("node:fs");
const path=require("node:path");

const inventory=JSON.parse(fs.readFileSync("public/simulator-capabilities.json","utf8"));
const read=p=>fs.readFileSync(p,"utf8");

test("digital-twin capability inventory is schema-versioned and synthetic-only",()=>{
 assert.equal(inventory.schema_version,"1.0.0");
 assert.equal(inventory.inventory_version,"4.0.0");
 assert.equal(inventory.trust_boundary.synthetic_only,true);
 assert.equal(inventory.trust_boundary.production_credentials_allowed,false);
 assert.equal(inventory.trust_boundary.production_data_allowed,false);
 assert.equal(inventory.trust_boundary.production_provider_calls_allowed,false);
 assert.equal(inventory.trust_boundary.production_ledger_writes_allowed,false);
 assert.equal(inventory.trust_boundary.all_generated_evidence_production_evidence,false);
 assert.ok(Array.isArray(inventory.capabilities)&&inventory.capabilities.length>=20);
});

test("every declared implementation source exists in the repository",()=>{
 for(const capability of inventory.capabilities) {
  for(const source of capability.source||[]) {
   assert.ok(fs.existsSync(path.join(process.cwd(),source)),
     capability.id+" references missing source "+source);
  }
 }
});

test("all declared runtime routes exist in the source files named by each capability",()=>{
 for(const capability of inventory.capabilities) {
  for(const route of capability.routes||[]) {
   const [method,routePath]=route.split(" ",2);
   assert.ok(method&&routePath,capability.id+" has malformed route "+route);
   const source= (capability.source||[]).map(read).join("\n");
   const escaped=routePath.replace(/[.*+?^${}()|[\]\\]/g,"\\$&");
   const routePattern=new RegExp("@(?:fastapi_app|router)\\."+method.toLowerCase()+"\\(\\s*['\"]"+escaped+"['\"]");
   assert.match(source,routePattern,capability.id+" route missing from declared source: "+route);
  }
 }
});

test("governance APIs are not falsely reported as implemented",()=>{
 const app=read("lta/app.py");
 const intake=read("lta/intake.py");
 const governance=inventory.capabilities.filter(x=>x.id.startsWith("governance."));
 assert.ok(governance.length>=3);
 for(const capability of governance) {
  assert.equal(capability.status,"not_present",capability.id);
  assert.deepEqual(capability.routes,[]);
 }
 assert.doesNotMatch(app,/\/api\/v1\/governance\//);
 assert.doesNotMatch(intake,/\/api\/v1\/governance\//);
});

test("every capability has a unique stable identifier and an explicit status",()=>{
 const ids=inventory.capabilities.map(x=>x.id);
 assert.equal(new Set(ids).size,ids.length);
 const allowed=new Set(["implemented_and_tested","implemented_source_reviewed","documented_or_planned","not_present"]);
 for(const capability of inventory.capabilities) {
  assert.ok(capability.name&&capability.lab_module,capability.id);
  assert.ok(allowed.has(capability.status),capability.id+" has invalid status");
 }
});
